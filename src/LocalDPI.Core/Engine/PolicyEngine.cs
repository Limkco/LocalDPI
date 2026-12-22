using LocalDPI.Core.Learning;
using LocalDPI.Core.Net;
using LocalDPI.Core.Parsing;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Core.Engine;

public enum EngineEventKind
{
    /// <summary>SYN 被 RST（无主机信息，通常为 IP 封锁）。</summary>
    HandshakeReset,

    /// <summary>SYN 超时。</summary>
    SynTimeout,

    /// <summary>首数据后被 RST。</summary>
    Blocked,

    /// <summary>首数据后无响应。</summary>
    NoResponse,

    /// <summary>连接成功，策略已学习。</summary>
    Success,

    /// <summary>策略切换。</summary>
    Switch,
}

public readonly struct EngineEvent
{
    public EngineEvent(
        EngineEventKind kind,
        string? host,
        StrategyKind strategy,
        StrategyKind? nextStrategy,
        string? detail = null)
    {
        Kind = kind;
        Host = host;
        Strategy = strategy;
        NextStrategy = nextStrategy;
        Detail = detail;
    }

    public EngineEventKind Kind { get; }
    public string? Host { get; }
    public StrategyKind Strategy { get; }
    public StrategyKind? NextStrategy { get; }

    /// <summary>附加诊断信息（如 SynTimeout 的 flow 四元组）。</summary>
    public string? Detail { get; }
}

public sealed class EngineResult
{
    public ConnectionPlan Plan { get; set; } = ConnectionPlan.Pass;
    public List<EngineEvent> Events { get; } = new();

    /// <summary>首数据实际采用的策略（无主机信息时为 null）。</summary>
    public StrategyKind? StrategyUsed { get; set; }
}

public sealed class PolicyEngineOptions
{
    public int SynTimeoutMs { get; set; } = 3000;
    public int ResponseTimeoutMs { get; set; } = 3000;
    public int IdleTimeoutMs { get; set; } = 60000;

    /// <summary>首数据后多长时间内的 RST 才算 DPI 干扰（超出视为正常关闭）。</summary>
    public int BlockedWindowMs { get; set; } = 2000;
}

/// <summary>
/// 策略引擎：解析首数据包的 SNI/Host，按主机状态机选档，产出发送计划；
/// 消费连接成功/失败信号，推进档位并写入学习库。线程安全由调用方加锁保证。
/// </summary>
public sealed class PolicyEngine
{
    private readonly LearningStore _store;
    private readonly PolicyEngineOptions _options;
    private readonly ConnectionTracker _tracker;
    private readonly HostStateMachine _states = new();

    public PolicyEngine(LearningStore store, PolicyEngineOptions? options = null)
    {
        _store = store;
        _options = options ?? new PolicyEngineOptions();
        _tracker = new ConnectionTracker(
            _options.SynTimeoutMs,
            _options.ResponseTimeoutMs,
            _options.IdleTimeoutMs,
            _options.BlockedWindowMs);
    }

    public long StatsSucceeded { get; private set; }
    public long StatsFailed { get; private set; }
    public long StatsSwitches { get; private set; }

    /// <summary>SYN 超时累计（网络级失败，非策略可控，UI 单独呈现）。</summary>
    public long StatsSynTimeouts { get; private set; }

    public LearningStore Store => _store;
    public HostStateMachine States => _states;

    /// <summary>处理出站 TCP 包，返回发送计划与事件。</summary>
    public EngineResult OnOutbound(byte[] packet, int length, long nowMs)
    {
        var result = new EngineResult();

        if (!PacketParser.TryParse(packet.AsSpan(0, length), out var info) || !info.IsTcp)
        {
            return result;
        }

        var srcBytes = info.Src.GetBytes();
        var dstBytes = info.Dst.GetBytes();
        var key = FlowKey.Create(true, info.IsIpv6, srcBytes, info.SrcPort, dstBytes, info.DstPort);

        if (info.TcpPayloadLength <= 0)
        {
            _tracker.OnOutbound(info, nowMs, null, StrategyKind.Direct);
            return result;
        }

        // 首数据重传：重放缓存计划
        if (!_tracker.IsFirstData(key))
        {
            var cached = _tracker.GetCachedPlan(key, info.SeqNum, info.TcpPayloadLength);
            _tracker.OnOutbound(info, nowMs, null, StrategyKind.Direct);
            result.Plan = cached ?? ConnectionPlan.Pass;
            return result;
        }

        var payload = packet.AsSpan(info.TcpPayloadOffset, info.TcpPayloadLength);

        // 提取主机名：TLS SNI 优先，其次明文 HTTP Host
        string? host = null;
        int targetStart = -1, targetEnd = -1;

        var hello = ClientHelloParser.TryParse(payload, out var sni, out var sniStart, out var sniEnd);
        if (hello == HelloParseStatus.Found && !string.IsNullOrEmpty(sni))
        {
            host = sni;
            targetStart = sniStart;
            targetEnd = sniEnd;
        }
        else if (HttpRequestParser.TryParseHost(payload, out var httpHost, out var hStart, out var hEnd) &&
                 !string.IsNullOrEmpty(httpHost))
        {
            host = httpHost;
            targetStart = hStart;
            targetEnd = hEnd;
        }

        if (host == null)
        {
            // 无主机名（非 TLS/HTTP、无 SNI 等）：直连，不学习
            _tracker.OnOutbound(info, nowMs, null, StrategyKind.Direct);
            return result;
        }

        var strategy = _states.Resolve(host, _store, nowMs);
        int seed = unchecked((int)info.SeqNum) ^ (info.SrcPort << 16) ^ info.DstPort ^ host.Length;
        var plan = PlanBuilder.Build(payload, strategy, targetStart, targetEnd, seed);

        _tracker.OnOutbound(info, nowMs, host, strategy);
        _tracker.CachePlan(key, plan, info.SeqNum, info.TcpPayloadLength);

        result.Plan = plan;
        result.StrategyUsed = strategy;
        return result;
    }

    /// <summary>处理入站 TCP 包，可能产出成功/失败事件。</summary>
    public EngineResult OnInbound(byte[] packet, int length, long nowMs)
    {
        var result = new EngineResult();

        if (!PacketParser.TryParse(packet.AsSpan(0, length), out var info) || !info.IsTcp)
        {
            return result;
        }

        var signal = _tracker.OnInbound(info, nowMs);
        if (signal.HasValue)
        {
            HandleSignal(signal.Value, nowMs, result);
        }

        return result;
    }

    /// <summary>定时超时扫描。</summary>
    public EngineResult Sweep(long nowMs)
    {
        var result = new EngineResult();
        foreach (var signal in _tracker.Sweep(nowMs))
        {
            HandleSignal(signal, nowMs, result);
        }

        return result;
    }

    private void HandleSignal(in FlowSignal signal, long nowMs, EngineResult result)
    {
        switch (signal.Kind)
        {
            case FlowSignalKind.Responded when signal.Host != null:
            {
                _states.OnSuccess(signal.Host, signal.Strategy);
                _store.Record(signal.Host, signal.Strategy, nowMs);
                StatsSucceeded++;
                result.Events.Add(new EngineEvent(
                    EngineEventKind.Success, signal.Host, signal.Strategy, signal.Strategy));
                break;
            }

            case FlowSignalKind.BlockedAfterHello when signal.Host != null:
            {
                var next = _states.Advance(signal.Host, signal.Strategy);
                StatsFailed++;
                StatsSwitches++;
                result.Events.Add(new EngineEvent(
                    EngineEventKind.Blocked, signal.Host, signal.Strategy, next));
                break;
            }

            case FlowSignalKind.NoResponse when signal.Host != null:
            {
                var next = _states.Advance(signal.Host, signal.Strategy);
                StatsFailed++;
                StatsSwitches++;
                result.Events.Add(new EngineEvent(
                    EngineEventKind.NoResponse, signal.Host, signal.Strategy, next));
                break;
            }

            case FlowSignalKind.HandshakeReset:
                StatsFailed++;
                result.Events.Add(new EngineEvent(
                    EngineEventKind.HandshakeReset, null, StrategyKind.Direct, null,
                    signal.Key.Describe()));
                break;

            case FlowSignalKind.SynTimeout:
                StatsFailed++;
                StatsSynTimeouts++;
                result.Events.Add(new EngineEvent(
                    EngineEventKind.SynTimeout, null, StrategyKind.Direct, null,
                    signal.Key.Describe()));
                break;
        }
    }
}
