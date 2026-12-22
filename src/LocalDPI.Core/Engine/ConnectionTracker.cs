using LocalDPI.Core.Net;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Core.Engine;

public enum FlowSignalKind
{
    /// <summary>SYN 阶段被 RST（通常为 IP 封锁等，无主机名信息）。</summary>
    HandshakeReset,

    /// <summary>SYN 超时无 SYN-ACK。</summary>
    SynTimeout,

    /// <summary>发出首数据后被 RST（典型 DPI 干扰信号）。</summary>
    BlockedAfterHello,

    /// <summary>发出首数据后长时间无任何响应。</summary>
    NoResponse,

    /// <summary>服务器返回了数据（或 FIN），连接可用。</summary>
    Responded,
}

public readonly struct FlowSignal
{
    public FlowSignal(FlowSignalKind kind, FlowKey key, string? host, StrategyKind strategy)
    {
        Kind = kind;
        Key = key;
        Host = host;
        Strategy = strategy;
    }

    public FlowSignalKind Kind { get; }
    public FlowKey Key { get; }
    public string? Host { get; }
    public StrategyKind Strategy { get; }
}

/// <summary>
/// 按流跟踪 TCP 连接阶段，产出成功/失败信号。纯逻辑，时间由外部注入（unix 毫秒）。
/// </summary>
public sealed class ConnectionTracker
{
    private sealed class FlowState
    {
        public long SynTime;
        public long LastSeen;
        public bool SawSyn;
        public bool SawSynAck;
        public bool HasFirstData;
        public long FirstDataTime;
        public string? Host;
        public StrategyKind Strategy;

        // 首数据包的发送计划缓存（用于重传时重放同样的变换）
        public ConnectionPlan? CachedPlan;
        public uint CachedSeq;
        public int CachedLength;
        public bool HasCachedPlan;
    }

    private readonly Dictionary<FlowKey, FlowState> _flows = new();
    private readonly int _synTimeoutMs;
    private readonly int _responseTimeoutMs;
    private readonly int _idleTimeoutMs;
    private readonly int _blockedWindowMs;

    public ConnectionTracker(
        int synTimeoutMs = 3000,
        int responseTimeoutMs = 3000,
        int idleTimeoutMs = 60000,
        int blockedWindowMs = 2000)
    {
        _synTimeoutMs = synTimeoutMs;
        _responseTimeoutMs = responseTimeoutMs;
        _idleTimeoutMs = idleTimeoutMs;
        _blockedWindowMs = blockedWindowMs;
    }

    public int FlowCount => _flows.Count;

    /// <summary>该流是否尚未记录首数据（新建流也返回 true）。</summary>
    public bool IsFirstData(in FlowKey key) =>
        !_flows.TryGetValue(key, out var flow) || !flow.HasFirstData;

    /// <summary>命中首数据重传（同序号同长度）时返回缓存计划。</summary>
    public ConnectionPlan? GetCachedPlan(in FlowKey key, uint seq, int length)
    {
        if (!_flows.TryGetValue(key, out var flow) || !flow.HasCachedPlan)
        {
            return null;
        }

        return flow.CachedSeq == seq && flow.CachedLength == length ? flow.CachedPlan : null;
    }

    public void CachePlan(in FlowKey key, ConnectionPlan plan, uint seq, int length)
    {
        if (!_flows.TryGetValue(key, out var flow))
        {
            return;
        }

        flow.CachedPlan = plan;
        flow.CachedSeq = seq;
        flow.CachedLength = length;
        flow.HasCachedPlan = true;
    }

    /// <summary>处理出站 TCP 包。</summary>
    public void OnOutbound(in ParsedPacket packet, long nowMs, string? host, StrategyKind strategy)
    {
        var key = PacketToKey(packet, outbound: true);

        if (packet.TcpRst)
        {
            _flows.Remove(key);
            return;
        }

        if (!_flows.TryGetValue(key, out var flow))
        {
            flow = new FlowState();
            _flows[key] = flow;
        }

        flow.LastSeen = nowMs;

        if (packet.TcpSyn && !packet.TcpAck)
        {
            if (!flow.SawSyn)
            {
                flow.SawSyn = true;
                flow.SynTime = nowMs;
            }

            return;
        }

        if (packet.TcpPayloadLength > 0 && !flow.HasFirstData)
        {
            flow.HasFirstData = true;
            flow.FirstDataTime = nowMs;
            flow.Host = host;
            flow.Strategy = strategy;
        }
    }

    /// <summary>处理入站 TCP 包，可能产生信号。</summary>
    public FlowSignal? OnInbound(in ParsedPacket packet, long nowMs)
    {
        var key = PacketToKey(packet, outbound: false);

        if (packet.TcpRst)
        {
            if (_flows.TryGetValue(key, out var rstFlow))
            {
                _flows.Remove(key);
                if (rstFlow.HasFirstData)
                {
                    // 时间窗：只有首数据后短时间内的 RST 才视为 DPI 干扰信号。
                    // 服务器用 RST 正常关闭连接是常见行为，晚到的 RST 不能换档，
                    // 否则会把正常连接误判为阻断、毒害档位学习（真机日志实锤的回归点）。
                    if (nowMs - rstFlow.FirstDataTime <= _blockedWindowMs)
                    {
                        return new FlowSignal(
                            FlowSignalKind.BlockedAfterHello, key, rstFlow.Host, rstFlow.Strategy);
                    }

                    return null; // 晚到 RST = 正常关闭，不记失败、不换档
                }

                if (!rstFlow.SawSynAck)
                {
                    return new FlowSignal(FlowSignalKind.HandshakeReset, key, null, StrategyKind.Direct);
                }
            }

            return null;
        }

        if (packet.TcpSyn && packet.TcpAck)
        {
            if (!_flows.TryGetValue(key, out var synFlow))
            {
                synFlow = new FlowState { SawSyn = true, SynTime = nowMs };
                _flows[key] = synFlow;
            }

            synFlow.SawSynAck = true;
            synFlow.LastSeen = nowMs;
            return null;
        }

        if (packet.TcpFin)
        {
            if (_flows.TryGetValue(key, out var finFlow) && finFlow.HasFirstData)
            {
                _flows.Remove(key);
                return new FlowSignal(FlowSignalKind.Responded, key, finFlow.Host, finFlow.Strategy);
            }

            if (_flows.ContainsKey(key))
            {
                _flows.Remove(key);
            }

            return null;
        }

        if (packet.TcpPayloadLength > 0)
        {
            if (_flows.TryGetValue(key, out var dataFlow))
            {
                _flows.Remove(key);
                if (dataFlow.HasFirstData)
                {
                    return new FlowSignal(
                        FlowSignalKind.Responded, key, dataFlow.Host, dataFlow.Strategy);
                }
            }

            return null;
        }

        if (_flows.TryGetValue(key, out var ackFlow))
        {
            ackFlow.LastSeen = nowMs;
        }

        return null;
    }

    /// <summary>超时扫描，返回需要处理的信号。</summary>
    public IReadOnlyList<FlowSignal> Sweep(long nowMs)
    {
        List<FlowSignal>? signals = null;
        List<FlowKey>? stale = null;

        foreach (var kv in _flows)
        {
            var flow = kv.Value;

            if (flow.HasFirstData &&
                nowMs - flow.FirstDataTime >= _responseTimeoutMs)
            {
                (signals ??= new List<FlowSignal>()).Add(
                    new FlowSignal(FlowSignalKind.NoResponse, kv.Key, flow.Host, flow.Strategy));
                (stale ??= new List<FlowKey>()).Add(kv.Key);
                continue;
            }

            if (flow.SawSyn && !flow.SawSynAck && !flow.HasFirstData &&
                nowMs - flow.SynTime >= _synTimeoutMs)
            {
                (signals ??= new List<FlowSignal>()).Add(
                    new FlowSignal(FlowSignalKind.SynTimeout, kv.Key, null, StrategyKind.Direct));
                (stale ??= new List<FlowKey>()).Add(kv.Key);
                continue;
            }

            if (nowMs - flow.LastSeen >= _idleTimeoutMs)
            {
                (stale ??= new List<FlowKey>()).Add(kv.Key);
            }
        }

        if (stale != null)
        {
            foreach (var key in stale)
            {
                _flows.Remove(key);
            }
        }

        return signals ?? (IReadOnlyList<FlowSignal>)Array.Empty<FlowSignal>();
    }

    /// <summary>仅出站：流不存在则创建（用于无 SYN 的半路流量）。</summary>
    public void EnsureFlow(in FlowKey key, long nowMs)
    {
        if (!_flows.ContainsKey(key))
        {
            _flows[key] = new FlowState { LastSeen = nowMs };
        }
    }

    public void Clear() => _flows.Clear();

    private static FlowKey PacketToKey(in ParsedPacket packet, bool outbound)
    {
        var src = packet.Src.GetBytes();
        var dst = packet.Dst.GetBytes();
        return FlowKey.Create(outbound, packet.IsIpv6, src, packet.SrcPort, dst, packet.DstPort);
    }
}
