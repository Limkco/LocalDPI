using System.ComponentModel;
using System.Runtime.InteropServices;
using LocalDPI.App.Native;
using LocalDPI.Core.Dns;
using LocalDPI.Core.Engine;
using LocalDPI.Core.Learning;
using LocalDPI.Core.Net;
using LocalDPI.Core.Parsing;
using LocalDPI.Core.Strategy;

namespace LocalDPI.App.Engine;

/// <summary>
/// WinDivert 捕获与执行服务：一个句柄处理 TCP 80/443（分片/乱序/fake/改写），
/// 一个可选句柄以 DROP 方式阻断出站 UDP 443（QUIC）。
/// 停止时关闭全部句柄并释放驱动。
/// </summary>
public sealed class DivertService : IDisposable
{
    /// <summary>本机发起或接收的 TCP 80/443 流量。</summary>
    public const string TcpFilter =
        "(outbound and (tcp.DstPort == 80 or tcp.DstPort == 443)) or " +
        "(inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))";

    /// <summary>本机发出的 QUIC（UDP 443）流量。</summary>
    public const string QuicFilter = "outbound and udp.DstPort == 443";

    /// <summary>本机发出的 DNS（UDP 53）查询。</summary>
    public const string DnsFilter = "outbound and udp.DstPort == 53";

    private const int HandshakeBufferTimeoutMs = 5000;
    private const int MaxHandshakeBuffer = 16384;

    private readonly LearningStore _store;
    private readonly AppConfig _config;
    private readonly object _engineLock = new();

    private PolicyEngine? _engine;
    private IntPtr _tcpHandle;
    private IntPtr _quicHandle;
    private IntPtr _dnsHandle;
    private DnsResolver? _dnsResolver;
    private CancellationTokenSource _dnsCts = new();
    private long _dnsQueries;
    private Thread? _recvThread;
    private System.Threading.Timer? _sweepTimer;
    private volatile bool _running;
    private long _pkts;
    private long _pktsIn;
    private long _pktsOut;

    private readonly Dictionary<FlowKey, HandshakeBuffer> _handshakeBuffers = new();

    /// <summary>延迟分片暂扣项（第二段及之后的段）。</summary>
    private readonly record struct PendingSegment(
        byte[] Data,
        WinDivertNative.WinDivertAddress Address,
        FlowKey Key,
        long FirstSentMs,
        int DelayMs);

    private readonly DelayScheduler<PendingSegment> _delayScheduler;
    private readonly AutoResetEvent _delayWake = new(false);
    private Thread? _delayThread;

    public DivertService(LearningStore store, AppConfig config)
    {
        _store = store;
        _config = config;
        _delayScheduler = new DelayScheduler<PendingSegment>(
            () => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            maxAgeMs: 2000); // 暂扣超时上限 2 秒（延迟档最大 500ms，留足余量）
    }

    public bool IsRunning => _running;

    public bool QuicBlockEnabled { get; private set; }

    public string? LastError { get; set; }

    public readonly record struct Stats(
        long Packets,
        long Succeeded,
        long Failed,
        long Switches,
        long Inbound,
        long Outbound,
        long SynTimeouts);

    private enum BufferAction
    {
        /// <summary>继续攒包，原包暂扣。</summary>
        Holding,

        /// <summary>已合并，交给引擎处理合并包。</summary>
        Merged,

        /// <summary>缓冲被放弃（乱序等），当前包走正常路径。</summary>
        Released,
    }

    private sealed class HandshakeBuffer
    {
        public int ExpectedTotal;
        public long CreatedMs;
        public byte[] FirstPacket = Array.Empty<byte>();
        public ParsedPacket FirstInfo;
        public int FirstPayloadLength;
        public readonly List<byte[]> Parts = new();
        public int TotalPayload;
    }

    /// <summary>启动捕获。需要管理员权限与 WinDivert.dll/driver 就位。</summary>
    public void Start()
    {
        lock (_engineLock)
        {
            if (_running)
            {
                return;
            }

            LastError = null;
            _engine = new PolicyEngine(_store);
            _handshakeBuffers.Clear();
            _pkts = 0;
            _pktsIn = 0;
            _pktsOut = 0;

            _tcpHandle = OpenHandle(TcpFilter, 0);
            try
            {
                WinDivertNative.WinDivertSetParam(
                    _tcpHandle, WinDivertNative.ParamQueueLength, 8192);
                WinDivertNative.WinDivertSetParam(
                    _tcpHandle, WinDivertNative.ParamQueueTime, 8000);

                if (_config.BlockQuic)
                {
                    _quicHandle = OpenQuicHandle();
                    QuicBlockEnabled = _quicHandle != IntPtr.Zero;
                }

                // DNS 模块独立失败域：句柄/上游失败只降级 DNS，不影响 TCP 策略与 QUIC
                if (_config.DnsEnabled)
                {
                    StartDnsModule();
                }

                _running = true;
                _recvThread = new Thread(RecvLoop)
                {
                    IsBackground = true,
                    Name = "LocalDPI-Recv",
                };
                _recvThread.Start();
                _sweepTimer = new System.Threading.Timer(_ => SweepTick(), null, 1000, 1000);
                _delayThread = new Thread(DelayLoop)
                {
                    IsBackground = true,
                    Name = "LocalDPI-Delay",
                };
                _delayThread.Start();
                Log.Info($"启动：tcp 已捕获，quicBlock={QuicBlockEnabled}");
            }
            catch
            {
                CloseHandles();
                _engine = null;
                throw;
            }
        }
    }

    /// <summary>停止：关闭句柄、结束线程、落盘学习记录，之后驱动句柄完全释放。</summary>
    public void Stop()
    {
        lock (_engineLock)
        {
            if (!_running && _tcpHandle == IntPtr.Zero)
            {
                return;
            }

            _running = false;

            // 先等延迟线程退出（DelayLoop 不获取 _engineLock，锁内 Join 无死锁；
            // 退出前不再发送任何暂扣段），再关句柄
            _delayWake.Set();
            var delayThread = _delayThread;
            _delayThread = null;
            if (delayThread != null)
            {
                if (delayThread.Join(2000))
                {
                    Log.Info("延迟发送线程已退出");
                }
                else
                {
                    Log.Error("延迟发送线程 2 秒内未退出");
                }
            }

            int dropped = _delayScheduler.Count;
            _delayScheduler.Clear();
            if (dropped > 0)
            {
                Log.Info($"停止：丢弃 {dropped} 个未发送的延迟分片段");
            }

            _dnsCts.Cancel();

            CloseHandles();

            _sweepTimer?.Dispose();
            _sweepTimer = null;

            _handshakeBuffers.Clear();
            _engine = null;
            QuicBlockEnabled = false;
            _dnsResolver = null;
            DnsEnabled = false;
            DnsUpstreamActive = null;
            _store.Save();
            Log.Info("停止：全部 WinDivert 句柄已关闭");
        }

        // 等待接收线程自行退出（句柄已关闭，Recv 会返回错误）
        var thread = _recvThread;
        _recvThread = null;
        if (thread != null)
        {
            if (thread.Join(2000))
            {
                Log.Info("接收线程已退出");
            }
            else
            {
                Log.Error("接收线程 2 秒内未退出（句柄已关闭，进程退出时将强制结束）");
            }
        }
    }

    /// <summary>DNS 模块是否正在拦截 53。</summary>
    public bool DnsEnabled { get; private set; }

    /// <summary>当前生效的 DNS 上游描述（日志/状态栏）。</summary>
    public string? DnsUpstreamActive { get; private set; }

    /// <summary>启动 DNS 模块（失败仅降级，不抛出）。</summary>
    private void StartDnsModule()
    {
        try
        {
            if (!DnsUpstream.TryNormalize(_config.DnsUpstream, out var normalized, out var isDoh))
            {
                Log.Error($"DNS 上游配置无效，改用默认: {_config.DnsUpstream}");
                normalized = DnsUpstream.DefaultDoh;
                isDoh = true;
            }

            var transport = DnsTransportFactory.Create(normalized, isDoh);
            _dnsCts = new CancellationTokenSource();
            _dnsResolver = new DnsResolver(transport, new DnsCache());
            _dnsHandle = OpenHandle(DnsFilter, 0);
            DnsEnabled = true;
            DnsUpstreamActive = transport.Description;
            Log.Info($"DNS 模块已启用：上游 {transport.Description}");
        }
        catch (Exception ex)
        {
            Log.Error("DNS 模块启动失败（主功能不受影响）: " + ex.Message);
            CloseOne(ref _dnsHandle, "DNS");
            _dnsResolver = null;
            DnsEnabled = false;
            DnsUpstreamActive = null;
        }
    }

    /// <summary>关闭 DNS 模块：句柄关闭后 53 端口完全放行（恢复原状）。</summary>
    private void StopDnsModule()
    {
        _dnsCts.Cancel();
        CloseOne(ref _dnsHandle, "DNS");
        _dnsResolver = null;
        DnsEnabled = false;
        DnsUpstreamActive = null;
        Log.Info("DNS 模块已关闭（53 端口完全放行）");
    }

    /// <summary>运行时开/关 DNS 模块（关闭时不拦截 53）。</summary>
    public void SetDnsEnabled(bool enable)
    {
        lock (_engineLock)
        {
            _config.DnsEnabled = enable;
            _config.Save();

            if (!_running)
            {
                return;
            }

            if (enable && _dnsHandle == IntPtr.Zero)
            {
                StartDnsModule();
            }
            else if (!enable && _dnsHandle != IntPtr.Zero)
            {
                StopDnsModule();
            }
        }
    }

    /// <summary>切换上游（DoH URL 或 UDP IP）。校验失败返回 false 且不保存。</summary>
    public bool SetDnsUpstream(string input)
    {
        if (!DnsUpstream.TryNormalize(input, out var normalized, out var isDoh))
        {
            Log.Error($"DNS 上游地址无效（需 https://… 或 IP）: {input}");
            return false;
        }

        lock (_engineLock)
        {
            _config.DnsUpstream = normalized;
            _config.Save();

            if (_running && _dnsHandle != IntPtr.Zero && _dnsResolver != null)
            {
                // 热切换：旧解析任务随旧 token 取消（放行原查询），句柄不动
                _dnsCts.Cancel();
                var transport = DnsTransportFactory.Create(normalized, isDoh);
                _dnsCts = new CancellationTokenSource();
                _dnsResolver = new DnsResolver(transport, new DnsCache());
                DnsUpstreamActive = transport.Description;
                Log.Info($"DNS 上游已切换：{transport.Description}");
            }
        }

        return true;
    }

    /// <summary>运行时开/关 QUIC 阻断。</summary>
    public void SetQuicBlock(bool enable)
    {
        lock (_engineLock)
        {
            _config.BlockQuic = enable;
            _config.Save();

            if (!_running)
            {
                return;
            }

            if (enable && _quicHandle == IntPtr.Zero)
            {
                try
                {
                    _quicHandle = OpenQuicHandle();
                    QuicBlockEnabled = _quicHandle != IntPtr.Zero;
                }
                catch (Exception ex)
                {
                    LastError = ex.Message;
                    Log.Error("开启 QUIC 阻断失败: " + ex.Message);
                }
            }
            else if (!enable && _quicHandle != IntPtr.Zero)
            {
                CloseOne(ref _quicHandle, "QUIC");
                QuicBlockEnabled = false;
                Log.Info("QUIC 阻断已关闭");
            }
        }
    }

    public Stats GetStats()
    {
        lock (_engineLock)
        {
            if (_engine == null)
            {
                return new Stats(_pkts, 0, 0, 0, _pktsIn, _pktsOut, 0);
            }

            return new Stats(
                _pkts,
                _engine.StatsSucceeded,
                _engine.StatsFailed,
                _engine.StatsSwitches,
                _pktsIn,
                _pktsOut,
                _engine.StatsSynTimeouts);
        }
    }

    private static IntPtr OpenHandle(string filter, ulong flags)
    {
        IntPtr handle = WinDivertNative.WinDivertOpen(
            filter, WinDivertNative.LayerNetwork, 0, flags);
        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
        {
            int error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, DescribeError(error));
        }

        return handle;
    }

    private static string DescribeError(int error) => error switch
    {
        2 => "找不到 WinDivert.dll（请确认它与 LocalDPI.exe 在同一目录）",
        5 => "权限不足（请以管理员身份运行）",
        1270 => "WinDivert 驱动加载失败（驱动被拦截或系统不支持）",
        _ => $"WinDivertOpen 失败，错误码 {error}",
    };

    private IntPtr OpenQuicHandle()
    {
        // FLAG_DROP：匹配的包直接丢弃，无需接收线程
        return OpenHandle(QuicFilter, WinDivertNative.FlagDrop);
    }

    private void CloseHandles()
    {
        CloseOne(ref _dnsHandle, "DNS");
        CloseOne(ref _quicHandle, "QUIC");
        CloseOne(ref _tcpHandle, "TCP");
    }

    /// <summary>关闭单个句柄并记录结果（退出清理要求句柄确实被关闭）。</summary>
    private static void CloseOne(ref IntPtr handle, string name)
    {
        IntPtr h = handle;
        if (h == IntPtr.Zero)
        {
            return;
        }

        handle = IntPtr.Zero;
        try
        {
            WinDivertNative.WinDivertShutdown(h, WinDivertNative.ShutdownBoth);
            if (WinDivertNative.WinDivertClose(h))
            {
                Log.Info($"{name} WinDivert 句柄已关闭");
            }
            else
            {
                Log.Error($"关闭 {name} WinDivert 句柄失败：错误码 {Marshal.GetLastWin32Error()}");
            }
        }
        catch (Exception ex)
        {
            Log.Error($"关闭 {name} WinDivert 句柄异常：{ex.Message}");
        }
    }

    private void RecvLoop()
    {
        var buffer = new byte[65535];
        var handle = _tcpHandle;

        while (_running)
        {
            var address = new WinDivertNative.WinDivertAddress();
            if (!WinDivertNative.WinDivertRecv(
                    handle, buffer, (uint)buffer.Length, out uint recvLength, ref address))
            {
                int error = Marshal.GetLastWin32Error();
                if (!_running || error == 232 /* ERROR_NO_DATA */ || error == 6 /* ERROR_INVALID_HANDLE */)
                {
                    break;
                }

                Log.Error($"WinDivertRecv 失败: {error}");
                break;
            }

            try
            {
                ProcessPacket(buffer, (int)recvLength, address);
            }
            catch (Exception ex)
            {
                Log.Error("处理包异常: " + ex.Message);
                // 兜底：原样放行，避免吞包导致断网
                try
                {
                    var fallbackAddr = address;
                    Send(buffer, (int)recvLength, ref fallbackAddr);
                }
                catch
                {
                    // ignore
                }
            }
        }

        Log.Info("接收循环已结束");
    }

    private void ProcessPacket(byte[] buffer, int length, WinDivertNative.WinDivertAddress address)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        if (!PacketParser.TryParse(buffer.AsSpan(0, length), out var info))
        {
            Send(buffer, length, ref address);
            return;
        }

        // 出站 DNS 查询：交给 DNS 模块（扣下并异步回注干净响应；失败放行原查询）
        if (info.IsUdp && address.Outbound && info.DstPort == 53 &&
            _dnsHandle != IntPtr.Zero && _dnsResolver != null && _running)
        {
            HandleDnsQuery(buffer, length, info, address);
            return;
        }

        if (!info.IsTcp)
        {
            Send(buffer, length, ref address);
            return;
        }

        // 连接关闭（RST/FIN）时丢弃该流的延迟暂扣段
        if (info.TcpRst || info.TcpFin)
        {
            var flowKey = FlowKey.Create(
                address.Outbound, info.IsIpv6, info.Src.GetBytes(), info.SrcPort,
                info.Dst.GetBytes(), info.DstPort);
            int dropped = _delayScheduler.DropForFlow(flowKey);
            if (dropped > 0)
            {
                Log.Info($"event=DelayDropped flow={flowKey.Describe()} reason={(info.TcpRst ? "RST" : "FIN")} count={dropped}");
            }
        }

        lock (_engineLock)
        {
            if (!_running || _engine == null)
            {
                Send(buffer, length, ref address);
                return;
            }

            _pkts++;

            if (address.Outbound)
            {
                _pktsOut++;
                ProcessOutbound(buffer, length, info, now, address);
            }
            else
            {
                _pktsIn++;
                var result = _engine.OnInbound(buffer, length, now);
                LogEvents(result.Events);
                Send(buffer, length, ref address);
            }
        }
    }

    private void ProcessOutbound(
        byte[] buffer,
        int length,
        in ParsedPacket info,
        long now,
        WinDivertNative.WinDivertAddress address)
    {
        byte[] packet = buffer;
        int packetLength = length;
        var packetInfo = info;

        bool bufferExists = info.TcpPayloadLength > 0 &&
                            _handshakeBuffers.ContainsKey(
                                FlowKey.Create(true, info.IsIpv6, info.Src.GetBytes(), info.SrcPort,
                                    info.Dst.GetBytes(), info.DstPort));

        bool incompleteHello = info.TcpPayloadLength > 0 &&
                               ClientHelloParser.TryGetRecordLength(
                                   buffer.AsSpan(info.TcpPayloadOffset, info.TcpPayloadLength),
                                   out int recordTotal) &&
                               recordTotal > info.TcpPayloadLength;

        if (bufferExists || incompleteHello)
        {
            var key = FlowKey.Create(true, info.IsIpv6, info.Src.GetBytes(), info.SrcPort,
                info.Dst.GetBytes(), info.DstPort);
            var action = AppendHandshake(key, buffer, length, info, now, out var merged);
            switch (action)
            {
                case BufferAction.Holding:
                    return; // 暂扣，不放行

                case BufferAction.Merged:
                    packet = merged.Data;
                    packetLength = merged.Data.Length;
                    packetInfo = merged.Info;
                    break;

                case BufferAction.Released:
                    break; // 当前包走正常路径
            }
        }

        var result = _engine!.OnOutbound(packet, packetLength, now);
        LogEvents(result.Events);
        ExecutePlan(packet, packetLength, packetInfo, result.Plan, address, now);
        FlushExpiredBuffers(now);
    }

    /// <summary>把不完整 ClientHello 的各段拼起来。</summary>
    private BufferAction AppendHandshake(
        FlowKey key,
        byte[] buffer,
        int length,
        in ParsedPacket info,
        long now,
        out (byte[] Data, ParsedPacket Info) mergedPacket)
    {
        mergedPacket = default;
        var payloadSpan = buffer.AsSpan(info.TcpPayloadOffset, info.TcpPayloadLength);

        if (!_handshakeBuffers.TryGetValue(key, out var hb))
        {
            if (!ClientHelloParser.TryGetRecordLength(payloadSpan, out int expected))
            {
                return BufferAction.Released;
            }

            hb = new HandshakeBuffer
            {
                ExpectedTotal = expected,
                CreatedMs = now,
                FirstPacket = buffer[..length],
                FirstInfo = info,
                FirstPayloadLength = info.TcpPayloadLength,
            };
            _handshakeBuffers[key] = hb;
        }

        // 只接受按序到达的段；乱序/重传分歧时放弃合并，回退放行
        if (info.SeqNum != unchecked(hb.FirstInfo.SeqNum + (uint)hb.TotalPayload))
        {
            ReleaseHandshake(key);
            return BufferAction.Released;
        }

        var part = new byte[info.TcpPayloadLength];
        Array.Copy(buffer, info.TcpPayloadOffset, part, 0, part.Length);
        hb.Parts.Add(part);
        hb.TotalPayload += part.Length;

        if (hb.TotalPayload < hb.ExpectedTotal && hb.TotalPayload <= MaxHandshakeBuffer)
        {
            return BufferAction.Holding;
        }

        if (hb.TotalPayload > MaxHandshakeBuffer)
        {
            ReleaseHandshake(key);
            return BufferAction.Released;
        }

        // 合并为一个虚拟包：首包头 + 完整载荷，并修正长度与校验和
        int payloadLen = hb.TotalPayload;
        var merged = new byte[info.IpHeaderLength + info.TcpHeaderLength + payloadLen];
        Array.Copy(hb.FirstPacket, merged, info.IpHeaderLength + info.TcpHeaderLength);
        int offset = 0;
        foreach (var p in hb.Parts)
        {
            Array.Copy(p, 0, merged, info.IpHeaderLength + info.TcpHeaderLength + offset, p.Length);
            offset += p.Length;
        }

        var mergedInfo = new ParsedPacket
        {
            IsValid = true,
            IsIpv6 = info.IsIpv6,
            IpHeaderLength = info.IpHeaderLength,
            TotalLength = info.IpHeaderLength + info.TcpHeaderLength + payloadLen,
            IpProtocol = info.IpProtocol,
            Ttl = info.Ttl,
            Identification = info.Identification,
            Src = info.Src,
            Dst = info.Dst,
            HasL4 = true,
            SrcPort = info.SrcPort,
            DstPort = info.DstPort,
            SeqNum = info.SeqNum,
            AckNum = info.AckNum,
            TcpHeaderLength = info.TcpHeaderLength,
            TcpFlags = info.TcpFlags,
        };

        if (info.IsIpv6)
        {
            int v6Payload = payloadLen + info.TcpHeaderLength;
            merged[4] = (byte)(v6Payload >> 8);
            merged[5] = (byte)v6Payload;
        }
        else
        {
            int total = merged.Length;
            merged[2] = (byte)(total >> 8);
            merged[3] = (byte)total;
            ushort ipCk = Checksum.Ipv4Header(merged.AsSpan(0, info.IpHeaderLength));
            Checksum.WriteIpv4Checksum(merged, ipCk);
        }

        var tcpSpan = merged.AsSpan(info.IpHeaderLength);
        ushort tcpCk = info.IsIpv6
            ? Checksum.TcpV6(info.Src, info.Dst, tcpSpan)
            : Checksum.TcpV4(info.Src, info.Dst, tcpSpan);
        Checksum.WriteTcpChecksum(merged, mergedInfo, tcpCk);

        _handshakeBuffers.Remove(key);
        mergedPacket = (merged, mergedInfo);
        return BufferAction.Merged;
    }

    /// <summary>放弃缓冲：首包原样放行，其余段按序补发。</summary>
    private void ReleaseHandshake(FlowKey key)
    {
        if (!_handshakeBuffers.TryGetValue(key, out var hb))
        {
            return;
        }

        _handshakeBuffers.Remove(key);

        var address = new WinDivertNative.WinDivertAddress();
        if (hb.FirstPacket.Length > 0)
        {
            Send(hb.FirstPacket, hb.FirstPacket.Length, ref address);
        }

        uint seq = hb.FirstInfo.SeqNum + (uint)hb.FirstPayloadLength;
        for (int i = 1; i < hb.Parts.Count; i++)
        {
            var part = hb.Parts[i];
            SendBufferedPart(part, seq, hb.FirstInfo, ref address);
            seq += (uint)part.Length;
        }
    }

    private void SendBufferedPart(
        byte[] payload,
        uint seq,
        in ParsedPacket template,
        ref WinDivertNative.WinDivertAddress address)
    {
        byte[] packet = template.IsIpv6
            ? PacketBuilder.BuildTcpV6(
                template.Src.GetBytes(), template.Dst.GetBytes(),
                template.SrcPort, template.DstPort,
                seq, template.AckNum, template.TcpFlags, template.Ttl, payload)
            : PacketBuilder.BuildTcpV4(
                template.Src.GetBytes(), template.Dst.GetBytes(),
                template.SrcPort, template.DstPort,
                seq, template.AckNum, template.TcpFlags, template.Ttl, payload,
                template.Identification);
        Send(packet, packet.Length, ref address);
    }

    private void FlushExpiredBuffers(long now)
    {
        if (_handshakeBuffers.Count == 0)
        {
            return;
        }

        List<FlowKey>? expired = null;
        foreach (var kv in _handshakeBuffers)
        {
            if (now - kv.Value.CreatedMs >= HandshakeBufferTimeoutMs)
            {
                (expired ??= new List<FlowKey>()).Add(kv.Key);
            }
        }

        if (expired == null)
        {
            return;
        }

        foreach (var key in expired)
        {
            ReleaseHandshake(key);
            Log.Info("握手缓冲超时，回退直连放行");
        }
    }

    private void ExecutePlan(
        byte[] packet,
        int packetLength,
        in ParsedPacket info,
        ConnectionPlan plan,
        WinDivertNative.WinDivertAddress address,
        long nowMs)
    {
        if (plan.Prepend.Count == 0 && plan.Replace.Count == 0)
        {
            if (plan.PassOriginal)
            {
                Send(packet, packetLength, ref address);
            }

            return; // Hold：暂扣
        }

        foreach (var seg in plan.Prepend)
        {
            SendSegment(packet, packetLength, info, seg, ref address);
        }

        if (plan.Replace.Count == 0)
        {
            Send(packet, packetLength, ref address);
            return;
        }

        // 延迟分片：第一段立即发送，其余段交给延迟线程在 DelayMs 后补发
        if (plan.DelayMs > 0 && plan.Replace.Count >= 2)
        {
            SendSegment(packet, packetLength, info, plan.Replace[0], ref address);
            long firstSentMs = nowMs;
            var key = FlowKey.Create(
                true, info.IsIpv6, info.Src.GetBytes(), info.SrcPort,
                info.Dst.GetBytes(), info.DstPort);

            int queued = 0;
            for (int i = 1; i < plan.Replace.Count; i++)
            {
                var data = BuildSegmentBytes(packet, packetLength, info, plan.Replace[i]);
                _delayScheduler.Enqueue(
                    key,
                    new PendingSegment(data, address, key, firstSentMs, plan.DelayMs),
                    plan.DelayMs);
                queued++;
            }

            _delayWake.Set();
            Log.Info(
                $"event=DelayQueued flow={key.Describe()} delay={plan.DelayMs} segs={queued}");
            return;
        }

        foreach (var seg in plan.Replace)
        {
            SendSegment(packet, packetLength, info, seg, ref address);
        }
    }

    /// <summary>
    /// 延迟发送线程：到期补发暂扣段；不阻塞接收线程；
    /// 暂扣期间连接 RST/FIN 由 DropForFlow 丢弃，兜底超时 2 秒。
    /// </summary>
    private void DelayLoop()
    {
        while (_running)
        {
            var due = _delayScheduler.DrainDue();
            foreach (var item in due)
            {
                if (!_running)
                {
                    break;
                }

                var addr = item.Address;
                if (!WinDivertNative.WinDivertSend(
                        _tcpHandle, item.Data, (uint)item.Data.Length, out _, ref addr))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (_running && error != 6 && error != 232)
                    {
                        Log.Error($"延迟分段发送失败: {error}");
                    }

                    continue;
                }

                long actual = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - item.FirstSentMs;
                Log.Info(
                    $"event=DelaySent flow={item.Key.Describe()} " +
                    $"delay={item.DelayMs} actual={actual}ms");
            }

            if (!_running)
            {
                break;
            }

            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long? next = _delayScheduler.NextDueMs;
            int waitMs = 500;
            if (next.HasValue)
            {
                waitMs = (int)Math.Clamp(next.Value - now, 0, 500);
            }

            _delayWake.WaitOne(waitMs);
        }
    }

    private void SendSegment(
        byte[] packet,
        int packetLength,
        in ParsedPacket info,
        PlannedSegment seg,
        ref WinDivertNative.WinDivertAddress address)
    {
        var segment = BuildSegmentBytes(packet, packetLength, info, seg);
        Send(segment, segment.Length, ref address);
    }

    private static byte[] BuildSegmentBytes(
        byte[] packet, int packetLength, in ParsedPacket info, PlannedSegment seg)
    {
        return PacketTransform.BuildSegment(
            packet.AsSpan(0, packetLength),
            info,
            seg.PayloadRelOffset,
            seg.PayloadLength,
            seg.SeqAdjust,
            seg.TtlOverride == 0 ? null : seg.TtlOverride,
            seg.CorruptChecksum,
            seg.Replacement);
    }

    private void Send(byte[] packet, int length, ref WinDivertNative.WinDivertAddress address) =>
        SendTo(_tcpHandle, packet, length, ref address);

    private void SendTo(IntPtr handle, byte[] packet, int length, ref WinDivertNative.WinDivertAddress address)
    {
        if (handle == IntPtr.Zero)
        {
            return;
        }

        if (!WinDivertNative.WinDivertSend(handle, packet, (uint)length, out _, ref address))
        {
            int error = Marshal.GetLastWin32Error();
            if (_running && error != 6 && error != 232)
            {
                Log.Error($"WinDivertSend 失败: {error}");
            }
        }
    }

    /// <summary>
    /// 处理出站 DNS 查询：不阻塞收包线程——后台解析，成功则回注入站响应，
    /// 失败/超时则放行原查询（保底可用性，见 README「失败回退」）。
    /// </summary>
    private void HandleDnsQuery(
        byte[] buffer,
        int length,
        in ParsedPacket info,
        WinDivertNative.WinDivertAddress address)
    {
        int payloadLength = info.UdpLength - 8;
        if (payloadLength < DnsMessage.MinHeaderLength ||
            info.UdpPayloadOffset + payloadLength > length)
        {
            Send(buffer, length, ref address);
            return;
        }

        var payload = new byte[payloadLength];
        Array.Copy(buffer, info.UdpPayloadOffset, payload, 0, payloadLength);

        if (!DnsMessage.TryParseQuery(payload, out _))
        {
            // 畸形或响应方向的 53 包：原样放行
            Send(buffer, length, ref address);
            return;
        }

        var resolver = _dnsResolver!;
        var token = _dnsCts.Token;
        byte[] packetCopy = buffer[..length];
        int packetLength = length;
        var addressCopy = address;

        _ = Task.Run(async () =>
        {
            var outcome = await resolver.ResolveAsync(
                payload, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), token);

            if (!_running || _dnsHandle == IntPtr.Zero)
            {
                return;
            }

            try
            {
                if (outcome.Fallthrough)
                {
                    if (outcome.Reason != "shutdown")
                    {
                        // 失败回退：放行原查询，交给系统路径（可用性优先）
                        SendTo(_dnsHandle, packetCopy, packetLength, ref addressCopy);
                        Log.Info(
                            $"event=DnsQuery name={outcome.Name} type={DnsMessage.TypeName(outcome.QType)} " +
                            $"upstream=- result=fallback reason={outcome.Reason} elapsed={outcome.ElapsedMs}ms");
                    }

                    return;
                }

                if (DnsResponsePacket.TryBuild(packetCopy, packetLength, outcome.Response!, out var responsePacket))
                {
                    var inbound = addressCopy;
                    inbound.Bits &= ~(1u << 17); // 翻转为入站：本地协议栈直接交付查询进程
                    SendTo(_dnsHandle, responsePacket, responsePacket.Length, ref inbound);
                    Interlocked.Increment(ref _dnsQueries);
                    Log.Info(
                        $"event=DnsQuery name={outcome.Name} type={DnsMessage.TypeName(outcome.QType)} " +
                        $"upstream={outcome.Upstream} result={string.Join(',', outcome.Ips)} elapsed={outcome.ElapsedMs}ms");
                }
                else
                {
                    // 响应包构造失败：放行原查询保底
                    SendTo(_dnsHandle, packetCopy, packetLength, ref addressCopy);
                    Log.Info(
                        $"event=DnsQuery name={outcome.Name} type={DnsMessage.TypeName(outcome.QType)} " +
                        $"upstream=- result=fallback reason=build-failed elapsed={outcome.ElapsedMs}ms");
                }
            }
            catch (Exception ex)
            {
                Log.Error("DNS 回注失败（放行原查询保底）: " + ex.Message);
                try
                {
                    SendTo(_dnsHandle, packetCopy, packetLength, ref addressCopy);
                }
                catch
                {
                    // 句柄可能已关闭
                }
            }
        }, CancellationToken.None);
    }

    private void SweepTick()
    {
        lock (_engineLock)
        {
            if (!_running || _engine == null)
            {
                return;
            }

            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var result = _engine.Sweep(now);
            LogEvents(result.Events);
            FlushExpiredBuffers(now);
        }
    }

    private static void LogEvents(IReadOnlyList<EngineEvent> events)
    {
        foreach (var e in events)
        {
            string host = e.Host ?? "-";
            string strategy = StrategyLadder.ToName(e.Strategy);
            string next = e.NextStrategy.HasValue
                ? " → " + StrategyLadder.ToName(e.NextStrategy.Value)
                : string.Empty;
            string detail = string.IsNullOrEmpty(e.Detail) ? string.Empty : $" flow={e.Detail}";
            Log.Info($"event={e.Kind} host={host} strategy={strategy}{next}{detail}");
        }
    }

    public void Dispose() => Stop();
}
