namespace LocalDPI.Core.Engine;

/// <summary>
/// 五元组流标识（本地地址/端口 + 远端地址/端口 + IP 版本），出/入方向归一到同一键。
/// </summary>
public readonly struct FlowKey : IEquatable<FlowKey>
{
    private readonly ulong _local0;
    private readonly ulong _local1;
    private readonly ulong _remote0;
    private readonly ulong _remote1;
    private readonly ushort _localPort;
    private readonly ushort _remotePort;
    private readonly bool _isIpv6;

    private FlowKey(
        ulong local0,
        ulong local1,
        ulong remote0,
        ulong remote1,
        ushort localPort,
        ushort remotePort,
        bool isIpv6)
    {
        _local0 = local0;
        _local1 = local1;
        _remote0 = remote0;
        _remote1 = remote1;
        _localPort = localPort;
        _remotePort = remotePort;
        _isIpv6 = isIpv6;
    }

    /// <summary>
    /// 从方向归一构造。outbound 时 src=本地、dst=远端；inbound 时相反。
    /// </summary>
    public static FlowKey Create(
        bool outbound,
        bool isIpv6,
        ReadOnlySpan<byte> srcAddr,
        ushort srcPort,
        ReadOnlySpan<byte> dstAddr,
        ushort dstPort)
    {
        ReadOnlySpan<byte> local = outbound ? srcAddr : dstAddr;
        ReadOnlySpan<byte> remote = outbound ? dstAddr : srcAddr;
        ushort localP = outbound ? srcPort : dstPort;
        ushort remoteP = outbound ? dstPort : srcPort;

        Span<byte> l = stackalloc byte[16];
        Span<byte> r = stackalloc byte[16];
        l.Clear();
        r.Clear();
        local[..Math.Min(local.Length, 16)].CopyTo(l);
        remote[..Math.Min(remote.Length, 16)].CopyTo(r);

        return new FlowKey(
            ReadUInt64Big(l), ReadUInt64Big(l[8..]),
            ReadUInt64Big(r), ReadUInt64Big(r[8..]),
            localP, remoteP, isIpv6);
    }

    /// <summary>诊断用四元组描述："本地ip:port -&gt; 远端ip:port"。</summary>
    public string Describe()
    {
        Span<byte> l = stackalloc byte[16];
        Span<byte> r = stackalloc byte[16];
        WriteUInt64Big(l, _local0);
        WriteUInt64Big(l[8..], _local1);
        WriteUInt64Big(r, _remote0);
        WriteUInt64Big(r[8..], _remote1);
        return $"{FormatAddr(l)}:{_localPort} -> {FormatAddr(r)}:{_remotePort}";
    }

    private static void WriteUInt64Big(Span<byte> b, ulong v)
    {
        for (int i = 7; i >= 0; i--)
        {
            b[i] = (byte)(v & 0xFF);
            v >>= 8;
        }
    }

    private static string FormatAddr(ReadOnlySpan<byte> a)
    {
        bool v4 = true;
        for (int i = 4; i < 16; i++)
        {
            if (a[i] != 0)
            {
                v4 = false;
                break;
            }
        }

        if (v4)
        {
            return $"{a[0]}.{a[1]}.{a[2]}.{a[3]}";
        }

        // IPv6：8 组 16 进制
        var parts = new string[8];
        for (int i = 0; i < 8; i++)
        {
            parts[i] = ((a[i * 2] << 8) | a[(i * 2) + 1]).ToString("x");
        }

        return string.Join(':', parts);
    }

    private static ulong ReadUInt64Big(ReadOnlySpan<byte> b)
    {
        ulong v = 0;
        for (int i = 0; i < 8; i++)
        {
            v = (v << 8) | b[i];
        }

        return v;
    }

    public bool Equals(FlowKey other) =>
        _local0 == other._local0 && _local1 == other._local1 &&
        _remote0 == other._remote0 && _remote1 == other._remote1 &&
        _localPort == other._localPort && _remotePort == other._remotePort &&
        _isIpv6 == other._isIpv6;

    public override bool Equals(object? obj) => obj is FlowKey other && Equals(other);

    public override int GetHashCode() =>
        HashCode.Combine(_local0, _local1, _remote0, _remote1, _localPort, _remotePort, _isIpv6);
}
