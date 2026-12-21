namespace LocalDPI.Core.Net;

/// <summary>
/// 解析后的网络包视图（值类型，字段均为标量，可安全缓存）。
/// 偏移量均相对包缓冲区起始位置。
/// </summary>
public readonly struct ParsedPacket
{
    public bool IsValid { get; init; }
    public bool IsIpv6 { get; init; }

    /// <summary>IP 头（含扩展头）长度，即 L4 起始偏移。</summary>
    public int IpHeaderLength { get; init; }

    /// <summary>IP 层总长度（IPv4 total length / IPv6 40+payload length）。</summary>
    public int TotalLength { get; init; }

    public byte IpProtocol { get; init; }
    public byte Ttl { get; init; }
    public ushort Identification { get; init; }
    public IpAddr Src { get; init; }
    public IpAddr Dst { get; init; }

    /// <summary>是否携带了可解析的 L4（TCP/UDP）头。分片包为 false。</summary>
    public bool HasL4 { get; init; }

    public ushort SrcPort { get; init; }
    public ushort DstPort { get; init; }

    // TCP 专有
    public int TcpHeaderLength { get; init; }
    public byte TcpFlags { get; init; }
    public uint SeqNum { get; init; }
    public uint AckNum { get; init; }

    public bool IsTcp => HasL4 && IpProtocol == 6;
    public bool IsUdp => HasL4 && IpProtocol == 17;

    public bool TcpSyn => (TcpFlags & 0x02) != 0;
    public bool TcpAck => (TcpFlags & 0x10) != 0;
    public bool TcpFin => (TcpFlags & 0x01) != 0;
    public bool TcpRst => (TcpFlags & 0x04) != 0;
    public bool TcpPsh => (TcpFlags & 0x08) != 0;

    /// <summary>TCP 载荷起始偏移（仅 TCP 有效）。</summary>
    public int TcpPayloadOffset => IpHeaderLength + TcpHeaderLength;

    /// <summary>TCP 载荷长度（仅 TCP 有效）。</summary>
    public int TcpPayloadLength => HasL4 && IpProtocol == 6
        ? TotalLength - IpHeaderLength - TcpHeaderLength
        : 0;

    /// <summary>UDP 载荷起始偏移（仅 UDP 有效）。</summary>
    public int UdpPayloadOffset => IpHeaderLength + 8;

    public ushort UdpLength => (ushort)(IsUdp ? TotalLength - IpHeaderLength : 0);
}
