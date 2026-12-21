namespace LocalDPI.Core.Net;

/// <summary>
/// RFC 1071 互联网校验和（IPv4 头 / TCP / UDP 伪头校验和）。
/// 纯函数实现，供构造与验证数据包使用。
/// </summary>
public static class Checksum
{
    /// <summary>对任意数据求校验和（按 16 位大端求和，回卷后取反）。</summary>
    public static ushort Compute(ReadOnlySpan<byte> data)
    {
        uint sum = Add(0, data);
        return Finalize(sum);
    }

    /// <summary>
    /// IPv4 头校验和：偏移 10..12 的校验和字段按 0 参与计算。
    /// </summary>
    public static ushort Ipv4Header(ReadOnlySpan<byte> header)
    {
        if (header.Length < 20)
        {
            throw new ArgumentException("IPv4 头至少 20 字节", nameof(header));
        }

        uint sum = 0;
        sum = Add(sum, header.Slice(0, 10));
        sum += 0; // checksum field as zero
        sum = Add(sum, header.Slice(12));
        return Finalize(sum);
    }

    /// <summary>TCP 校验和（IPv4 伪头），校验和字段按 0 参与计算。</summary>
    public static ushort TcpV4(IpAddr src, IpAddr dst, ReadOnlySpan<byte> tcpSegment)
    {
        if (tcpSegment.Length < 20)
        {
            throw new ArgumentException("TCP 段至少 20 字节", nameof(tcpSegment));
        }

        uint sum = 0;
        sum = Add(sum, src.GetBytes());
        sum = Add(sum, dst.GetBytes());
        sum += 6; // protocol TCP
        sum += (uint)tcpSegment.Length;
        sum = Add(sum, tcpSegment.Slice(0, 16));
        // checksum field (tcpSegment[16..18]) treated as zero
        sum = Add(sum, tcpSegment.Slice(18));
        return Finalize(sum);
    }

    /// <summary>TCP 校验和（IPv6 伪头）。</summary>
    public static ushort TcpV6(IpAddr src, IpAddr dst, ReadOnlySpan<byte> tcpSegment)
    {
        if (tcpSegment.Length < 20)
        {
            throw new ArgumentException("TCP 段至少 20 字节", nameof(tcpSegment));
        }

        uint sum = 0;
        sum = Add(sum, src.GetBytes());
        sum = Add(sum, dst.GetBytes());
        sum += (uint)tcpSegment.Length; // upper-layer packet length (32 bit, high 16 are zero)
        sum += 6; // next header TCP
        sum = Add(sum, tcpSegment.Slice(0, 16));
        sum = Add(sum, tcpSegment.Slice(18));
        return Finalize(sum);
    }

    /// <summary>UDP 校验和（IPv4 伪头）。结果为 0 时表示“未计算”，按惯例写 0xFFFF。</summary>
    public static ushort UdpV4(IpAddr src, IpAddr dst, ReadOnlySpan<byte> udpDatagram)
    {
        if (udpDatagram.Length < 8)
        {
            throw new ArgumentException("UDP 数据报至少 8 字节", nameof(udpDatagram));
        }

        uint sum = 0;
        sum = Add(sum, src.GetBytes());
        sum = Add(sum, dst.GetBytes());
        sum += 17; // protocol UDP
        sum += (uint)udpDatagram.Length;
        sum = Add(sum, udpDatagram.Slice(0, 6));
        // checksum field (udpDatagram[6..8]) treated as zero
        sum = Add(sum, udpDatagram.Slice(8));
        ushort result = Finalize(sum);
        return result == 0 ? (ushort)0xFFFF : result;
    }

    /// <summary>UDP 校验和（IPv6 伪头）。IPv6 强制校验和，0 也是合法结果。</summary>
    public static ushort UdpV6(IpAddr src, IpAddr dst, ReadOnlySpan<byte> udpDatagram)
    {
        if (udpDatagram.Length < 8)
        {
            throw new ArgumentException("UDP 数据报至少 8 字节", nameof(udpDatagram));
        }

        uint sum = 0;
        sum = Add(sum, src.GetBytes());
        sum = Add(sum, dst.GetBytes());
        sum += (uint)udpDatagram.Length;
        sum += 17;
        sum = Add(sum, udpDatagram.Slice(0, 6));
        sum = Add(sum, udpDatagram.Slice(8));
        return Finalize(sum);
    }

    /// <summary>把校验和字段写入 TCP 段（偏移 16..18）。</summary>
    public static void WriteTcpChecksum(byte[] packet, in ParsedPacket info, ushort value)
    {
        int off = info.IpHeaderLength + 16;
        packet[off] = (byte)(value >> 8);
        packet[off + 1] = (byte)value;
    }

    /// <summary>把校验和字段写入 IPv4 头（偏移 10..12）。</summary>
    public static void WriteIpv4Checksum(byte[] packet, ushort value)
    {
        packet[10] = (byte)(value >> 8);
        packet[11] = (byte)value;
    }

    /// <summary>按 16 位累加一段数据（奇数长度补 0）。</summary>
    internal static uint Add(uint sum, ReadOnlySpan<byte> data)
    {
        int i = 0;
        for (; i + 1 < data.Length; i += 2)
        {
            sum += (uint)((data[i] << 8) | data[i + 1]);
        }

        if (i < data.Length)
        {
            sum += (uint)(data[i] << 8);
        }

        return sum;
    }

    /// <summary>回卷进位并取反。</summary>
    internal static ushort Finalize(uint sum)
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }
}
