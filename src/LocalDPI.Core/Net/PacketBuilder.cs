namespace LocalDPI.Core.Net;

/// <summary>
/// 从零构造 IPv4/IPv6 + TCP 数据包（用于 fake 包与分片段发送）。
/// </summary>
public static class PacketBuilder
{
    /// <summary>构造 IPv4 + TCP 包并填好 IP/TCP 校验和。</summary>
    public static byte[] BuildTcpV4(
        ReadOnlySpan<byte> src4,
        ReadOnlySpan<byte> dst4,
        ushort srcPort,
        ushort dstPort,
        uint seq,
        uint ack,
        byte flags,
        byte ttl,
        ReadOnlySpan<byte> payload,
        ushort identification = 0)
    {
        if (src4.Length < 4 || dst4.Length < 4)
        {
            throw new ArgumentException("IPv4 地址需要 4 字节");
        }

        int total = 20 + 20 + payload.Length;
        if (total > 0xFFFF)
        {
            throw new ArgumentException("包过大");
        }

        var packet = new byte[total];

        // IPv4 头
        packet[0] = 0x45;
        packet[1] = 0x00;
        packet[2] = (byte)(total >> 8);
        packet[3] = (byte)total;
        packet[4] = (byte)(identification >> 8);
        packet[5] = (byte)identification;
        packet[6] = 0x40; // DF
        packet[7] = 0x00;
        packet[8] = ttl;
        packet[9] = 6; // TCP
        src4.Slice(0, 4).CopyTo(packet.AsSpan(12));
        dst4.Slice(0, 4).CopyTo(packet.AsSpan(16));
        ushort ipCk = Checksum.Ipv4Header(packet.AsSpan(0, 20));
        Checksum.WriteIpv4Checksum(packet, ipCk);

        // TCP 头
        int t = 20;
        packet[t] = (byte)(srcPort >> 8);
        packet[t + 1] = (byte)srcPort;
        packet[t + 2] = (byte)(dstPort >> 8);
        packet[t + 3] = (byte)dstPort;
        packet[t + 4] = (byte)(seq >> 24);
        packet[t + 5] = (byte)(seq >> 16);
        packet[t + 6] = (byte)(seq >> 8);
        packet[t + 7] = (byte)seq;
        packet[t + 8] = (byte)(ack >> 24);
        packet[t + 9] = (byte)(ack >> 16);
        packet[t + 10] = (byte)(ack >> 8);
        packet[t + 11] = (byte)ack;
        packet[t + 12] = 5 << 4; // data offset = 20
        packet[t + 13] = flags;
        packet[t + 14] = 0xFF;
        packet[t + 15] = 0xFF; // window
        // checksum at t+16..18 = 0
        payload.CopyTo(packet.AsSpan(40));

        var src = IpAddr.FromBytes(src4.Slice(0, 4), false);
        var dst = IpAddr.FromBytes(dst4.Slice(0, 4), false);
        ushort tcpCk = Checksum.TcpV4(src, dst, packet.AsSpan(20));
        Checksum.WriteTcpChecksum(packet, new ParsedPacket { IpHeaderLength = 20 }, tcpCk);
        return packet;
    }

    /// <summary>构造 IPv6 + TCP 包并填好 TCP 校验和（IPv6 无头校验和）。</summary>
    public static byte[] BuildTcpV6(
        ReadOnlySpan<byte> src16,
        ReadOnlySpan<byte> dst16,
        ushort srcPort,
        ushort dstPort,
        uint seq,
        uint ack,
        byte flags,
        byte hopLimit,
        ReadOnlySpan<byte> payload)
    {
        if (src16.Length < 16 || dst16.Length < 16)
        {
            throw new ArgumentException("IPv6 地址需要 16 字节");
        }

        int total = 40 + 20 + payload.Length;
        var packet = new byte[total];

        packet[0] = 0x60;
        int payloadLen = 20 + payload.Length;
        packet[4] = (byte)(payloadLen >> 8);
        packet[5] = (byte)payloadLen;
        packet[6] = 6; // next header TCP
        packet[7] = hopLimit;
        src16.Slice(0, 16).CopyTo(packet.AsSpan(8));
        dst16.Slice(0, 16).CopyTo(packet.AsSpan(24));

        int t = 40;
        packet[t] = (byte)(srcPort >> 8);
        packet[t + 1] = (byte)srcPort;
        packet[t + 2] = (byte)(dstPort >> 8);
        packet[t + 3] = (byte)dstPort;
        packet[t + 4] = (byte)(seq >> 24);
        packet[t + 5] = (byte)(seq >> 16);
        packet[t + 6] = (byte)(seq >> 8);
        packet[t + 7] = (byte)seq;
        packet[t + 8] = (byte)(ack >> 24);
        packet[t + 9] = (byte)(ack >> 16);
        packet[t + 10] = (byte)(ack >> 8);
        packet[t + 11] = (byte)ack;
        packet[t + 12] = 5 << 4;
        packet[t + 13] = flags;
        packet[t + 14] = 0xFF;
        packet[t + 15] = 0xFF;
        payload.CopyTo(packet.AsSpan(60));

        var src = IpAddr.FromBytes(src16.Slice(0, 16), true);
        var dst = IpAddr.FromBytes(dst16.Slice(0, 16), true);
        ushort tcpCk = Checksum.TcpV6(src, dst, packet.AsSpan(40));
        Checksum.WriteTcpChecksum(packet, new ParsedPacket { IpHeaderLength = 40 }, tcpCk);
        return packet;
    }

    /// <summary>构造 IPv4 + UDP 包并填好 IP/UDP 校验和（DNS 测试与回注用）。</summary>
    public static byte[] BuildUdpV4(
        ReadOnlySpan<byte> src4,
        ReadOnlySpan<byte> dst4,
        ushort srcPort,
        ushort dstPort,
        ReadOnlySpan<byte> payload,
        byte ttl = 64)
    {
        if (src4.Length < 4 || dst4.Length < 4)
        {
            throw new ArgumentException("IPv4 地址需要 4 字节");
        }

        int total = 20 + 8 + payload.Length;
        if (total > 0xFFFF)
        {
            throw new ArgumentException("包过大");
        }

        var packet = new byte[total];
        packet[0] = 0x45;
        packet[1] = 0x00;
        packet[2] = (byte)(total >> 8);
        packet[3] = (byte)total;
        packet[6] = 0x40; // DF
        packet[8] = ttl;
        packet[9] = 17; // UDP
        src4.Slice(0, 4).CopyTo(packet.AsSpan(12));
        dst4.Slice(0, 4).CopyTo(packet.AsSpan(16));
        ushort ipCk = Checksum.Ipv4Header(packet.AsSpan(0, 20));
        Checksum.WriteIpv4Checksum(packet, ipCk);

        int u = 20;
        packet[u] = (byte)(srcPort >> 8);
        packet[u + 1] = (byte)srcPort;
        packet[u + 2] = (byte)(dstPort >> 8);
        packet[u + 3] = (byte)dstPort;
        int udpLength = 8 + payload.Length;
        packet[u + 4] = (byte)(udpLength >> 8);
        packet[u + 5] = (byte)udpLength;
        payload.CopyTo(packet.AsSpan(u + 8));

        var src = IpAddr.FromBytes(src4.Slice(0, 4), false);
        var dst = IpAddr.FromBytes(dst4.Slice(0, 4), false);
        ushort udpCk = Checksum.UdpV4(src, dst, packet.AsSpan(u, udpLength));
        if (udpCk == 0)
        {
            udpCk = 0xFFFF;
        }

        packet[u + 6] = (byte)(udpCk >> 8);
        packet[u + 7] = (byte)udpCk;
        return packet;
    }

    /// <summary>构造 IPv6 + UDP 包并填好 UDP 校验和。</summary>
    public static byte[] BuildUdpV6(
        ReadOnlySpan<byte> src16,
        ReadOnlySpan<byte> dst16,
        ushort srcPort,
        ushort dstPort,
        ReadOnlySpan<byte> payload,
        byte hopLimit = 64)
    {
        if (src16.Length < 16 || dst16.Length < 16)
        {
            throw new ArgumentException("IPv6 地址需要 16 字节");
        }

        int total = 40 + 8 + payload.Length;
        var packet = new byte[total];
        packet[0] = 0x60;
        int udpLength = 8 + payload.Length;
        packet[4] = (byte)(udpLength >> 8);
        packet[5] = (byte)udpLength;
        packet[6] = 17; // Next Header = UDP
        packet[7] = hopLimit;
        src16.Slice(0, 16).CopyTo(packet.AsSpan(8));
        dst16.Slice(0, 16).CopyTo(packet.AsSpan(24));

        int u = 40;
        packet[u] = (byte)(srcPort >> 8);
        packet[u + 1] = (byte)srcPort;
        packet[u + 2] = (byte)(dstPort >> 8);
        packet[u + 3] = (byte)dstPort;
        packet[u + 4] = (byte)(udpLength >> 8);
        packet[u + 5] = (byte)udpLength;
        payload.CopyTo(packet.AsSpan(u + 8));

        var src = IpAddr.FromBytes(src16.Slice(0, 16), true);
        var dst = IpAddr.FromBytes(dst16.Slice(0, 16), true);
        ushort udpCk = Checksum.UdpV6(src, dst, packet.AsSpan(u, udpLength));
        if (udpCk == 0)
        {
            udpCk = 0xFFFF;
        }

        packet[u + 6] = (byte)(udpCk >> 8);
        packet[u + 7] = (byte)udpCk;
        return packet;
    }
}
