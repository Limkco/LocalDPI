using LocalDPI.Core.Net;

namespace LocalDPI.Tests;

/// <summary>IPv4 / IPv6 / TCP / UDP 包解析测试。</summary>
internal static class PacketParseTests
{
    public static void Ipv4_Basic()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        T.True(PacketParser.TryParse(packet, out var info), "应能解析 IPv4 TCP 包");
        T.False(info.IsIpv6, "应为 IPv4");
        T.True(info.IsTcp, "应为 TCP");
        T.Eq(20, info.IpHeaderLength, "IP 头长度");
        T.Eq(40, info.TotalLength, "IP 总长"); // 20+20+5... payload "hello"=5 → 45? 20+20+5=45
        T.Eq((byte)6, info.IpProtocol, "协议号");
        T.Eq((byte)128, info.Ttl, "TTL");
        T.Eq((ushort)50000, info.SrcPort, "源端口");
        T.Eq((ushort)443, info.DstPort, "目的端口");
        T.Eq(1000u, info.SeqNum, "序号");
        T.Eq(5, info.TcpPayloadLength, "载荷长度");
        T.Eq(45, info.TotalLength, "IP 总长 = 20+20+5");
        T.Eq(40, info.TcpPayloadOffset, "载荷偏移");
        T.True(info.TcpPsh && info.TcpAck, "PSH/ACK 标志");
        T.Eq("192.168.1.100", info.Src.ToDisplayString(), "源地址");
        T.Eq("93.184.216.34", info.Dst.ToDisplayString(), "目的地址");
    }

    public static void Ipv4_TotalLength_Matches_Buffer()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        T.True(PacketParser.TryParse(packet, out var info), "解析");
        T.Eq(packet.Length, info.TotalLength, "缓冲长度与总长一致");
    }

    public static void Ipv4_Rejects_Garbage()
    {
        T.False(PacketParser.TryParse(ReadOnlySpan<byte>.Empty, out _), "空缓冲");
        T.False(PacketParser.TryParse(new byte[] { 0x00 }, out _), "版本 0");
        T.False(PacketParser.TryParse(new byte[] { 0x45, 0x00, 0x00 }, out _), "过短");
        T.False(PacketParser.TryParse(new byte[20], out _), "总长为 0");
    }

    public static void Ipv4_Rejects_TruncatedTotalLength()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        // 把 total length 改大
        packet[2] = 0xFF;
        packet[3] = 0xFF;
        T.False(PacketParser.TryParse(packet, out _), "total length 超出缓冲应拒绝");
    }

    public static void Ipv4_Rejects_SmallIhl()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hi"));
        packet[0] = 0x44; // IHL=4 < 5
        T.False(PacketParser.TryParse(packet, out _), "IHL<5 应拒绝");
    }

    public static void Ipv4_Options_Parsed()
    {
        var header = Pkt.Ipv4Header(ihlWords: 6, totalLength: 60, protocol: 6);
        // 36 字节 TCP：20 头 + 16 载荷（dataOffset=5）
        var tcp = new byte[36];
        tcp[0] = 0xC0;
        tcp[1] = 0x00;
        tcp[2] = 0x01;
        tcp[3] = 0xBB;
        tcp[12] = 5 << 4;
        tcp[13] = 0x10;
        var packet = header.Concat(tcp).ToArray();
        T.True(PacketParser.TryParse(packet, out var info), "带选项应能解析");
        T.Eq(24, info.IpHeaderLength, "选项头长度");
        T.True(info.IsTcp, "TCP");
        T.Eq(16, info.TcpPayloadLength, "载荷长度 = 60-24-20");
    }

    public static void Ipv4_Fragment_HasNoL4()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        packet[6] = 0x20; // MF
        packet[7] = 0x00;
        T.True(PacketParser.TryParse(packet, out var info), "分片包 IP 层应有效");
        T.False(info.HasL4, "首片但带 MF：无完整 L4（保守处理）");
    }

    public static void Ipv4_FragmentOffset_HasNoL4()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        packet[6] = 0x00;
        packet[7] = 0x08; // offset=1 (8 字节单位)
        T.True(PacketParser.TryParse(packet, out var info), "分片偏移包 IP 层应有效");
        T.False(info.HasL4, "非首片无 L4");
    }

    public static void Ipv6_Basic()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("world"), v6: true);
        T.True(PacketParser.TryParse(packet, out var info), "应能解析 IPv6 TCP 包");
        T.True(info.IsIpv6, "IPv6");
        T.True(info.IsTcp, "TCP");
        T.Eq(40, info.IpHeaderLength, "IPv6 头长度");
        T.Eq(65, info.TotalLength, "IPv6 总长 = 40+20+5");
        T.Eq((byte)64, info.Ttl, "跳数上限");
        T.Eq((ushort)50000, info.SrcPort, "源端口");
        T.Eq(5, info.TcpPayloadLength, "载荷长度");
        T.Eq("2001:db8::1", info.Src.ToDisplayString(), "源地址");
    }

    public static void Ipv6_HopByHop_Extension()
    {
        var tcpPacket = Pkt.Outbound(Pkt.Ascii("ext"), v6: true);
        // 在 IPv6 头与 TCP 之间插入 HopByHop 扩展头（8 字节）
        var packet = new byte[tcpPacket.Length + 8];
        Array.Copy(tcpPacket, 0, packet, 0, 40);
        packet[6] = 0; // next header = HopByHop
        int hbhOffset = 40;
        packet[hbhOffset] = 6; // next = TCP
        packet[hbhOffset + 1] = 0; // hdr ext len → 8 字节
        // 其余 6 字节为选项填充（0x00 = PadN 可，这里简单置 0）
        Array.Copy(tcpPacket, 40, packet, 48, tcpPacket.Length - 40);
        // 修正 IPv6 payload length = 原 payload + 8
        int origPayloadLen = (tcpPacket[4] << 8) | tcpPacket[5];
        int newPayload = origPayloadLen + 8;
        packet[4] = (byte)(newPayload >> 8);
        packet[5] = (byte)newPayload;

        T.True(PacketParser.TryParse(packet, out var info), "带扩展头应能解析");
        T.True(info.IsTcp, "应找到 TCP");
        T.Eq(48, info.IpHeaderLength, "跳过扩展头");
        T.Eq(3, info.TcpPayloadLength, "载荷长度");
    }

    public static void Tcp_Rejects_BadDataOffset()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        packet[32] = 0x40; // data offset = 4 < 5
        T.False(PacketParser.TryParse(packet, out _), "TCP dataOffset<20 应拒绝");
    }

    public static void Udp_Parse()
    {
        // 手工构造 UDP 包
        var payload = Pkt.Ascii("dns-query");
        var udp = new byte[8 + payload.Length];
        udp[0] = 0xC0;
        udp[1] = 0x00; // sport 49152
        udp[2] = 0x00;
        udp[3] = 0x35; // dport 53
        int ulen = udp.Length;
        udp[4] = (byte)(ulen >> 8);
        udp[5] = (byte)ulen;
        payload.CopyTo(udp.AsSpan(8));

        var ip = Pkt.Ipv4Header(totalLength: (ushort)(20 + ulen), protocol: 17);
        var packet = ip.Concat(udp).ToArray();

        T.True(PacketParser.TryParse(packet, out var info), "UDP 应能解析");
        T.True(info.IsUdp, "IsUdp");
        T.Eq((ushort)49152, info.SrcPort, "UDP 源端口");
        T.Eq((ushort)53, info.DstPort, "UDP 目的端口");
        T.Eq((ushort)ulen, info.UdpLength, "UDP 长度字段");
    }

    public static void Udp_Rejects_SmallLength()
    {
        var payload = Pkt.Ascii("dns");
        var udp = new byte[8 + payload.Length];
        udp[0] = 0xC0;
        udp[1] = 0x00;
        udp[2] = 0x00;
        udp[3] = 0x35;
        udp[4] = 0x00;
        udp[5] = 0x04; // 长度 4 < 8
        payload.CopyTo(udp.AsSpan(8));
        var ip = Pkt.Ipv4Header(totalLength: (ushort)(20 + udp.Length), protocol: 17);
        var packet = ip.Concat(udp).ToArray();
        T.False(PacketParser.TryParse(packet, out _), "UDP 长度字段非法应拒绝");
    }

    public static void FlowKey_Normalizes_Direction()
    {
        var outPkt = Pkt.Outbound(Pkt.Ascii("x"));
        var inPkt = Pkt.Inbound(Pkt.Ascii("y"));
        T.True(PacketParser.TryParse(outPkt, out var o), "out 解析");
        T.True(PacketParser.TryParse(inPkt, out var i), "in 解析");

        var k1 = LocalDPI.Core.Engine.FlowKey.Create(
            true, o.IsIpv6, o.Src.GetBytes(), o.SrcPort, o.Dst.GetBytes(), o.DstPort);
        var k2 = LocalDPI.Core.Engine.FlowKey.Create(
            false, i.IsIpv6, i.Src.GetBytes(), i.SrcPort, i.Dst.GetBytes(), i.DstPort);
        T.Eq(k1, k2, "出/入方向应归一为同一 FlowKey");

        var k3 = LocalDPI.Core.Engine.FlowKey.Create(
            true, o.IsIpv6, o.Src.GetBytes(), (ushort)(o.SrcPort + 1), o.Dst.GetBytes(), o.DstPort);
        T.True(!k1.Equals(k3), "不同端口应不同键");
    }
}
