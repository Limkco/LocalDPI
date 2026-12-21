using System.Net;
using LocalDPI.Core.Net;

namespace LocalDPI.Tests;

/// <summary>
/// 校验和测试。期望值由独立的 Python 参考实现（RFC 1071 算法）离线计算，
/// 其中 IPv4 头向量取自 Wikipedia 经典示例（0xb861），与 C# 实现互为对照。
/// </summary>
internal static class ChecksumTests
{
    public static void Ipv4_Header_KnownVector()
    {
        // Wikipedia "IPv4 header checksum" 示例（校验和字段为 0）
        var header = Convert.FromHexString("450000730000400040110000c0a80001c0a800c7");
        T.Eq((ushort)0xb861, Checksum.Ipv4Header(header), "Wikipedia IPv4 头校验和");
    }

    public static void Ipv4_Header_Validate_Roundtrip()
    {
        var header = Pkt.Ipv4Header(ihlWords: 5, totalLength: 40, protocol: 6);
        // 把计算出的字段参与整体求和应为 0
        T.Eq((ushort)0, Checksum.Compute(header), "完整头求和应为 0");
    }

    public static void TcpV4_KnownVector()
    {
        // 192.168.1.100:49152 → 93.184.216.34:443, seq=0x0a0b0c0d ack=0x10203040
        // flags=PSH,ACK window=65535 payload="hello world"（31 字节 TCP 段）
        var tcp = new byte[31];
        tcp[0] = 0xC0;
        tcp[1] = 0x00;
        tcp[2] = 0x01;
        tcp[3] = 0xBB; // 49152? no: 0xC000=49152, dport 443=0x01BB — 源端口写在前
        // 源端口 49152 = 0xC000，目的端口 443 = 0x01BB
        tcp[0] = 0xC0;
        tcp[1] = 0x00;
        tcp[2] = 0x01;
        tcp[3] = 0xBB;
        tcp[4] = 0x0A;
        tcp[5] = 0x0B;
        tcp[6] = 0x0C;
        tcp[7] = 0x0D;
        tcp[8] = 0x10;
        tcp[9] = 0x20;
        tcp[10] = 0x30;
        tcp[11] = 0x40;
        tcp[12] = 5 << 4;
        tcp[13] = 0x18;
        tcp[14] = 0xFF;
        tcp[15] = 0xFF;
        System.Text.Encoding.ASCII.GetBytes("hello world").CopyTo(tcp.AsSpan(20));

        var src = IpAddr.FromBytes(new byte[] { 192, 168, 1, 100 }, false);
        var dst = IpAddr.FromBytes(new byte[] { 93, 184, 216, 34 }, false);
        T.Eq((ushort)0x0DD8, Checksum.TcpV4(src, dst, tcp), "TCP v4 校验和（Python 参考值）");
    }

    public static void TcpV4_Syn_KnownVector()
    {
        // 1.2.3.4:60000 → 5.6.7.8:80, seq=0xdeadbeef, flags=SYN, 无载荷（20 字节）
        var tcp = new byte[20];
        tcp[0] = 0xEA;
        tcp[1] = 0x60; // 60000
        tcp[2] = 0x00;
        tcp[3] = 0x50; // 80
        tcp[4] = 0xDE;
        tcp[5] = 0xAD;
        tcp[6] = 0xBE;
        tcp[7] = 0xEF;
        tcp[12] = 5 << 4;
        tcp[13] = 0x02; // SYN
        tcp[14] = 0xFA;
        tcp[15] = 0xF0;

        var src = IpAddr.FromBytes(new byte[] { 1, 2, 3, 4 }, false);
        var dst = IpAddr.FromBytes(new byte[] { 5, 6, 7, 8 }, false);
        T.Eq((ushort)0x1C90, Checksum.TcpV4(src, dst, tcp), "TCP SYN 校验和（Python 参考值）");
    }

    public static void TcpV6_KnownVector()
    {
        // 2001:db8::1:443 → 2001:db8::2:51234, seq=100 ack=200, flags=SYN+ACK, payload="ok"（22 字节）
        var tcp = new byte[22];
        tcp[0] = 0x01;
        tcp[1] = 0xBB;
        tcp[2] = 0xC8;
        tcp[3] = 0x22; // 51234
        tcp[4] = 0x00;
        tcp[5] = 0x00;
        tcp[6] = 0x00;
        tcp[7] = 100;
        tcp[8] = 0x00;
        tcp[9] = 0x00;
        tcp[10] = 0x00;
        tcp[11] = 200;
        tcp[12] = 5 << 4;
        tcp[13] = 0x12;
        tcp[14] = 0xFF;
        tcp[15] = 0xFF;
        tcp[20] = (byte)'o';
        tcp[21] = (byte)'k';

        var src = IpAddr.FromBytes(Pkt.SrcV6, true);
        var dst = IpAddr.FromBytes(Pkt.DstV6, true);
        T.Eq((ushort)0x19E7, Checksum.TcpV6(src, dst, tcp), "TCP v6 校验和（Python 参考值）");
    }

    public static void UdpV4_KnownVector()
    {
        // 10.0.0.1:12345 → 8.8.8.8:53, payload="probe"（13 字节）
        var udp = new byte[13];
        udp[0] = 0x30;
        udp[1] = 0x39;
        udp[2] = 0x00;
        udp[3] = 0x35;
        udp[4] = 0x00;
        udp[5] = 13;
        System.Text.Encoding.ASCII.GetBytes("probe").CopyTo(udp.AsSpan(8));

        var src = IpAddr.FromBytes(new byte[] { 10, 0, 0, 1 }, false);
        var dst = IpAddr.FromBytes(new byte[] { 8, 8, 8, 8 }, false);
        T.Eq((ushort)0x7080, Checksum.UdpV4(src, dst, udp), "UDP v4 校验和（Python 参考值）");
    }

    public static void UdpV6_KnownVector()
    {
        // fd00::1:53 → fd00::2:5353, payload="v6"（10 字节）
        var udp = new byte[10];
        udp[0] = 0x00;
        udp[1] = 0x35;
        udp[2] = 0x14;
        udp[3] = 0xE9;
        udp[4] = 0x00;
        udp[5] = 10;
        udp[8] = (byte)'v';
        udp[9] = (byte)'6';

        var src = IpAddr.FromBytes(Convert.FromHexString("fd000000000000000000000000000001"), true);
        var dst = IpAddr.FromBytes(Convert.FromHexString("fd000000000000000000000000000002"), true);
        T.Eq((ushort)0x7A81, Checksum.UdpV6(src, dst, udp), "UDP v6 校验和（Python 参考值）");
    }

    public static void BuiltPacket_Checksums_Valid()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello world"));
        T.True(PacketParser.TryParse(packet, out var info), "解析");

        // IP 头整体求和 = 0
        T.Eq((ushort)0, Checksum.Compute(packet.AsSpan(0, info.IpHeaderLength)), "IPv4 头校验和有效");

        // TCP 段用伪头计算应等于写入的字段
        var tcp = packet.AsSpan(info.IpHeaderLength);
        ushort computed = Checksum.TcpV4(info.Src, info.Dst, tcp);
        ushort stored = (ushort)((tcp[16] << 8) | tcp[17]);
        T.Eq(computed, stored, "TCP 校验和字段与计算一致");
    }

    public static void BuiltPacketV6_Checksum_Valid()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("v6 payload"), v6: true);
        T.True(PacketParser.TryParse(packet, out var info), "解析");
        var tcp = packet.AsSpan(info.IpHeaderLength);
        ushort computed = Checksum.TcpV6(info.Src, info.Dst, tcp);
        ushort stored = (ushort)((tcp[16] << 8) | tcp[17]);
        T.Eq(computed, stored, "TCP v6 校验和字段与计算一致");
    }

    public static void Corrupt_ChangesResult()
    {
        var packet = Pkt.Outbound(Pkt.Ascii("hello"));
        T.True(PacketParser.TryParse(packet, out var info), "解析");
        packet[info.TcpPayloadOffset] ^= 0xFF; // 破坏载荷
        var tcp = packet.AsSpan(info.IpHeaderLength);
        ushort computed = Checksum.TcpV4(info.Src, info.Dst, tcp);
        ushort stored = (ushort)((tcp[16] << 8) | tcp[17]);
        T.True(computed != stored, "载荷被改后校验和应不匹配");
    }
}
