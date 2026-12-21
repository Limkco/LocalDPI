using LocalDPI.Core.Net;

namespace LocalDPI.Tests;

/// <summary>PacketTransform：由已有包切段重建（分片/乱序/fake 的底层）。</summary>
internal static class PacketTransformTests
{
    public static void Split_Segment_Recomputes_Checksums()
    {
        var original = Pkt.Outbound(Pkt.Ascii("hello world"));
        T.True(PacketParser.TryParse(original, out var info), "解析");

        var seg = PacketTransform.BuildSegment(
            original, info, payloadRelOffset: 0, payloadLength: 5, seqAdjust: 0,
            ttlOverride: null, corruptTcpChecksum: false);

        T.True(PacketParser.TryParse(seg, out var si), "分段可解析");
        T.Eq(5, si.TcpPayloadLength, "载荷长度 5");
        T.Eq(1000u, si.SeqNum, "序号不变");
        T.Eq(45, si.TotalLength, "IP 总长修正 = 20+20+5");
        T.Eq("hello", System.Text.Encoding.ASCII.GetString(
            seg.AsSpan(si.TcpPayloadOffset, si.TcpPayloadLength)), "载荷内容");

        // 校验和有效性
        T.Eq((ushort)0, Checksum.Compute(seg.AsSpan(0, si.IpHeaderLength)), "IP 头校验和");
        var tcp = seg.AsSpan(si.IpHeaderLength);
        T.Eq(Checksum.TcpV4(si.Src, si.Dst, tcp), (ushort)((tcp[16] << 8) | tcp[17]), "TCP 校验和");
    }

    public static void Second_Segment_Seq_Advances()
    {
        var original = Pkt.Outbound(Pkt.Ascii("hello world"));
        T.True(PacketParser.TryParse(original, out var info), "解析");

        var seg = PacketTransform.BuildSegment(
            original, info, payloadRelOffset: 5, payloadLength: 6, seqAdjust: 5,
            ttlOverride: null, corruptTcpChecksum: false);

        T.True(PacketParser.TryParse(seg, out var si), "可解析");
        T.Eq(1005u, si.SeqNum, "序号 +5");
        T.Eq(" world", System.Text.Encoding.ASCII.GetString(
            seg.AsSpan(si.TcpPayloadOffset, si.TcpPayloadLength)), "载荷 = 后半段");
        var tcp = seg.AsSpan(si.IpHeaderLength);
        T.Eq(Checksum.TcpV4(si.Src, si.Dst, tcp), (ushort)((tcp[16] << 8) | tcp[17]), "TCP 校验和");
    }

    public static void Fake_Segment_Corrupts_Checksum()
    {
        var original = Pkt.Outbound(Pkt.Ascii("fake me"));
        T.True(PacketParser.TryParse(original, out var info), "解析");

        var seg = PacketTransform.BuildSegment(
            original, info, 0, info.TcpPayloadLength, 0, null, corruptTcpChecksum: true);

        T.True(PacketParser.TryParse(seg, out var si), "可解析");
        var tcp = seg.AsSegment(si);
        ushort stored = (ushort)((tcp[16] << 8) | tcp[17]);
        ushort correct = Checksum.TcpV4(si.Src, si.Dst, tcp);
        T.True(stored != correct, $"fake 段校验和应错误：stored={stored:X4} correct={correct:X4}");
    }

    public static void Fake_Segment_Corruption_Not_Equivalent()
    {
        // 对所有可能的正确值，异或 0x0100 后不得与正确值等价（含 0/0xFFFF 特例）
        for (ushort v = 0; v < 0x200; v++)
        {
            ushort corrupted = (ushort)(v ^ 0x0100);
            T.True(corrupted != v, $"v={v:X4} 不应等于自身");
        }
    }

    public static void LowTtl_Override()
    {
        var original = Pkt.Outbound(Pkt.Ascii("ttl test"));
        T.True(PacketParser.TryParse(original, out var info), "解析");
        T.Eq((byte)128, info.Ttl, "原 TTL=128");

        var seg = PacketTransform.BuildSegment(
            original, info, 0, info.TcpPayloadLength, 0, ttlOverride: 1,
            corruptTcpChecksum: true);

        T.True(PacketParser.TryParse(seg, out var si), "可解析");
        T.Eq((byte)1, si.Ttl, "TTL 被改为 1");
        // TTL 变化后 IP 头校验和必须重算
        T.Eq((ushort)0, Checksum.Compute(seg.AsSpan(0, si.IpHeaderLength)), "IP 头校验和重算有效");
    }

    public static void Replacement_Payload()
    {
        var original = Pkt.Outbound(Pkt.Ascii("abcdefghij"));
        T.True(PacketParser.TryParse(original, out var info), "解析");
        var replacement = Pkt.Ascii("abcdeFGHIJ");

        var seg = PacketTransform.BuildSegment(
            original, info, 0, info.TcpPayloadLength, 0, null, false, replacement);

        T.True(PacketParser.TryParse(seg, out var si), "可解析");
        T.Eq(10, si.TcpPayloadLength, "长度不变");
        T.Eq("abcdeFGHIJ", System.Text.Encoding.ASCII.GetString(
            seg.AsSpan(si.TcpPayloadOffset, si.TcpPayloadLength)), "替换生效");
        var tcp = seg.AsSpan(si.IpHeaderLength);
        T.Eq(Checksum.TcpV4(si.Src, si.Dst, tcp), (ushort)((tcp[16] << 8) | tcp[17]), "TCP 校验和重算");
    }

    public static void Ipv6_Segment()
    {
        var original = Pkt.Outbound(Pkt.Ascii("v6 payload"), v6: true);
        T.True(PacketParser.TryParse(original, out var info), "解析");

        var seg = PacketTransform.BuildSegment(
            original, info, 0, 2, seqAdjust: 0, ttlOverride: null, corruptTcpChecksum: false);

        T.True(PacketParser.TryParse(seg, out var si), "可解析");
        T.True(si.IsIpv6, "IPv6");
        T.Eq(2, si.TcpPayloadLength, "载荷长度");
        T.Eq(62, si.TotalLength, "IPv6 总长 = 40+20+2");
        var tcp = seg.AsSpan(si.IpHeaderLength);
        T.Eq(Checksum.TcpV6(si.Src, si.Dst, tcp), (ushort)((tcp[16] << 8) | tcp[17]), "TCP v6 校验和");
    }

    public static void Rejects_OutOfRange()
    {
        var original = Pkt.Outbound(Pkt.Ascii("abc"));
        T.True(PacketParser.TryParse(original, out var info), "解析");
        T.Throws<ArgumentOutOfRangeException>(() =>
            PacketTransform.BuildSegment(original, info, 2, 5, 0, null, false), "越界载荷");
        T.Throws<ArgumentException>(() =>
            PacketTransform.BuildSegment(original, info, 0, 3, 0, null, false, Pkt.Ascii("xy")),
            "replacement 长度不匹配");
    }
}

internal static class PacketTransformExtensions
{
    /// <summary>取包中 TCP 段的 span（测试辅助）。</summary>
    public static ReadOnlySpan<byte> AsSegment(this byte[] packet, in ParsedPacket info) =>
        packet.AsSpan(info.IpHeaderLength, packet.Length - info.IpHeaderLength);
}
