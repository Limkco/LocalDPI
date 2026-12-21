using LocalDPI.Core.Net;

namespace LocalDPI.Tests;

/// <summary>构造测试用数据包的辅助工具。</summary>
internal static class Pkt
{
    public static readonly byte[] SrcV4 = { 192, 168, 1, 100 };
    public static readonly byte[] DstV4 = { 93, 184, 216, 34 };

    public static readonly byte[] SrcV6 =
        { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    public static readonly byte[] DstV6 =
        { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    /// <summary>客户端 → 服务器的 TCP 包（outbound 方向语义）。</summary>
    public static byte[] Outbound(
        byte[] payload,
        byte flags = 0x18,
        uint seq = 1000,
        uint ack = 1,
        ushort sport = 50000,
        ushort dport = 443,
        bool v6 = false)
    {
        return v6
            ? PacketBuilder.BuildTcpV6(SrcV6, DstV6, sport, dport, seq, ack, flags, 64, payload)
            : PacketBuilder.BuildTcpV4(SrcV4, DstV4, sport, dport, seq, ack, flags, 128, payload);
    }

    /// <summary>服务器 → 客户端的 TCP 包（inbound 方向语义）。</summary>
    public static byte[] Inbound(
        byte[] payload,
        byte flags = 0x18,
        uint seq = 5000,
        uint ack = 1000,
        ushort sport = 443,
        ushort dport = 50000,
        bool v6 = false)
    {
        return v6
            ? PacketBuilder.BuildTcpV6(DstV6, SrcV6, sport, dport, seq, ack, flags, 64, payload)
            : PacketBuilder.BuildTcpV4(DstV4, SrcV4, sport, dport, seq, ack, flags, 64, payload);
    }

    public static byte[] Ascii(string s) => System.Text.Encoding.ASCII.GetBytes(s);

    /// <summary>手工构造 IPv4 头（可指定 IHL、分片等字段）。</summary>
    public static byte[] Ipv4Header(
        int ihlWords = 5,
        ushort totalLength = 40,
        byte protocol = 6,
        ushort fragField = 0,
        byte ttl = 64)
    {
        int ihl = ihlWords * 4;
        var h = new byte[ihl];
        h[0] = (byte)(0x40 | ihlWords);
        h[1] = 0x00;
        h[2] = (byte)(totalLength >> 8);
        h[3] = (byte)totalLength;
        h[4] = 0x12;
        h[5] = 0x34;
        h[6] = (byte)(fragField >> 8);
        h[7] = (byte)fragField;
        h[8] = ttl;
        h[9] = protocol;
        SrcV4.CopyTo(h.AsSpan(12));
        DstV4.CopyTo(h.AsSpan(16));
        if (ihl > 20)
        {
            // 填充 4 字节 NOP 选项
            h[20] = 1;
            h[21] = 1;
            h[22] = 1;
            h[23] = 1;
        }

        ushort csum = Checksum.Ipv4Header(h);
        h[10] = (byte)(csum >> 8);
        h[11] = (byte)csum;
        return h;
    }
}
