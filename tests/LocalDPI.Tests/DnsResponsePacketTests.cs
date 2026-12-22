using LocalDPI.Core.Dns;
using LocalDPI.Core.Net;

namespace LocalDPI.Tests;

/// <summary>DNS 回注包构造：地址/端口互换、负载替换、可被正常解析。</summary>
internal static class DnsResponsePacketTests
{
    private static readonly byte[] Src = { 192, 168, 1, 100 };
    private static readonly byte[] Dns = { 1, 1, 1, 1 };

    public static void Build_V4_Swaps_Endpoints_And_Replaces_Payload()
    {
        var queryPayload = DnsFixture.Query("swap.test", DnsMessage.TypeA, id: 0x5555);
        var packet = PacketBuilder.BuildUdpV4(Src, Dns, 53000, 53, queryPayload);

        var responsePayload = DnsFixture.ResponseWithZeroId("swap.test", DnsMessage.TypeA, DnsFixture.Ipv4(8, 8, 8, 8));
        T.True(DnsResponsePacket.TryBuild(packet, packet.Length, responsePayload, out var built), "构建成功");

        T.True(PacketParser.TryParse(built, out var info), "回注包可解析");
        T.True(info.IsUdp, "仍是 UDP");
        T.False(info.UdpPayloadOffset == 0, "有负载");
        T.Eq((ushort)53, info.SrcPort, "源端口=原目标端口 53");
        T.Eq((ushort)53000, info.DstPort, "目的端口=原源端口");
        T.BytesEq(Dns, info.Src.GetBytes(), "源 IP=原目标 IP（上游）");
        T.BytesEq(Src, info.Dst.GetBytes(), "目的 IP=原源 IP（本机）");
        T.Eq((byte)64, built[8], "TTL=64");

        int payloadLen = info.UdpLength - 8;
        var payload = built.AsSpan(info.UdpPayloadOffset, payloadLen).ToArray();
        T.BytesEq(responsePayload, payload, "负载=DNS 响应");
    }

    public static void Build_V6_Swaps_Endpoints()
    {
        var src6 = new byte[16];
        var dst6 = new byte[16];
        src6[15] = 1;
        dst6[15] = 2;
        var queryPayload = DnsFixture.Query("v6.test", DnsMessage.TypeAAAA, id: 7);
        var packet = PacketBuilder.BuildUdpV6(src6, dst6, 53001, 53, queryPayload);

        var responsePayload = DnsFixture.ResponseWithZeroId("v6.test", DnsMessage.TypeAAAA, DnsFixture.Ipv6Last4(9));
        T.True(DnsResponsePacket.TryBuild(packet, packet.Length, responsePayload, out var built), "IPv6 构建成功");

        T.True(PacketParser.TryParse(built, out var info), "可解析");
        T.BytesEq(dst6, info.Src.GetBytes(), "源 IP 互换");
        T.BytesEq(src6, info.Dst.GetBytes(), "目的 IP 互换");
        T.Eq((ushort)53, info.SrcPort, "源端口=53");

        int payloadLen = info.UdpLength - 8;
        var payload = built.AsSpan(info.UdpPayloadOffset, payloadLen).ToArray();
        T.BytesEq(responsePayload, payload, "负载=DNS 响应");
    }

    public static void Rejects_Non_Udp_And_Malformed()
    {
        var tcp = Pkt.Outbound(80, 80, seq: 1, payload: new byte[] { 1, 2, 3 });
        T.False(DnsResponsePacket.TryBuild(tcp, tcp.Length, new byte[12], out _), "TCP 包拒绝");
        T.False(DnsResponsePacket.TryBuild(Array.Empty<byte>(), 0, new byte[12], out _), "空包拒绝");
        T.False(DnsResponsePacket.TryBuild(new byte[10], 10, new byte[12], out _), "畸形包拒绝");
    }
}
