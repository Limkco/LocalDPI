using System.Buffers.Binary;
using LocalDPI.Core.Net;

namespace LocalDPI.Core.Dns;

/// <summary>
/// 把出站 DNS 查询包改造为入站响应包：地址/端口互换、负载替换、长度与校验和重算。
/// IPv4/IPv6 通用；失败（畸形包）返回 false。
/// </summary>
public static class DnsResponsePacket
{
    private const int UdpHeaderLength = 8;

    public static bool TryBuild(byte[] queryPacket, int length, byte[] dnsResponse, out byte[] responsePacket)
    {
        responsePacket = Array.Empty<byte>();
        if (queryPacket == null || dnsResponse == null || length <= 0 || length > queryPacket.Length)
        {
            return false;
        }

        var span = queryPacket.AsSpan(0, length);
        if (!PacketParser.TryParse(span, out var info) || !info.IsUdp || !info.HasL4)
        {
            return false;
        }

        int ipHeaderLength = info.IpHeaderLength;
        int udpOffset = ipHeaderLength;
        int payloadOffset = info.UdpPayloadOffset;
        if (payloadOffset + (info.UdpLength - UdpHeaderLength) > length ||
            info.UdpLength < UdpHeaderLength)
        {
            return false;
        }

        int newTotalLength = ipHeaderLength + UdpHeaderLength + dnsResponse.Length;
        var packet = new byte[newTotalLength];
        span[..ipHeaderLength].CopyTo(packet); // 先拷 IP 头（随后改写）

        if (info.IsIpv6)
        {
            // 互换 src/dst（IPv6：8..24）
            Swap(packet, 8, 24, 16);
            // PayloadLength = UDP 头 + 数据
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)(UdpHeaderLength + dnsResponse.Length));
            // Hop Limit 置 64
            packet[7] = 64;
        }
        else
        {
            // 互换 src/dst（IPv4：src=12..16，dst=16..20）
            Swap(packet, 12, 16, 4);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)newTotalLength);
            packet[8] = 64; // TTL
            // 重算 IPv4 头校验和
            ushort ipCk = Checksum.Ipv4Header(packet.AsSpan(0, ipHeaderLength));
            Checksum.WriteIpv4Checksum(packet, ipCk);
        }

        // UDP 头拷贝、互换端口、改长度
        span.Slice(udpOffset, UdpHeaderLength).CopyTo(packet.AsSpan(udpOffset));
        (packet[udpOffset], packet[udpOffset + 2]) = (packet[udpOffset + 2], packet[udpOffset]);
        (packet[udpOffset + 1], packet[udpOffset + 3]) = (packet[udpOffset + 3], packet[udpOffset + 1]);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 4), (ushort)(UdpHeaderLength + dnsResponse.Length));
        dnsResponse.CopyTo(packet.AsSpan(payloadOffset));

        // UDP 校验和（互换后的地址）
        var src = IpAddr.FromBytes(packet.AsSpan(info.IsIpv6 ? 8 : 12, info.IsIpv6 ? 16 : 4), info.IsIpv6);
        var dst = IpAddr.FromBytes(packet.AsSpan(info.IsIpv6 ? 24 : 16, info.IsIpv6 ? 16 : 4), info.IsIpv6);
        var udpDatagram = packet.AsSpan(udpOffset, UdpHeaderLength + dnsResponse.Length);
        ushort udpCk = info.IsIpv6 ? Checksum.UdpV6(src, dst, udpDatagram) : Checksum.UdpV4(src, dst, udpDatagram);
        if (udpCk == 0)
        {
            udpCk = 0xFFFF; // UDP 校验和 0 在 IPv6 中非法
        }

        packet[udpOffset + 6] = (byte)(udpCk >> 8);
        packet[udpOffset + 7] = (byte)udpCk;

        responsePacket = packet;
        return true;
    }

    private static void Swap(byte[] packet, int a, int b, int length)
    {
        for (int i = 0; i < length; i++)
        {
            (packet[a + i], packet[b + i]) = (packet[b + i], packet[a + i]);
        }
    }
}
