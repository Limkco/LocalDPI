namespace LocalDPI.Core.Net;

/// <summary>
/// IPv4 / IPv6 / TCP / UDP 包解析（纯函数，跨平台可测）。
/// </summary>
public static class PacketParser
{
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;

    /// <summary>尝试把缓冲区解析为 IP 包。返回 false 表示不是可识别的 IP 包。</summary>
    public static bool TryParse(ReadOnlySpan<byte> buffer, out ParsedPacket packet)
    {
        packet = default;
        if (buffer.Length < 1)
        {
            return false;
        }

        int version = buffer[0] >> 4;
        return version switch
        {
            4 => TryParseIpv4(buffer, out packet),
            6 => TryParseIpv6(buffer, out packet),
            _ => false,
        };
    }

    private static bool TryParseIpv4(ReadOnlySpan<byte> b, out ParsedPacket packet)
    {
        packet = default;
        if (b.Length < 20)
        {
            return false;
        }

        int ihl = (b[0] & 0x0F) * 4;
        if ((b[0] & 0x0F) < 5 || ihl > b.Length)
        {
            return false;
        }

        int totalLength = (b[2] << 8) | b[3];
        if (totalLength < ihl || totalLength > b.Length)
        {
            return false;
        }

        byte protocol = b[9];
        ushort fragField = (ushort)((b[6] << 8) | b[7]);
        int fragOffset = fragField & 0x1FFF;
        bool moreFragments = (fragField & 0x2000) != 0;

        var packet4 = new ParsedPacket
        {
            IsValid = true,
            IsIpv6 = false,
            IpHeaderLength = ihl,
            TotalLength = totalLength,
            IpProtocol = protocol,
            Ttl = b[8],
            Identification = (ushort)((b[4] << 8) | b[5]),
            Src = IpAddr.FromBytes(b.Slice(12, 4), false),
            Dst = IpAddr.FromBytes(b.Slice(16, 4), false),
            HasL4 = false,
        };

        // 非首片分片没有 L4 头
        if (fragOffset != 0 || moreFragments)
        {
            packet = packet4;
            return true;
        }

        if (protocol == ProtoTcp)
        {
            return TryParseTcp(b, ihl, totalLength, ref packet4, out packet);
        }

        if (protocol == ProtoUdp)
        {
            return TryParseUdp(b, ihl, totalLength, ref packet4, out packet);
        }

        packet = packet4;
        return true;
    }

    private static bool TryParseIpv6(ReadOnlySpan<byte> b, out ParsedPacket packet)
    {
        packet = default;
        if (b.Length < 40)
        {
            return false;
        }

        if ((b[0] >> 4) != 6)
        {
            return false;
        }

        int payloadLen = (b[4] << 8) | b[5];
        int totalLength = 40 + payloadLen;
        if (payloadLen == 0 || totalLength > b.Length)
        {
            // payloadLen == 0 表示 jumbo payload，本工具不支持
            return false;
        }

        byte next = b[6];
        int offset = 40;
        bool fragmentedNonFirst = false;

        // 遍历常见扩展头
        for (int hops = 0; hops < 8; hops++)
        {
            if (next is 0 or 43 or 60) // HopByHop / Routing / Destination Options
            {
                if (offset + 2 > totalLength)
                {
                    return false;
                }

                int extLen = (b[offset + 1] + 1) * 8;
                next = b[offset];
                offset += extLen;
                if (offset > totalLength)
                {
                    return false;
                }
            }
            else if (next == 44) // Fragment
            {
                if (offset + 8 > totalLength)
                {
                    return false;
                }

                int fragBits = (b[offset + 2] << 8) | b[offset + 3];
                fragmentedNonFirst = (fragBits & 0xFFF8) != 0;
                next = b[offset];
                offset += 8;
                if (offset > totalLength)
                {
                    return false;
                }
            }
            else
            {
                break;
            }
        }

        var packet6 = new ParsedPacket
        {
            IsValid = true,
            IsIpv6 = true,
            IpHeaderLength = offset,
            TotalLength = totalLength,
            IpProtocol = next,
            Ttl = b[7],
            Identification = 0,
            Src = IpAddr.FromBytes(b.Slice(8, 16), true),
            Dst = IpAddr.FromBytes(b.Slice(24, 16), true),
            HasL4 = false,
        };

        if (fragmentedNonFirst)
        {
            packet = packet6;
            return true;
        }

        if (next == ProtoTcp)
        {
            return TryParseTcp(b, offset, totalLength, ref packet6, out packet);
        }

        if (next == ProtoUdp)
        {
            return TryParseUdp(b, offset, totalLength, ref packet6, out packet);
        }

        packet = packet6;
        return true;
    }

    private static bool TryParseTcp(
        ReadOnlySpan<byte> b,
        int l4Offset,
        int totalLength,
        ref ParsedPacket basePacket,
        out ParsedPacket packet)
    {
        packet = default;
        int available = totalLength - l4Offset;
        if (available < 20 || l4Offset + 20 > b.Length)
        {
            return false;
        }

        int dataOffset = (b[l4Offset + 12] >> 4) * 4;
        if (dataOffset < 20 || dataOffset > available || l4Offset + dataOffset > b.Length)
        {
            return false;
        }

        packet = new ParsedPacket
        {
            IsValid = true,
            IsIpv6 = basePacket.IsIpv6,
            IpHeaderLength = basePacket.IpHeaderLength,
            TotalLength = basePacket.TotalLength,
            IpProtocol = 6,
            Ttl = basePacket.Ttl,
            Identification = basePacket.Identification,
            Src = basePacket.Src,
            Dst = basePacket.Dst,
            HasL4 = true,
            SrcPort = (ushort)((b[l4Offset] << 8) | b[l4Offset + 1]),
            DstPort = (ushort)((b[l4Offset + 2] << 8) | b[l4Offset + 3]),
            SeqNum = ReadUInt32Big(b, l4Offset + 4),
            AckNum = ReadUInt32Big(b, l4Offset + 8),
            TcpHeaderLength = dataOffset,
            TcpFlags = b[l4Offset + 13],
        };
        return true;
    }

    private static bool TryParseUdp(
        ReadOnlySpan<byte> b,
        int l4Offset,
        int totalLength,
        ref ParsedPacket basePacket,
        out ParsedPacket packet)
    {
        packet = default;
        int available = totalLength - l4Offset;
        if (available < 8 || l4Offset + 8 > b.Length)
        {
            return false;
        }

        int udpLen = (b[l4Offset + 4] << 8) | b[l4Offset + 5];
        if (udpLen < 8 || udpLen > available)
        {
            return false;
        }

        packet = new ParsedPacket
        {
            IsValid = true,
            IsIpv6 = basePacket.IsIpv6,
            IpHeaderLength = basePacket.IpHeaderLength,
            TotalLength = basePacket.TotalLength,
            IpProtocol = 17,
            Ttl = basePacket.Ttl,
            Identification = basePacket.Identification,
            Src = basePacket.Src,
            Dst = basePacket.Dst,
            HasL4 = true,
            SrcPort = (ushort)((b[l4Offset] << 8) | b[l4Offset + 1]),
            DstPort = (ushort)((b[l4Offset + 2] << 8) | b[l4Offset + 3]),
        };
        return true;
    }

    private static uint ReadUInt32Big(ReadOnlySpan<byte> b, int offset) =>
        ((uint)b[offset] << 24) | ((uint)b[offset + 1] << 16) |
        ((uint)b[offset + 2] << 8) | b[offset + 3];
}
