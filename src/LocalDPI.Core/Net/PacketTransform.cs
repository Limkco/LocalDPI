namespace LocalDPI.Core.Net;

/// <summary>
/// 在已有包的基础上切出一段新的 TCP 段：改序号、替换/截取载荷、改 TTL、破坏校验和等。
/// 分片、乱序与 fake 包都通过这里生成，全部可单元测试。
/// </summary>
public static class PacketTransform
{
    /// <summary>
    /// 基于原始包构造一个新的包。
    /// </summary>
    /// <param name="originalPacket">原始完整包（IP 头开始）。</param>
    /// <param name="info">原始包解析结果。</param>
    /// <param name="payloadRelOffset">载荷内相对偏移（0 = 从 TCP 载荷头开始）。</param>
    /// <param name="payloadLength">本段载荷长度。</param>
    /// <param name="seqAdjust">序号增量（相对原包 SeqNum）。</param>
    /// <param name="ttlOverride">覆盖 TTL/跳数上限；null 表示沿用原值。</param>
    /// <param name="corruptTcpChecksum">true 时故意写坏 TCP 校验和（fake 包）。</param>
    /// <param name="replacement">非空时用它替换该段载荷（长度必须等于 payloadLength）。</param>
    public static byte[] BuildSegment(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacket info,
        int payloadRelOffset,
        int payloadLength,
        uint seqAdjust,
        int? ttlOverride,
        bool corruptTcpChecksum,
        byte[]? replacement = null)
    {
        if (!info.IsTcp)
        {
            throw new ArgumentException("仅支持 TCP 包", nameof(info));
        }

        int origPayloadLen = info.TcpPayloadLength;
        if (payloadRelOffset < 0 || payloadLength < 0 || payloadRelOffset + payloadLength > origPayloadLen)
        {
            throw new ArgumentOutOfRangeException(nameof(payloadLength), "载荷范围越界");
        }

        if (replacement != null && replacement.Length != payloadLength)
        {
            throw new ArgumentException("replacement 长度必须等于 payloadLength");
        }

        int prefixLen = info.TcpPayloadOffset;
        var packet = new byte[prefixLen + payloadLength];
        originalPacket.Slice(0, prefixLen).CopyTo(packet);

        if (replacement == null)
        {
            originalPacket.Slice(info.TcpPayloadOffset + payloadRelOffset, payloadLength)
                .CopyTo(packet.AsSpan(prefixLen));
        }
        else
        {
            replacement.CopyTo(packet.AsSpan(prefixLen));
        }

        int tcpOffset = info.IpHeaderLength;

        // TCP 序号
        uint newSeq = unchecked(info.SeqNum + seqAdjust);
        packet[tcpOffset + 4] = (byte)(newSeq >> 24);
        packet[tcpOffset + 5] = (byte)(newSeq >> 16);
        packet[tcpOffset + 6] = (byte)(newSeq >> 8);
        packet[tcpOffset + 7] = (byte)newSeq;

        // IP 头长度 / TTL
        if (info.IsIpv6)
        {
            int newV6Payload = packet.Length - 40;
            packet[4] = (byte)(newV6Payload >> 8);
            packet[5] = (byte)newV6Payload;
            if (ttlOverride.HasValue)
            {
                packet[7] = (byte)ttlOverride.Value;
            }
        }
        else
        {
            int newTotal = packet.Length;
            packet[2] = (byte)(newTotal >> 8);
            packet[3] = (byte)newTotal;
            if (ttlOverride.HasValue)
            {
                packet[8] = (byte)ttlOverride.Value;
            }

            // IPv4 头校验和必须重算（TTL/总长可能变了）
            ushort ipCk = Checksum.Ipv4Header(packet.AsSpan(0, info.IpHeaderLength));
            Checksum.WriteIpv4Checksum(packet, ipCk);
        }

        // TCP 校验和
        var tcpSpan = packet.AsSpan(tcpOffset);
        ushort tcpCk = info.IsIpv6
            ? Checksum.TcpV6(info.Src, info.Dst, tcpSpan)
            : Checksum.TcpV4(info.Src, info.Dst, tcpSpan);

        if (corruptTcpChecksum)
        {
            // 翻转校验和中的一个固定位，保证与正确值不同且不等价（避免 0/0xFFFF 等价问题）
            tcpCk ^= 0x0100;
        }

        Checksum.WriteTcpChecksum(packet, info, tcpCk);
        return packet;
    }
}
