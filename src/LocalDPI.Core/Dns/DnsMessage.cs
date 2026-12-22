namespace LocalDPI.Core.Dns;

/// <summary>DNS 查询解析结果。</summary>
public sealed record DnsQueryInfo(ushort Id, string Name, ushort QType, int QuestionEnd);

/// <summary>DNS 资源记录（仅 A/AAAA；Ttl 为记录自带 TTL，构造响应时写入）。</summary>
public sealed record DnsRecord(ushort Type, byte[] Ip, uint Ttl = 0)
{
    public const ushort TypeA = 1;
    public const ushort TypeAAAA = 28;
}

/// <summary>
/// DNS 报文解析与构造（RFC 1035 最小实现，仅服务 A/AAAA）。
/// 全部边界检查，畸形输入一律返回 false，不抛异常。
/// </summary>
public static class DnsMessage
{
    public const ushort TypeA = DnsRecord.TypeA;
    public const ushort TypeAAAA = DnsRecord.TypeAAAA;

    /// <summary>DNS 报文最小长度（header）。</summary>
    public const int MinHeaderLength = 12;

    private const int HeaderSize = MinHeaderLength;
    private const int MaxNameLength = 255;
    private const int MaxLabelLength = 63;
    private const int MaxPointerJumps = 16;

    /// <summary>是否常见记录类型（本模块处理 A/AAAA，其他类型透传）。</summary>
    public static bool IsCommonType(ushort qtype) => qtype is TypeA or TypeAAAA;

    /// <summary>解析一个 DNS 查询报文（QR=0 且至少一个 question）。</summary>
    public static bool TryParseQuery(ReadOnlySpan<byte> payload, out DnsQueryInfo query)
    {
        query = null!;
        if (payload.Length < HeaderSize)
        {
            return false;
        }

        ushort flags = ReadU16(payload, 2);
        if ((flags & 0x8000) != 0)
        {
            return false; // QR=1 是响应，不是查询
        }

        ushort qdcount = ReadU16(payload, 4);
        if (qdcount == 0)
        {
            return false;
        }

        ushort id = ReadU16(payload, 0);
        if (!TryReadName(payload, HeaderSize, out string name, out int nameEnd))
        {
            return false;
        }

        if (nameEnd + 4 > payload.Length)
        {
            return false;
        }

        ushort qtype = ReadU16(payload, nameEnd);
        // ushort qclass = ReadU16(payload, nameEnd + 2);
        query = new DnsQueryInfo(id, name, qtype, nameEnd + 4);
        return true;
    }

    /// <summary>
    /// 用给定记录构造响应报文：原样拷贝 question，Answers 统一 TTL。
    /// NAME 使用 0xC00C 指针指向 question（单 question 查询的标准做法）。
    /// </summary>
    public static byte[] BuildResponse(ReadOnlySpan<byte> query, DnsQueryInfo info, IReadOnlyList<DnsRecord> records, uint ttlSeconds)
    {
        int questionLength = info.QuestionEnd - HeaderSize;
        int answerLength = 0;
        for (int i = 0; i < records.Count; i++)
        {
            // NAME(2) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA
            answerLength += 12 + records[i].Ip.Length;
        }

        var response = new byte[HeaderSize + questionLength + answerLength];
        // ID 回写
        response[0] = (byte)(info.Id >> 8);
        response[1] = (byte)info.Id;
        // flags：QR=1、RD 拷贝自查询、RA=1、RCODE=NOERROR
        ushort qFlags = ReadU16(query, 2);
        ushort rFlags = (ushort)(0x8000 | (qFlags & 0x0100) | 0x0080);
        response[2] = (byte)(rFlags >> 8);
        response[3] = (byte)rFlags;
        WriteU16(response, 4, 1);                 // QDCOUNT
        WriteU16(response, 6, (ushort)records.Count); // ANCOUNT
        // NSCOUNT=0、ARCOUNT=0 已默认

        query.Slice(HeaderSize, questionLength).CopyTo(response.AsSpan(HeaderSize));

        int offset = HeaderSize + questionLength;
        foreach (var record in records)
        {
            response[offset++] = 0xC0; // 指针 -> question name
            response[offset++] = 0x0C;
            WriteU16(response, offset, record.Type);
            offset += 2;
            WriteU16(response, offset, 1); // CLASS IN
            offset += 2;
            uint ttl = record.Ttl > 0 ? record.Ttl : ttlSeconds;
            response[offset++] = (byte)(ttl >> 24);
            response[offset++] = (byte)(ttl >> 16);
            response[offset++] = (byte)(ttl >> 8);
            response[offset++] = (byte)ttl;
            WriteU16(response, offset, (ushort)record.Ip.Length);
            offset += 2;
            record.Ip.CopyTo(response.AsSpan(offset));
            offset += record.Ip.Length;
        }

        return response;
    }

    /// <summary>从响应报文中提取全部 A/AAAA 记录（用于缓存）。</summary>
    public static bool TryParseAnswers(ReadOnlySpan<byte> response, out List<DnsRecord> records)
    {
        records = new List<DnsRecord>();
        if (response.Length < HeaderSize)
        {
            return false;
        }

        ushort flags = ReadU16(response, 2);
        if ((flags & 0x8000) == 0)
        {
            return false; // 必须是响应
        }

        ushort ancount = ReadU16(response, 6);
        if (ancount == 0)
        {
            return false;
        }

        // 跳过 questions
        int offset = HeaderSize;
        ushort qdcount = ReadU16(response, 4);
        for (int i = 0; i < qdcount; i++)
        {
            if (!TryReadName(response, offset, out _, out offset) || offset + 4 > response.Length)
            {
                return false;
            }

            offset += 4; // QTYPE + QCLASS
        }

        for (int i = 0; i < ancount; i++)
        {
            if (!TryReadName(response, offset, out _, out offset) ||
                offset + 10 > response.Length)
            {
                return records.Count > 0;
            }

            ushort type = ReadU16(response, offset);
            // ushort class = ReadU16(response, offset + 2);
            uint ttl = (uint)((response[offset + 4] << 24) | (response[offset + 5] << 16) |
                              (response[offset + 6] << 8) | response[offset + 7]);
            ushort rdlength = ReadU16(response, offset + 8);
            offset += 10;
            if (offset + rdlength > response.Length)
            {
                return records.Count > 0;
            }

            if ((type == TypeA && rdlength == 4) || (type == TypeAAAA && rdlength == 16))
            {
                records.Add(new DnsRecord(type, response.Slice(offset, rdlength).ToArray(), ttl));
            }

            offset += rdlength;
        }

        return records.Count > 0;
    }

    /// <summary>把响应报文的事务 ID 改写为查询的 ID（DoH 上游响应 ID 常为 0）。</summary>
    public static byte[] WithId(byte[] response, ushort id)
    {
        var copy = (byte[])response.Clone();
        if (copy.Length >= 2)
        {
            copy[0] = (byte)(id >> 8);
            copy[1] = (byte)id;
        }

        return copy;
    }

    /// <summary>记录类型 -> 人类可读名（日志用）。</summary>
    public static string TypeName(ushort type) => type switch
    {
        TypeA => "A",
        TypeAAAA => "AAAA",
        5 => "CNAME",
        28 => "AAAA",
        16 => "TXT",
        33 => "SRV",
        _ => type.ToString(),
    };

    /// <summary>读域名（支持压缩指针），返回小写 FQDN（无尾点）。</summary>
    private static bool TryReadName(ReadOnlySpan<byte> data, int start, out string name, out int endOffset)
    {
        name = string.Empty;
        endOffset = start;
        if (start >= data.Length)
        {
            return false;
        }

        var parts = new List<string>();
        int offset = start;
        int jumps = 0;
        int? returnTo = null;
        int totalLength = 0;

        while (true)
        {
            if (offset >= data.Length)
            {
                return false;
            }

            int len = data[offset];
            if (len == 0)
            {
                offset++;
                if (returnTo is int r)
                {
                    endOffset = r;
                }
                else
                {
                    endOffset = offset;
                }

                name = string.Join('.', parts);
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= data.Length || jumps++ >= MaxPointerJumps)
                {
                    return false;
                }

                int pointer = ((len & 0x3F) << 8) | data[offset + 1];
                if (returnTo is null)
                {
                    returnTo = offset + 2;
                }

                offset = pointer;
                continue;
            }

            if ((len & 0xC0) != 0 || len > MaxLabelLength || offset + 1 + len > data.Length)
            {
                return false;
            }

            totalLength += len + 1;
            if (totalLength > MaxNameLength)
            {
                return false;
            }

            parts.Add(System.Text.Encoding.ASCII.GetString(data.Slice(offset + 1, len)).ToLowerInvariant());
            offset += 1 + len;
        }
    }

    private static ushort ReadU16(ReadOnlySpan<byte> data, int offset) =>
        (ushort)((data[offset] << 8) | data[offset + 1]);

    private static void WriteU16(byte[] data, int offset, ushort value)
    {
        data[offset] = (byte)(value >> 8);
        data[offset + 1] = (byte)value;
    }
}
