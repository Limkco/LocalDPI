namespace LocalDPI.Core.Parsing;

public enum HelloParseStatus
{
    /// <summary>数据不足，需要更多字节。</summary>
    NeedMore,

    /// <summary>解析成功（可能没有 SNI）。</summary>
    Found,

    /// <summary>不是 TLS 握手 ClientHello。</summary>
    NotHandshake,

    /// <summary>结构损坏。</summary>
    Malformed,

    /// <summary>是 ClientHello 但不含 SNI 扩展。</summary>
    NoSni,
}

/// <summary>
/// TLS ClientHello 解析：提取 server_name (SNI) 及其在缓冲区中的字节范围。
/// 按 RFC 8446 附录结构解析，所有边界都做防御性检查。
/// </summary>
public static class ClientHelloParser
{
    /// <summary>
    /// 一次性解析（要求 record 完整）。
    /// sniStart/sniEnd 为 SNI 主机名字节在 data 中的范围（半开区间）。
    /// </summary>
    public static HelloParseStatus TryParse(
        ReadOnlySpan<byte> data,
        out string? sni,
        out int sniStart,
        out int sniEnd)
    {
        sni = null;
        sniStart = -1;
        sniEnd = -1;

        if (data.Length < 9)
        {
            return HelloParseStatus.NeedMore;
        }

        // TLS record: type(1) version(2) length(2)
        if (data[0] != 0x16 || data[1] != 0x03)
        {
            return HelloParseStatus.NotHandshake;
        }

        int recordLen = (data[3] << 8) | data[4];
        int recordTotal = 5 + recordLen;
        if (recordLen < 4 || recordTotal > data.Length)
        {
            return recordTotal > data.Length ? HelloParseStatus.NeedMore : HelloParseStatus.Malformed;
        }

        // Handshake: type(1) length(3)
        if (data[5] != 0x01)
        {
            return HelloParseStatus.NotHandshake;
        }

        int hsLen = (data[6] << 16) | (data[7] << 8) | data[8];
        int hsEnd = 9 + hsLen;
        if (hsEnd > recordTotal)
        {
            return HelloParseStatus.Malformed;
        }

        int p = 9;
        // legacy_version(2) + random(32)
        if (!Need(ref p, hsEnd, 34))
        {
            return HelloParseStatus.Malformed;
        }

        p += 34;

        // session_id
        if (!Need(ref p, hsEnd, 1))
        {
            return HelloParseStatus.Malformed;
        }

        int sessionIdLen = data[p];
        p += 1 + sessionIdLen;
        if (p > hsEnd)
        {
            return HelloParseStatus.Malformed;
        }

        // cipher_suites
        if (!Need(ref p, hsEnd, 2))
        {
            return HelloParseStatus.Malformed;
        }

        int cipherLen = (data[p] << 8) | data[p + 1];
        p += 2 + cipherLen;
        if (p > hsEnd)
        {
            return HelloParseStatus.Malformed;
        }

        // compression_methods
        if (!Need(ref p, hsEnd, 1))
        {
            return HelloParseStatus.Malformed;
        }

        int compLen = data[p];
        p += 1 + compLen;
        if (p > hsEnd)
        {
            return HelloParseStatus.Malformed;
        }

        // 没有 extensions（老式 ClientHello）
        if (p == hsEnd)
        {
            return HelloParseStatus.NoSni;
        }

        if (!Need(ref p, hsEnd, 2))
        {
            return HelloParseStatus.Malformed;
        }

        int extTotalLen = (data[p] << 8) | data[p + 1];
        p += 2;
        int extEnd = p + extTotalLen;
        if (extEnd > hsEnd)
        {
            return HelloParseStatus.Malformed;
        }

        while (p + 4 <= extEnd)
        {
            int extType = (data[p] << 8) | data[p + 1];
            int extLen = (data[p + 2] << 8) | data[p + 3];
            int bodyStart = p + 4;
            int bodyEnd = bodyStart + extLen;
            if (bodyEnd > extEnd)
            {
                return HelloParseStatus.Malformed;
            }

            if (extType == 0x0000) // server_name
            {
                var status = ParseServerName(data, bodyStart, bodyEnd, out sni, out sniStart, out sniEnd);
                if (status != HelloParseStatus.NoSni)
                {
                    return status;
                }
            }

            p = bodyEnd;
        }

        return HelloParseStatus.NoSni;
    }

    /// <summary>
    /// 读取 TLS record 总长度（5 + length 字段），供上层缓冲不完整 ClientHello 用。
    /// </summary>
    public static bool TryGetRecordLength(ReadOnlySpan<byte> data, out int recordTotalLength)
    {
        recordTotalLength = 0;
        if (data.Length < 5 || data[0] != 0x16 || data[1] != 0x03)
        {
            return false;
        }

        int recordLen = (data[3] << 8) | data[4];
        if (recordLen < 4)
        {
            return false;
        }

        recordTotalLength = 5 + recordLen;
        return true;
    }

    private static HelloParseStatus ParseServerName(
        ReadOnlySpan<byte> data,
        int start,
        int end,
        out string? sni,
        out int sniStart,
        out int sniEnd)
    {
        sni = null;
        sniStart = -1;
        sniEnd = -1;

        if (end - start < 2)
        {
            return HelloParseStatus.Malformed;
        }

        int listLen = (data[start] << 8) | data[start + 1];
        int p = start + 2;
        int listEnd = start + 2 + listLen;
        if (listEnd > end)
        {
            return HelloParseStatus.Malformed;
        }

        while (p + 3 <= listEnd)
        {
            int nameType = data[p];
            int nameLen = (data[p + 1] << 8) | data[p + 2];
            int nameStart = p + 3;
            int nameEnd = nameStart + nameLen;
            if (nameEnd > listEnd)
            {
                return HelloParseStatus.Malformed;
            }

            if (nameType == 0) // host_name
            {
                if (nameLen == 0)
                {
                    return HelloParseStatus.Malformed;
                }

                sniStart = nameStart;
                sniEnd = nameEnd;
                sni = System.Text.Encoding.ASCII.GetString(data.Slice(nameStart, nameLen));
                return HelloParseStatus.Found;
            }

            p = nameEnd;
        }

        return HelloParseStatus.NoSni;
    }

    private static bool Need(ref int p, int end, int count)
    {
        if (p + count > end)
        {
            return false;
        }

        return true;
    }
}
