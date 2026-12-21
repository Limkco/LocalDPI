using LocalDPI.Core.Parsing;

namespace LocalDPI.Tests;

/// <summary>TLS ClientHello SNI 解析测试。</summary>
internal static class TlsSniTests
{
    public static void Parses_Sni()
    {
        var hello = TlsFixture.ClientHello("example.com");
        var status = ClientHelloParser.TryParse(hello, out var sni, out int start, out int end);
        T.Eq(HelloParseStatus.Found, status, "应解析成功");
        T.Eq("example.com", sni, "SNI 主机名");
        T.True(start > 0 && end > start, "范围有效");
        var slice = hello[start..end];
        T.Eq("example.com", System.Text.Encoding.ASCII.GetString(slice), "范围字节与 SNI 一致");
    }

    public static void Parses_Sni_CaseInsensitiveRanges()
    {
        var hello = TlsFixture.ClientHello("WWW.Example.ORG");
        var status = ClientHelloParser.TryParse(hello, out var sni, out int start, out int end);
        T.Eq(HelloParseStatus.Found, status, "应解析成功");
        T.Eq("WWW.Example.ORG", sni, "保留原始大小写");
        T.Eq(15, end - start, "主机名长度");
    }

    public static void No_Sni_Extension()
    {
        var hello = TlsFixture.ClientHello(null);
        var status = ClientHelloParser.TryParse(hello, out var sni, out _, out _);
        T.Eq(HelloParseStatus.NoSni, status, "无 SNI 扩展");
        T.True(sni == null, "SNI 应为空");
    }

    public static void Not_Handshake()
    {
        // TLS change_cipher_spec record（≥9 字节以越过长度预检）
        var data = new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00 };
        var status = ClientHelloParser.TryParse(data, out _, out _, out _);
        T.Eq(HelloParseStatus.NotHandshake, status, "非握手记录");

        var http = Pkt.Ascii("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n");
        status = ClientHelloParser.TryParse(http, out _, out _, out _);
        T.Eq(HelloParseStatus.NotHandshake, status, "HTTP 载荷不是握手");
    }

    public static void Truncated_NeedMore()
    {
        var hello = TlsFixture.ClientHello("example.com");
        var cut = hello[..(hello.Length / 2)];
        var status = ClientHelloParser.TryParse(cut, out _, out _, out _);
        T.Eq(HelloParseStatus.NeedMore, status, "截断应返回 NeedMore");
    }

    public static void Incremental_Feed()
    {
        var hello = TlsFixture.ClientHello("incremental.test");
        // 逐字节喂入
        int foundAt = -1;
        HelloParseStatus last = HelloParseStatus.NeedMore;
        for (int i = 1; i <= hello.Length; i++)
        {
            last = ClientHelloParser.TryParse(hello[..i], out var sni, out _, out _);
            if (last == HelloParseStatus.Found)
            {
                T.Eq("incremental.test", sni, "增量解析 SNI");
                foundAt = i;
                break;
            }
        }

        T.True(foundAt > 0, "应在某个前缀处解析成功");
        T.True(foundAt <= hello.Length, "不超出长度");
    }

    public static void Record_Length_Helper()
    {
        var hello = TlsFixture.ClientHello("example.com");
        T.True(ClientHelloParser.TryGetRecordLength(hello, out int total), "应识别 record");
        T.Eq(hello.Length, total, "record 总长等于字节数");

        T.False(ClientHelloParser.TryGetRecordLength(Pkt.Ascii("GET / HTTP/1.1\r\n\r\n"), out _),
            "HTTP 不是 TLS record");
    }

    public static void Malformed_Extension()
    {
        var hello = TlsFixture.ClientHello("example.com");
        // 篡改扩展区长度（record 内最后一个 u16 附近）：把 handshake 长度字段改大
        hello[6] = 0x7F;
        hello[7] = 0xFF;
        hello[8] = 0xFF;
        var status = ClientHelloParser.TryParse(hello, out _, out _, out _);
        T.True(
            status == HelloParseStatus.Malformed || status == HelloParseStatus.NeedMore,
            $"损坏包应 Malformed/NeedMore，实际 {status}");
    }

    public static void Empty_Sni_Rejected()
    {
        // 手工构造 SNI 为空的 ClientHello
        var hello = TlsFixture.ClientHello("x.example");
        // 找到 "x.example" 并把 name_len 改为 0
        var host = Pkt.Ascii("x.example");
        int idx = IndexOf(hello, host);
        T.True(idx > 0, "找到主机名字节");
        hello[idx - 2] = 0;
        hello[idx - 1] = 0;
        var status = ClientHelloParser.TryParse(hello, out var sni, out _, out _);
        T.True(
            status == HelloParseStatus.Malformed ||
            status == HelloParseStatus.NoSni ||
            (status == HelloParseStatus.Found && string.IsNullOrEmpty(sni)),
            $"空 SNI 不应解析出主机名，实际 {status} / sni={sni ?? "-"}");
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i + needle.Length <= haystack.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return i;
            }
        }

        return -1;
    }
}
