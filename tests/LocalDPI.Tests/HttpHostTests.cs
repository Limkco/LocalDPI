using LocalDPI.Core.Parsing;

namespace LocalDPI.Tests;

/// <summary>明文 HTTP Host 解析测试。</summary>
internal static class HttpHostTests
{
    public static void Parses_Host()
    {
        var req = Pkt.Ascii("GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n");
        T.True(HttpRequestParser.TryParseHost(req, out var host, out int start, out int end), "应解析出 Host");
        T.Eq("example.com", host, "主机名");
        T.Eq("example.com", System.Text.Encoding.ASCII.GetString(req[start..end]), "范围字节一致");
    }

    public static void Host_CaseInsensitive()
    {
        var req = Pkt.Ascii("POST /api HTTP/1.1\r\nhOsT: CaseTest.Net\r\nContent-Length: 0\r\n\r\n");
        T.True(HttpRequestParser.TryParseHost(req, out var host, out _, out _), "大小写不敏感");
        T.Eq("CaseTest.Net", host, "主机名保留原样");
    }

    public static void Host_With_Port_Stripped()
    {
        var req = Pkt.Ascii("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n");
        T.True(HttpRequestParser.TryParseHost(req, out var host, out _, out _), "解析");
        T.Eq("example.com", host, "去掉端口");
    }

    public static void Host_Ipv6_With_Port()
    {
        var req = Pkt.Ascii("GET / HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n");
        T.True(HttpRequestParser.TryParseHost(req, out var host, out _, out _), "解析");
        T.Eq("[2001:db8::1]", host, "IPv6 括号保留、端口去掉");
    }

    public static void Missing_Host()
    {
        var req = Pkt.Ascii("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n");
        T.False(HttpRequestParser.TryParseHost(req, out _, out _, out _), "无 Host 应失败");
    }

    public static void Http2_Preface_Not_Request()
    {
        var req = Pkt.Ascii("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        T.False(HttpRequestParser.TryParseHost(req, out _, out _, out _), "HTTP/2 preface 不是请求");
    }

    public static void Not_Http_At_All()
    {
        T.False(HttpRequestParser.TryParseHost(Pkt.Ascii("\x16\x03\x01\x00\x05hello"), out _, out _, out _),
            "TLS 字节不是 HTTP");
        T.False(HttpRequestParser.TryParseHost(Pkt.Ascii("SSH-2.0-OpenSSH\r\n"), out _, out _, out _),
            "SSH 不是 HTTP");
    }

    public static void Empty_Value_Rejected()
    {
        var req = Pkt.Ascii("GET / HTTP/1.1\r\nHost:\r\n\r\n");
        T.False(HttpRequestParser.TryParseHost(req, out _, out _, out _), "空 Host 值应失败");
    }

    public static void Normalize_Host()
    {
        T.Eq("example.com", HttpRequestParser.NormalizeHost("example.com:443"), "去端口");
        T.Eq("example.com", HttpRequestParser.NormalizeHost("example.com"), "无端口不变");
        T.Eq("[::1]", HttpRequestParser.NormalizeHost("[::1]:80"), "IPv6");
        T.Eq("[fe80::1]", HttpRequestParser.NormalizeHost("[fe80::1]"), "IPv6 无端口");
        T.Eq("a.b:cd", HttpRequestParser.NormalizeHost("a.b:cd"), "非数字端口不动");
        T.Eq("1.2.3.4", HttpRequestParser.NormalizeHost("1.2.3.4:80"), "IPv4 带端口");
    }
}
