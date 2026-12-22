using LocalDPI.Core.Dns;

namespace LocalDPI.Tests;

/// <summary>上游地址校验：DoH / UDP / 非法输入。</summary>
internal static class DnsUpstreamTests
{
    public static void Doh_Valid_And_Normalized()
    {
        T.True(DnsUpstream.TryNormalize("https://1.1.1.1/dns-query", out var n1, out var d1), "Cloudflare DoH");
        T.True(d1, "识别为 DoH");
        T.Eq("https://1.1.1.1/dns-query", n1, "规范化");

        T.True(DnsUpstream.TryNormalize(" https://dns.quad9.net/dns-query ", out var n2, out var d2), "Quad9 DoH（带空格）");
        T.True(d2, "识别为 DoH");
        T.True(n2.StartsWith("https://"), "仍为 https");
    }

    public static void Http_Rejected()
    {
        T.False(DnsUpstream.TryNormalize("http://1.1.1.1/dns-query", out _, out _), "明文 http 拒绝");
        T.False(DnsUpstream.TryNormalize("ftp://x", out _, out _), "非 https scheme 拒绝");
    }

    public static void Udp_Ip_And_Port()
    {
        T.True(DnsUpstream.TryNormalize("8.8.8.8", out var n1, out var d1), "裸 IP");
        T.False(d1, "非 DoH");
        T.Eq("8.8.8.8:53", n1, "默认端口 53");

        T.True(DnsUpstream.TryNormalize("8.8.4.4:5353", out var n2, out _), "带端口");
        T.Eq("8.8.4.4:5353", n2, "端口保留");

        T.True(DnsUpstream.TryNormalize("[::1]:5300", out var n3, out _), "IPv6 带端口");
        T.Eq("[::1]:5300", n3, "IPv6 规范化");
    }

    public static void Invalid_Rejected()
    {
        T.False(DnsUpstream.TryNormalize(null, out _, out _), "null 拒绝");
        T.False(DnsUpstream.TryNormalize("", out _, out _), "空拒绝");
        T.False(DnsUpstream.TryNormalize("   ", out _, out _), "空白拒绝");
        T.False(DnsUpstream.TryNormalize("not-an-ip", out _, out _), "非 IP 拒绝");
        T.False(DnsUpstream.TryNormalize("1.2.3.4:99999", out _, out _), "越界端口拒绝");
        T.False(DnsUpstream.TryNormalize("https://", out _, out _), "无 host 的 https 拒绝");
    }

    public static void Presets_All_Valid()
    {
        foreach (var (name, value) in DnsUpstream.Presets)
        {
            T.True(DnsUpstream.TryNormalize(value, out _, out _), $"预置有效: {name}");
        }

        T.True(DnsUpstream.TryNormalize(DnsUpstream.DefaultDoh, out _, out var isDoh), "默认上游有效");
        T.True(isDoh, "默认是 DoH");
    }
}
