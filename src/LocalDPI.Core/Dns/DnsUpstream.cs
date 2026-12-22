using System.Net;

namespace LocalDPI.Core.Dns;

/// <summary>
/// DNS 上游配置解析与校验：DoH（https://…/dns-query，优先、抗污染）或 UDP DNS（IP，可带端口）。
/// 只做语法校验，不做网络探测。
/// </summary>
public static class DnsUpstream
{
    /// <summary>默认上游：Cloudflare DoH（IP 直连、全球可达、支持 POST dns-message）。</summary>
    public const string DefaultDoh = "https://1.1.1.1/dns-query";

    /// <summary>预置选项（GUI 下拉）：名称 + 地址。</summary>
    public static readonly (string Name, string Value)[] Presets =
    {
        ("Cloudflare DoH (1.1.1.1)", "https://1.1.1.1/dns-query"),
        ("Google DoH (8.8.8.8)", "https://8.8.8.8/dns-query"),
        ("Quad9 DoH (9.9.9.9)", "https://9.9.9.9/dns-query"),
        ("阿里 DoH (223.5.5.5)", "https://223.5.5.5/dns-query"),
        ("腾讯 DoH (doh.pub)", "https://doh.pub/dns-query"),
        ("UDP 8.8.8.8", "8.8.8.8"),
        ("UDP 223.5.5.5", "223.5.5.5"),
    };

    /// <summary>
    /// 校验并规范化上游地址。
    /// DoH：绝对 https URI（host 必填）→ AbsoluteUri；
    /// UDP：IP（可带 :port；IPv6 裸地址默认端口 53，[::1]:5353 支持）→ "ip:port" 规范形式。
    /// </summary>
    public static bool TryNormalize(string? input, out string normalized, out bool isDoh)
    {
        normalized = string.Empty;
        isDoh = false;
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        string trimmed = input.Trim();

        // DoH：https://…
        if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
                string.IsNullOrEmpty(uri.Host) ||
                uri.Scheme != Uri.UriSchemeHttps)
            {
                return false;
            }

            normalized = uri.AbsoluteUri;
            isDoh = true;
            return true;
        }

        // 明确是 http:// 的一律拒绝（明文 DNS 无抗污染价值，防止误填）
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // UDP：ip 或 ip:port 或 [v6]:port
        string host = trimmed;
        int port = 53;
        if (trimmed.StartsWith('['))
        {
            int close = trimmed.IndexOf(']');
            if (close <= 1)
            {
                return false;
            }

            host = trimmed[1..close];
            string rest = trimmed[(close + 1)..];
            if (rest.Length > 0)
            {
                if (!rest.StartsWith(':') || !int.TryParse(rest[1..], out port))
                {
                    return false;
                }
            }
        }
        else
        {
            int colon = trimmed.LastIndexOf(':');
            if (colon > 0 && trimmed.IndexOf(':') == colon) // 单个冒号才是 v4:port
            {
                host = trimmed[..colon];
                if (!int.TryParse(trimmed[(colon + 1)..], out port))
                {
                    return false;
                }
            }
        }

        if (port is < 1 or > 65535 || !IPAddress.TryParse(host, out _))
        {
            return false;
        }

        normalized = IPAddress.TryParse(host, out var addr) && addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{host}]:{port}"
            : $"{host}:{port}";
        return true;
    }
}
