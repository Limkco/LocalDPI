using System.Text;

namespace LocalDPI.Core.Parsing;

/// <summary>
/// 明文 HTTP/1.x 请求的 Host 头解析（含主机名规范化与字节范围定位）。
/// </summary>
public static class HttpRequestParser
{
    private const int MaxScanLength = 8192;

    private static readonly string[] Methods =
    {
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT",
    };

    /// <summary>
    /// 尝试从请求字节中解析 Host。
    /// host 为规范化后的主机名（去掉端口）；hostStart/hostEnd 为原始值在 data 中的范围。
    /// </summary>
    public static bool TryParseHost(
        ReadOnlySpan<byte> data,
        out string? host,
        out int hostStart,
        out int hostEnd)
    {
        host = null;
        hostStart = -1;
        hostEnd = -1;

        int scan = Math.Min(data.Length, MaxScanLength);

        // 请求行：方法 + 空格
        int space = IndexOfByte(data[..scan], (byte)' ', 0);
        if (space <= 0 || space > 8)
        {
            return false;
        }

        string method = Encoding.ASCII.GetString(data[..space]);
        bool isMethod = false;
        foreach (var m in Methods)
        {
            if (string.Equals(m, method, StringComparison.Ordinal))
            {
                isMethod = true;
                break;
            }
        }

        if (!isMethod)
        {
            return false;
        }

        // 逐行扫描头
        int lineStart = IndexOfCrlf(data[..scan], 0);
        if (lineStart < 0)
        {
            return false;
        }

        int p = lineStart + 2;
        while (p + 4 <= scan) // 至少 "x:\r\n"
        {
            int lineEnd = IndexOfCrlf(data[..scan], p);
            if (lineEnd < 0)
            {
                return false;
            }

            if (lineEnd == p)
            {
                return false; // 空行 = 头结束，没找到 Host
            }

            // 检查是否 Host:（大小写不敏感）
            if (IsHostName(data, p, lineEnd))
            {
                int colon = p + 4;
                if (colon < lineEnd && data[colon] == (byte)':')
                {
                    int vStart = colon + 1;
                    while (vStart < lineEnd && (data[vStart] == (byte)' ' || data[vStart] == (byte)'\t'))
                    {
                        vStart++;
                    }

                    int vEnd = lineEnd;
                    while (vEnd > vStart && (data[vEnd - 1] == (byte)' ' || data[vEnd - 1] == (byte)'\t'))
                    {
                        vEnd--;
                    }

                    if (vEnd > vStart)
                    {
                        hostStart = vStart;
                        hostEnd = vEnd;
                        host = NormalizeHost(Encoding.ASCII.GetString(data.Slice(vStart, vEnd - vStart)));
                        return !string.IsNullOrEmpty(host);
                    }

                    return false;
                }
            }

            p = lineEnd + 2;
        }

        return false;
    }

    /// <summary>
    /// 规范化主机名：去掉端口（host:80 / [::1]:8080 → host / [::1]），其余原样保留。
    /// </summary>
    public static string NormalizeHost(string value)
    {
        if (value.Length == 0)
        {
            return value;
        }

        if (value[0] == '[')
        {
            int close = value.IndexOf(']');
            if (close > 0)
            {
                return value[..(close + 1)];
            }

            return value;
        }

        int colon = value.IndexOf(':');
        if (colon < 0)
        {
            return value;
        }

        // 只有一个冒号且后面全是数字 → 去端口
        if (colon == value.Length - 1)
        {
            return value;
        }

        bool allDigits = true;
        for (int i = colon + 1; i < value.Length; i++)
        {
            if (value[i] < '0' || value[i] > '9')
            {
                allDigits = false;
                break;
            }
        }

        return allDigits && value.IndexOf(':', colon + 1) < 0 ? value[..colon] : value;
    }

    private static bool IsHostName(ReadOnlySpan<byte> data, int start, int end)
    {
        if (end - start < 4)
        {
            return false;
        }

        return (data[start] | 0x20) == 'h' &&
               (data[start + 1] | 0x20) == 'o' &&
               (data[start + 2] | 0x20) == 's' &&
               (data[start + 3] | 0x20) == 't';
    }

    private static int IndexOfByte(ReadOnlySpan<byte> data, byte value, int start)
    {
        for (int i = start; i < data.Length; i++)
        {
            if (data[i] == value)
            {
                return i;
            }
        }

        return -1;
    }

    private static int IndexOfCrlf(ReadOnlySpan<byte> data, int start)
    {
        for (int i = start; i + 1 < data.Length; i++)
        {
            if (data[i] == (byte)'\r' && data[i + 1] == (byte)'\n')
            {
                return i;
            }
        }

        return -1;
    }
}
