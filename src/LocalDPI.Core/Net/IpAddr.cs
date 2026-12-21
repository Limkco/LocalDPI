using System.Net;

namespace LocalDPI.Core.Net;

/// <summary>
/// 统一的 IP 地址表示：IPv4 存入前 4 字节（大端），IPv6 占满 16 字节。
/// </summary>
public readonly struct IpAddr : IEquatable<IpAddr>
{
    public ulong Hi { get; }
    public ulong Lo { get; }
    public bool IsIpv6 { get; }

    private IpAddr(ulong hi, ulong lo, bool isIpv6)
    {
        Hi = hi;
        Lo = lo;
        IsIpv6 = isIpv6;
    }

    /// <summary>从网络字节序地址字节构造（4 字节 = IPv4，16 字节 = IPv6）。</summary>
    public static IpAddr FromBytes(ReadOnlySpan<byte> bytes, bool isIpv6)
    {
        if (!isIpv6)
        {
            if (bytes.Length < 4)
            {
                throw new ArgumentException("IPv4 地址至少需要 4 字节", nameof(bytes));
            }

            ulong lo = ((ulong)bytes[0] << 56) | ((ulong)bytes[1] << 48) |
                       ((ulong)bytes[2] << 40) | ((ulong)bytes[3] << 32);
            return new IpAddr(0, lo, false);
        }

        if (bytes.Length < 16)
        {
            throw new ArgumentException("IPv6 地址需要 16 字节", nameof(bytes));
        }

        ulong hi = 0, lo2 = 0;
        for (int i = 0; i < 8; i++)
        {
            hi = (hi << 8) | bytes[i];
            lo2 = (lo2 << 8) | bytes[8 + i];
        }

        return new IpAddr(hi, lo2, true);
    }

    /// <summary>网络字节序地址字节：IPv4 返回 4 字节，IPv6 返回 16 字节。</summary>
    public byte[] GetBytes()
    {
        if (!IsIpv6)
        {
            return new[]
            {
                (byte)(Lo >> 56), (byte)(Lo >> 48), (byte)(Lo >> 40), (byte)(Lo >> 32),
            };
        }

        var b = new byte[16];
        ulong v = Hi;
        for (int i = 7; i >= 0; i--)
        {
            b[i] = (byte)v;
            v >>= 8;
        }

        v = Lo;
        for (int i = 15; i >= 8; i--)
        {
            b[i] = (byte)v;
            v >>= 8;
        }

        return b;
    }

    public string ToDisplayString()
    {
        try
        {
            var bytes = GetBytes();
            return new IPAddress(bytes).ToString();
        }
        catch
        {
            return "?";
        }
    }

    public bool Equals(IpAddr other) => Hi == other.Hi && Lo == other.Lo && IsIpv6 == other.IsIpv6;

    public override bool Equals(object? obj) => obj is IpAddr other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(Hi, Lo, IsIpv6);

    public override string ToString() => ToDisplayString();
}
