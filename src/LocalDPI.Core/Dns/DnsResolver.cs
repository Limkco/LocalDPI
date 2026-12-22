using System.Diagnostics;

namespace LocalDPI.Core.Dns;

/// <summary>上游传输抽象：实现方负责超时（timeout 内未完成须抛/返回失败）。</summary>
public interface IDnsTransport
{
    /// <summary>人类可读标识（日志用，如 "doh:1.1.1.1" / "udp:8.8.8.8"）。</summary>
    string Description { get; }

    /// <summary>发送查询并返回上游原始响应字节；超时/失败抛异常。</summary>
    Task<byte[]> QueryAsync(byte[] query, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>解析结果。Fallthrough=true 表示不回注、放行原查询（失败回退）。</summary>
public sealed record DnsResolveOutcome(
    bool Fallthrough,
    byte[]? Response,
    string Name,
    ushort QType,
    string Upstream,
    IReadOnlyList<string> Ips,
    long ElapsedMs,
    string Reason)
{
    public static DnsResolveOutcome Pass(string name, ushort qtype, string reason, long elapsedMs) =>
        new(true, null, name, qtype, "-", Array.Empty<string>(), elapsedMs, reason);
}

/// <summary>
/// DNS 解析编排：缓存 → 上游（DoH/UDP）→ 回写事务 ID → 缓存。
/// 失败/超时一律 Fallthrough（放行原查询），保证可用性优先。
/// </summary>
public sealed class DnsResolver
{
    /// <summary>上游超时（毫秒）。小于常见解析器的 5s 等待，留出放行后系统路径时间。</summary>
    public const int UpstreamTimeoutMs = 2500;

    private readonly IDnsTransport _transport;
    private readonly DnsCache _cache;

    public DnsResolver(IDnsTransport transport, DnsCache cache)
    {
        _transport = transport;
        _cache = cache;
    }

    public IDnsTransport Transport => _transport;
    public DnsCache Cache => _cache;

    public async Task<DnsResolveOutcome> ResolveAsync(byte[] queryPayload, long nowMs, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();

        if (!DnsMessage.TryParseQuery(queryPayload, out var info))
        {
            return DnsResolveOutcome.Pass(string.Empty, 0, "malformed", sw.ElapsedMilliseconds);
        }

        // 非 A/AAAA：透传（放行原查询，由系统路径正常解析）
        if (!DnsMessage.IsCommonType(info.QType))
        {
            return DnsResolveOutcome.Pass(info.Name, info.QType, "passthrough", sw.ElapsedMilliseconds);
        }

        // 缓存命中：直接构造响应
        if (_cache.TryGet(info.Name, info.QType, nowMs, out var cached, out uint remainingTtl))
        {
            var cachedResponse = DnsMessage.BuildResponse(queryPayload, info, cached, remainingTtl);
            return new DnsResolveOutcome(
                false, cachedResponse, info.Name, info.QType, "cache",
                cached.Select(r => FormatIp(r.Ip)).ToList(),
                sw.ElapsedMilliseconds, string.Empty);
        }

        // 上游查询
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(UpstreamTimeoutMs);
            byte[] upstream = await _transport.QueryAsync(
                queryPayload, TimeSpan.FromMilliseconds(UpstreamTimeoutMs), timeoutCts.Token);

            if (upstream == null || upstream.Length < DnsMessage.MinHeaderLength ||
                !DnsMessage.TryParseAnswers(upstream, out var records) ||
                records.Count == 0)
            {
                return DnsResolveOutcome.Pass(info.Name, info.QType, "empty-answer", sw.ElapsedMilliseconds);
            }

            _cache.Set(info.Name, info.QType, records, nowMs);
            var response = DnsMessage.WithId(upstream, info.Id);
            return new DnsResolveOutcome(
                false, response, info.Name, info.QType, _transport.Description,
                records.Select(r => FormatIp(r.Ip)).ToList(),
                sw.ElapsedMilliseconds, string.Empty);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return DnsResolveOutcome.Pass(info.Name, info.QType, "shutdown", sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException)
        {
            return DnsResolveOutcome.Pass(info.Name, info.QType, "timeout", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            return DnsResolveOutcome.Pass(info.Name, info.QType, $"error:{ex.GetType().Name}", sw.ElapsedMilliseconds);
        }
    }

    private static string FormatIp(byte[] ip) => ip.Length == 4
        ? $"{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}"
        : System.Net.IPAddress.Parse(ip).ToString();
}
