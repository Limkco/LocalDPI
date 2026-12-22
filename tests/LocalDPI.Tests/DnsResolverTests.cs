using LocalDPI.Core.Dns;

namespace LocalDPI.Tests;

/// <summary>DNS 解析编排：缓存、透传、失败回退（fake transport，无网络）。</summary>
internal static class DnsResolverTests
{
    private sealed class FakeTransport : IDnsTransport
    {
        public string Description => "fake:test";
        public int Calls;
        public Func<byte[], byte[]>? Handler;
        public Exception? Throw;

        public Task<byte[]> QueryAsync(byte[] query, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Calls++;
            if (Throw != null)
            {
                return Task.FromException<byte[]>(Throw);
            }

            return Task.FromResult(Handler!(query));
        }
    }

    private static (FakeTransport Transport, DnsResolver Resolver) New(FakeTransport? transport = null)
    {
        transport ??= new FakeTransport();
        return (transport, new DnsResolver(transport, new DnsCache()));
    }

    public static async Task Success_Returns_And_Caches()
    {
        var (transport, resolver) = New();
        transport.Handler = q =>
        {
            DnsMessage.TryParseQuery(q, out var info);
            return DnsMessage.BuildResponse(q, info, new List<DnsRecord>
            {
                new(DnsMessage.TypeA, DnsFixture.Ipv4(142, 250, 1, 1), 300),
            }, 300);
        };

        var query = DnsFixture.Query("www.google.com", DnsMessage.TypeA, id: 0x4242);
        var first = await resolver.ResolveAsync(query, nowMs: 0, CancellationToken.None);
        T.False(first.Fallthrough, "成功不回退");
        T.Eq("fake:test", first.Upstream, "上游标识");
        T.Eq("www.google.com", first.Name, "域名");
        T.Eq(1, first.Ips.Count, "结果 IP 数");
        T.Eq("142.250.1.1", first.Ips[0], "结果 IP");
        T.True(first.Response!.Length >= 12, "响应字节");
        T.Eq((byte)0x42, first.Response[0], "响应 ID 回写为查询 ID");
        T.Eq(1, transport.Calls, "上游调用 1 次");

        // 第二次：缓存命中，不再调上游
        var second = await resolver.ResolveAsync(query, nowMs: 1000, CancellationToken.None);
        T.False(second.Fallthrough, "缓存命中不回退");
        T.Eq("cache", second.Upstream, "来源为 cache");
        T.Eq(1, transport.Calls, "上游仍只调 1 次");
        T.Eq(1, resolver.Cache.Count, "缓存 1 条");
    }

    public static async Task Timeout_Falls_Back_To_Original()
    {
        var transport = new FakeTransport
        {
            Throw = new OperationCanceledException(),
        };
        var (_, resolver) = New(transport);

        var query = DnsFixture.Query("slow.test", DnsMessage.TypeA);
        var outcome = await resolver.ResolveAsync(query, 0, CancellationToken.None);
        T.True(outcome.Fallthrough, "超时回退放行");
        T.Eq("timeout", outcome.Reason, "原因=timeout");
        T.Eq("slow.test", outcome.Name, "域名仍记录");
    }

    public static async Task Transport_Error_Falls_Back()
    {
        var transport = new FakeTransport
        {
            Throw = new InvalidOperationException("connection refused"),
        };
        var (_, resolver) = New(transport);

        var query = DnsFixture.Query("down.test", DnsMessage.TypeA);
        var outcome = await resolver.ResolveAsync(query, 0, CancellationToken.None);
        T.True(outcome.Fallthrough, "错误回退放行");
        T.True(outcome.Reason.StartsWith("error:"), $"原因带 error（实际 {outcome.Reason}）");
    }

    public static async Task Other_Types_Passthrough_Without_Upstream()
    {
        var (transport, resolver) = New();
        transport.Handler = _ => throw new InvalidOperationException("不应被调用");

        var query = DnsFixture.Query("txt.test", 16); // TXT
        var outcome = await resolver.ResolveAsync(query, 0, CancellationToken.None);
        T.True(outcome.Fallthrough, "非 A/AAAA 透传");
        T.Eq("passthrough", outcome.Reason, "原因=passthrough");
        T.Eq(0, transport.Calls, "上游未被调用");
    }

    public static async Task Malformed_Query_Falls_Back()
    {
        var (transport, resolver) = New();
        var outcome = await resolver.ResolveAsync(new byte[] { 1, 2, 3 }, 0, CancellationToken.None);
        T.True(outcome.Fallthrough, "畸形回退");
        T.Eq("malformed", outcome.Reason, "原因=malformed");
        T.Eq(0, transport.Calls, "上游未被调用");
    }

    public static async Task Empty_Answer_Falls_Back_And_Not_Cached()
    {
        var (transport, resolver) = New();
        transport.Handler = q =>
        {
            // 无答案的响应（ANCOUNT=0）
            var resp = new byte[q.Length];
            q.CopyTo(resp, 0);
            resp[2] = 0x81; // QR=1 | RD
            resp[3] = 0x80; // RA
            return resp;
        };

        var query = DnsFixture.Query("empty.test", DnsMessage.TypeA);
        var outcome = await resolver.ResolveAsync(query, 0, CancellationToken.None);
        T.True(outcome.Fallthrough, "空答案回退");
        T.Eq("empty-answer", outcome.Reason, "原因=empty-answer");
        T.Eq(0, resolver.Cache.Count, "不写缓存");
    }
}
