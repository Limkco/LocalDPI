using LocalDPI.Core.Dns;

namespace LocalDPI.Tests;

/// <summary>DNS 缓存：命中、过期、TTL 封顶、类型隔离、容量。</summary>
internal static class DnsCacheTests
{
    public static void Set_Get_Hit_And_Expire()
    {
        var cache = new DnsCache();
        var records = new List<DnsRecord> { new(DnsMessage.TypeA, DnsFixture.Ipv4(1, 1, 1, 1), 60) };

        cache.Set("a.test", DnsMessage.TypeA, records, nowMs: 1000);
        T.True(cache.TryGet("A.TEST", DnsMessage.TypeA, 2000, out var got, out uint ttl), "命中（大小写不敏感）");
        T.Eq(1, got.Count, "记录数");
        T.Eq(59u, ttl, "剩余 TTL=59（60s - 已过 1s）");

        T.True(cache.TryGet("a.test", DnsMessage.TypeA, 30_000, out _, out uint mid), "30 秒后仍命中");
        T.Eq(31u, mid, "剩余 TTL 递减");

        T.False(cache.TryGet("a.test", DnsMessage.TypeA, 61_001, out _, out _), "61 秒后过期");
        T.Eq(0, cache.Count, "过期条目已移除");
    }

    public static void Ttl_Cap_And_Min_Recording()
    {
        // 上限 300 秒：记录自带 9999 秒 → 封顶 300
        var cache = new DnsCache(maxEntries: 10, maxTtlSeconds: 300);
        var records = new List<DnsRecord> { new(DnsMessage.TypeA, DnsFixture.Ipv4(2, 2, 2, 2), 9999) };
        cache.Set("big.test", DnsMessage.TypeA, records, 0);

        T.True(cache.TryGet("big.test", DnsMessage.TypeA, 0, out _, out uint ttl), "命中");
        T.True(ttl <= 300, $"TTL 封顶 300（实际 {ttl}）");
        T.False(cache.TryGet("big.test", DnsMessage.TypeA, 300_001, out _, out _), "封顶后按时过期");
    }

    public static void Types_And_Names_Isolated()
    {
        var cache = new DnsCache();
        var a = new List<DnsRecord> { new(DnsMessage.TypeA, DnsFixture.Ipv4(1, 0, 0, 1), 60) };
        var aaaa = new List<DnsRecord> { new(DnsMessage.TypeAAAA, DnsFixture.Ipv6Last4(1), 60) };

        cache.Set("x.test", DnsMessage.TypeA, a, 0);
        cache.Set("x.test", DnsMessage.TypeAAAA, aaaa, 0);
        cache.Set("y.test", DnsMessage.TypeA, a, 0);

        T.True(cache.TryGet("x.test", DnsMessage.TypeA, 0, out var gotA, out _), "A 命中");
        T.Eq(4, gotA[0].Ip.Length, "A 是 4 字节");
        T.True(cache.TryGet("x.test", DnsMessage.TypeAAAA, 0, out var gotAaaa, out _), "AAAA 命中");
        T.Eq(16, gotAaaa[0].Ip.Length, "AAAA 是 16 字节");
        T.False(cache.TryGet("z.test", DnsMessage.TypeA, 0, out _, out _), "未写入的域名不命中");
    }

    public static void MaxEntries_Evicts_And_Clear()
    {
        var cache = new DnsCache(maxEntries: 3, maxTtlSeconds: 300);
        var records = new List<DnsRecord> { new(DnsMessage.TypeA, DnsFixture.Ipv4(3, 3, 3, 3), 60) };
        for (int i = 0; i < 5; i++)
        {
            cache.Set($"n{i}.test", DnsMessage.TypeA, records, 0);
        }

        T.True(cache.Count <= 3, $"容量封顶（实际 {cache.Count}）");
        cache.Clear();
        T.Eq(0, cache.Count, "Clear 后为空");
    }
}
