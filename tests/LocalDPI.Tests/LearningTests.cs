using LocalDPI.Core.Learning;
using LocalDPI.Core.Strategy;
using System.Text.Json;

namespace LocalDPI.Tests;

/// <summary>学习持久化：三项字段、往返、过期、清除、原子写。</summary>
internal static class LearningTests
{
    private static string NewPath() =>
        Path.Combine(
            Path.GetTempPath(),
            "localdpi-learn-" + Guid.NewGuid().ToString("N") + ".json");

    public static void Roundtrip()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("a.example", StrategyKind.SplitEarly, 1000);
            store.Record("b.example", StrategyKind.FakeLowTtl, 2000);

            var loaded = new LearningStore(path);
            loaded.Load();
            T.True(loaded.TryGet("a.example", 3000, out var sa), "a 可读");
            T.Eq(StrategyKind.SplitEarly, sa, "a 策略");
            T.True(loaded.TryGet("b.example", 3000, out var sb), "b 可读");
            T.Eq(StrategyKind.FakeLowTtl, sb, "b 策略");
            T.Eq(2, loaded.Count, "条数");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void New_Strategy_Names_Roundtrip()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("delay.example", LocalDPI.Core.Strategy.StrategyKind.SplitDelay200, 1000);
            store.Record("old.example", LocalDPI.Core.Strategy.StrategyKind.FakeLowTtl, 1000);

            var loaded = new LearningStore(path);
            loaded.Load();
            T.True(loaded.TryGet("delay.example", 2000, out var s1), "新档位可读");
            T.Eq(LocalDPI.Core.Strategy.StrategyKind.SplitDelay200, s1, "新档位往返");
            T.True(loaded.TryGet("old.example", 2000, out var s2), "旧档位记录可读");
            T.Eq(LocalDPI.Core.Strategy.StrategyKind.FakeLowTtl, s2, "旧记录兼容");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Json_Has_Only_Three_Fields()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("only.example", StrategyKind.SplitMid, 12345);

            string json = File.ReadAllText(path);
            using var doc = JsonDocument.Parse(json);
            T.Eq(JsonValueKind.Array, doc.RootElement.ValueKind, "根为数组");
            T.Eq(1, doc.RootElement.GetArrayLength(), "一条记录");
            var entry = doc.RootElement[0];
            T.Eq(3, entry.EnumerateObject().Count(), "恰好三个字段");
            var names = entry.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
            T.Eq("Host", names[0], "字段 Host");
            T.Eq("Strategy", names[1], "字段 Strategy");
            T.Eq("TimeUtcMs", names[2], "字段 TimeUtcMs（时间）");
            T.Eq("only.example", entry.GetProperty("Host").GetString(), "Host 值");
            T.Eq("SplitMid", entry.GetProperty("Strategy").GetString(), "Strategy 值");
            T.Eq(12345L, entry.GetProperty("TimeUtcMs").GetInt64(), "时间值");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Expiry_Falls_Back()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path, TimeSpan.FromDays(7));
            store.Record("expire.example", StrategyKind.OutOfOrder, 1000);

            // 7 天内：可读
            T.True(store.TryGet("expire.example", 1000 + 6 * 24 * 3600_000L, out _), "未过期");

            // 超过 7 天：回退
            long after = 1000 + 8 * 24 * 3600_000L;
            T.False(store.TryGet("expire.example", after, out var s), "已过期");
            T.Eq(StrategyKind.Direct, s, "过期返回 Direct");
            T.Eq(0, store.Count, "过期条目被移除");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Overwrite_Same_Host()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("same.example", StrategyKind.Direct, 1000);
            store.Record("same.example", StrategyKind.SplitAfterSni, 2000);
            T.Eq(1, store.Count, "同主机只保留一条");
            T.True(store.TryGet("same.example", 2001, out var s), "可读");
            T.Eq(StrategyKind.SplitAfterSni, s, "覆盖为新策略");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void CaseInsensitive_Lookup()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("MiXeD.example", StrategyKind.SplitMid, 1000);
            T.True(store.TryGet("mixed.EXAMPLE", 2000, out var s), "大小写不敏感");
            T.Eq(StrategyKind.SplitMid, s, "策略");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Clear()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("x.example", StrategyKind.Direct, 1000);
            store.Record("y.example", StrategyKind.Direct, 1000);
            store.Clear();
            T.Eq(0, store.Count, "已清空");

            var reloaded = new LearningStore(path);
            reloaded.Load();
            T.Eq(0, reloaded.Count, "磁盘上也清空");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Corrupt_File_Tolerated()
    {
        var path = NewPath();
        try
        {
            File.WriteAllText(path, "{{{ not json");
            var store = new LearningStore(path);
            store.Load(); // 不应抛异常
            T.Eq(0, store.Count, "损坏文件视为空");
            T.False(store.TryGet("z.example", 1000, out _), "无可读记录");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Snapshot_Sorted()
    {
        var path = NewPath();
        try
        {
            var store = new LearningStore(path);
            store.Record("c.example", StrategyKind.Direct, 3);
            store.Record("a.example", StrategyKind.Direct, 1);
            store.Record("b.example", StrategyKind.Direct, 2);
            var snap = store.Snapshot();
            T.Eq(3, snap.Count, "三条");
            T.Eq("a.example", snap[0].Host, "排序 a");
            T.Eq("b.example", snap[1].Host, "排序 b");
            T.Eq("c.example", snap[2].Host, "排序 c");
            T.Eq(1L, snap[0].TimeUtcMs, "时间透传");
        }
        finally
        {
            File.Delete(path);
        }
    }

    public static void Unknown_Strategy_Name_Defaults_Direct()
    {
        T.Eq(StrategyKind.Direct, StrategyLadder.FromName(null), "null → Direct");
        T.Eq(StrategyKind.Direct, StrategyLadder.FromName("bogus"), "未知 → Direct");
        T.Eq(StrategyKind.FakeLowTtl, StrategyLadder.FromName("FakeLowTtl"), "正常解析");
        T.Eq("OutOfOrder", StrategyLadder.ToName(StrategyKind.OutOfOrder), "名字输出");
    }
}
