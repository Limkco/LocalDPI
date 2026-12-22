using LocalDPI.Core.Engine;

namespace LocalDPI.Tests;

/// <summary>延迟调度器：虚拟时钟注入、到期、按流丢弃、超时上限、顺序。</summary>
internal static class DelaySchedulerTests
{
    private static FlowKey Key(ushort localPort) =>
        FlowKey.Create(true, false, new byte[] { 10, 0, 0, 1 }, localPort, new byte[] { 8, 8, 8, 8 }, 443);

    public static void Not_Due_Before_Time()
    {
        long now = 1_000_000;
        var sch = new DelayScheduler<string>(() => now, maxAgeMs: 2000);
        sch.Enqueue(Key(1000), "a", 50);

        T.Eq(1, sch.Count, "入队计数");
        T.Eq(1_000_050L, sch.NextDueMs, "NextDue 为入队+延迟");

        now += 49;
        T.Eq(0, sch.DrainDue().Count, "未到期不出");

        now += 1;
        var due = sch.DrainDue();
        T.Eq(1, due.Count, "到期出");
        T.Eq("a", due[0], "内容");
        T.Eq(0, sch.Count, "出完清空");
        T.True(sch.NextDueMs == null, "无项时 NextDue 为 null");
    }

    public static void DropForFlow_Only_Target()
    {
        long now = 0;
        var sch = new DelayScheduler<string>(() => now, maxAgeMs: 5000);
        sch.Enqueue(Key(1000), "x", 50);
        sch.Enqueue(Key(2000), "y", 50);

        T.Eq(1, sch.DropForFlow(Key(1000)), "只丢目标流");
        T.Eq(1, sch.Count, "剩 1 项");

        now += 100;
        var due = sch.DrainDue();
        T.Eq(1, due.Count, "剩另一流到期");
        T.Eq("y", due[0], "内容为另一流");
    }

    public static void MaxAge_Discards_Stale()
    {
        long now = 0;
        var sch = new DelayScheduler<string>(() => now, maxAgeMs: 2000);
        sch.Enqueue(Key(1), "stale", 50);

        now += 3000; // 已到期且超龄
        T.Eq(0, sch.DrainDue().Count, "超龄项丢弃不返回");
        T.Eq(0, sch.Count, "已清理");
    }

    public static void Ordering_And_Clear()
    {
        long now = 0;
        var sch = new DelayScheduler<int>(() => now, maxAgeMs: 10_000);
        sch.Enqueue(Key(1), 1, 300);
        sch.Enqueue(Key(2), 2, 100);
        sch.Enqueue(Key(3), 3, 200);

        now += 350;
        var due = sch.DrainDue();
        T.Eq(3, due.Count, "全部到期");
        T.Eq(1, due[0], "保持入队顺序 0");
        T.Eq(2, due[1], "保持入队顺序 1");
        T.Eq(3, due[2], "保持入队顺序 2");

        sch.Enqueue(Key(4), 4, 100);
        sch.Clear();
        T.Eq(0, sch.Count, "Clear 清空");
        T.True(sch.NextDueMs == null, "Clear 后 NextDue null");
    }
}
