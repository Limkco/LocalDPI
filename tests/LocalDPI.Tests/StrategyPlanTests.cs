using LocalDPI.Core.Net;
using LocalDPI.Core.Parsing;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Tests;

/// <summary>策略档位计划构建：分片（多位置）、乱序、fake 包、SNI 变换。</summary>
internal static class StrategyPlanTests
{
    private static readonly byte[] Payload = CreatePayload();

    private static byte[] CreatePayload()
    {
        var hello = TlsFixture.ClientHello("strategy.example.com");
        return hello;
    }

    private static (int Start, int End) SniRange()
    {
        var status = ClientHelloParser.TryParse(Payload, out _, out int s, out int e);
        T.Eq(HelloParseStatus.Found, status, "前置：SNI 可解析");
        return (s, e);
    }

    /// <summary>把计划的 Replace 段按序还原出完整载荷。</summary>
    private static byte[] Reconstruct(ConnectionPlan plan)
    {
        var result = new byte[Payload.Length];
        foreach (var seg in plan.Replace)
        {
            byte[] slice;
            if (seg.Replacement != null)
            {
                T.Eq(seg.PayloadLength, seg.Replacement.Length, "Replacement 长度与段一致");
                slice = seg.Replacement;
            }
            else
            {
                slice = Payload.AsSpan(seg.PayloadRelOffset, seg.PayloadLength).ToArray();
            }

            slice.CopyTo(result.AsSpan((int)seg.SeqAdjust));
        }

        return result;
    }

    public static void Direct_Passes_Through()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.Direct, -1, -1, 0);
        T.True(plan.IsPassThrough, "Direct 应原样放行");
    }

    public static void SplitEarly_TwoSegments()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.SplitEarly, -1, -1, 0);
        T.False(plan.PassOriginal, "分片后不应再放行原包");
        T.Eq(2, plan.Replace.Count, "两段");
        var s0 = plan.Replace[0];
        var s1 = plan.Replace[1];
        T.Eq(0, s0.PayloadRelOffset, "第一段从 0 开始");
        T.Eq(1, s0.PayloadLength, "首字节单独成段");
        T.Eq(0u, s0.SeqAdjust, "第一段序号不变");
        T.Eq(1, s1.PayloadRelOffset, "第二段从 1 开始");
        T.Eq(Payload.Length - 1, s1.PayloadLength, "第二段长度");
        T.Eq(1u, s1.SeqAdjust, "第二段序号 +1");
        T.BytesEq(Payload, Reconstruct(plan), "两段拼回等于原载荷");
    }

    public static void SplitMid_TwoSegments()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.SplitMid, -1, -1, 0);
        T.Eq(2, plan.Replace.Count, "两段");
        var s0 = plan.Replace[0];
        var s1 = plan.Replace[1];
        T.Eq(Payload.Length / 2, s0.PayloadLength, "第一段长度 = 中点");
        T.Eq(s0.PayloadLength, s1.PayloadRelOffset, "第二段接续");
        T.Eq((uint)s0.PayloadLength, s1.SeqAdjust, "第二段序号增量");
        T.BytesEq(Payload, Reconstruct(plan), "拼回一致");
    }

    public static void SplitAfterSni_Splits_At_Sni_End()
    {
        var (start, end) = SniRange();
        var plan = PlanBuilder.Build(Payload, StrategyKind.SplitAfterSni, start, end, 0);
        T.Eq(2, plan.Replace.Count, "两段");
        T.Eq(end, plan.Replace[0].PayloadLength, "分片点 = SNI 结束位置");
        T.BytesEq(Payload, Reconstruct(plan), "拼回一致");
    }

    public static void SplitAfterSni_Without_Range_Falls_Back_Mid()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.SplitAfterSni, -1, -1, 0);
        T.Eq(2, plan.Replace.Count, "回退为两段");
        T.Eq(Payload.Length / 2, plan.Replace[0].PayloadLength, "回退到中点");
    }

    public static void OutOfOrder_Tail_First()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.OutOfOrder, -1, -1, 0);
        T.Eq(2, plan.Replace.Count, "两段");
        var first = plan.Replace[0]; // 发送顺序：先发的在前
        var second = plan.Replace[1];
        T.True(first.SeqAdjust > 0, "先发的段序号应偏移（在后半段）");
        T.Eq(0u, second.SeqAdjust, "后发的段从 0 开始");
        T.Eq((int)first.SeqAdjust, first.PayloadRelOffset, "序号偏移与偏移量一致");
        T.BytesEq(Payload, Reconstruct(plan), "两段覆盖完整载荷");
    }

    public static void FakeBadChecksum_Prepends_And_Passes()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.FakeBadChecksum, -1, -1, 0);
        T.True(plan.PassOriginal, "原包仍放行");
        T.Eq(1, plan.Prepend.Count, "一个 fake 段");
        T.True(plan.Prepend[0].CorruptChecksum, "fake 段破坏校验和");
        T.Eq(0, plan.Prepend[0].PayloadRelOffset, "fake 覆盖载荷头");
        T.True(plan.Replace.Count == 0, "不替换原包");
    }

    public static void FakeLowTtl_With_Ttl1()
    {
        var plan = PlanBuilder.Build(Payload, StrategyKind.FakeLowTtl, -1, -1, 0);
        T.True(plan.PassOriginal, "原包仍放行");
        T.Eq(1, plan.Prepend.Count, "一个 fake 段");
        T.Eq(1, plan.Prepend[0].TtlOverride, "TTL=1");
        T.True(plan.Prepend[0].CorruptChecksum, "同时破坏校验和");
    }

    public static void SniCaseRandomize_Rewrites_Only_Sni()
    {
        var (start, end) = SniRange();
        var plan = PlanBuilder.Build(Payload, StrategyKind.SniCaseRandomize, start, end, seed: 12345);
        T.False(plan.PassOriginal, "应替换原包");
        T.Eq(1, plan.Replace.Count, "单段替换");
        var repl = plan.Replace[0].Replacement;
        T.True(repl != null, "应有 Replacement");
        T.Eq(Payload.Length, repl!.Length, "长度不变");

        // 范围外字节必须一致
        bool anyChangedInRange = false;
        for (int i = 0; i < Payload.Length; i++)
        {
            if (i >= start && i < end)
            {
                if (Payload[i] != repl[i])
                {
                    anyChangedInRange = true;
                    // 只允许字母大小写变化
                    T.True(
                        char.IsLetter((char)Payload[i]) && char.IsLetter((char)repl[i]) &&
                        char.ToLowerInvariant((char)Payload[i]) == char.ToLowerInvariant((char)repl[i]),
                        $"第 {i} 字节应仅大小写变化");
                }
            }
            else
            {
                T.Eq(Payload[i], repl[i], $"范围外第 {i} 字节不应变化");
            }
        }

        T.True(anyChangedInRange, "范围内应至少改一个字节");

        // 改写后仍应解析出相同（忽略大小写）的 SNI
        var status = ClientHelloParser.TryParse(repl, out var sni, out _, out _);
        T.Eq(HelloParseStatus.Found, status, "改写后仍是合法 ClientHello");
        T.True(string.Equals(sni, "strategy.example.com", StringComparison.OrdinalIgnoreCase),
            $"SNI 语义不变，实际 {sni}");
    }

    public static void SniCaseRandomize_Deterministic_By_Seed()
    {
        var (start, end) = SniRange();
        var p1 = PlanBuilder.Build(Payload, StrategyKind.SniCaseRandomize, start, end, seed: 777);
        var p2 = PlanBuilder.Build(Payload, StrategyKind.SniCaseRandomize, start, end, seed: 777);
        var p3 = PlanBuilder.Build(Payload, StrategyKind.SniCaseRandomize, start, end, seed: 778);
        T.BytesEq(p1.Replace[0].Replacement!, p2.Replace[0].Replacement!, "同种子结果一致");
        T.False(
            p1.Replace[0].Replacement!.SequenceEqual(p3.Replace[0].Replacement!),
            "不同种子结果应不同");
    }

    public static void Short_Payload_Falls_Back_To_Pass()
    {
        foreach (var strategy in new[]
                 {
                     StrategyKind.SplitEarly, StrategyKind.SplitMid, StrategyKind.SplitAfterSni,
                     StrategyKind.OutOfOrder, StrategyKind.SniCaseRandomize,
                     StrategyKind.FakeBadChecksum, StrategyKind.FakeLowTtl,
                 })
        {
            var plan = PlanBuilder.Build(new byte[] { 0x16, 0x03 }, strategy, -1, -1, 0);
            T.True(plan.IsPassThrough, $"{strategy} 对过短载荷应回退直连");
        }
    }

    public static void Ladder_Covers_All_Strategies()
    {
        T.Eq(StrategyKind.Direct, StrategyLadder.Default[0], "阶梯首位为 Direct");
        T.Eq(11, StrategyLadder.Default.Length, "共 11 档（8 旧 + 3 延迟）");
        T.Eq(StrategyKind.SplitEarly, StrategyLadder.Next(StrategyKind.Direct), "Direct→SplitEarly");
        T.Eq(StrategyKind.SplitDelay50, StrategyLadder.Next(StrategyKind.SplitAfterSni), "AfterSni→Delay50");
        T.Eq(StrategyKind.SplitDelay200, StrategyLadder.Next(StrategyKind.SplitDelay50), "Delay50→Delay200");
        T.Eq(StrategyKind.SplitDelay500, StrategyLadder.Next(StrategyKind.SplitDelay200), "Delay200→Delay500");
        T.Eq(StrategyKind.OutOfOrder, StrategyLadder.Next(StrategyKind.SplitDelay500), "Delay500→OutOfOrder");
        T.Eq(StrategyKind.FakeLowTtl, StrategyLadder.Next(StrategyKind.FakeBadChecksum), "FakeBad→FakeLowTtl");
        T.Eq(StrategyKind.Direct, StrategyLadder.Next(StrategyKind.FakeLowTtl), "末尾回绕到 Direct");
        T.Eq(StrategyKind.SplitEarly, StrategyLadder.FromName("splitearly"), "名字解析大小写不敏感");
        T.Eq(StrategyKind.SplitDelay500, StrategyLadder.FromName("splitdelay500"), "新档位名解析");
        T.Eq(StrategyKind.Direct, StrategyLadder.FromName("no-such"), "未知名字回退 Direct");
    }

    public static void SplitDelay_Sets_Delay_And_Sni_Midpoint()
    {
        var (start, end) = SniRange();
        var cases = new (StrategyKind Kind, int Delay)[]
        {
            (StrategyKind.SplitDelay50, 50),
            (StrategyKind.SplitDelay200, 200),
            (StrategyKind.SplitDelay500, 500),
        };

        foreach (var (kind, delay) in cases)
        {
            var plan = PlanBuilder.Build(Payload, kind, start, end, 0);
            T.False(plan.PassOriginal, $"{kind} 不放行原包");
            T.Eq(delay, plan.DelayMs, $"{kind} 延迟值");
            T.Eq(2, plan.Replace.Count, $"{kind} 两段");

            int mid = start + ((end - start) / 2);
            T.Eq(mid, plan.Replace[1].PayloadRelOffset, $"{kind} 第二段起点为 SNI 中点");
            T.True(plan.Replace[1].PayloadLength > 0, $"{kind} 第二段非空");

            var restored = Reconstruct(plan);
            T.BytesEq(Payload, restored, $"{kind} 段拼接可还原");
        }

        // 无 SNI 范围时回退中点切分，仍带延迟
        var fallback = PlanBuilder.Build(Payload, StrategyKind.SplitDelay50, -1, -1, 0);
        T.Eq(50, fallback.DelayMs, "回退路径仍延迟");
        T.Eq(2, fallback.Replace.Count, "回退路径两段");
    }
}
