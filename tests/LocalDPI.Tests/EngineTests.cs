using LocalDPI.Core.Engine;
using LocalDPI.Core.Learning;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Tests;

/// <summary>策略引擎端到端逻辑：信号 → 档位切换 → 学习。</summary>
internal static class EngineTests
{
    private static readonly string TempDir =
        Path.Combine(Path.GetTempPath(), "localdpi-tests-" + Guid.NewGuid().ToString("N"));

    static EngineTests()
    {
        Directory.CreateDirectory(TempDir);
    }

    private static PolicyEngine NewEngine(LearningStore? store = null)
    {
        Directory.CreateDirectory(TempDir);
        return new PolicyEngine(store ?? new LearningStore(Path.Combine(TempDir, "learning.json")));
    }

    private static byte[] Syn() => Pkt.Outbound(Array.Empty<byte>(), flags: 0x02, seq: 1000, ack: 0);

    private static byte[] SynAck() =>
        Pkt.Inbound(Array.Empty<byte>(), flags: 0x12, seq: 5000, ack: 1001);

    private static byte[] Hello(string sni) =>
        Pkt.Outbound(TlsFixture.ClientHello(sni), flags: 0x18, seq: 1001, ack: 1);

    private static byte[] RstIn() => Pkt.Inbound(Array.Empty<byte>(), flags: 0x14, seq: 5001, ack: 1001);

    private static byte[] ServerData() =>
        Pkt.Inbound(Pkt.Ascii("HTTP/1.1 200 OK\r\n\r\n"), flags: 0x18, seq: 5001, ack: 1001);

    public static void Late_Rst_After_Hello_Not_Blocked()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn-late.json"));
        var engine = NewEngine(store);
        long now = 5_000_000;

        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 10);
        engine.OnOutbound(Hello("late.test"), Hello("late.test").Length, now + 20);

        // 首数据后 5 秒的 RST = 正常关闭（超出 2s 干扰窗口）
        var r = engine.OnInbound(RstIn(), RstIn().Length, now + 20 + 5000);
        T.Eq(0, r.Events.Count, "晚到 RST 不产生事件");
        T.Eq(0L, engine.StatsFailed, "不计失败");
        T.Eq(0L, engine.StatsSwitches, "不换档");
        T.False(store.TryGet("late.test", now + 5100, out _), "不写学习库");

        // 对照：窗口内（100ms）RST 仍然是干扰信号并换档
        engine.OnOutbound(Syn(), Syn().Length, now + 10_000);
        engine.OnInbound(SynAck(), SynAck().Length, now + 10_010);
        engine.OnOutbound(Hello("late.test"), Hello("late.test").Length, now + 10_020);
        var r2 = engine.OnInbound(RstIn(), RstIn().Length, now + 10_120);
        T.Eq(1, r2.Events.Count, "窗口内 RST 产生事件");
        T.Eq(EngineEventKind.Blocked, r2.Events[0].Kind, "窗口内仍判 Blocked");
        T.Eq(StrategyKind.SplitEarly, r2.Events[0].NextStrategy, "窗口内换档");
    }

    public static void FlowKey_Describe_Formats_Endpoints()
    {
        var src = new byte[] { 192, 168, 1, 10 };
        var dst = new byte[] { 8, 8, 8, 8 };
        var key = LocalDPI.Core.Engine.FlowKey.Create(true, false, src, 52344, dst, 443);
        T.Eq("192.168.1.10:52344 -> 8.8.8.8:443", key.Describe(), "IPv4 四元组描述");
    }

    public static void Success_Learns_Direct()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn1.json"));
        var engine = NewEngine(store);
        long now = 1_000_000;

        var r1 = engine.OnOutbound(Syn(), Syn().Length, now);
        T.True(r1.Plan.IsPassThrough, "SYN 直接放行");

        engine.OnInbound(SynAck(), SynAck().Length, now + 10);
        var r2 = engine.OnOutbound(Hello("learn-a.test"), Hello("learn-a.test").Length, now + 20);
        T.Eq(StrategyKind.Direct, r2.StrategyUsed, "新主机首用 Direct");
        T.True(r2.Plan.IsPassThrough, "Direct 计划放行");

        var r3 = engine.OnInbound(ServerData(), ServerData().Length, now + 30);
        T.Eq(1, r3.Events.Count, "产生一个事件");
        T.Eq(EngineEventKind.Success, r3.Events[0].Kind, "成功事件");
        T.True(store.TryGet("learn-a.test", now + 31, out var learned), "学习库应有记录");
        T.Eq(StrategyKind.Direct, learned, "学到 Direct");
        T.Eq(1L, engine.StatsSucceeded, "成功计数");
    }

    public static void Rst_After_Hello_Advances_Strategy()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn2.json"));
        var engine = NewEngine(store);
        long now = 2_000_000;

        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 10);
        var r1 = engine.OnOutbound(Hello("advance.test"), Hello("advance.test").Length, now + 20);
        T.Eq(StrategyKind.Direct, r1.StrategyUsed, "首用 Direct");

        var r2 = engine.OnInbound(RstIn(), RstIn().Length, now + 30);
        T.Eq(1, r2.Events.Count, "一个事件");
        T.Eq(EngineEventKind.Blocked, r2.Events[0].Kind, "阻断事件");
        T.Eq(StrategyKind.Direct, r2.Events[0].Strategy, "失败策略");
        T.Eq(StrategyKind.SplitEarly, r2.Events[0].NextStrategy, "切到 SplitEarly");
        T.False(store.TryGet("advance.test", now + 31, out _), "失败不写学习库");
        T.Eq(1L, engine.StatsFailed, "失败计数");
        T.Eq(1L, engine.StatsSwitches, "切换计数");

        // 第二次连接应使用 SplitEarly
        var now2 = now + 10_000;
        engine.OnOutbound(Syn(), Syn().Length, now2);
        engine.OnInbound(SynAck(), SynAck().Length, now2 + 10);
        var r3 = engine.OnOutbound(Hello("advance.test"), Hello("advance.test").Length, now2 + 20);
        T.Eq(StrategyKind.SplitEarly, r3.StrategyUsed, "第二次用 SplitEarly");
        T.False(r3.Plan.IsPassThrough, "SplitEarly 计划应分片");
        T.Eq(2, r3.Plan.Replace.Count, "两段");

        // 成功后固化并学习
        engine.OnInbound(ServerData(), ServerData().Length, now2 + 40);
        T.True(store.TryGet("advance.test", now2 + 41, out var learned), "成功后写库");
        T.Eq(StrategyKind.SplitEarly, learned, "学到 SplitEarly");
    }

    public static void Timeout_Advances_And_Cycles()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn3.json"));
        var engine = NewEngine(store);
        long now = 3_000_000;

        var expected = StrategyKind.Direct;
        var ladderLen = StrategyLadder.Default.Length;
        for (int i = 0; i < ladderLen; i++)
        {
            engine.OnOutbound(Syn(), Syn().Length, now);
            engine.OnInbound(SynAck(), SynAck().Length, now + 5);
            var r = engine.OnOutbound(Hello("cycle.test"), Hello("cycle.test").Length, now + 10);
            T.Eq(expected, r.StrategyUsed, $"第 {i} 次尝试策略");

            // 无响应 → 超时信号
            var sweep = engine.Sweep(now + 10 + 3000);
            T.Eq(1, sweep.Events.Count, $"第 {i} 次超时事件");
            T.Eq(EngineEventKind.NoResponse, sweep.Events[0].Kind, "NoResponse");
            expected = StrategyLadder.Next(expected);
            now += 10_000;
        }

        T.Eq(StrategyKind.Direct, expected, "全档后回绕到 Direct");
        T.Eq((long)ladderLen, engine.StatsFailed, "失败计数");
        T.Eq((long)ladderLen, engine.StatsSwitches, "切换计数");
        T.False(store.TryGet("cycle.test", now, out _), "全部失败不写库");
    }

    public static void Syn_Timeout_No_Host()
    {
        var engine = NewEngine();
        long now = 4_000_000;
        engine.OnOutbound(Syn(), Syn().Length, now);
        var sweep = engine.Sweep(now + 3000);
        T.Eq(1, sweep.Events.Count, "一个事件");
        T.Eq(EngineEventKind.SynTimeout, sweep.Events[0].Kind, "SynTimeout");
        T.True(sweep.Events[0].Host == null, "无主机信息");
    }

    public static void Handshake_Rst_No_Host()
    {
        var engine = NewEngine();
        long now = 4_500_000;
        engine.OnOutbound(Syn(), Syn().Length, now);
        // SYN 阶段被 RST（入站 RST 且未见 SYN-ACK）
        var rst = Pkt.Inbound(Array.Empty<byte>(), flags: 0x14, seq: 5000, ack: 1000);
        var r = engine.OnInbound(rst, rst.Length, now + 10);
        T.Eq(1, r.Events.Count, "一个事件");
        T.Eq(EngineEventKind.HandshakeReset, r.Events[0].Kind, "HandshakeReset");
        T.Eq(1L, engine.StatsFailed, "计入失败");
    }

    public static void Http_Flow_Learns_Host()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn4.json"));
        var engine = NewEngine(store);
        long now = 5_000_000;

        var request = Pkt.Outbound(
            Pkt.Ascii("GET / HTTP/1.1\r\nHost: web.example\r\n\r\n"), flags: 0x18, seq: 1001, ack: 1);
        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 5);
        var r = engine.OnOutbound(request, request.Length, now + 10);
        T.True(r.StrategyUsed.HasValue, "HTTP 主机名被识别");
        T.Eq(StrategyKind.Direct, r.StrategyUsed, "首用 Direct");

        var response = Pkt.Inbound(
            Pkt.Ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), flags: 0x18, seq: 5001, ack: 1001);
        var r2 = engine.OnInbound(response, response.Length, now + 20);
        T.Eq(EngineEventKind.Success, r2.Events[0].Kind, "成功");
        T.True(store.TryGet("web.example", now + 21, out _), "学习到 HTTP 主机");
    }

    public static void Learned_Strategy_Restored_After_Restart()
    {
        var path = Path.Combine(TempDir, "learn5.json");
        var store1 = new LearningStore(path);
        var engine1 = new PolicyEngine(store1);
        long now = 6_000_000;

        // 直接成功地用 SplitMid 建立记录
        store1.Record("restart.test", StrategyKind.SplitMid, now);

        // 模拟重启：新引擎 + 重新加载
        var store2 = new LearningStore(path);
        store2.Load();
        var engine2 = new PolicyEngine(store2);

        engine2.OnOutbound(Syn(), Syn().Length, now + 1000);
        engine2.OnInbound(SynAck(), SynAck().Length, now + 1005);
        var hello = Hello("restart.test");
        var r2 = engine2.OnOutbound(hello, hello.Length, now + 1010);
        T.Eq(StrategyKind.SplitMid, r2.StrategyUsed, "重启后恢复已学策略");
        T.False(r2.Plan.IsPassThrough, "恢复的策略应生效（分片）");
    }

    public static void No_Sni_Hello_Stays_Direct()
    {
        var store = new LearningStore(Path.Combine(TempDir, "learn6.json"));
        var engine = NewEngine(store);
        long now = 7_000_000;

        var hello = TlsFixture.ClientHello(null);
        var pkt = Pkt.Outbound(hello, flags: 0x18, seq: 1001, ack: 1);
        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 5);
        var r = engine.OnOutbound(pkt, pkt.Length, now + 10);
        T.True(r.StrategyUsed == null, "无 SNI → 无策略主体");
        T.True(r.Plan.IsPassThrough, "放行");
        T.True(!store.TryGet("anything", now + 11, out _), "不学习无主机关联");
    }

    public static void Retransmit_Reuses_Cached_Plan()
    {
        var engine = NewEngine();
        long now = 8_000_000;

        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 5);
        var hello = Hello("retrans.test");
        var r1 = engine.OnOutbound(hello, hello.Length, now + 10);
        T.Eq(StrategyKind.Direct, r1.StrategyUsed, "首用 Direct");

        // 首数据重传（同序号同长度）：Direct 时缓存为放行计划
        var r2 = engine.OnOutbound(hello, hello.Length, now + 20);
        T.True(r2.StrategyUsed == null, "重传不重复决策");
        T.True(r2.Plan.IsPassThrough, "重传返回缓存计划");
    }

    public static void Retransmit_Reuses_Cached_Split_Plan()
    {
        var path = Path.Combine(TempDir, "learn7.json");
        var store = new LearningStore(path);
        store.Record("retrans2.test", StrategyKind.SplitEarly, 8_500_000);
        var engine = new PolicyEngine(store);
        long now = 8_500_100;

        engine.OnOutbound(Syn(), Syn().Length, now);
        engine.OnInbound(SynAck(), SynAck().Length, now + 5);
        var hello = Hello("retrans2.test");
        var r1 = engine.OnOutbound(hello, hello.Length, now + 10);
        T.Eq(StrategyKind.SplitEarly, r1.StrategyUsed, "使用已学策略");
        T.Eq(2, r1.Plan.Replace.Count, "分片计划");

        var r2 = engine.OnOutbound(hello, hello.Length, now + 20);
        T.Eq(2, r2.Plan.Replace.Count, "重传返回同样的缓存分片计划");
        T.True(r2.StrategyUsed == null, "重传不再决策");
    }
}
