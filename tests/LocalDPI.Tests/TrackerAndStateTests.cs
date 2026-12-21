using LocalDPI.Core.Engine;
using LocalDPI.Core.Learning;
using LocalDPI.Core.Net;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Tests;

/// <summary>连接跟踪器与主机状态机的单元测试。</summary>
internal static class TrackerAndStateTests
{
    private static ParsedPacket Parse(byte[] packet)
    {
        T.True(PacketParser.TryParse(packet, out var info), "测试包应可解析");
        return info;
    }

    public static void Tracker_FirstData_And_Responded()
    {
        var tracker = new ConnectionTracker();
        var syn = Parse(Pkt.Outbound(Array.Empty<byte>(), flags: 0x02, seq: 1, ack: 0));
        tracker.OnOutbound(syn, 1000, null, StrategyKind.Direct);

        var key = LocalDPI.Core.Engine.FlowKey.Create(
            true, syn.IsIpv6, syn.Src.GetBytes(), syn.SrcPort, syn.Dst.GetBytes(), syn.DstPort);
        T.True(tracker.IsFirstData(key), "SYN 后仍算首数据未到");

        var data = Parse(Pkt.Outbound(Pkt.Ascii("x"), flags: 0x18, seq: 2, ack: 1));
        tracker.OnOutbound(data, 1010, "host.test", StrategyKind.SplitMid);
        T.False(tracker.IsFirstData(key), "首数据已记录");
        T.Eq(1, tracker.FlowCount, "一条流");

        var synAck = Parse(Pkt.Inbound(Array.Empty<byte>(), flags: 0x12, seq: 9, ack: 3));
        T.True(tracker.OnInbound(synAck, 1005) == null, "SYN-ACK 无信号");

        var resp = Parse(Pkt.Inbound(Pkt.Ascii("HTTP"), flags: 0x18, seq: 9, ack: 3));
        var signal = tracker.OnInbound(resp, 1020);
        T.True(signal.HasValue, "应有信号");
        T.Eq(FlowSignalKind.Responded, signal!.Value.Kind, "Responded");
        T.Eq("host.test", signal.Value.Host, "带主机名");
        T.Eq(StrategyKind.SplitMid, signal.Value.Strategy, "带策略");
        T.Eq(0, tracker.FlowCount, "信号后移除");
    }

    public static void Tracker_Blocked_After_Hello()
    {
        var tracker = new ConnectionTracker();
        var syn = Parse(Pkt.Outbound(Array.Empty<byte>(), flags: 0x02, seq: 1, ack: 0));
        tracker.OnOutbound(syn, 1000, null, StrategyKind.Direct);
        var data = Parse(Pkt.Outbound(Pkt.Ascii("hello"), flags: 0x18, seq: 2, ack: 1));
        tracker.OnOutbound(data, 1010, "blocked.test", StrategyKind.FakeBadChecksum);

        var rst = Parse(Pkt.Inbound(Array.Empty<byte>(), flags: 0x14, seq: 9, ack: 3));
        var signal = tracker.OnInbound(rst, 1015);
        T.True(signal.HasValue, "RST 应有信号");
        T.Eq(FlowSignalKind.BlockedAfterHello, signal!.Value.Kind, "BlockedAfterHello");
        T.Eq("blocked.test", signal.Value.Host, "主机名");
        T.Eq(StrategyKind.FakeBadChecksum, signal.Value.Strategy, "策略");
    }

    public static void Tracker_SynTimeout_And_Idle()
    {
        var tracker = new ConnectionTracker(synTimeoutMs: 3000, responseTimeoutMs: 3000, idleTimeoutMs: 10000);
        var syn = Parse(Pkt.Outbound(Array.Empty<byte>(), flags: 0x02, seq: 1, ack: 0));
        tracker.OnOutbound(syn, 1000, null, StrategyKind.Direct);

        var signals = tracker.Sweep(3999);
        T.Eq(0, signals.Count, "未到超时");

        signals = tracker.Sweep(4000);
        T.Eq(1, signals.Count, "SYN 超时");
        T.Eq(FlowSignalKind.SynTimeout, signals[0].Kind, "SynTimeout");
        T.Eq(0, tracker.FlowCount, "超时后移除");
    }

    public static void Tracker_Idle_Flow_Cleaned()
    {
        var tracker = new ConnectionTracker(synTimeoutMs: 3000, responseTimeoutMs: 3000, idleTimeoutMs: 10000);
        var syn = Parse(Pkt.Outbound(Array.Empty<byte>(), flags: 0x02, seq: 1, ack: 0));
        tracker.OnOutbound(syn, 1000, null, StrategyKind.Direct);
        var synAck = Parse(Pkt.Inbound(Array.Empty<byte>(), flags: 0x12, seq: 9, ack: 2));
        tracker.OnInbound(synAck, 1005);

        var signals = tracker.Sweep(1000 + 11000);
        T.Eq(0, signals.Count, "静默关闭不产生信号");
        T.Eq(0, tracker.FlowCount, "空闲流被清理");
    }

    public static void Tracker_Cached_Plan()
    {
        var tracker = new ConnectionTracker();
        var data = Parse(Pkt.Outbound(Pkt.Ascii("abc"), flags: 0x18, seq: 10, ack: 1));
        var key = LocalDPI.Core.Engine.FlowKey.Create(
            true, data.IsIpv6, data.Src.GetBytes(), data.SrcPort, data.Dst.GetBytes(), data.DstPort);

        T.True(tracker.IsFirstData(key), "未知流视为首数据");
        tracker.OnOutbound(data, 1000, "h", StrategyKind.SplitMid);
        var plan = ConnectionPlan.Create(false, Array.Empty<PlannedSegment>(),
            new[] { new PlannedSegment { PayloadRelOffset = 0, PayloadLength = 1 } });
        tracker.CachePlan(key, plan, 10, 3);

        T.True(ReferenceEquals(plan, tracker.GetCachedPlan(key, 10, 3)), "命中缓存");
        T.True(tracker.GetCachedPlan(key, 11, 3) == null, "序号不同不命中");
        T.True(tracker.GetCachedPlan(key, 10, 4) == null, "长度不同不命中");
    }

    public static void StateMachine_Resolve_Advance_Wrap()
    {
        var dir = Path.Combine(Path.GetTempPath(), "localdpi-state-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var store = new LearningStore(Path.Combine(dir, "l.json"));
        var states = new HostStateMachine();

        T.Eq(StrategyKind.Direct, states.Resolve("a.test", store, 1000), "新主机 Direct");

        var next = states.Advance("a.test", StrategyKind.Direct);
        T.Eq(StrategyKind.SplitEarly, next, "推进一档");
        T.Eq(StrategyKind.SplitEarly, states.Resolve("a.test", store, 1001), "状态保持");

        states.OnSuccess("a.test", StrategyKind.SplitEarly);
        T.Eq(StrategyKind.SplitEarly, states.Resolve("a.test", store, 1002), "成功固化");

        // 阶梯回绕
        var s = StrategyKind.FakeLowTtl;
        T.Eq(StrategyKind.Direct, StrategyLadder.Next(s), "回绕");
    }

    public static void StateMachine_Uses_Learning_Store()
    {
        var dir = Path.Combine(Path.GetTempPath(), "localdpi-state2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var store = new LearningStore(Path.Combine(dir, "l.json"));
        store.Record("learned.test", StrategyKind.OutOfOrder, 5000);

        var states = new HostStateMachine();
        T.Eq(StrategyKind.OutOfOrder, states.Resolve("learned.test", store, 6000), "恢复已学策略");
        T.Eq(StrategyKind.Direct, states.Resolve("fresh.test", store, 6000), "新主机 Direct");

        // 会话内：状态机保留当前档位（不因库过期而在运行中跳变）
        T.Eq(StrategyKind.OutOfOrder,
            states.Resolve("learned.test", store, 6000 + 8 * 24 * 3600_000L),
            "会话内保持已推进档位");

        // 重启（新实例）+ 记录已过期 → 回退 Direct
        var restarted = new HostStateMachine();
        T.Eq(StrategyKind.Direct,
            restarted.Resolve("learned.test", store, 6000 + 8 * 24 * 3600_000L),
            "过期回退");
    }

    public static void StateMachine_CaseInsensitive_Host()
    {
        var dir = Path.Combine(Path.GetTempPath(), "localdpi-state3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var store = new LearningStore(Path.Combine(dir, "l.json"));
        var states = new HostStateMachine();
        states.Resolve("Case.Test", store, 1000);
        states.Advance("case.test", StrategyKind.Direct);
        T.Eq(StrategyKind.SplitEarly, states.Resolve("CASE.test", store, 1001), "主机名大小写不敏感");
    }
}
