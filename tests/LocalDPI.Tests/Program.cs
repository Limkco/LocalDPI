using System.Diagnostics;
using LocalDPI.Tests;

var tests = new List<(string Name, Func<Task> Run)>();

void Add(string name, Action run) => tests.Add((name, () =>
{
    run();
    return Task.CompletedTask;
}));

void AddAsync(string name, Func<Task> run) => tests.Add((name, run));

// —— 包解析 ——
Add("解析/IPv4 基本", PacketParseTests.Ipv4_Basic);
Add("解析/IPv4 总长与缓冲一致", PacketParseTests.Ipv4_TotalLength_Matches_Buffer);
Add("解析/IPv4 拒绝垃圾数据", PacketParseTests.Ipv4_Rejects_Garbage);
Add("解析/IPv4 拒绝截断总长", PacketParseTests.Ipv4_Rejects_TruncatedTotalLength);
Add("解析/IPv4 拒绝小 IHL", PacketParseTests.Ipv4_Rejects_SmallIhl);
Add("解析/IPv4 选项头", PacketParseTests.Ipv4_Options_Parsed);
Add("解析/IPv4 分片无 L4(MF)", PacketParseTests.Ipv4_Fragment_HasNoL4);
Add("解析/IPv4 分片偏移无 L4", PacketParseTests.Ipv4_FragmentOffset_HasNoL4);
Add("解析/IPv6 基本", PacketParseTests.Ipv6_Basic);
Add("解析/IPv6 扩展头", PacketParseTests.Ipv6_HopByHop_Extension);
Add("解析/TCP 非法 dataOffset", PacketParseTests.Tcp_Rejects_BadDataOffset);
Add("解析/UDP 基本", PacketParseTests.Udp_Parse);
Add("解析/UDP 长度非法", PacketParseTests.Udp_Rejects_SmallLength);
Add("解析/FlowKey 方向归一", PacketParseTests.FlowKey_Normalizes_Direction);

// —— 校验和 ——
Add("校验和/IPv4 头已知向量", ChecksumTests.Ipv4_Header_KnownVector);
Add("校验和/IPv4 头往返", ChecksumTests.Ipv4_Header_Validate_Roundtrip);
Add("校验和/TCP v4 已知向量", ChecksumTests.TcpV4_KnownVector);
Add("校验和/TCP SYN 已知向量", ChecksumTests.TcpV4_Syn_KnownVector);
Add("校验和/TCP v6 已知向量", ChecksumTests.TcpV6_KnownVector);
Add("校验和/UDP v4 已知向量", ChecksumTests.UdpV4_KnownVector);
Add("校验和/UDP v6 已知向量", ChecksumTests.UdpV6_KnownVector);
Add("校验和/构造包 v4 有效", ChecksumTests.BuiltPacket_Checksums_Valid);
Add("校验和/构造包 v6 有效", ChecksumTests.BuiltPacketV6_Checksum_Valid);
Add("校验和/破坏后不匹配", ChecksumTests.Corrupt_ChangesResult);

// —— TLS SNI ——
Add("SNI/解析成功", TlsSniTests.Parses_Sni);
Add("SNI/保留原始大小写", TlsSniTests.Parses_Sni_CaseInsensitiveRanges);
Add("SNI/无扩展", TlsSniTests.No_Sni_Extension);
Add("SNI/非握手拒绝", TlsSniTests.Not_Handshake);
Add("SNI/截断 NeedMore", TlsSniTests.Truncated_NeedMore);
Add("SNI/增量喂入", TlsSniTests.Incremental_Feed);
Add("SNI/record 长度辅助", TlsSniTests.Record_Length_Helper);
Add("SNI/损坏扩展", TlsSniTests.Malformed_Extension);
Add("SNI/空主机名", TlsSniTests.Empty_Sni_Rejected);

// —— HTTP Host ——
Add("HTTP/解析 Host", HttpHostTests.Parses_Host);
Add("HTTP/大小写不敏感", HttpHostTests.Host_CaseInsensitive);
Add("HTTP/去端口", HttpHostTests.Host_With_Port_Stripped);
Add("HTTP/IPv6 带端口", HttpHostTests.Host_Ipv6_With_Port);
Add("HTTP/缺失 Host", HttpHostTests.Missing_Host);
Add("HTTP/HTTP2 preface", HttpHostTests.Http2_Preface_Not_Request);
Add("HTTP/非 HTTP 数据", HttpHostTests.Not_Http_At_All);
Add("HTTP/空 Host 值", HttpHostTests.Empty_Value_Rejected);
Add("HTTP/主机名规范化", HttpHostTests.Normalize_Host);

// —— 策略计划 ——
Add("策略/Direct 放行", StrategyPlanTests.Direct_Passes_Through);
Add("策略/首字节分片", StrategyPlanTests.SplitEarly_TwoSegments);
Add("策略/中部分片", StrategyPlanTests.SplitMid_TwoSegments);
Add("策略/SNI 结束处分片", StrategyPlanTests.SplitAfterSni_Splits_At_Sni_End);
Add("策略/无 SNI 回退中点", StrategyPlanTests.SplitAfterSni_Without_Range_Falls_Back_Mid);
Add("策略/乱序先发尾段", StrategyPlanTests.OutOfOrder_Tail_First);
Add("策略/fake 坏校验和", StrategyPlanTests.FakeBadChecksum_Prepends_And_Passes);
Add("策略/fake 低 TTL", StrategyPlanTests.FakeLowTtl_With_Ttl1);
Add("策略/SNI 改写仅限范围", StrategyPlanTests.SniCaseRandomize_Rewrites_Only_Sni);
Add("策略/SNI 改写确定性", StrategyPlanTests.SniCaseRandomize_Deterministic_By_Seed);
Add("策略/过短载荷回退", StrategyPlanTests.Short_Payload_Falls_Back_To_Pass);
Add("策略/阶梯完整性", StrategyPlanTests.Ladder_Covers_All_Strategies);
Add("策略/延迟分片计划", StrategyPlanTests.SplitDelay_Sets_Delay_And_Sni_Midpoint);

// —— 包变换 ——
Add("变换/分段重算校验和", PacketTransformTests.Split_Segment_Recomputes_Checksums);
Add("变换/第二段序号推进", PacketTransformTests.Second_Segment_Seq_Advances);
Add("变换/fake 破坏校验和", PacketTransformTests.Fake_Segment_Corrupts_Checksum);
Add("变换/破坏不等价", PacketTransformTests.Fake_Segment_Corruption_Not_Equivalent);
Add("变换/低 TTL", PacketTransformTests.LowTtl_Override);
Add("变换/替换载荷", PacketTransformTests.Replacement_Payload);
Add("变换/IPv6 分段", PacketTransformTests.Ipv6_Segment);
Add("变换/越界拒绝", PacketTransformTests.Rejects_OutOfRange);

// —— 连接跟踪 ——
Add("跟踪/首数据与响应", TrackerAndStateTests.Tracker_FirstData_And_Responded);
Add("跟踪/首数据后 RST", TrackerAndStateTests.Tracker_Blocked_After_Hello);
Add("跟踪/SYN 超时与空闲", TrackerAndStateTests.Tracker_SynTimeout_And_Idle);
Add("跟踪/空闲流清理", TrackerAndStateTests.Tracker_Idle_Flow_Cleaned);
Add("跟踪/计划缓存", TrackerAndStateTests.Tracker_Cached_Plan);

// —— 状态机 ——
Add("状态机/推进与回绕", TrackerAndStateTests.StateMachine_Resolve_Advance_Wrap);
Add("状态机/学习库恢复", TrackerAndStateTests.StateMachine_Uses_Learning_Store);
Add("状态机/主机名大小写", TrackerAndStateTests.StateMachine_CaseInsensitive_Host);

// —— 引擎端到端 ——
Add("引擎/成功学习 Direct", EngineTests.Success_Learns_Direct);
Add("引擎/RST 后切换档位", EngineTests.Rst_After_Hello_Advances_Strategy);
Add("引擎/超时循环全档回绕", EngineTests.Timeout_Advances_And_Cycles);
Add("引擎/SYN 超时无主机", EngineTests.Syn_Timeout_No_Host);
Add("引擎/SYN 阶段 RST", EngineTests.Handshake_Rst_No_Host);
Add("引擎/HTTP 流学习", EngineTests.Http_Flow_Learns_Host);
Add("引擎/重启恢复已学策略", EngineTests.Learned_Strategy_Restored_After_Restart);
Add("引擎/无 SNI 不学习", EngineTests.No_Sni_Hello_Stays_Direct);
Add("引擎/重传复用缓存计划", EngineTests.Retransmit_Reuses_Cached_Plan);
Add("引擎/重传复用分片计划", EngineTests.Retransmit_Reuses_Cached_Split_Plan);

// —— 学习持久化 ——
Add("学习/读写往返", LearningTests.Roundtrip);
Add("学习/JSON 仅三项字段", LearningTests.Json_Has_Only_Three_Fields);
Add("学习/过期回退", LearningTests.Expiry_Falls_Back);
Add("学习/同主机覆盖", LearningTests.Overwrite_Same_Host);
Add("学习/大小写不敏感", LearningTests.CaseInsensitive_Lookup);
Add("学习/清除", LearningTests.Clear);
Add("学习/损坏文件容忍", LearningTests.Corrupt_File_Tolerated);
Add("学习/快照排序", LearningTests.Snapshot_Sorted);
Add("学习/未知策略名", LearningTests.Unknown_Strategy_Name_Defaults_Direct);
Add("学习/新档位往返与旧记录兼容", LearningTests.New_Strategy_Names_Roundtrip);

// —— 延迟调度器 ——
Add("调度器/未到期不出", DelaySchedulerTests.Not_Due_Before_Time);
Add("调度器/按流丢弃", DelaySchedulerTests.DropForFlow_Only_Target);
Add("调度器/超龄丢弃", DelaySchedulerTests.MaxAge_Discards_Stale);
Add("调度器/顺序与清空", DelaySchedulerTests.Ordering_And_Clear);

// —— 引擎诊断与信号窗口 ——
Add("引擎/晚到 RST 不判阻断", EngineTests.Late_Rst_After_Hello_Not_Blocked);
Add("引擎/FlowKey 四元组描述", EngineTests.FlowKey_Describe_Formats_Endpoints);

// —— 驱动清理决策 ——
Add("驱动清理/服务名仅精确匹配", DriverCleanupTests.ServiceName_Only_Exact_WinDivert);
Add("驱动清理/他人占用优先", DriverCleanupTests.Decide_Others_Detected_Wins);
Add("驱动清理/无占用状态矩阵", DriverCleanupTests.Decide_No_Users_Matrix);
Add("驱动清理/决策只依赖入参", DriverCleanupTests.Decide_Requires_Explicit_Values);
Add("驱动清理/服务状态结构体36字节", DriverCleanupTests.ServiceStatusProcess_Size_Is_36);

// —— DNS 模块 ——
Add("DNS/解析查询", DnsMessageTests.Parse_Query_Ok);
Add("DNS/拒绝响应与畸形", DnsMessageTests.Parse_Rejects_Response_And_Malformed);
Add("DNS/构造响应往返", DnsMessageTests.BuildResponse_Roundtrip);
Add("DNS/提取 A 与 AAAA", DnsMessageTests.ParseAnswers_Extracts_A_And_Aaaa);
Add("DNS/事务 ID 回写", DnsMessageTests.WithId_Rewrites_Transaction_Id);
Add("DNS/常见类型过滤", DnsMessageTests.IsCommonType_Filters);
Add("DNS/缓存命中与过期", DnsCacheTests.Set_Get_Hit_And_Expire);
Add("DNS/缓存 TTL 封顶", DnsCacheTests.Ttl_Cap_And_Min_Recording);
Add("DNS/缓存类型隔离", DnsCacheTests.Types_And_Names_Isolated);
Add("DNS/缓存容量与清空", DnsCacheTests.MaxEntries_Evicts_And_Clear);
Add("DNS/上游 DoH 校验", DnsUpstreamTests.Doh_Valid_And_Normalized);
Add("DNS/上游拒绝明文", DnsUpstreamTests.Http_Rejected);
Add("DNS/上游 UDP 与端口", DnsUpstreamTests.Udp_Ip_And_Port);
Add("DNS/上游非法输入", DnsUpstreamTests.Invalid_Rejected);
Add("DNS/预置全部有效", DnsUpstreamTests.Presets_All_Valid);
AddAsync("DNS/成功与缓存", DnsResolverTests.Success_Returns_And_Caches);
AddAsync("DNS/超时回退放行", DnsResolverTests.Timeout_Falls_Back_To_Original);
AddAsync("DNS/上游错误回退", DnsResolverTests.Transport_Error_Falls_Back);
AddAsync("DNS/其他类型透传", DnsResolverTests.Other_Types_Passthrough_Without_Upstream);
AddAsync("DNS/畸形查询回退", DnsResolverTests.Malformed_Query_Falls_Back);
AddAsync("DNS/空答案不缓存", DnsResolverTests.Empty_Answer_Falls_Back_And_Not_Cached);
Add("DNS/回注包 v4 互换", DnsResponsePacketTests.Build_V4_Swaps_Endpoints_And_Replaces_Payload);
Add("DNS/回注包 v6 互换", DnsResponsePacketTests.Build_V6_Swaps_Endpoints);
Add("DNS/回注包拒绝非 UDP", DnsResponsePacketTests.Rejects_Non_Udp_And_Malformed);

// —— 运行 ——
int passed = 0;
var failed = new List<(string Name, string Error)>();
var sw = Stopwatch.StartNew();

foreach (var (name, run) in tests)
{
    try
    {
        run().GetAwaiter().GetResult();
        passed++;
        Console.WriteLine($"[PASS] {name}");
    }
    catch (Exception ex)
    {
        failed.Add((name, ex.Message));
        Console.WriteLine($"[FAIL] {name}");
        Console.WriteLine($"       {ex.GetType().Name}: {ex.Message}");
        if (ex is not AssertionException)
        {
            Console.WriteLine(ex.StackTrace);
        }
    }
}

sw.Stop();
Console.WriteLine();
Console.WriteLine($"合计 {tests.Count} 项：通过 {passed}，失败 {failed.Count}，耗时 {sw.ElapsedMilliseconds} ms");

if (failed.Count > 0)
{
    Console.WriteLine("失败用例：");
    foreach (var (name, error) in failed)
    {
        Console.WriteLine($"  - {name}: {error}");
    }
}

return failed.Count == 0 ? 0 : 1;
