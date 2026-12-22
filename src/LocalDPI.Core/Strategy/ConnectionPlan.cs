namespace LocalDPI.Core.Strategy;

/// <summary>
/// 计划发送的一个 TCP 段（相对原始包载荷的范围与变换参数）。
/// </summary>
public readonly struct PlannedSegment
{
    /// <summary>载荷内相对偏移。</summary>
    public int PayloadRelOffset { get; init; }

    /// <summary>载荷长度。</summary>
    public int PayloadLength { get; init; }

    /// <summary>相对原包 SeqNum 的序号增量。</summary>
    public uint SeqAdjust { get; init; }

    /// <summary>true 时故意破坏 TCP 校验和。</summary>
    public bool CorruptChecksum { get; init; }

    /// <summary>覆盖 TTL/跳数；0 表示沿用原值。</summary>
    public int TtlOverride { get; init; }

    /// <summary>非空时用它替换该段载荷（长度必须等于 PayloadLength）。</summary>
    public byte[]? Replacement { get; init; }
}

/// <summary>
/// 对一个首数据包的完整处置方案：
/// 先发 Prepend（fake 包），若 Replace 非空则以 Replace 替代原包，否则原样放行。
/// </summary>
public sealed class ConnectionPlan
{
    public static readonly ConnectionPlan Pass = new(
        passOriginal: true,
        Array.Empty<PlannedSegment>(),
        Array.Empty<PlannedSegment>());

    /// <summary>
    /// 暂扣（既不放行也不替换）：用于等待不完整 ClientHello 合并。
    /// </summary>
    public static readonly ConnectionPlan Hold = new(
        passOriginal: false,
        Array.Empty<PlannedSegment>(),
        Array.Empty<PlannedSegment>());

    private ConnectionPlan(bool passOriginal, PlannedSegment[] prepend, PlannedSegment[] replace, int delayMs = 0)
    {
        PassOriginal = passOriginal;
        Prepend = prepend;
        Replace = replace;
        DelayMs = delayMs;
    }

    public bool PassOriginal { get; }

    /// <summary>
    /// 延迟分片（毫秒）：&gt;0 时 Replace 的第一段立即发送，
    /// 其余段暂扣 DelayMs 后由延迟线程补发（0 = 全部立即发送）。
    /// </summary>
    public int DelayMs { get; }

    /// <summary>在原包（或 Replace 段）之前额外发送的段，用于 fake 包。</summary>
    public IReadOnlyList<PlannedSegment> Prepend { get; }

    /// <summary>非空时替代原包的段序列（顺序即发送顺序）。</summary>
    public IReadOnlyList<PlannedSegment> Replace { get; }

    public static ConnectionPlan Create(bool passOriginal, PlannedSegment[] prepend, PlannedSegment[] replace) =>
        new(passOriginal, prepend, replace);

    public static ConnectionPlan Create(
        bool passOriginal, PlannedSegment[] prepend, PlannedSegment[] replace, int delayMs) =>
        new(passOriginal, prepend, replace, delayMs);

    public bool IsPassThrough => PassOriginal && Prepend.Count == 0 && Replace.Count == 0;
}
