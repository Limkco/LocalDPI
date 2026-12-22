namespace LocalDPI.Core.Strategy;

/// <summary>
/// 策略档位。顺序即默认尝试阶梯（Direct 为基线）。
/// </summary>
public enum StrategyKind
{
    /// <summary>直连：原样放行。</summary>
    Direct,

    /// <summary>ClientHello/请求首字节分片：第 1 字节单独成段。</summary>
    SplitEarly,

    /// <summary>载荷中部分片。</summary>
    SplitMid,

    /// <summary>在 SNI/Host 结束处分片。</summary>
    SplitAfterSni,

    /// <summary>延迟分片：SNI 中点切分，第二段延迟 50ms 发送（对抗跨段重组型干扰）。</summary>
    SplitDelay50,

    /// <summary>延迟分片：第二段延迟 200ms。</summary>
    SplitDelay200,

    /// <summary>延迟分片：第二段延迟 500ms。</summary>
    SplitDelay500,

    /// <summary>乱序发送：后半段先发。</summary>
    OutOfOrder,

    /// <summary>SNI/Host 大小写随机化改写。</summary>
    SniCaseRandomize,

    /// <summary>发送一份校验和损坏的重复段（fake 包）。</summary>
    FakeBadChecksum,

    /// <summary>发送一份低 TTL 且校验和损坏的重复段（fake 包）。</summary>
    FakeLowTtl,
}

public static class StrategyLadder
{
    /// <summary>默认阶梯：新主机从 Direct 开始，失败后依次推进，末尾回绕。</summary>
    public static readonly StrategyKind[] Default =
    {
        StrategyKind.Direct,
        StrategyKind.SplitEarly,
        StrategyKind.SplitMid,
        StrategyKind.SplitAfterSni,
        StrategyKind.SplitDelay50,
        StrategyKind.SplitDelay200,
        StrategyKind.SplitDelay500,
        StrategyKind.OutOfOrder,
        StrategyKind.SniCaseRandomize,
        StrategyKind.FakeBadChecksum,
        StrategyKind.FakeLowTtl,
    };

    public static int IndexOf(StrategyKind kind)
    {
        int i = Array.IndexOf(Default, kind);
        return i < 0 ? 0 : i;
    }

    public static StrategyKind Next(StrategyKind kind) =>
        Default[(IndexOf(kind) + 1) % Default.Length];

    public static string ToName(StrategyKind kind) => kind.ToString();

    public static StrategyKind FromName(string? name) =>
        Enum.TryParse(name, ignoreCase: true, out StrategyKind kind) && Enum.IsDefined(kind)
            ? kind
            : StrategyKind.Direct;
}
