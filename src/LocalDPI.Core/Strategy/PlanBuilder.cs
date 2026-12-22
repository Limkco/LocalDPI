namespace LocalDPI.Core.Strategy;

/// <summary>
/// 按策略档位把首数据包（TLS ClientHello 或 HTTP 请求）转换为发送计划。
/// 全部为纯函数，可单元测试。
/// </summary>
public static class PlanBuilder
{
    /// <summary>
    /// 构建发送计划。
    /// </summary>
    /// <param name="payload">TCP 载荷（完整 ClientHello 或 HTTP 请求）。</param>
    /// <param name="strategy">策略档位。</param>
    /// <param name="targetStart">SNI/Host 字节范围起始（-1 = 未知）。</param>
    /// <param name="targetEnd">SNI/Host 字节范围结束（半开区间，-1 = 未知）。</param>
    /// <param name="seed">SNI 大小写随机化的确定性种子。</param>
    public static ConnectionPlan Build(
        ReadOnlySpan<byte> payload,
        StrategyKind strategy,
        int targetStart,
        int targetEnd,
        int seed)
    {
        int len = payload.Length;

        // 载荷太短时除 Direct 外一律回退直连
        if (strategy != StrategyKind.Direct && len < 4)
        {
            return ConnectionPlan.Pass;
        }

        switch (strategy)
        {
            case StrategyKind.Direct:
                return ConnectionPlan.Pass;

            case StrategyKind.SplitEarly:
                return Split(payload, 1);

            case StrategyKind.SplitMid:
                return Split(payload, len / 2);

            case StrategyKind.SplitAfterSni:
            {
                if (targetEnd > 0 && targetEnd < len - 1 && targetEnd >= 4)
                {
                    return Split(payload, targetEnd);
                }

                return Split(payload, len / 2);
            }

            case StrategyKind.SplitDelay50:
                return SplitDelayed(payload, targetStart, targetEnd, 50);

            case StrategyKind.SplitDelay200:
                return SplitDelayed(payload, targetStart, targetEnd, 200);

            case StrategyKind.SplitDelay500:
                return SplitDelayed(payload, targetStart, targetEnd, 500);

            case StrategyKind.OutOfOrder:
            {
                int k = Math.Clamp(len / 2, 1, len - 1);
                // 发送顺序：先发 [k, len)（seq+k），再发 [0, k)
                var tail = new PlannedSegment
                {
                    PayloadRelOffset = k,
                    PayloadLength = len - k,
                    SeqAdjust = (uint)k,
                };
                var head = new PlannedSegment
                {
                    PayloadRelOffset = 0,
                    PayloadLength = k,
                    SeqAdjust = 0,
                };
                return ConnectionPlan.Create(false, Array.Empty<PlannedSegment>(), new[] { tail, head });
            }

            case StrategyKind.SniCaseRandomize:
            {
                if (targetStart < 0 || targetEnd <= targetStart || targetEnd > len)
                {
                    // 没有可用范围时回退中部分片
                    return Split(payload, len / 2);
                }

                var modified = payload.ToArray();
                ApplyCaseRandomization(modified, targetStart, targetEnd, seed);
                bool changed = !payload.SequenceEqual(modified.AsSpan());
                if (!changed)
                {
                    return Split(payload, len / 2);
                }

                var replace = new[]
                {
                    new PlannedSegment
                    {
                        PayloadRelOffset = 0,
                        PayloadLength = len,
                        SeqAdjust = 0,
                        Replacement = modified,
                    },
                };
                return ConnectionPlan.Create(false, Array.Empty<PlannedSegment>(), replace);
            }

            case StrategyKind.FakeBadChecksum:
            {
                var fake = new[]
                {
                    new PlannedSegment
                    {
                        PayloadRelOffset = 0,
                        PayloadLength = len,
                        SeqAdjust = 0,
                        CorruptChecksum = true,
                    },
                };
                return ConnectionPlan.Create(true, fake, Array.Empty<PlannedSegment>());
            }

            case StrategyKind.FakeLowTtl:
            {
                var fake = new[]
                {
                    new PlannedSegment
                    {
                        PayloadRelOffset = 0,
                        PayloadLength = len,
                        SeqAdjust = 0,
                        CorruptChecksum = true,
                        TtlOverride = 1,
                    },
                };
                return ConnectionPlan.Create(true, fake, Array.Empty<PlannedSegment>());
            }

            default:
                return ConnectionPlan.Pass;
        }
    }

    /// <summary>
    /// 延迟分片：切割点取 SNI/Host 中点（干扰设备必须重组才能看到完整关键字），
    /// 第一段立即发送，第二段延迟 delayMs 由调度器补发。
    /// </summary>
    private static ConnectionPlan SplitDelayed(
        ReadOnlySpan<byte> payload, int targetStart, int targetEnd, int delayMs)
    {
        int len = payload.Length;
        int k;
        if (targetStart >= 4 && targetEnd > targetStart && targetEnd < len - 1)
        {
            k = targetStart + ((targetEnd - targetStart) / 2);
            if (k < 1)
            {
                k = 1;
            }

            if (k >= len)
            {
                k = len - 1;
            }
        }
        else
        {
            k = len / 2;
        }

        var plan = Split(payload, k);
        if (plan.IsPassThrough || plan.Replace.Count < 2)
        {
            return plan; // 切分失败时回退直连
        }

        return ConnectionPlan.Create(false, Array.Empty<PlannedSegment>(), plan.Replace.ToArray(), delayMs);
    }

    private static ConnectionPlan Split(ReadOnlySpan<byte> payload, int k)
    {
        if (k <= 0 || k >= payload.Length)
        {
            return ConnectionPlan.Pass;
        }

        var segments = new[]
        {
            new PlannedSegment { PayloadRelOffset = 0, PayloadLength = k, SeqAdjust = 0 },
            new PlannedSegment
            {
                PayloadRelOffset = k,
                PayloadLength = payload.Length - k,
                SeqAdjust = (uint)k,
            },
        };
        return ConnectionPlan.Create(false, Array.Empty<PlannedSegment>(), segments);
    }

    /// <summary>
    /// 确定性大小写随机化：线性同余生成逐字母翻转，保证至少翻转一个字母。
    /// </summary>
    internal static void ApplyCaseRandomization(byte[] payload, int start, int end, int seed)
    {
        uint state = unchecked((uint)seed) * 2654435761u + 0x9E3779B9u;
        bool changed = false;

        for (int i = start; i < end; i++)
        {
            byte c = payload[i];
            bool isLower = c >= 'a' && c <= 'z';
            bool isUpper = c >= 'A' && c <= 'Z';
            if (!isLower && !isUpper)
            {
                continue;
            }

            state = unchecked(state * 1664525u + 1013904223u);
            bool toUpper = (state & 1) == 1;
            if (isLower && toUpper)
            {
                payload[i] = (byte)(c - 32);
                changed = true;
            }
            else if (isUpper && !toUpper)
            {
                payload[i] = (byte)(c + 32);
                changed = true;
            }
        }

        if (changed)
        {
            return;
        }

        // 兜底：强制翻转范围内的第一个字母
        for (int i = start; i < end; i++)
        {
            byte c = payload[i];
            if (c >= 'a' && c <= 'z')
            {
                payload[i] = (byte)(c - 32);
                return;
            }

            if (c >= 'A' && c <= 'Z')
            {
                payload[i] = (byte)(c + 32);
                return;
            }
        }
    }
}
