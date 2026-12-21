using LocalDPI.Core.Strategy;

namespace LocalDPI.Core.Engine;

/// <summary>
/// 按主机维护当前策略档位：新主机从学习库（若未过期）或 Direct 开始，
/// 失败推进到下一档（末尾回绕），成功固化。
/// </summary>
public sealed class HostStateMachine
{
    private readonly Dictionary<string, StrategyKind> _current = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>解析该主机当前应使用的策略（必要时从学习库恢复）。</summary>
    public StrategyKind Resolve(string host, Learning.LearningStore store, long nowMs)
    {
        if (_current.TryGetValue(host, out var cached))
        {
            return cached;
        }

        StrategyKind learned = store.TryGet(host, nowMs, out var stored) ? stored : StrategyKind.Direct;
        _current[host] = learned;
        return learned;
    }

    /// <summary>某策略失败后推进到下一档，返回新档位。</summary>
    public StrategyKind Advance(string host, StrategyKind failed)
    {
        var next = StrategyLadder.Next(failed);
        _current[host] = next;
        return next;
    }

    /// <summary>成功：固化该档位。</summary>
    public void OnSuccess(string host, StrategyKind strategy) => _current[host] = strategy;

    public bool TryGetCurrent(string host, out StrategyKind strategy) =>
        _current.TryGetValue(host, out strategy);

    public int Count => _current.Count;

    public void Clear() => _current.Clear();
}
