using LocalDPI.Core.Engine;

namespace LocalDPI.Core.Engine;

/// <summary>
/// 延迟发送调度器（纯逻辑，时钟注入，可单元测试）。
/// 管理"到点才发送"的暂扣项：到期取出、按流丢弃（连接关闭/RST）、
/// 超龄强制清理（超时上限，防止暂扣项无限滞留）。
/// 线程安全；内部用列表（暂扣量 = 并发首数据连接数，量级小，线性扫描足够）。
/// </summary>
public sealed class DelayScheduler<T>
{
    private readonly struct Entry
    {
        public Entry(FlowKey key, T item, long dueMs, long createdMs)
        {
            Key = key;
            Item = item;
            DueMs = dueMs;
            CreatedMs = createdMs;
        }

        public FlowKey Key { get; }
        public T Item { get; }
        public long DueMs { get; }
        public long CreatedMs { get; }
    }

    private readonly object _sync = new();
    private readonly List<Entry> _items = new();
    private readonly Func<long> _clock;
    private readonly int _maxAgeMs;

    /// <param name="clockMs">时钟（unix 毫秒）；测试注入虚拟时钟。</param>
    /// <param name="maxAgeMs">暂扣项最大存活时间（超时上限，兜底丢弃）。</param>
    public DelayScheduler(Func<long> clockMs, int maxAgeMs = 2000)
    {
        _clock = clockMs;
        _maxAgeMs = maxAgeMs;
    }

    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _items.Count;
            }
        }
    }

    /// <summary>最早到期时间（无项时 null）。超龄项的 due 已过，会让调用方立即醒来清理。</summary>
    public long? NextDueMs
    {
        get
        {
            lock (_sync)
            {
                long? min = null;
                foreach (var e in _items)
                {
                    if (min == null || e.DueMs < min.Value)
                    {
                        min = e.DueMs;
                    }
                }

                return min;
            }
        }
    }

    /// <summary>入队：due = 当前时钟 + delayMs。</summary>
    public void Enqueue(FlowKey key, T item, long delayMs)
    {
        long now = _clock();
        lock (_sync)
        {
            _items.Add(new Entry(key, item, now + delayMs, now));
        }
    }

    /// <summary>
    /// 取出全部已到期项；同时丢弃超过 maxAgeMs 的超龄项（不返回）。
    /// </summary>
    public List<T> DrainDue()
    {
        long now = _clock();
        var due = new List<T>();
        lock (_sync)
        {
            for (int i = _items.Count - 1; i >= 0; i--)
            {
                var e = _items[i];
                if (now - e.CreatedMs > _maxAgeMs)
                {
                    _items.RemoveAt(i); // 超时上限：丢弃
                }
                else if (e.DueMs <= now)
                {
                    due.Add(e.Item);
                    _items.RemoveAt(i);
                }
            }
        }

        due.Reverse(); // 保持入队顺序
        return due;
    }

    /// <summary>丢弃某连接的全部暂扣项（连接 RST/FIN/关闭时调用）。返回丢弃数。</summary>
    public int DropForFlow(in FlowKey key)
    {
        lock (_sync)
        {
            int removed = 0;
            for (int i = _items.Count - 1; i >= 0; i--)
            {
                if (_items[i].Key.Equals(key))
                {
                    _items.RemoveAt(i);
                    removed++;
                }
            }

            return removed;
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _items.Clear();
        }
    }
}
