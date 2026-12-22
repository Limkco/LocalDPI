namespace LocalDPI.Core.Dns;

/// <summary>
/// 正/负 TTL 上限内的 DNS 结果缓存（key = 域名小写 + 类型）。
/// 线程安全；TTL 封顶 <see cref="MaxTtlSeconds"/>，条目数封顶 <see cref="MaxEntries"/>。
/// </summary>
public sealed class DnsCache
{
    private readonly object _lock = new();
    private readonly Dictionary<string, Entry> _entries = new();
    private readonly int _maxEntries;
    private readonly uint _maxTtlSeconds;

    public DnsCache(int maxEntries = 512, uint maxTtlSeconds = 300)
    {
        _maxEntries = Math.Max(1, maxEntries);
        _maxTtlSeconds = Math.Max(1, maxTtlSeconds);
    }

    /// <summary>TTL 上限（秒）：缓存任何记录不超过该时长。</summary>
    public uint MaxTtlSeconds => _maxTtlSeconds;

    private sealed class Entry
    {
        public required List<DnsRecord> Records;
        public long ExpiresAtMs;
    }

    /// <summary>命中返回记录（TTL 改写为剩余秒，至少 1）与剩余 TTL。</summary>
    public bool TryGet(string name, ushort type, long nowMs, out List<DnsRecord> records, out uint remainingTtlSeconds)
    {
        records = new List<DnsRecord>();
        remainingTtlSeconds = 0;
        lock (_lock)
        {
            if (!_entries.TryGetValue(Key(name, type), out var entry))
            {
                return false;
            }

            long remainingMs = entry.ExpiresAtMs - nowMs;
            if (remainingMs <= 0)
            {
                _entries.Remove(Key(name, type));
                return false;
            }

            uint remaining = (uint)Math.Max(1, (remainingMs + 999) / 1000);
            remainingTtlSeconds = remaining;
            records = entry.Records
                .Select(r => new DnsRecord(r.Type, r.Ip, remaining))
                .ToList();
            return true;
        }
    }

    /// <summary>写入缓存；TTL 取记录最小值并按上限封顶。</summary>
    public void Set(string name, ushort type, IReadOnlyList<DnsRecord> records, long nowMs)
    {
        if (records.Count == 0)
        {
            return;
        }

        uint minTtl = uint.MaxValue;
        foreach (var r in records)
        {
            uint t = r.Ttl > 0 ? r.Ttl : _maxTtlSeconds;
            minTtl = Math.Min(minTtl, t);
        }

        uint ttl = Math.Max(1, Math.Min(minTtl, _maxTtlSeconds));
        lock (_lock)
        {
            _entries[Key(name, type)] = new Entry
            {
                Records = records.ToList(),
                ExpiresAtMs = nowMs + (long)ttl * 1000,
            };

            while (_entries.Count > _maxEntries)
            {
                // 简单淘汰：移除枚举到的第一个（插入序近似最旧）
                foreach (var k in _entries.Keys)
                {
                    _entries.Remove(k);
                    break;
                }
            }
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _entries.Clear();
        }
    }

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _entries.Count;
            }
        }
    }

    private static string Key(string name, ushort type) =>
        name.TrimEnd('.').ToLowerInvariant() + "|" + type;
}
