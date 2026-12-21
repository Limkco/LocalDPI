using System.Text.Json;
using System.Text.Json.Serialization;
using LocalDPI.Core.Strategy;

namespace LocalDPI.Core.Learning;

/// <summary>GUI 展示用的学习记录视图（同样只有三项）。</summary>
public readonly record struct LearningView(string Host, string Strategy, long TimeUtcMs);

/// <summary>
/// 策略学习持久化：每条记录只存 主机名 + 策略 + 时间 三项，存本地 JSON 文件，
/// 重启恢复，超过 TTL（默认 7 天）过期回退。
/// </summary>
public sealed class LearningStore
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromDays(7);

    private sealed class Entry
    {
        [JsonPropertyName("Host")]
        public string Host { get; set; } = string.Empty;

        [JsonPropertyName("Strategy")]
        public string Strategy { get; set; } = string.Empty;

        [JsonPropertyName("TimeUtcMs")]
        public long TimeUtcMs { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly string _path;
    private readonly TimeSpan _ttl;
    private readonly object _sync = new();
    private readonly Dictionary<string, (StrategyKind Strategy, long TimeMs)> _entries =
        new(StringComparer.OrdinalIgnoreCase);

    public LearningStore(string path, TimeSpan? ttl = null)
    {
        _path = path;
        _ttl = ttl ?? DefaultTtl;
    }

    public string Path => _path;

    /// <summary>从文件加载（文件不存在或损坏时静默忽略）。</summary>
    public void Load()
    {
        lock (_sync)
        {
            _entries.Clear();
            try
            {
                if (!File.Exists(_path))
                {
                    return;
                }

                string json = File.ReadAllText(_path);
                var list = JsonSerializer.Deserialize<List<Entry>>(json, JsonOptions);
                if (list == null)
                {
                    return;
                }

                // 过期判定统一放在 TryGet（读取时用调用方时钟），加载只做基本校验
                foreach (var e in list)
                {
                    if (string.IsNullOrWhiteSpace(e.Host))
                    {
                        continue;
                    }

                    var strategy = StrategyLadder.FromName(e.Strategy);
                    _entries[e.Host] = (strategy, e.TimeUtcMs);
                }
            }
            catch
            {
                // 损坏的学习文件不应影响启动
            }
        }
    }

    /// <summary>查询未过期的已学策略；过期条目会被移除。</summary>
    public bool TryGet(string host, long nowMs, out StrategyKind strategy)
    {
        lock (_sync)
        {
            if (_entries.TryGetValue(host, out var entry))
            {
                if (nowMs - entry.TimeMs <= _ttl.TotalMilliseconds)
                {
                    strategy = entry.Strategy;
                    return true;
                }

                _entries.Remove(host);
            }

            strategy = StrategyKind.Direct;
            return false;
        }
    }

    /// <summary>记录（或刷新）某主机的有效策略并立即落盘。</summary>
    public void Record(string host, StrategyKind strategy, long nowMs)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return;
        }

        lock (_sync)
        {
            _entries[host] = (strategy, nowMs);
            SaveLocked();
        }
    }

    /// <summary>清空全部学习记录并落盘。</summary>
    public void Clear()
    {
        lock (_sync)
        {
            _entries.Clear();
            SaveLocked();
        }
    }

    /// <summary>快照（按主机名排序），供 GUI 查看。</summary>
    public IReadOnlyList<LearningView> Snapshot()
    {
        lock (_sync)
        {
            return _entries
                .Select(kv => new LearningView(kv.Key, StrategyLadder.ToName(kv.Value.Strategy), kv.Value.TimeMs))
                .OrderBy(v => v.Host, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>原子写盘（临时文件 + 替换）。</summary>
    public void Save()
    {
        lock (_sync)
        {
            SaveLocked();
        }
    }

    private void SaveLocked()
    {
        try
        {
            string? dir = System.IO.Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var list = _entries
                .Select(kv => new Entry
                {
                    Host = kv.Key,
                    Strategy = StrategyLadder.ToName(kv.Value.Strategy),
                    TimeUtcMs = kv.Value.TimeMs,
                })
                .OrderBy(e => e.Host, StringComparer.OrdinalIgnoreCase)
                .ToList();

            string json = JsonSerializer.Serialize(list, JsonOptions);
            string tmp = _path + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, _path, overwrite: true);
        }
        catch
        {
            // 落盘失败不影响运行（下次成功记录时会重试）
        }
    }
}
