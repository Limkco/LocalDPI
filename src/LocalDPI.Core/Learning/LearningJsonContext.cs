using System.Text.Json.Serialization;

namespace LocalDPI.Core.Learning;

/// <summary>学习记录磁盘条目：仅 主机名 + 策略 + 时间 三项。</summary>
public sealed class LearningRecordEntry
{
    [JsonPropertyName("Host")]
    public string Host { get; set; } = string.Empty;

    [JsonPropertyName("Strategy")]
    public string Strategy { get; set; } = string.Empty;

    [JsonPropertyName("TimeUtcMs")]
    public long TimeUtcMs { get; set; }
}

/// <summary>
/// System.Text.Json 源生成上下文：避免反射序列化，保证 PublishTrimmed 裁剪安全。
/// </summary>
[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(List<LearningRecordEntry>))]
public sealed partial class LearningJsonContext : JsonSerializerContext
{
}
