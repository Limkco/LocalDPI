using System.Text.Json.Serialization;

namespace LocalDPI.App;

/// <summary>
/// AppConfig 的 System.Text.Json 源生成上下文（避免反射序列化，保证 PublishTrimmed 安全）。
/// </summary>
[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(AppConfig))]
internal sealed partial class ConfigJsonContext : JsonSerializerContext
{
}
