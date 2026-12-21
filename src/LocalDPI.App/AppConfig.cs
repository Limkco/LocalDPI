using System.Text.Json;

namespace LocalDPI.App;

/// <summary>应用配置（当前仅 QUIC 阻断开关）。</summary>
public sealed class AppConfig
{
    public bool BlockQuic { get; set; } = true;

    public static AppConfig Load()
    {
        try
        {
            if (File.Exists(AppPaths.ConfigFile))
            {
                var cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(AppPaths.ConfigFile));
                if (cfg != null)
                {
                    return cfg;
                }
            }
        }
        catch
        {
            // 配置损坏时使用默认值
        }

        return new AppConfig();
    }

    public void Save()
    {
        try
        {
            AppPaths.Ensure();
            string tmp = AppPaths.ConfigFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, AppPaths.ConfigFile, overwrite: true);
        }
        catch
        {
            // 配置写入失败不致命
        }
    }
}
