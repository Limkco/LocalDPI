namespace LocalDPI.App;

/// <summary>应用配置（QUIC 阻断开关 + DNS 模块）。</summary>
public sealed class AppConfig
{
    public bool BlockQuic { get; set; } = true;

    /// <summary>DNS 模块启用（拦截 53 并用自定义上游解析；关闭则完全放行）。</summary>
    public bool DnsEnabled { get; set; } = true;

    /// <summary>DNS 上游：DoH URL（https://…/dns-query）或 UDP IP（可带端口）。</summary>
    public string DnsUpstream { get; set; } = LocalDPI.Core.Dns.DnsUpstream.DefaultDoh;

    public static AppConfig Load()
    {
        try
        {
            if (File.Exists(AppPaths.ConfigFile))
            {
                var cfg = System.Text.Json.JsonSerializer.Deserialize(
                    File.ReadAllText(AppPaths.ConfigFile), ConfigJsonContext.Default.AppConfig);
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
            File.WriteAllText(
                tmp,
                System.Text.Json.JsonSerializer.Serialize(this, ConfigJsonContext.Default.AppConfig));
            File.Move(tmp, AppPaths.ConfigFile, overwrite: true);
        }
        catch
        {
            // 配置写入失败不致命
        }
    }
}
