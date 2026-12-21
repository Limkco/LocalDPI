namespace LocalDPI.App;

/// <summary>
/// 运行日志：只记录事件、主机名与策略，不记录任何浏览内容（URL/请求体/响应体）。
/// </summary>
public static class Log
{
    private const long MaxBytes = 2 * 1024 * 1024;
    private static readonly object Sync = new();

    public static void Info(string message) => Write("INFO", message);

    public static void Error(string message) => Write("ERROR", message);

    private static void Write(string level, string message)
    {
        lock (Sync)
        {
            try
            {
                AppPaths.Ensure();
                var fi = new FileInfo(AppPaths.LogFile);
                if (fi.Exists && fi.Length > MaxBytes)
                {
                    string old = AppPaths.LogFile + ".old";
                    File.Copy(AppPaths.LogFile, old, overwrite: true);
                    File.WriteAllText(AppPaths.LogFile, string.Empty);
                }

                string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {message}{Environment.NewLine}";
                File.AppendAllText(AppPaths.LogFile, line);
            }
            catch
            {
                // 日志失败不影响主流程
            }
        }
    }
}
