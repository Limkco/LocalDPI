namespace LocalDPI.App;

/// <summary>本地数据目录：%AppData%\LocalDPI。</summary>
public static class AppPaths
{
    public static string DataDir { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "LocalDPI");

    public static string LearningFile => Path.Combine(DataDir, "learning.json");
    public static string ConfigFile => Path.Combine(DataDir, "config.json");
    public static string LogFile => Path.Combine(DataDir, "log.txt");

    public static void Ensure()
    {
        Directory.CreateDirectory(DataDir);
    }
}
