using System.Drawing;

namespace LocalDPI.App;

/// <summary>
/// 从可执行文件提取应用图标（ApplicationIcon 嵌入的 .ico），
/// 供窗口标题栏与任务栏显示同一图标。
/// </summary>
internal static class AppIcon
{
    private static Icon? _cached;

    public static Icon? Cached => _cached ??= TryLoad();

    private static Icon? TryLoad()
    {
        try
        {
            return Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch
        {
            return null;
        }
    }
}
