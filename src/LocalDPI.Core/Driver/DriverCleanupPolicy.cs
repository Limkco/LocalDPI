namespace LocalDPI.Core.Driver;

/// <summary>
/// WinDivert 驱动服务清理决策（纯逻辑，便于单元测试；实际 P/Invoke 执行在 App 层）。
/// 背景：WinDivert 2.x 首次打开时以服务名 “WinDivert” 按需加载内核驱动，
/// 最后一个句柄关闭后驱动并不会自动卸载（WinDivert 官方文档化行为），
/// 驱动映像会持续锁定 WinDivert64.sys，直到服务停止或系统重启。
/// </summary>
public static class DriverCleanupPolicy
{
    /// <summary>
    /// 本项目使用的服务名（WinDivert 2.x 固定为 “WinDivert”）。
    /// WinDivert 1.x 使用带版本号的服务名（如 WinDivert1.3/1.4），属于其他程序，绝不触碰。
    /// </summary>
    public const string OwnServiceName = "WinDivert";

    public enum Decision
    {
        /// <summary>检测到其他进程在使用：仅关闭自身句柄，保留驱动服务并记录日志。</summary>
        SkipOthers,

        /// <summary>驱动服务不存在（驱动未加载，无需处理）。</summary>
        NothingInstalled,

        /// <summary>服务已停止（无需处理）。</summary>
        AlreadyStopped,

        /// <summary>没有其他使用者，可以安全停止服务。</summary>
        StopService,
    }

    /// <summary>只认可精确的服务名 “WinDivert”（大小写不敏感），防止误停他人服务。</summary>
    public static bool IsOwnServiceName(string? serviceName) =>
        !string.IsNullOrWhiteSpace(serviceName) &&
        string.Equals(serviceName.Trim(), OwnServiceName, StringComparison.OrdinalIgnoreCase);

    /// <summary>决策顺序：他人占用最优先（安全），其次按服务状态。</summary>
    public static Decision Decide(bool otherUsersDetected, bool serviceInstalled, bool serviceRunning)
    {
        if (otherUsersDetected)
        {
            return Decision.SkipOthers;
        }

        if (!serviceInstalled)
        {
            return Decision.NothingInstalled;
        }

        return serviceRunning ? Decision.StopService : Decision.AlreadyStopped;
    }
}
