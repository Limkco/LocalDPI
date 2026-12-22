using System.Runtime.InteropServices;
using LocalDPI.Core.Driver;

namespace LocalDPI.Tests;

/// <summary>驱动清理决策：服务名只认精确匹配、他人占用优先、状态矩阵。</summary>
internal static class DriverCleanupTests
{
    public static void ServiceName_Only_Exact_WinDivert()
    {
        T.True(DriverCleanupPolicy.IsOwnServiceName("WinDivert"), "精确名命中");
        T.True(DriverCleanupPolicy.IsOwnServiceName("windivert"), "大小写不敏感");
        T.True(DriverCleanupPolicy.IsOwnServiceName(" WINDIVERT "), "容忍首尾空白");
        T.False(DriverCleanupPolicy.IsOwnServiceName("WinDivert1.4"), "1.x 版本名不碰");
        T.False(DriverCleanupPolicy.IsOwnServiceName("WinDivert2.2"), "版本后缀不碰");
        T.False(DriverCleanupPolicy.IsOwnServiceName("OtherService"), "无关服务不碰");
        T.False(DriverCleanupPolicy.IsOwnServiceName(null), "null 拒绝");
        T.False(DriverCleanupPolicy.IsOwnServiceName(""), "空串拒绝");
        T.False(DriverCleanupPolicy.IsOwnServiceName("  "), "空白拒绝");
    }

    public static void Decide_Others_Detected_Wins()
    {
        // 即使服务在运行，只要他人在用就必须跳过（安全第一）
        T.Eq(
            DriverCleanupPolicy.Decision.SkipOthers,
            DriverCleanupPolicy.Decide(true, true, true),
            "他人占用优先");
        T.Eq(
            DriverCleanupPolicy.Decision.SkipOthers,
            DriverCleanupPolicy.Decide(true, true, false),
            "他人占用时即使服务已停也报跳过（先检出占用）");
    }

    public static void Decide_No_Users_Matrix()
    {
        T.Eq(
            DriverCleanupPolicy.Decision.NothingInstalled,
            DriverCleanupPolicy.Decide(false, false, false),
            "服务不存在");
        T.Eq(
            DriverCleanupPolicy.Decision.NothingInstalled,
            DriverCleanupPolicy.Decide(false, false, true),
            "服务不存在（运行位异常也先按不存在）");
        T.Eq(
            DriverCleanupPolicy.Decision.AlreadyStopped,
            DriverCleanupPolicy.Decide(false, true, false),
            "已停止");
        T.Eq(
            DriverCleanupPolicy.Decision.StopService,
            DriverCleanupPolicy.Decide(false, true, true),
            "无占用且在运行 → 停止");
    }

    public static void ServiceStatusProcess_Size_Is_36()
    {
        // 回归防线：漏字段会让 QueryServiceStatusEx 返回 ERROR_INSUFFICIENT_BUFFER(122)，
        // 导致驱动退出清理静默失效（真机日志实锤过）。
        T.Eq(36, Marshal.SizeOf<ServiceStatusProcess>(), "SERVICE_STATUS_PROCESS 必须 36 字节");
        T.Eq(36, ServiceStatusInterop.ExpectedSize, "期望常量一致");
    }

    public static void Decide_Requires_Explicit_Values()
    {
        // 决策只依赖三个显式布尔，不读任何全局状态（回归保护）
        T.Eq(
            DriverCleanupPolicy.Decision.StopService,
            DriverCleanupPolicy.Decide(false, true, true),
            "重复调用结果稳定");
        T.Eq(
            DriverCleanupPolicy.Decision.StopService,
            DriverCleanupPolicy.Decide(false, true, true),
            "重复调用结果稳定（2）");
    }
}
