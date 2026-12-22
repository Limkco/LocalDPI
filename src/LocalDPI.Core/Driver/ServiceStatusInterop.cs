using System.Runtime.InteropServices;

namespace LocalDPI.Core.Driver;

/// <summary>
/// Win32 SERVICE_STATUS_PROCESS（winsvc.h，9 个 DWORD = 36 字节）。
/// 放在 Core 以便单元测试锁定大小——此前漏掉 ProcessId/ServiceFlags 两字段
/// 导致 QueryServiceStatusEx 返回 ERROR_INSUFFICIENT_BUFFER(122)，退出清理失效。
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct ServiceStatusProcess
{
    public uint ServiceType;
    public uint CurrentState;
    public uint ControlsAccepted;
    public uint Win32ExitCode;
    public uint ServiceSpecificExitCode;
    public uint CheckPoint;
    public uint WaitHint;
    public uint ProcessId;
    public uint ServiceFlags;
}

/// <summary>Win32 服务状态相关常量。</summary>
public static class ServiceStatusInterop
{
    /// <summary>SERVICE_STATUS_PROCESS 的期望字节数（9 × 4）。</summary>
    public const int ExpectedSize = 36;

    public const int ServiceStopped = 1;
    public const int ServiceControlStop = 0x0001;
    public const int ScStatusProcessInfo = 0;
    public const int ErrorServiceNotRunning = 1062;
    public const int ErrorServiceDoesNotExist = 1060;
}
