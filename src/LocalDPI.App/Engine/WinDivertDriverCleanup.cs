using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using LocalDPI.Core.Driver;

namespace LocalDPI.App.Engine;

/// <summary>
/// 退出/启动时的 WinDivert 驱动服务清理。
///
/// 根因背景：WinDivert 首次 WinDivertOpen 时以服务名 “WinDivert” 创建并启动内核驱动服务；
/// 最后一个句柄关闭后驱动并不会自动卸载（WinDivert 官方文档化行为），
/// 已加载的驱动映像节会持续锁定 WinDivert64.sys，导致程序退出后文件无法删除/移动。
///
/// 策略：
///  1. 先查询服务状态；仅当服务在运行时才做“其他使用者”检测；
///  2. 使用者检测：枚举其他进程是否加载了 WinDivert.dll（有活动句柄的进程必然加载它）——
///     命中则只关闭自身句柄、保留驱动服务并写日志，绝不影响其他程序；
///     无法读取模块列表的受保护进程被忽略（它们不会使用 WinDivert）；
///  3. 无其他使用者时 ControlService(STOP) 并轮询等待服务真正进入 STOPPED，
///     驱动随即卸载、WinDivert64.sys 释放；
///  4. 不显式删除服务：WinDivert 自身在成功启动后会把服务标记为删除，
///     停止后由系统自动移除；下次打开时 WinDivert 会按需重建（与全新安装同一条路径）。
/// </summary>
public static class WinDivertDriverCleanup
{
    /// <summary>清理结果。Succeeded=false 表示清理失败（需提示用户）；他人占用不算失败。</summary>
    public readonly record struct Result(bool Succeeded, bool OthersDetected, string Message);

    private static readonly object Sync = new();
    private static bool _exitDone;

    private const int StopTimeoutMs = 8000;
    private const int PollIntervalMs = 150;

    // —— 进程/模块枚举（用于“其他使用者”检测）——
    private const int ProcessQueryInformation = 0x0400;
    private const int ProcessVmRead = 0x0010;
    private const uint ListModulesAll = 0x03;

    // —— 服务控制管理器 ——
    private const int ScManagerConnect = 0x0001;
    private const int ServiceQueryStatus = 0x0004;
    private const int ServiceStop = 0x0020;
    private const int ServiceControlStop = 0x0001;
    private const int ScStatusProcessInfo = 0;
    private const int ServiceStopped = 1;
    private const int ErrorServiceNotRunning = 1062;
    private const int ErrorServiceDoesNotExist = 1060;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumProcessModulesEx(
        IntPtr process, [Out] IntPtr[] modules, int cb, out int cbNeeded, uint filter);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int GetModuleBaseNameW(
        IntPtr process, IntPtr module, StringBuilder baseName, int size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, int access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(
        IntPtr serviceManager, string serviceName, int access);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr service, int infoLevel, ref ServiceStatusProcess status, int bufferSize, out int bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr service, int control, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    /// <summary>退出清理（幂等：FormClosing / ApplicationExit / ProcessExit 多次触发只执行一次）。</summary>
    public static Result RunOnExit()
    {
        lock (Sync)
        {
            if (_exitDone)
            {
                return new Result(true, false, "退出清理已执行过，跳过重复调用");
            }

            _exitDone = true;
            return RunCore("退出清理");
        }
    }

    /// <summary>启动时清理上次异常退出残留的驱动（不占用退出幂等标记）。</summary>
    public static Result RunOnStartup()
    {
        lock (Sync)
        {
            return RunCore("启动残留检查");
        }
    }

    private static Result RunCore(string phase)
    {
        IntPtr scm = IntPtr.Zero;
        IntPtr service = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                string msg = $"{phase}：打开服务管理器失败（错误码 {err}）";
                Log.Error(msg);
                return new Result(false, false, msg);
            }

            service = OpenServiceW(scm, DriverCleanupPolicy.OwnServiceName,
                ServiceQueryStatus | ServiceStop);
            if (service == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == ErrorServiceDoesNotExist)
                {
                    Log.Info($"{phase}：驱动服务不存在，WinDivert 驱动未加载，无需清理");
                    return new Result(true, false, "驱动服务不存在（驱动未加载）");
                }

                string msg = $"{phase}：打开驱动服务失败（错误码 {err}）";
                Log.Error(msg);
                return new Result(false, false, msg);
            }

            var status = new ServiceStatusProcess();
            if (!QueryServiceStatusEx(service, ScStatusProcessInfo, ref status,
                    Marshal.SizeOf<ServiceStatusProcess>(), out _))
            {
                int err = Marshal.GetLastWin32Error();
                string msg = $"{phase}：查询驱动服务状态失败（错误码 {err}）";
                Log.Error(msg);
                return new Result(false, false, msg);
            }

            bool installed = true;
            bool running = status.CurrentState != ServiceStopped;
            var decision = DriverCleanupPolicy.Decide(false, installed, running);

            if (decision == DriverCleanupPolicy.Decision.AlreadyStopped)
            {
                Log.Info($"{phase}：驱动服务已处于停止状态，WinDivert64.sys 未被占用");
                return new Result(true, false, "驱动服务已停止");
            }

            // 服务在运行：先检查是否还有其他进程在使用 WinDivert
            var others = DetectOtherUsers();
            decision = DriverCleanupPolicy.Decide(others.Count > 0, installed, running);
            if (decision == DriverCleanupPolicy.Decision.SkipOthers)
            {
                string list = string.Join("、", others);
                Log.Info(
                    $"{phase}：检测到其他进程正在使用 WinDivert（{list}），" +
                    "仅关闭自身句柄，保留驱动服务（WinDivert64.sys 将继续被占用，属正常）");
                return new Result(true, true,
                    $"其他进程正在使用 WinDivert（{list}），已跳过驱动卸载");
            }

            // 无其他使用者：停止服务并等待其真正停止
            var ctl = new ServiceStatus();
            if (!ControlService(service, ServiceControlStop, ref ctl))
            {
                int err = Marshal.GetLastWin32Error();
                if (err == ErrorServiceNotRunning)
                {
                    Log.Info($"{phase}：驱动服务已停止");
                    return new Result(true, false, "驱动服务已停止");
                }

                string msg = $"{phase}：停止驱动服务失败（错误码 {err}）";
                Log.Error(msg);
                return new Result(false, false, msg);
            }

            var wait = Stopwatch.StartNew();
            while (wait.ElapsedMilliseconds < StopTimeoutMs)
            {
                var st = new ServiceStatusProcess();
                if (!QueryServiceStatusEx(service, ScStatusProcessInfo, ref st,
                        Marshal.SizeOf<ServiceStatusProcess>(), out _))
                {
                    break;
                }

                if (st.CurrentState == ServiceStopped)
                {
                    Log.Info(
                        $"{phase}：WinDivert 驱动服务已停止（耗时 {wait.ElapsedMilliseconds} ms），" +
                        "WinDivert64.sys 已释放，可立即删除/移动");
                    return new Result(true, false, "驱动服务已停止，WinDivert64.sys 已释放");
                }

                Thread.Sleep(PollIntervalMs);
            }

            string timeout = $"{phase}：等待驱动服务停止超时（{StopTimeoutMs} ms），服务可能仍在停止中";
            Log.Error(timeout);
            return new Result(false, false, timeout);
        }
        catch (Exception ex)
        {
            string msg = $"{phase}：清理异常 — {ex.Message}";
            Log.Error(msg);
            return new Result(false, false, msg);
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                CloseServiceHandle(service);
            }

            if (scm != IntPtr.Zero)
            {
                CloseServiceHandle(scm);
            }
        }
    }

    /// <summary>
    /// 枚举其他进程中加载了 WinDivert.dll 的进程（即潜在的驱动使用者）。
    /// 有活动 WinDivert 句柄的进程必然已加载该 DLL；无法读取的受保护进程被忽略。
    /// </summary>
    private static List<(int Pid, string Name)> DetectOtherUsers()
    {
        var found = new List<(int Pid, string Name)>();
        int self = Environment.ProcessId;

        var pids = new int[4096];
        if (!EnumProcesses(pids, pids.Length * 4, out int bytesNeeded))
        {
            return found;
        }

        int count = Math.Min(bytesNeeded / 4, pids.Length);
        for (int i = 0; i < count; i++)
        {
            int pid = pids[i];
            if (pid == 0 || pid == self)
            {
                continue;
            }

            IntPtr handle = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, pid);
            if (handle == IntPtr.Zero)
            {
                continue; // 受保护/已退出的进程，读不到模块列表（它们不会使用 WinDivert）
            }

            try
            {
                IntPtr[] modules = new IntPtr[1024];
                if (!EnumProcessModulesEx(handle, modules,
                        modules.Length * IntPtr.Size, out int cbNeeded, ListModulesAll))
                {
                    continue;
                }

                if (cbNeeded >= modules.Length * IntPtr.Size)
                {
                    // 缓冲被填满（模块数超过 1024）：翻倍重试，防止漏检
                    var grown = new IntPtr[modules.Length * 4];
                    if (!EnumProcessModulesEx(handle, grown,
                            grown.Length * IntPtr.Size, out cbNeeded, ListModulesAll))
                    {
                        continue;
                    }

                    modules = grown;
                }

                int moduleCount = Math.Min(cbNeeded / IntPtr.Size, modules.Length);
                var name = new StringBuilder(260);
                bool usesWinDivert = false;
                string moduleName = $"pid:{pid}";
                for (int m = 0; m < moduleCount; m++)
                {
                    name.Clear();
                    if (GetModuleBaseNameW(handle, modules[m], name, name.Capacity) == 0)
                    {
                        continue;
                    }

                    if (m == 0)
                    {
                        moduleName = name.ToString();
                    }
                    else if (string.Equals(name.ToString(), "WinDivert.dll",
                                 StringComparison.OrdinalIgnoreCase))
                    {
                        usesWinDivert = true;
                        break;
                    }
                }

                if (usesWinDivert)
                {
                    found.Add((pid, moduleName));
                }
            }
            catch
            {
                // 单个进程读取失败不影响整体检测
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        return found;
    }

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EnumProcesses(
        [Out] int[] processIds, int cb, out int bytesNeeded);
}
