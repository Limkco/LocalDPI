using LocalDPI.App.Engine;
using LocalDPI.App.Ui;
using LocalDPI.Core.Learning;

namespace LocalDPI.App;

internal static class Program
{
    private const string SingleInstanceGlobalName = @"Global\LocalDPI.SingleInstance";
    private const string SingleInstanceLocalName = @"Local\LocalDPI.SingleInstance";

    [STAThread]
    private static void Main()
    {
        // 单实例：命名互斥体（Global 优先，权限不足回退 Local），第二个实例可见提示后退出
        Mutex? instanceMutex = null;
        bool createdNew = false;
        try
        {
            try
            {
                instanceMutex = new Mutex(true, SingleInstanceGlobalName, out createdNew);
            }
            catch (UnauthorizedAccessException)
            {
                instanceMutex = new Mutex(true, SingleInstanceLocalName, out createdNew);
            }

            if (!createdNew)
            {
                try
                {
                    MessageBox.Show(
                        "LocalDPI 已在运行，请检查任务栏或系统托盘，勿重复启动。",
                        "LocalDPI",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                }
                catch
                {
                    // 提示失败也直接退出
                }

                return;
            }
        }
        catch
        {
            // 互斥体创建失败时放行（不因单实例功能阻塞主程序）
        }

        try
        {
            RunApp();
        }
        catch (Exception ex)
        {
            try
            {
                Log.Error("启动失败（未处理）: " + ex);
            }
            catch
            {
                // 日志失败也继续，尽力弹窗
            }

            try
            {
                MessageBox.Show(
                    "LocalDPI 启动失败：\n" + ex.Message +
                    "\n\n详细信息已写入日志：\n" + SafeLogPath(),
                    "LocalDPI",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
            catch
            {
                // 连弹窗都失败时只能放弃（日志已尽力写入）
            }
        }
        finally
        {
            try
            {
                instanceMutex?.Dispose();
            }
            catch
            {
                // ignore
            }
        }
    }

    private static string SafeLogPath()
    {
        try
        {
            return AppPaths.LogFile;
        }
        catch
        {
            return "（日志路径不可用）";
        }
    }

    private static void RunApp()
    {
        Log.Info("启动：初始化界面参数");
        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        AppPaths.Ensure();

        // 启动时清理上次异常退出（崩溃/强杀）残留的已加载驱动；
        // 其他程序在使用则跳过并仅记日志
        try
        {
            var residue = WinDivertDriverCleanup.RunOnStartup();
            Log.Info($"启动残留检查：{residue.Message}");
        }
        catch (Exception ex)
        {
            Log.Error("启动残留检查失败: " + ex.Message);
        }

        Application.ThreadException += (_, args) =>
        {
            Log.Error("未处理异常: " + args.Exception);
            MessageBox.Show(
                "发生未处理错误：\n" + args.Exception.Message,
                "LocalDPI",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            Log.Error("严重错误: " + args.ExceptionObject);
            try
            {
                MessageBox.Show(
                    "发生严重错误，程序将退出：\n" + args.ExceptionObject,
                    "LocalDPI",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
            catch
            {
                // 进程即将终止，尽力而为
            }
        };

        // 兜底：覆盖未经过 FormClosing 的退出路径（幂等，多次触发只执行一次）
        Application.ApplicationExit += (_, _) =>
        {
            try
            {
                WinDivertDriverCleanup.RunOnExit();
            }
            catch
            {
                // 退出阶段尽力而为
            }
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                WinDivertDriverCleanup.RunOnExit();
            }
            catch
            {
                // 退出阶段尽力而为
            }
        };

        Log.Info("启动：加载配置与学习记录");
        var store = new LearningStore(AppPaths.LearningFile);
        store.Load();
        var config = AppConfig.Load();

        Log.Info(
            $"启动程序：学习记录 {store.Count} 条，quicBlock={config.BlockQuic}，" +
            $"dns={(config.DnsEnabled ? "on" : "off")}:{config.DnsUpstream}");

        Log.Info("启动：创建主窗体");
        var mainForm = new MainForm(store, config);
        Log.Info("启动：进入消息循环");
        Application.Run(mainForm);
    }
}
