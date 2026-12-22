using LocalDPI.App.Engine;
using LocalDPI.App.Ui;
using LocalDPI.Core.Learning;

namespace LocalDPI.App;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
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

        var store = new LearningStore(AppPaths.LearningFile);
        store.Load();
        var config = AppConfig.Load();

        Log.Info($"启动程序：学习记录 {store.Count} 条，quicBlock={config.BlockQuic}");

        Application.Run(new MainForm(store, config));
    }
}
