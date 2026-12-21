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

        var store = new LearningStore(AppPaths.LearningFile);
        store.Load();
        var config = AppConfig.Load();

        Log.Info($"启动程序：学习记录 {store.Count} 条，quicBlock={config.BlockQuic}");

        Application.Run(new MainForm(store, config));
    }
}
