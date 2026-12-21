using System.Windows;
using NetShield.Services;
using WinForms = System.Windows.Forms;

namespace NetShield;

public partial class App : System.Windows.Application
{
    private TrayIconService? _tray;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (_, args) =>
        {
            try
            {
                string logPath = Path.Combine(AppContext.BaseDirectory, "crash.log");
                File.AppendAllText(logPath, $"{DateTime.Now:O} {args.Exception}{Environment.NewLine}");
            }
            catch { /* ignore logging failure */ }

            System.Windows.MessageBox.Show(args.Exception.Message, "NetShield — ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        base.OnStartup(e);

        // Create tray icon and wire it to the main window once it is created.
        _tray = new TrayIconService();
        _tray.ShowRequested += ShowMainWindow;
        _tray.ExitRequested += () =>
        {
            Shutdown();
        };

        // Hook into MainWindow creation to wire toggle and state updates.
        var mainWindow = new MainWindow();
        mainWindow.TrayService = _tray;
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    private void ShowMainWindow()
    {
        if (MainWindow is null) return;

        MainWindow.Show();
        MainWindow.WindowState = WindowState.Normal;
        MainWindow.Activate();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        // Stop the background watchdog together with the app.
        (MainWindow as MainWindow)?.StopWatchdog();

        _tray?.Dispose();
        base.OnExit(e);
    }
}
