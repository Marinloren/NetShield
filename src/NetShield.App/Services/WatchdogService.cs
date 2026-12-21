using System.Diagnostics;
using System.IO;

namespace NetShield.Services;

/// <summary>
/// Launches and monitors the NetShield Watchdog process.
/// Watchdog is a background (WinExe) app that audits firewall rules every 15 seconds.
/// It receives the parent PID so it exits automatically when NetShield closes,
/// and uses a named mutex so duplicate instances never start.
/// </summary>
public sealed class WatchdogService
{
    private Process? _watchdogProcess;

    /// <summary>Path to NetShield.Watchdog.exe relative to the main executable.</summary>
    private static string? WatchdogPath
    {
        get
        {
            string? mainDir = Path.GetDirectoryName(Environment.ProcessPath);
            if (mainDir is null) return null;

            string candidate = Path.Combine(mainDir, "NetShield.Watchdog.exe");
            return File.Exists(candidate) ? candidate : null;
        }
    }

    /// <summary>True when the Watchdog process is running.</summary>
    public bool IsRunning => _watchdogProcess is { HasExited: false };

    /// <summary>Checks whether a Watchdog process from any instance is already running.</summary>
    private static bool IsWatchdogRunningElsewhere()
    {
        try
        {
            return Process.GetProcessesByName("NetShield.Watchdog").Length > 0;
        }
        catch { return false; }
    }

    /// <summary>
    /// Starts the Watchdog process if it's not already running.
    /// Returns true on success, false if the executable is missing or launch failed.
    /// </summary>
    public bool Start(Action<string>? log = null)
    {
        if (IsRunning)
        {
            log?.Invoke("Watchdog уже запущен.");
            return true;
        }

        // A watchdog from another instance may still be running — don't duplicate it.
        if (IsWatchdogRunningElsewhere())
        {
            log?.Invoke("Watchdog уже работает в другом экземпляре — пропуск.");
            return true;
        }

        string? path = WatchdogPath;
        if (path is null)
        {
            log?.Invoke("Watchdog не найден рядом с NetShield.exe — пропущен.");
            return false;
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = path,
                // Pass the parent PID so the watchdog exits when NetShield closes.
                ArgumentList = { Environment.ProcessId.ToString() },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = false,
                RedirectStandardError = false
            };

            _watchdogProcess = Process.Start(psi);
            if (_watchdogProcess is null)
            {
                log?.Invoke("Не удалось запустить Watchdog.");
                return false;
            }

            log?.Invoke($"Watchdog запущен (PID {_watchdogProcess.Id}).");
            return true;
        }
        catch (Exception ex)
        {
            log?.Invoke($"Ошибка запуска Watchdog: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Stops the Watchdog process if it's running.
    /// </summary>
    public void Stop()
    {
        if (_watchdogProcess is { HasExited: false })
        {
            try
            {
                _watchdogProcess.Kill(entireProcessTree: true);
                _watchdogProcess.WaitForExit(3000);
            }
            catch { /* best effort */ }
        }

        _watchdogProcess = null;
    }
}
