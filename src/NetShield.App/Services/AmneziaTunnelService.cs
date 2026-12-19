using System.Diagnostics;
using System.IO;

namespace NetShield.Services;

public sealed record TunnelCommandResult(bool Success, string Message);

/// <summary>
/// Controls the AmneziaWG for Windows tunnel service through amneziawg.exe:
/// /installtunnelservice starts a tunnel, /uninstalltunnelservice stops and removes it.
/// </summary>
public sealed class AmneziaTunnelService
{
    public const string ServicePrefix = "AmneziaWGTunnel$";

    private static readonly string[] CandidatePaths =
    [
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AmneziaWG", "amneziawg.exe"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AmneziaWG", "amd64", "amneziawg.exe"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AmneziaWG", "x86", "amneziawg.exe"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "AmneziaWG", "amneziawg.exe"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "AmneziaWG", "amd64", "amneziawg.exe")
    ];

    /// <summary>Path to amneziawg.exe or null when the client is not installed.</summary>
    public string? ExecutablePath => FindExecutable();

    public bool IsInstalled => ExecutablePath is not null;

    public static string ServiceName(string tunnelName) => $"{ServicePrefix}{tunnelName}";

    public static string? FindExecutable()
    {
        foreach (string path in CandidatePaths)
        {
            if (File.Exists(path)) return path;
        }

        try
        {
            object? value = Microsoft.Win32.Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\amneziawg.exe", string.Empty, null);
            if (value is string registered)
            {
                string trimmed = registered.Trim().Trim('"');
                if (File.Exists(trimmed)) return trimmed;
            }
        }
        catch { /* registry access is best effort */ }

        try
        {
            string? pathVariable = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrWhiteSpace(pathVariable))
            {
                foreach (string dir in pathVariable.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    string candidate = Path.Combine(dir, "amneziawg.exe");
                    if (File.Exists(candidate)) return candidate;
                }
            }
        }
        catch { /* PATH scan is best effort */ }

        return null;
    }

    /// <summary>Installs and starts the tunnel service for the given .conf file.</summary>
    public async Task<TunnelCommandResult> ConnectAsync(string configPath, string tunnelName, CancellationToken ct)
    {
        string? exe = FindExecutable();
        if (exe is null)
            return new TunnelCommandResult(false, "Клиент AmneziaWG для Windows не найден (amneziawg.exe).");

        var (exitCode, output) = await RunAsync(exe, ["/installtunnelservice", configPath], ct);
        if (exitCode != 0)
            return new TunnelCommandResult(false, $"amneziawg.exe завершился с кодом {exitCode}: {Shorten(output)}");

        // The service starts asynchronously — wait until it reports RUNNING.
        for (int attempt = 0; attempt < 20; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            if (await IsRunningAsync(tunnelName, ct))
                return new TunnelCommandResult(true, $"Туннель {tunnelName} запущен.");

            await Task.Delay(500, ct);
        }

        return new TunnelCommandResult(false, $"Служба туннеля {ServiceName(tunnelName)} не перешла в состояние RUNNING.");
    }

    /// <summary>Stops and removes the tunnel service.</summary>
    public async Task<TunnelCommandResult> DisconnectAsync(string tunnelName, CancellationToken ct)
    {
        string? exe = FindExecutable();
        if (exe is null)
            return new TunnelCommandResult(false, "Клиент AmneziaWG для Windows не найден (amneziawg.exe).");

        if (!await IsInstalledAsync(tunnelName, ct))
            return new TunnelCommandResult(true, $"Туннель {tunnelName} уже остановлен.");

        var (exitCode, output) = await RunAsync(exe, ["/uninstalltunnelservice", tunnelName], ct);
        return exitCode == 0
            ? new TunnelCommandResult(true, $"Туннель {tunnelName} остановлен.")
            : new TunnelCommandResult(false, $"amneziawg.exe завершился с кодом {exitCode}: {Shorten(output)}");
    }

    /// <summary>True when the tunnel service exists and is running.</summary>
    public async Task<bool> IsRunningAsync(string tunnelName, CancellationToken ct)
    {
        var (exitCode, output) = await RunAsync(ScExecutable, ["query", ServiceName(tunnelName)], ct);
        return exitCode == 0 && output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<bool> IsInstalledAsync(string tunnelName, CancellationToken ct)
    {
        var (exitCode, _) = await RunAsync(ScExecutable, ["query", ServiceName(tunnelName)], ct);
        return exitCode == 0;
    }

    private static string ScExecutable => Path.Combine(Environment.SystemDirectory, "sc.exe");

    private static async Task<(int ExitCode, string Output)> RunAsync(string fileName, IEnumerable<string> arguments, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo(fileName)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            foreach (string argument in arguments) psi.ArgumentList.Add(argument);

            using var process = Process.Start(psi);
            if (process is null) return (-1, "не удалось запустить процесс");

            Task<string> stdOut = process.StandardOutput.ReadToEndAsync(ct);
            Task<string> stdErr = process.StandardError.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct);

            string output = $"{await stdOut} {await stdErr}".Trim();
            return (process.ExitCode, output);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private static string Shorten(string value) =>
        string.IsNullOrWhiteSpace(value) ? "без вывода"
        : value.Length <= 200 ? value
        : value[..200] + "…";
}