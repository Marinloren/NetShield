using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace NetShield.Services;

public sealed record InstallResult(bool Success, string Message);

/// <summary>
/// Downloads and silently installs AmneziaWG for Windows (MSI from the official GitHub releases)
/// when amneziawg.exe is missing.
/// </summary>
public sealed class AmneziaInstallerService
{
    private const string ReleasesApi = "https://api.github.com/repos/amnezia-vpn/amneziawg-windows-client/releases/latest";
    private const string DownloadBase = "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download";
    private const string FallbackVersion = "3.1.0";

    private static readonly HttpClient Http = CreateClient();

    /// <summary>
    /// Ensures AmneziaWG is installed: returns immediately when amneziawg.exe exists,
    /// otherwise downloads the MSI for the current architecture and installs it silently.
    /// </summary>
    public async Task<InstallResult> EnsureInstalledAsync(Action<string>? log, CancellationToken ct)
    {
        if (AmneziaTunnelService.FindExecutable() is not null)
            return new InstallResult(true, "Клиент AmneziaWG уже установлен.");

        string arch = RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X86 => "x86",
            _ => "amd64"
        };

        string url = await FindAssetUrlAsync(arch, ct)
                     ?? $"{DownloadBase}/{FallbackVersion}/amneziawg-{arch}-{FallbackVersion}.msi";

        string directory = Path.Combine(Path.GetTempPath(), "NetShield");
        Directory.CreateDirectory(directory);
        string msiPath = Path.Combine(directory, $"amneziawg-{arch}.msi");

        try
        {
            log?.Invoke($"AmneziaWG не установлен — скачиваем установщик ({arch})…");

            using HttpResponseMessage response = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!response.IsSuccessStatusCode)
                return new InstallResult(false, $"не удалось скачать установщик AmneziaWG: HTTP {(int)response.StatusCode}");

            await using (var file = File.Create(msiPath))
            {
                await response.Content.CopyToAsync(file, ct);
            }

            long size = new FileInfo(msiPath).Length;
            if (size < 500 * 1024)
                return new InstallResult(false, $"установщик AmneziaWG повреждён (размер {size} байт)");

            log?.Invoke($"Установщик скачан ({size / 1024.0 / 1024.0:0.0} МБ), устанавливаем AmneziaWG…");

            string msiexec = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            var (exitCode, output) = await RunAsync(msiexec, ["/i", msiPath, "/qn", "/norestart", "DO_NOT_LAUNCH=1"], ct);
            if (exitCode is not (0 or 3010))
                return new InstallResult(false, $"установка AmneziaWG не удалась (msiexec код {exitCode}): {Shorten(output)}");

            // The installer may register the executable path with a short delay.
            for (int attempt = 0; attempt < 10; attempt++)
            {
                if (AmneziaTunnelService.FindExecutable() is not null)
                    return new InstallResult(true, "Клиент AmneziaWG установлен.");

                await Task.Delay(500, ct);
            }

            return new InstallResult(false, "AmneziaWG установлен, но amneziawg.exe не найден.");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new InstallResult(false, "загрузка установщика AmneziaWG не завершилась вовремя.");
        }
        catch (Exception ex)
        {
            return new InstallResult(false, $"ошибка установки AmneziaWG: {ex.Message}");
        }
        finally
        {
            try { if (File.Exists(msiPath)) File.Delete(msiPath); } catch { /* temp cleanup is best effort */ }
        }
    }

    /// <summary>Finds the MSI asset for the architecture in the latest GitHub release.</summary>
    private static async Task<string?> FindAssetUrlAsync(string arch, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, ReleasesApi);
            request.Headers.TryAddWithoutValidation("User-Agent", "NetShield/1.2.6");
            request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");

            using HttpResponseMessage response = await Http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;

            string json = await response.Content.ReadAsStringAsync(ct);
            using JsonDocument doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("assets", out JsonElement assets) || assets.ValueKind != JsonValueKind.Array)
                return null;

            string marker = $"-{arch}-";
            foreach (JsonElement asset in assets.EnumerateArray())
            {
                string? name = asset.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
                string? url = asset.TryGetProperty("browser_download_url", out JsonElement u) && u.ValueKind == JsonValueKind.String ? u.GetString() : null;
                if (name is not null && url is not null &&
                    name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) &&
                    name.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    return url;
            }
        }
        catch
        {
            // Fall back to the pinned release URL.
        }

        return null;
    }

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
            return (process.ExitCode, $"{await stdOut} {await stdErr}".Trim());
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

    private static HttpClient CreateClient() => new() { Timeout = TimeSpan.FromMinutes(5) };
}