using System.Net.Http;
using System.Text;
using System.Text.Json;
using NetShield.Models;

namespace NetShield.Services;

public sealed record AmneziaFetchResult(bool Success, IReadOnlyList<GeneratedConfig> Configs, string Message);

/// <summary>
/// Requests ready AmneziaWG configs from the external awgconfig.com generator.
/// The service registers a WARP device on its own side and returns complete .conf files
/// (keys, obfuscation, CPS), so the user never enters anything.
/// </summary>
public sealed class AmneziaApiService
{
    public const string ApiUrl = "https://awgconfig.com/api/warp";

    /// <summary>AWG 3.1 WARP-safe profile (padding, randomized timings, keepalive range).</summary>
    public const string ApiMode = "awg31";

    public const int DefaultCount = 3;

    private static readonly HttpClient Http = CreateClient();

    /// <summary>Fetches up to three ready AmneziaWG 3.1 configs.</summary>
    public async Task<AmneziaFetchResult> FetchAsync(int count, CancellationToken ct)
    {
        count = Math.Clamp(count, 1, 3);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{ApiUrl}?mode={ApiMode}&count={count}");
            request.Headers.TryAddWithoutValidation("Accept", "application/json");
            request.Headers.TryAddWithoutValidation("User-Agent", "NetShield/1.2.6");

            using HttpResponseMessage response = await Http.SendAsync(request, ct);
            string json = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
                return new AmneziaFetchResult(false, [], $"awgconfig.com вернул HTTP {(int)response.StatusCode}: {Trim(json)}");

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            if (root.TryGetProperty("success", out JsonElement success) && success.ValueKind == JsonValueKind.False)
            {
                string message = root.TryGetProperty("message", out JsonElement m) && m.ValueKind == JsonValueKind.String
                    ? m.GetString() ?? "ошибка сервиса"
                    : "ошибка сервиса";
                return new AmneziaFetchResult(false, [], $"awgconfig.com: {message}");
            }

            var configs = new List<GeneratedConfig>();
            var errors = new List<string>();

            if (root.TryGetProperty("configs", out JsonElement array) && array.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in array.EnumerateArray())
                {
                    if (item.TryGetProperty("content", out JsonElement content) && content.ValueKind == JsonValueKind.String)
                        AddConfig(content.GetString(), configs, errors);
                }
            }

            if (configs.Count == 0 &&
                root.TryGetProperty("content", out JsonElement single) && single.ValueKind == JsonValueKind.String)
            {
                AddConfig(single.GetString(), configs, errors);
            }

            if (configs.Count == 0)
            {
                string reason = errors.Count > 0 ? string.Join("; ", errors) : "ответ не содержит конфигураций";
                return new AmneziaFetchResult(false, [], $"Не удалось разобрать ответ awgconfig.com: {reason}");
            }

            return new AmneziaFetchResult(true, configs, $"Получено конфигураций AmneziaWG: {configs.Count}.");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new AmneziaFetchResult(false, [], "awgconfig.com не ответил вовремя (таймаут).");
        }
        catch (Exception ex)
        {
            return new AmneziaFetchResult(false, [], $"awgconfig.com недоступен: {ex.Message}");
        }
    }

    private static void AddConfig(string? base64, List<GeneratedConfig> configs, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(base64)) return;

        try
        {
            string text = Encoding.UTF8.GetString(Convert.FromBase64String(base64));
            if (AmneziaConfigService.TryParse(text, out GeneratedConfig? config, out string error) && config is not null)
                configs.Add(config);
            else
                errors.Add(error);
        }
        catch (FormatException)
        {
            errors.Add("содержимое не является base64");
        }
    }

    private static string Trim(string value)
    {
        string single = string.Join(' ', value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        return single.Length <= 180 ? single : single[..180] + "…";
    }

    private static HttpClient CreateClient() => new() { Timeout = TimeSpan.FromSeconds(30) };
}