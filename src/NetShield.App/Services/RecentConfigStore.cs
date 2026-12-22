using System.Text;
using System.Text.Json;
using NetShield.Models;

namespace NetShield.Services;

public sealed record RecentConfigEntry(GeneratedConfig Config, DateTimeOffset ReceivedAtUtc);

public sealed record StoredConfigEntry(DateTimeOffset ReceivedAtUtc, string RawText);

/// <summary>
/// Stores the configs recently fetched from awgconfig.com (the API returns several per request)
/// so the user can pick any of them from the "latest configs" column.
/// </summary>
public sealed class RecentConfigStore
{
    public const int MaxItems = 12;

    public static string StorePath => Path.Combine(AmneziaConfigService.ConfigDirectory, "recent-configs.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public async Task<List<RecentConfigEntry>> LoadAsync(CancellationToken ct)
    {
        var result = new List<RecentConfigEntry>();

        try
        {
            if (!File.Exists(StorePath)) return result;

            string json = await File.ReadAllTextAsync(StorePath, ct);
            List<StoredConfigEntry>? stored = JsonSerializer.Deserialize<List<StoredConfigEntry>>(json, JsonOptions);
            if (stored is null) return result;

            foreach (StoredConfigEntry entry in stored)
            {
                if (string.IsNullOrWhiteSpace(entry.RawText)) continue;
                if (AmneziaConfigService.TryParse(entry.RawText, out GeneratedConfig? config, out _) && config is not null)
                    result.Add(new RecentConfigEntry(config, entry.ReceivedAtUtc));
            }
        }
        catch
        {
            // The history is a convenience feature — a broken file must never block startup.
        }

        return result;
    }

    public async Task SaveAsync(IEnumerable<RecentConfigEntry> entries, CancellationToken ct)
    {
        string? dir = Path.GetDirectoryName(StorePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        List<StoredConfigEntry> stored = entries
            .Take(MaxItems)
            .Select(e => new StoredConfigEntry(e.ReceivedAtUtc, e.Config.RawText))
            .ToList();

        string json = JsonSerializer.Serialize(stored, JsonOptions);
        string tmp = StorePath + ".tmp";
        await File.WriteAllTextAsync(tmp, json, new UTF8Encoding(false), ct);
        File.Move(tmp, StorePath, overwrite: true);
    }
}
