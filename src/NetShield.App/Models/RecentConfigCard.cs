namespace NetShield.Models;

/// <summary>View model for one card in the "latest fetched configs" column.</summary>
public sealed class RecentConfigCard
{
    public RecentConfigCard(GeneratedConfig config, DateTimeOffset receivedAtUtc, bool isActive)
    {
        Config = config;
        ReceivedAtUtc = receivedAtUtc;
        IsActive = isActive;
    }

    public GeneratedConfig Config { get; }
    public DateTimeOffset ReceivedAtUtc { get; }
    public bool IsActive { get; }

    public bool CanUse => !IsActive;
    public string Endpoint => Config.Endpoint;
    public string ReceivedAtLocal => ReceivedAtUtc.ToLocalTime().ToString("dd.MM HH:mm");

    public string Summary =>
        (Config.Mtu > 0 ? $"MTU {Config.Mtu}" : "MTU авто") +
        $" · {Config.Obfuscation?.Summary ?? "без обфускации"}";

    public string Hint =>
        $"Получена {ReceivedAtUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}\n" +
        $"{Config.Endpoint}\n" +
        $"DNS {Config.DnsServers}\n" +
        $"MTU {Config.Mtu} · {Config.Obfuscation?.Summary ?? "без обфускации"}";
}
