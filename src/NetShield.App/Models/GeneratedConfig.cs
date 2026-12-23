namespace NetShield.Models;

/// <summary>Ready AmneziaWG client config produced by the external generator (awgconfig.com).</summary>
public sealed record GeneratedConfig(
    string Host,
    int Port,
    string PrivateKey,
    string ServerPublicKey,
    string ClientAddress,
    string DnsServers,
    int KeepAliveSeconds,
    string RawText,
    DateTimeOffset GeneratedAtUtc,
    string ClientPublicKey = "",
    int Mtu = 0,
    string KeySource = "",
    bool IsAmnezia = true,
    AmneziaObfuscation? Obfuscation = null,
    Awg31Parameters? Awg31 = null)
{
    public string Endpoint => Host.Contains(':') && !Host.StartsWith('[')
        ? $"[{Host}]:{Port}"
        : $"{Host}:{Port}";

    public string ProtocolLabel => Awg31 is { IsAwg3: true } ? "AmneziaWG 3.1" : "AmneziaWG";

    public string FileName => $"{Services.AmneziaConfigService.TunnelName}.conf";

    public string GeneratedAtLocal => GeneratedAtUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");

    public bool HasServerKey => !string.IsNullOrWhiteSpace(ServerPublicKey);

    /// <summary>One-line summary of the configuration for the UI.</summary>
    public string SummaryLine =>
        $"{ProtocolLabel} · {Endpoint} · {Obfuscation?.Summary ?? "без обфускации"} · MTU {Mtu}";

    public string ClientKeySummary => string.IsNullOrWhiteSpace(ClientPublicKey)
        ? "ключ клиента не задан"
        : $"ключ клиента {ShortKey(ClientPublicKey)}";

    private static string ShortKey(string key) => key.Length > 14 ? $"{key[..6]}…{key.Substring(key.Length - 4)}" : key;
}