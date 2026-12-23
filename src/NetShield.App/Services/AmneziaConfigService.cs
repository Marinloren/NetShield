using System.Net;
using System.Net.Sockets;
using System.Text;
using NetShield.Models;

namespace NetShield.Services;

/// <summary>
/// Parses, validates and stores ready AmneziaWG configs produced by the external generator
/// (awgconfig.com). No keys are generated locally: the service returns a complete .conf.
/// </summary>
public sealed class AmneziaConfigService
{
    /// <summary>Tunnel name for the AmneziaWG service (config file name without extension).</summary>
    public const string TunnelName = "netshield-awg";

    public const int KeepAliveSeconds = 25;

    public static string ConfigDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetShield",
        "configs");

    public static string DefaultConfigPath => Path.Combine(ConfigDirectory, $"{TunnelName}.conf");

    /// <summary>Saved WARP-generated config — the source for the "Авто (WARP)" option.</summary>
    public static string WarpConfigPath => Path.Combine(ConfigDirectory, "warp-awg.conf");

    /// <summary>Parses a ready .conf text into a config model.</summary>
    public static bool TryParse(string text, out GeneratedConfig? config, out string error)
    {
        config = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(text))
        {
            error = "пустой конфиг";
            return false;
        }

        var iface = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var peer = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string> current = iface;

        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                string section = line[1..^1].Trim();
                current = section.Equals("Peer", StringComparison.OrdinalIgnoreCase) ? peer : iface;
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line[..eq].Trim();
            string value = line[(eq + 1)..].Trim();
            if (value.Length > 0) current[key] = value;
        }

        if (!iface.TryGetValue("PrivateKey", out string? privateKey) || string.IsNullOrWhiteSpace(privateKey))
        {
            error = "в конфиге нет PrivateKey";
            return false;
        }

        if (!peer.TryGetValue("PublicKey", out string? serverKey) || string.IsNullOrWhiteSpace(serverKey))
        {
            error = "в конфиге нет PublicKey сервера";
            return false;
        }

        if (!peer.TryGetValue("Endpoint", out string? endpoint) || string.IsNullOrWhiteSpace(endpoint))
        {
            error = "в конфиге нет Endpoint";
            return false;
        }

        (string host, int port) = SplitEndpoint(endpoint);
        if (string.IsNullOrWhiteSpace(host) || port is <= 0 or > 65535)
        {
            error = $"некорректный Endpoint: {endpoint}";
            return false;
        }

        int mtu = ReadInt(iface, "MTU", 0);
        int keepAlive = ReadInt(peer, "PersistentKeepalive", KeepAliveSeconds);

        var obfuscation = new AmneziaObfuscation(
            ReadInt(iface, "Jc", AmneziaObfuscation.DefaultJc),
            ReadInt(iface, "Jmin", AmneziaObfuscation.DefaultJmin),
            ReadInt(iface, "Jmax", AmneziaObfuscation.DefaultJmax),
            ReadInt(iface, "S1", AmneziaObfuscation.DefaultS1),
            ReadInt(iface, "S2", AmneziaObfuscation.DefaultS2),
            ReadInt(iface, "S3", AmneziaObfuscation.DefaultS3),
            ReadInt(iface, "S4", AmneziaObfuscation.DefaultS4),
            ReadInt(iface, "H1", AmneziaObfuscation.DefaultH1),
            ReadInt(iface, "H2", AmneziaObfuscation.DefaultH2),
            ReadInt(iface, "H3", AmneziaObfuscation.DefaultH3),
            ReadInt(iface, "H4", AmneziaObfuscation.DefaultH4),
            iface.GetValueOrDefault("I1"));

        string clientPublicKey = X25519.TryGetPublicKey(privateKey, out string derived) ? derived : string.Empty;
        Awg31Parameters awg31 = Awg31Parameters.FromConfig(iface, peer);

        config = new GeneratedConfig(
            host,
            port,
            privateKey.Trim(),
            serverKey.Trim(),
            iface.GetValueOrDefault("Address") ?? string.Empty,
            iface.GetValueOrDefault("DNS") ?? string.Empty,
            keepAlive,
            text.TrimEnd() + "\n",
            DateTimeOffset.UtcNow,
            clientPublicKey,
            mtu,
            "awgconfig.com (WARP)",
            true,
            obfuscation,
            awg31);
        return true;
    }

    /// <summary>Splits an Endpoint value into host and port (supports host:port and [IPv6]:port).</summary>
    public static (string Host, int Port) SplitEndpoint(string endpoint)
    {
        endpoint = endpoint.Trim();
        if (endpoint.StartsWith('['))
        {
            int close = endpoint.IndexOf(']');
            if (close > 0)
            {
                string host = endpoint[1..close];
                if (endpoint.Length > close + 2 && endpoint[close + 1] == ':' &&
                    int.TryParse(endpoint[(close + 2)..], out int parsed))
                    return (host, parsed);
                return (host, 0);
            }
        }

        int idx = endpoint.LastIndexOf(':');
        if (idx > 0 && int.TryParse(endpoint[(idx + 1)..], out int port))
            return (endpoint[..idx], port);
        return (endpoint, 0);
    }

    /// <summary>
    /// Replaces the peer Endpoint with a concrete IP (same port), so the tunnel does not depend
    /// on DNS resolution once the firewall blocks everything except the endpoint.
    /// </summary>
    public static GeneratedConfig RewriteEndpoint(GeneratedConfig config, string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return config;

        string endpointValue = host.Contains(':') ? $"[{host}]:{config.Port}" : $"{host}:{config.Port}";
        string[] lines = config.RawText.Split('\n');
        bool inPeer = false;

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inPeer = line[1..^1].Trim().Equals("Peer", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (inPeer && line.StartsWith("Endpoint", StringComparison.OrdinalIgnoreCase))
            {
                lines[i] = $"Endpoint = {endpointValue}";
                break;
            }
        }

        return config with { Host = host, RawText = string.Join('\n', lines) };
    }

    /// <summary>
    /// Applies edited tunnel parameters (endpoint host/port, MTU, DNS, keepalive) to an existing
    /// config. The raw .conf text is patched line by line so keys, obfuscation parameters and
    /// any other fields (PresharedKey, AllowedIPs, ...) are preserved exactly as they were.
    /// </summary>
    public static GeneratedConfig ApplyTunnelSettings(
        GeneratedConfig config,
        string host,
        int port,
        int mtu,
        string dnsServers,
        int keepAliveSeconds)
    {
        string endpointValue = host.Contains(':') && !host.StartsWith('[')
            ? $"[{host}]:{port}"
            : $"{host}:{port}";

        string[] lines = config.RawText.Replace("\r\n", "\n").Split('\n');
        var result = new List<string>(lines.Length + 4);

        string section = string.Empty;
        bool dnsWritten = false, mtuWritten = false, endpointWritten = false, keepAliveWritten = false;

        void FlushSection()
        {
            if (section.Equals("Interface", StringComparison.OrdinalIgnoreCase))
            {
                if (!dnsWritten) result.Add($"DNS = {dnsServers}");
                if (!mtuWritten && mtu > 0) result.Add($"MTU = {mtu}");
            }
            else if (section.Equals("Peer", StringComparison.OrdinalIgnoreCase))
            {
                if (!endpointWritten) result.Add($"Endpoint = {endpointValue}");
                if (!keepAliveWritten && keepAliveSeconds > 0) result.Add($"PersistentKeepalive = {keepAliveSeconds}");
            }
        }

        foreach (string raw in lines)
        {
            string line = raw.Trim();

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                FlushSection();
                section = line[1..^1].Trim();
                result.Add(raw);
                continue;
            }

            if (section.Equals("Interface", StringComparison.OrdinalIgnoreCase))
            {
                if (HasKey(line, "DNS"))
                {
                    result.Add($"DNS = {dnsServers}");
                    dnsWritten = true;
                    continue;
                }

                if (HasKey(line, "MTU"))
                {
                    if (mtu > 0)
                    {
                        result.Add($"MTU = {mtu}");
                        mtuWritten = true;
                    }
                    continue;
                }
            }
            else if (section.Equals("Peer", StringComparison.OrdinalIgnoreCase))
            {
                if (HasKey(line, "Endpoint"))
                {
                    result.Add($"Endpoint = {endpointValue}");
                    endpointWritten = true;
                    continue;
                }

                if (HasKey(line, "PersistentKeepalive"))
                {
                    if (keepAliveSeconds > 0)
                    {
                        // AWG 3.1 allows ranges ("25-35"): keep the original range when the user did not change the value.
                        string existing = ValueAfterEquals(line);
                        int dash = existing.IndexOf('-');
                        bool keepRange = dash > 0 &&
                                         int.TryParse(existing[..dash].Trim(), out int rangeStart) &&
                                         rangeStart == keepAliveSeconds;
                        result.Add(keepRange ? raw : $"PersistentKeepalive = {keepAliveSeconds}");
                        keepAliveWritten = true;
                    }
                    continue;
                }
            }

            result.Add(raw);
        }

        FlushSection();

        string rawText = string.Join("\n", result).TrimEnd() + "\n";
        return config with
        {
            Host = host,
            Port = port,
            Mtu = mtu,
            DnsServers = dnsServers,
            KeepAliveSeconds = keepAliveSeconds,
            RawText = rawText
        };
    }

    private static bool HasKey(string line, string key)
    {
        if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) return false;
        int eq = line.IndexOf('=');
        return eq > 0 && line[..eq].Trim().Equals(key, StringComparison.OrdinalIgnoreCase);
    }

    private static string ValueAfterEquals(string line)
    {
        int eq = line.IndexOf('=');
        return eq >= 0 ? line[(eq + 1)..].Trim() : string.Empty;
    }

    /// <summary>Static + DNS validation of a generated config. The DNS lookup runs in parallel with the static checks.</summary>
    public async Task<IReadOnlyList<CheckItem>> ValidateAsync(GeneratedConfig? config, CancellationToken ct)
    {
        if (config is null)
        {
            return
            [
                new CheckItem("Конфигурация", CheckStatus.Warning, "ещё не получена",
                    "Нажмите «Подключиться» — конфигурация AmneziaWG создастся автоматически.")
            ];
        }

        // Static checks are instant; start the DNS lookup now so both finish together.
        Task<CheckItem> dnsTask = CheckEndpointDnsAsync(config, ct);

        var items = new List<CheckItem>
        {
            CheckPrivateKey(config.PrivateKey),
            CheckKeyPair(config.PrivateKey, config.ClientPublicKey),
            CheckServerPublicKey(config.ServerPublicKey),
            CheckClientAddress(config.ClientAddress),
            CheckEndpointFormat(config),
            CheckDnsList(config.DnsServers),
            CheckAmnezia(config.Obfuscation ?? AmneziaObfuscation.Default)
        };
        if (config.Awg31 is { HasAny: true } awg31)
            items.Add(CheckAwg31(awg31));
        items.Add(await dnsTask);
        return items;
    }

    // Short-lived DNS cache shared by validation and the connect flow: endpoint hosts rarely
    // change between checks, so repeated lookups only add latency and load.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Ip, DateTime UntilUtc)> DnsCache = new();
    private static readonly TimeSpan DnsCacheTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan DnsNegativeTtl = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Resolves a host to an IPv4 address (or returns it as is when it is already an IP),
    /// with a short-lived cache. Failed lookups are cached briefly to avoid hammering DNS.
    /// </summary>
    public static async Task<string?> ResolveEndpointIpAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out IPAddress? parsed))
            return parsed.AddressFamily == AddressFamily.InterNetwork ? parsed.ToString() : null;

        DateTime nowUtc = DateTime.UtcNow;
        if (DnsCache.TryGetValue(host, out (string Ip, DateTime UntilUtc) cached) && cached.UntilUtc > nowUtc)
            return cached.Ip.Length == 0 ? null : cached.Ip;

        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, ct);
            IPAddress? v4 = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            if (v4 is not null)
            {
                DnsCache[host] = (v4.ToString(), nowUtc + DnsCacheTtl);
                return v4.ToString();
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // negative results are cached below
        }

        DnsCache[host] = (string.Empty, nowUtc + DnsNegativeTtl);
        return null;
    }

    public async Task<string> SaveAsync(GeneratedConfig config, string path, CancellationToken ct)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        await File.WriteAllTextAsync(path, config.RawText, new UTF8Encoding(false), ct);
        return path;
    }

    private static int ReadInt(Dictionary<string, string> values, string key, int fallback)
    {
        if (!values.TryGetValue(key, out string? raw) || string.IsNullOrWhiteSpace(raw)) return fallback;
        raw = raw.Trim();

        if (int.TryParse(raw, out int value)) return value;

        // AWG 2.0 may use ranges ("5-1000"): take the first number for display and bounds checks.
        int dash = raw.IndexOf('-');
        if (dash > 0 && int.TryParse(raw[..dash].Trim(), out int rangeStart)) return rangeStart;

        return fallback;
    }

    private static CheckItem CheckPrivateKey(string privateKey)
    {
        if (string.IsNullOrWhiteSpace(privateKey))
            return new CheckItem("Приватный ключ", CheckStatus.Fail, "пустой",
                "Нажмите «Подключиться» — конфигурация создастся автоматически.");

        try
        {
            byte[] raw = Convert.FromBase64String(privateKey.Trim());
            return raw.Length == 32
                ? new CheckItem("Приватный ключ", CheckStatus.Ok, "32 байта, base64 (X25519)")
                : new CheckItem("Приватный ключ", CheckStatus.Fail, $"неверная длина: {raw.Length} байт вместо 32");
        }
        catch (FormatException)
        {
            return new CheckItem("Приватный ключ", CheckStatus.Fail, "не является корректным base64");
        }
    }

    /// <summary>Verifies that the client public key really belongs to the private key (X25519).</summary>
    private static CheckItem CheckKeyPair(string privateKey, string publicKey)
    {
        if (string.IsNullOrWhiteSpace(publicKey))
            return new CheckItem("Пара ключей", CheckStatus.Warning, "публичный ключ клиента не выведен");

        return X25519.TryGetPublicKey(privateKey, out string derived) &&
               string.Equals(derived, publicKey.Trim(), StringComparison.Ordinal)
            ? new CheckItem("Пара ключей", CheckStatus.Ok, "публичный ключ соответствует приватному")
            : new CheckItem("Пара ключей", CheckStatus.Fail, "публичный ключ не соответствует приватному");
    }

    private static CheckItem CheckServerPublicKey(string serverPublicKey)
    {
        if (string.IsNullOrWhiteSpace(serverPublicKey))
            return new CheckItem("Публичный ключ сервера", CheckStatus.Fail, "не задан",
                "Нажмите «Подключиться» — конфигурация создастся автоматически.");

        try
        {
            byte[] raw = Convert.FromBase64String(serverPublicKey.Trim());
            return raw.Length == 32
                ? new CheckItem("Публичный ключ сервера", CheckStatus.Ok, "формат корректный (32 байта)")
                : new CheckItem("Публичный ключ сервера", CheckStatus.Warning, $"длина {raw.Length} байт — проверьте ключ");
        }
        catch (FormatException)
        {
            return new CheckItem("Публичный ключ сервера", CheckStatus.Fail, "не является корректным base64");
        }
    }

    private static CheckItem CheckClientAddress(string address)
    {
        string[] entries = address.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (entries.Length == 0)
            return new CheckItem("Адрес туннеля", CheckStatus.Fail, "не задан");

        var problems = new List<string>();
        foreach (string entry in entries)
        {
            string[] parts = entry.Split('/');
            if (parts.Length is < 1 or > 2 || !IPAddress.TryParse(parts[0], out _))
            {
                problems.Add($"некорректный адрес {entry}");
                continue;
            }

            if (parts.Length == 2)
            {
                bool isV6 = parts[0].Contains(':');
                string expectedMask = isV6 ? "128" : "32";
                if (parts[1] != expectedMask)
                    problems.Add($"{entry}: обычно маска /{expectedMask}");
            }
        }

        return problems.Count == 0
            ? new CheckItem("Адрес туннеля", CheckStatus.Ok, string.Join(", ", entries))
            : new CheckItem("Адрес туннеля", CheckStatus.Warning, string.Join("; ", problems));
    }

    private static CheckItem CheckEndpointFormat(GeneratedConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.Host))
            return new CheckItem("Endpoint", CheckStatus.Fail, "хост не указан");

        if (config.Port is <= 0 or > 65535)
            return new CheckItem("Endpoint", CheckStatus.Fail, $"некорректный порт: {config.Port}");

        return new CheckItem("Endpoint", CheckStatus.Ok, config.Endpoint, "AmneziaWG работает по UDP.");
    }

    private static CheckItem CheckDnsList(string dns)
    {
        string[] servers = dns.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (servers.Length == 0)
            return new CheckItem("DNS в конфиге", CheckStatus.Warning, "не задан",
                "Без DNS внутри туннеля домены будут резолвиться через сеть провайдера.");

        var invalid = servers.Where(s => !IPAddress.TryParse(s, out _)).ToList();
        return invalid.Count == 0
            ? new CheckItem("DNS в конфиге", CheckStatus.Ok, string.Join(", ", servers))
            : new CheckItem("DNS в конфиге", CheckStatus.Warning, $"не являются IP: {string.Join(", ", invalid)}");
    }

    private static CheckItem CheckAmnezia(AmneziaObfuscation obfuscation)
    {
        IReadOnlyList<string> problems = obfuscation.Validate();
        return problems.Count == 0
            ? new CheckItem("Обфускация AmneziaWG", CheckStatus.Ok, obfuscation.Summary)
            : new CheckItem("Обфускация AmneziaWG", CheckStatus.Warning, string.Join("; ", problems));
    }

    private static CheckItem CheckAwg31(Awg31Parameters awg31)
    {
        IReadOnlyList<string> problems = awg31.Validate();
        return problems.Count == 0
            ? new CheckItem("Параметры AWG 3.1", CheckStatus.Ok, awg31.Summary)
            : new CheckItem("Параметры AWG 3.1", CheckStatus.Warning, string.Join("; ", problems));
    }

    private static async Task<CheckItem> CheckEndpointDnsAsync(GeneratedConfig config, CancellationToken ct)
    {
        if (IPAddress.TryParse(config.Host, out _))
            return new CheckItem("Адрес endpoint", CheckStatus.Ok, config.Host);

        string? ip = await ResolveEndpointIpAsync(config.Host, ct);
        return ip is not null
            ? new CheckItem("Адрес endpoint", CheckStatus.Ok, $"{config.Host} → {ip}")
            : new CheckItem("Адрес endpoint", CheckStatus.Warning, $"{config.Host} не резолвится",
                "Не удалось определить IP endpoint — проверьте подключение к интернету.");
    }
}