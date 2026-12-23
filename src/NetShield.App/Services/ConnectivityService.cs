using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using NetShield.Models;

namespace NetShield.Services;

public sealed record ConnectivityReport(DateTimeOffset CheckedAtUtc, IReadOnlyList<CheckItem> Items)
{
    public int OkCount => Items.Count(i => i.Status == CheckStatus.Ok);
    public int WarningCount => Items.Count(i => i.Status == CheckStatus.Warning);
    public int FailCount => Items.Count(i => i.Status == CheckStatus.Fail);
    public bool HasFailures => FailCount > 0;
    public string CheckedAtLocal => CheckedAtUtc.ToLocalTime().ToString("HH:mm:ss");
}

/// <summary>
/// Auto-check of the host network stack: adapters, gateway, DNS servers,
/// name resolution, plain internet reachability and IPv6.
/// </summary>
public sealed class ConnectivityService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(6) };

    private static readonly string[] ReachabilityProbes =
    [
        "http://www.msftconnecttest.com/connecttest.txt",
        "http://detectportal.firefox.com/success.txt"
    ];

    private const string Ipv6ProbeUrl = "http://[2606:4700:4700::1111]/cdn-cgi/trace";
    private const string ResolutionTestHost = "clients3.google.com";

    public async Task<ConnectivityReport> CheckAsync(ShieldMode mode, CancellationToken ct, string? configDnsServers = null)
    {
        var items = new List<CheckItem>();

        NetworkInterface[] adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(a => a.OperationalStatus == OperationalStatus.Up && a.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .ToArray();

        items.Add(CheckAdapters(adapters));
        items.Add(CheckGateway(adapters));
        items.Add(CheckDnsServers(adapters));

        if (mode == ShieldMode.Protected)
        {
            // With the VPN up, direct HTTP probes are blocked by the firewall by design.
            // Report the tunnel status, plus a DNS probe: the firewall allows DNS to the
            // config's servers, so a successful resolution proves traffic actually flows
            // through the tunnel (a running service + adapter alone does not).
            items.Add(CheckVpnTunnel(adapters));
            items.Add(await CheckTunnelDnsAsync(ct, configDnsServers));
            items.Add(new CheckItem(
                "Режим защиты",
                CheckStatus.Info,
                "VPN активен — прямой выход наружу заблокирован файрволом (это нормально)",
                "Прямые HTTP-пробы при активном VPN не выполняются: трафик идёт через туннель AmneziaWG."));
            return new ConnectivityReport(DateTimeOffset.UtcNow, items);
        }

        if (mode == ShieldMode.EmergencyLockdown)
        {
            items.Add(new CheckItem(
                "Режим защиты",
                CheckStatus.Info,
                "Интернет заблокирован (Kill Switch) — подключите VPN",
                "Прямые пробы не выполняются: весь внешний трафик остановлен политикой файрвола."));
            return new ConnectivityReport(DateTimeOffset.UtcNow, items);
        }

        items.Add(await CheckNameResolutionAsync(ct));
        items.Add(await CheckInternetAsync(ct));
        items.Add(await CheckIpv6Async(adapters, ct));

        return new ConnectivityReport(DateTimeOffset.UtcNow, items);
    }

    private static CheckItem CheckVpnTunnel(NetworkInterface[] adapters)
    {
        NetworkInterface? tunnel = adapters.FirstOrDefault(IsVpnTunnel);
        if (tunnel is null)
            return new CheckItem("VPN", CheckStatus.Warning, "туннель AmneziaWG не найден среди активных адаптеров",
                "Туннель мог не успеть подняться — нажмите «Проверить снова» через несколько секунд.");

        return new CheckItem("VPN", CheckStatus.Ok, $"работает · {tunnel.Name} ({tunnel.Description})",
            "Адаптер туннеля AmneziaWG активен — трафик идёт через VPN.");
    }

    /// <summary>
    /// Probes real traffic through the tunnel via DNS. While the VPN is up the firewall allows
    /// DNS (UDP/TCP 53) to the config's servers, and the tunnel adapter carries that DNS, so a
    /// successful resolution proves the tunnel actually passes traffic — unlike service/adapter
    /// state alone, which stays "up" even when the handshake with the server never completes.
    /// </summary>
    /// <param name="dnsServers">DNS servers from the config (comma-separated). If null/empty, uses system DNS.</param>
    private static async Task<CheckItem> CheckTunnelDnsAsync(CancellationToken ct, string? dnsServers = null)
    {
        var sw = Stopwatch.StartNew();
        string[] servers = SplitServers(dnsServers);

        if (servers.Length > 0)
        {
            // Probe the config's DNS servers directly over UDP: the request is routed through
            // the tunnel, so a real answer proves that traffic actually flows through AmneziaWG.
            foreach (string server in servers)
            {
                if (await ProbeDnsAsync(server, ResolutionTestHost, TimeSpan.FromSeconds(2), ct))
                {
                    sw.Stop();
                    return new CheckItem("Трафик через туннель", CheckStatus.Ok,
                        $"DNS {server} отвечает · {ResolutionTestHost} ({sw.ElapsedMilliseconds} мс)",
                        "DNS-сервер из конфига ответил через туннель — трафик реально проходит через AmneziaWG.");
                }
            }

            sw.Stop();
            return new CheckItem("Трафик через туннель", CheckStatus.Warning,
                $"DNS-серверы конфига не отвечают ({string.Join(", ", servers)})",
                "Служба и адаптер работают, но DNS через туннель не отвечает — трафик может не идти через туннель. " +
                "Проверьте сервер/порт конфига или переподключитесь.");
        }

        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(ResolutionTestHost, ct);
            sw.Stop();
            return addresses.Length > 0
                ? new CheckItem("Трафик через туннель", CheckStatus.Ok,
                    $"DNS отвечает · {ResolutionTestHost} → {addresses[0]} ({sw.ElapsedMilliseconds} мс)",
                    "Домен разрешился через DNS туннеля — трафик реально проходит через AmneziaWG.")
                : new CheckItem("Трафик через туннель", CheckStatus.Warning, "DNS не вернул адреса",
                    "Туннель поднят, но DNS не отвечает — возможен обрыв связи с сервером.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new CheckItem("Трафик через туннель", CheckStatus.Warning,
                $"DNS не отвечает ({ex.GetType().Name})",
                "Служба и адаптер работают, но DNS не отвечает — трафик может не идти через туннель. " +
                "Проверьте сервер/порт конфига или переподключитесь.");
        }
    }

    private static string[] SplitServers(string? dnsServers) =>
        string.IsNullOrWhiteSpace(dnsServers)
            ? Array.Empty<string>()
            : dnsServers.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>
    /// Sends a plain UDP DNS query for an A record to the given server and checks that a valid
    /// response comes back. Used as a real traffic probe through the tunnel.
    /// </summary>
    public static async Task<bool> ProbeDnsAsync(string server, string host, TimeSpan timeout, CancellationToken ct)
        => await ProbeDnsLatencyAsync(server, host, timeout, ct) is not null;

    /// <summary>
    /// Sends a plain UDP DNS query and returns the round-trip time in milliseconds, or null when
    /// the server did not answer. Used to measure latency through the tunnel.
    /// </summary>
    public static async Task<double?> ProbeDnsLatencyAsync(string server, string host, TimeSpan timeout, CancellationToken ct)
    {
        if (!IPAddress.TryParse(server.Trim(), out IPAddress? address)) return null;

        try
        {
            using var udp = new UdpClient(address.AddressFamily);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            ushort id = (ushort)Random.Shared.Next(1, 65535);
            byte[] query = BuildDnsQuery(id, host);
            Stopwatch sw = Stopwatch.StartNew();
            await udp.SendAsync(query, new IPEndPoint(address, 53), cts.Token);

            UdpReceiveResult result = await udp.ReceiveAsync(cts.Token);
            sw.Stop();

            byte[] response = result.Buffer;
            if (response.Length < 12) return null;

            ushort responseId = (ushort)((response[0] << 8) | response[1]);
            if (responseId != id) return null;
            if ((response[2] & 0x80) == 0) return null; // QR flag: must be a response

            int rcode = response[3] & 0x0F;
            return rcode != 2 ? sw.Elapsed.TotalMilliseconds : null; // anything except SERVFAIL means the server answered
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Checks whether traffic really flows through the tunnel: tries the config's DNS servers
    /// directly, falling back to the system resolver when no servers are configured.
    /// </summary>
    public static async Task<bool> ProbeTunnelTrafficAsync(string[] dnsServers, CancellationToken ct, TimeSpan? timeout = null)
    {
        TimeSpan probeTimeout = timeout ?? TimeSpan.FromMilliseconds(1500);

        if (dnsServers.Length > 0)
        {
            foreach (string server in dnsServers.Take(2))
            {
                if (await ProbeDnsAsync(server, ResolutionTestHost, probeTimeout, ct))
                    return true;
            }

            return false;
        }

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3));
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(ResolutionTestHost, cts.Token);
            return addresses.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] BuildDnsQuery(ushort id, string host)
    {
        using var stream = new MemoryStream();
        void WriteU16(int value)
        {
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        WriteU16(id);
        WriteU16(0x0100); // standard query, recursion desired
        WriteU16(1);      // QDCOUNT
        WriteU16(0);      // ANCOUNT
        WriteU16(0);      // NSCOUNT
        WriteU16(0);      // ARCOUNT

        foreach (string label in host.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            stream.WriteByte((byte)bytes.Length);
            stream.Write(bytes, 0, bytes.Length);
        }

        stream.WriteByte(0);
        WriteU16(1); // QTYPE A
        WriteU16(1); // QCLASS IN
        return stream.ToArray();
    }

    public static bool IsVpnTunnel(NetworkInterface adapter)
    {
        string text = $"{adapter.Name} {adapter.Description}";
        return text.Contains("amnezia", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
            || text.Contains("netshield", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wintun", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Name (alias) of the active VPN tunnel adapter, or null when it is not up.</summary>
    public static string? FindVpnAdapterName()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(a => a.OperationalStatus == OperationalStatus.Up && IsVpnTunnel(a))?.Name;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// True when a VPN tunnel adapter (AmneziaWG/WireGuard/Wintun) is currently Up.
    /// Used to verify that the tunnel really came up after the service was started.
    /// </summary>
    public static bool IsVpnAdapterUp()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(a =>
                a.OperationalStatus == OperationalStatus.Up && IsVpnTunnel(a));
        }
        catch
        {
            return false;
        }
    }

    private static CheckItem CheckAdapters(NetworkInterface[] adapters)
    {
        if (adapters.Length == 0)
            return new CheckItem("Сетевые адаптеры", CheckStatus.Fail, "Активных адаптеров не найдено",
                "Проверьте, включён ли адаптер в параметрах Windows.");

        var names = adapters.Select(a => a.Description).Take(3).ToList();
        long speed = adapters.Select(a => a.Speed).DefaultIfEmpty(0).Max();

        return new CheckItem(
            "Сетевые адаптеры",
            CheckStatus.Ok,
            $"{adapters.Length} активн. ({string.Join(", ", names)})" + (speed > 0 ? $" · {speed} Мбит/с" : string.Empty),
            "Адаптеры со статусом Up и не loopback.");
    }

    private static CheckItem CheckGateway(NetworkInterface[] adapters)
    {
        var gateways = adapters
            .SelectMany(a => a.GetIPProperties().GatewayAddresses)
            .Select(g => g.Address.ToString())
            .Distinct()
            .Take(2)
            .ToList();

        return gateways.Count == 0
            ? new CheckItem("Шлюз", CheckStatus.Warning, "Шлюз по умолчанию не определён",
                "Без шлюза выход за пределы локальной сети невозможен.")
            : new CheckItem("Шлюз", CheckStatus.Ok, string.Join(", ", gateways));
    }

    private static CheckItem CheckDnsServers(NetworkInterface[] adapters)
    {
        var servers = adapters
            .SelectMany(a => a.GetIPProperties().DnsAddresses)
            .Select(ip => ip.ToString())
            .Distinct()
            .Take(4)
            .ToList();

        return servers.Count == 0
            ? new CheckItem("DNS-серверы", CheckStatus.Warning, "DNS-серверы не заданы",
                "Домены не будут резолвиться — задайте DNS в настройках адаптера.")
            : new CheckItem("DNS-серверы", CheckStatus.Ok, string.Join(", ", servers),
                "Серверы, назначенные адаптерам Windows.");
    }

    private static async Task<CheckItem> CheckNameResolutionAsync(CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(ResolutionTestHost, ct);
            sw.Stop();
            return addresses.Length > 0
                ? new CheckItem("Резолв имён", CheckStatus.Ok,
                    $"{ResolutionTestHost} → {addresses[0]} ({sw.ElapsedMilliseconds} мс)")
                : new CheckItem("Резолв имён", CheckStatus.Warning, "Домен не вернул адреса");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new CheckItem("Резолв имён", CheckStatus.Fail, $"{ResolutionTestHost}: {ex.GetType().Name}",
                "DNS не отвечает. Если включена защита — это ожидаемо, DNS блокируется политикой.");
        }
    }

    private static async Task<CheckItem> CheckInternetAsync(CancellationToken ct)
    {
        string? lastError = null;
        foreach (string url in ReachabilityProbes)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using HttpResponseMessage response = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                sw.Stop();
                if (response.IsSuccessStatusCode)
                {
                    return new CheckItem(
                        "Интернет",
                        CheckStatus.Ok,
                        $"HTTP {(int)response.StatusCode} за {sw.ElapsedMilliseconds} мс",
                        $"Проба: {url}");
                }

                lastError = $"HTTP {(int)response.StatusCode}";
            }
            catch (Exception ex)
            {
                sw.Stop();
                lastError = ex.GetType().Name;
            }
        }

        return new CheckItem(
            "Интернет",
            CheckStatus.Fail,
            $"Прямой выход недоступен ({lastError})",
            "Проверьте кабель/Wi-Fi. Если включена защита — блокировка выполнена штатно.");
    }

    private static async Task<CheckItem> CheckIpv6Async(NetworkInterface[] adapters, CancellationToken ct)
    {
        bool hasGlobal = adapters.Any(a => a.GetIPProperties().UnicastAddresses.Any(u =>
            u.Address.AddressFamily == AddressFamily.InterNetworkV6 && !u.Address.IsIPv6LinkLocal));

        if (!hasGlobal)
            return new CheckItem("IPv6", CheckStatus.Warning, "Глобальный IPv6-адрес не назначен",
                "Для большинства провайдеров это нормально — IPv6-утечек не будет.");

        try
        {
            using HttpResponseMessage response = await Http.GetAsync(Ipv6ProbeUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            return response.IsSuccessStatusCode
                ? new CheckItem("IPv6", CheckStatus.Ok, "Глобальный IPv6 доступен",
                    "Убедитесь, что защита блокирует IPv6 вне туннеля.")
                : new CheckItem("IPv6", CheckStatus.Warning, $"Проба вернула HTTP {(int)response.StatusCode}");
        }
        catch (Exception ex)
        {
            return new CheckItem("IPv6", CheckStatus.Ok, $"Адрес есть, выход не отвечает ({ex.GetType().Name})",
                "Частая ситуация: IPv6 включён, но не маршрутизируется провайдером.");
        }
    }
}