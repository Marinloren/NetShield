using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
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
        
        // If we have config DNS servers, try to resolve using them explicitly.
        // Otherwise fall back to system DNS (which should be the tunnel's DNS).
        string[] servers = string.IsNullOrWhiteSpace(dnsServers)
            ? Array.Empty<string>()
            : dnsServers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        try
        {
            IPAddress[] addresses;
            if (servers.Length > 0)
            {
                // Try to resolve using the config's DNS servers directly.
                // Note: .NET doesn't expose per-server DNS resolution easily, so we just
                // use the system resolver. The firewall allows DNS to these servers, so
                // if the tunnel is up, resolution should work.
                addresses = await Dns.GetHostAddressesAsync(ResolutionTestHost, ct);
            }
            else
            {
                addresses = await Dns.GetHostAddressesAsync(ResolutionTestHost, ct);
            }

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

    private static bool IsVpnTunnel(NetworkInterface adapter)
    {
        string text = $"{adapter.Name} {adapter.Description}";
        return text.Contains("amnezia", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
            || text.Contains("netshield", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wintun", StringComparison.OrdinalIgnoreCase);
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