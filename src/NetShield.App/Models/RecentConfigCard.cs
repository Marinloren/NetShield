using System.ComponentModel;
using System.Runtime.CompilerServices;
using NetShield.Services;

namespace NetShield.Models;

public enum RecentProbeStatus
{
    Unknown,
    Checking,
    Ok,
    Degraded,
    Fail
}

/// <summary>View model for one card in the "latest fetched configs" column.</summary>
public sealed class RecentConfigCard : INotifyPropertyChanged
{
    private bool _isActive;
    private RecentProbeStatus _status = RecentProbeStatus.Unknown;
    private string _statusText = "—";

    public RecentConfigCard(GeneratedConfig config, DateTimeOffset receivedAtUtc)
    {
        Config = config;
        ReceivedAtUtc = receivedAtUtc;
    }

    public GeneratedConfig Config { get; }
    public DateTimeOffset ReceivedAtUtc { get; }

    public bool IsActive
    {
        get => _isActive;
        set => SetField(ref _isActive, value);
    }

    public bool CanUse => !IsActive;
    public string Endpoint => Config.Endpoint;
    public string ReceivedAtLocal => ReceivedAtUtc.ToLocalTime().ToString("dd.MM HH:mm");

    public RecentProbeStatus Status
    {
        get => _status;
        private set => SetField(ref _status, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetField(ref _statusText, value);
    }

    public string Summary =>
        (Config.Mtu > 0 ? $"MTU {Config.Mtu}" : "MTU авто") +
        $" · {Config.Obfuscation?.Summary ?? "без обфускации"}";

    public string Hint =>
        $"Получена {ReceivedAtUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}\n" +
        $"{Config.Endpoint}\n" +
        $"DNS {Config.DnsServers}\n" +
        $"MTU {Config.Mtu} · {Config.Obfuscation?.Summary ?? "без обфускации"}";

    public void SetChecking()
    {
        Status = RecentProbeStatus.Checking;
        StatusText = "проверка…";
    }

    /// <summary>Result of a direct ICMP ping to the endpoint (server reachability, not tunnel latency).</summary>
    public void SetEndpointResult(TunnelProbeResult result)
    {
        if (!result.Resolved)
        {
            Status = RecentProbeStatus.Fail;
            StatusText = "до сервера: не резолвится";
            return;
        }

        if (!result.Reachable)
        {
            Status = RecentProbeStatus.Fail;
            StatusText = "до сервера: недоступен";
            return;
        }

        // Latency alone is not enough: packet loss on the UDP path is what makes the tunnel laggy.
        int loss = result.Sent > 0 ? result.Sent - result.Received : 0;
        Status = loss > 0 ? RecentProbeStatus.Degraded : RecentProbeStatus.Ok;
        StatusText = loss > 0
            ? $"до сервера: {result.AverageMs:F0} мс · потери {loss}/{result.Sent}"
            : $"до сервера: {result.AverageMs:F0} мс";
    }

    /// <summary>
    /// Result for the active card while the tunnel is up: two separate latencies —
    /// "me → tunnel" (direct ping to the endpoint) and "tunnel → Google" (DNS round-trip through
    /// the tunnel minus the direct leg). Shows both numbers so the user sees where the delay is.
    /// </summary>
    public void SetTunnelPair(TunnelProbeResult endpoint, TunnelProbeResult tunnel)
    {
        double? toTunnel = endpoint.Reachable ? endpoint.AverageMs : null;
        double? throughTunnel = tunnel.Reachable ? tunnel.AverageMs : null;

        if (toTunnel is null && throughTunnel is null)
        {
            Status = RecentProbeStatus.Fail;
            StatusText = "туннель не отвечает";
            return;
        }

        // The tunnel → Google part is the through-tunnel RTT minus the direct leg. The direct leg
        // is measured with ICMP and the tunnel leg with UDP, so the difference can go slightly
        // negative on a fast path — clamp it to zero instead of showing a minus.
        double? fromTunnel = toTunnel is not null && throughTunnel is not null
            ? Math.Max(0, throughTunnel.Value - toTunnel.Value)
            : throughTunnel;

        // Google Public DNS is the primary target; if it did not answer, the config's DNS server
        // did, and the label must say so instead of pretending it was Google.
        string target = string.Equals(tunnel.Ip, TunnelProbeService.GoogleDnsServer, StringComparison.Ordinal)
            ? "Google"
            : tunnel.Ip is not null ? $"DNS {tunnel.Ip}" : "Google";

        Status = fromTunnel is null ? RecentProbeStatus.Degraded : RecentProbeStatus.Ok;
        StatusText = toTunnel is not null
            ? $"до туннеля: {toTunnel:F0} мс · от туннеля до {target}: {fromTunnel?.ToString("F0") ?? "нет связи"} мс"
            : $"через туннель: {throughTunnel:F0} мс";
    }

    public void SetProbeFailed()
    {
        Status = RecentProbeStatus.Fail;
        StatusText = "проверка не удалась";
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void SetField<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
