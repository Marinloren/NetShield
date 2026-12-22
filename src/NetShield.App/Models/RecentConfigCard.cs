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

    /// <summary>Result of a DNS probe through the active tunnel — the real tunnel latency.</summary>
    public void SetTunnelResult(TunnelProbeResult result)
    {
        if (!result.Reachable)
        {
            Status = RecentProbeStatus.Fail;
            StatusText = "через туннель: не отвечает";
            return;
        }

        Status = RecentProbeStatus.Ok;
        StatusText = $"через туннель: {result.AverageMs:F0} мс";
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
