using System.Net;
using System.Net.NetworkInformation;

namespace NetShield.Services;

public sealed record TunnelProbeResult(
    bool Resolved,
    string? Ip,
    bool Reachable,
    double? AverageMs,
    int Sent,
    int Received);

/// <summary>
/// Probes the reachability and latency of a tunnel endpoint with ICMP pings, so the
/// "latest configs" cards can show whether each server answers and how long it takes.
/// </summary>
public sealed class TunnelProbeService
{
    private const int ProbeCount = 3;
    private const int TimeoutMs = 900;
    private static readonly TimeSpan BetweenProbes = TimeSpan.FromMilliseconds(120);

    public async Task<TunnelProbeResult> ProbeAsync(string host, CancellationToken ct)
    {
        string target = host;

        if (!IPAddress.TryParse(host, out _))
        {
            string? ip = await AmneziaConfigService.ResolveEndpointIpAsync(host, ct);
            if (ip is null)
                return new TunnelProbeResult(false, null, false, null, 0, 0);

            target = ip;
        }

        using var ping = new Ping();
        int received = 0;
        double totalMs = 0;

        for (int i = 0; i < ProbeCount; i++)
        {
            ct.ThrowIfCancellationRequested();

            try
            {
                PingReply reply = await ping.SendPingAsync(target, TimeoutMs);
                if (reply.Status == IPStatus.Success)
                {
                    received++;
                    totalMs += reply.RoundtripTime;
                }
            }
            catch (PingException)
            {
                // Treated as a lost probe.
            }

            if (i < ProbeCount - 1)
                await Task.Delay(BetweenProbes, ct);
        }

        return new TunnelProbeResult(
            true,
            target,
            received > 0,
            received > 0 ? totalMs / received : null,
            ProbeCount,
            received);
    }

    /// <summary>
    /// Measures latency through the active tunnel with a DNS query to the config's servers.
    /// ICMP is blocked by the firewall while Protected, so a DNS round-trip is the honest
    /// "ping through the tunnel" measurement. Returns the average of the successful probes.
    /// </summary>
    public async Task<TunnelProbeResult> ProbeTunnelAsync(string[] dnsServers, CancellationToken ct)
    {
        if (dnsServers.Length == 0)
            return new TunnelProbeResult(false, null, false, null, 0, 0);

        int sent = 0, received = 0;
        double totalMs = 0;

        foreach (string server in dnsServers.Take(2))
        {
            for (int i = 0; i < 2; i++)
            {
                ct.ThrowIfCancellationRequested();
                sent++;
                double? ms = await ConnectivityService.ProbeDnsLatencyAsync(
                    server, "clients3.google.com", TimeSpan.FromSeconds(2), ct);
                if (ms is not null)
                {
                    received++;
                    totalMs += ms.Value;
                }

                if (i < 1)
                    await Task.Delay(BetweenProbes, ct);
            }

            if (received > 0)
                break; // the first server that answers is enough for a latency sample
        }

        return new TunnelProbeResult(
            true,
            null,
            received > 0,
            received > 0 ? totalMs / received : null,
            sent,
            received);
    }
}
