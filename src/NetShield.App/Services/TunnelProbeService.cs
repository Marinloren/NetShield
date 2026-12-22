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

    /// <summary>Google Public DNS — the "address like Google's" the tunnel is measured against.</summary>
    public const string GoogleDnsServer = "8.8.8.8";
    private const string ProbeHost = "www.google.com";

    /// <summary>
    /// Measures the round-trip time through the active tunnel with a DNS query to Google Public DNS
    /// (falling back to the config's own DNS servers). ICMP is not used here: the firewall may
    /// drop it, and a DNS round-trip is a real packet that travels the whole tunnel path.
    /// Returns the average of the successful probes and the server that answered.
    /// </summary>
    public async Task<TunnelProbeResult> ProbeTunnelAsync(string[] dnsServers, CancellationToken ct)
    {
        // Google first — the user cares about the tunnel → Google latency; config DNS is the fallback.
        string[] candidates = [GoogleDnsServer, .. dnsServers];

        int sent = 0, received = 0;
        double totalMs = 0;
        string? answeredBy = null;

        foreach (string server in candidates.Take(3))
        {
            for (int i = 0; i < 2; i++)
            {
                ct.ThrowIfCancellationRequested();
                sent++;
                double? ms = await ConnectivityService.ProbeDnsLatencyAsync(
                    server, ProbeHost, TimeSpan.FromSeconds(2), ct);
                if (ms is not null)
                {
                    received++;
                    totalMs += ms.Value;
                    answeredBy = server;
                }

                if (i < 1)
                    await Task.Delay(BetweenProbes, ct);
            }

            if (received > 0)
                break; // the first server that answers is enough for a latency sample
        }

        return new TunnelProbeResult(
            true,
            answeredBy,
            received > 0,
            received > 0 ? totalMs / received : null,
            sent,
            received);
    }
}
