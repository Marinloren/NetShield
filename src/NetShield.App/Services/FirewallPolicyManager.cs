using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetShield.Services;

public enum ShieldMode
{
    Disabled,
    Protected,
    EmergencyLockdown
}

public sealed record PolicySnapshot(
    Guid BatchId,
    DateTimeOffset CreatedAtUtc,
    ShieldMode Mode,
    string? VpnInterfaceAlias,
    IReadOnlyList<string> AllowedRemoteIps,
    IReadOnlyList<string> AllowedDnsServers,
    bool BlockIpv6OutsideTunnel,
    string Sha256,
    int? VpnPort = null);

public sealed record PolicyApplyResult(
    bool Success,
    ShieldMode ActiveMode,
    Guid? AppliedBatchId,
    string Message);

public sealed record PolicyAuditReport(
    bool IsHealthy,
    bool StateFileValid,
    bool RulesMatchSnapshot,
    IReadOnlyList<string> Issues);

public interface IFirewallPolicyManager
{
    Task<PolicyApplyResult> ApplyAtomicAsync(PolicySnapshot snapshot, CancellationToken ct);
    Task<PolicyApplyResult> EnableEmergencyLockdownAsync(string reason, IReadOnlyList<string> allowedRemoteIps, CancellationToken ct);
    Task<PolicyApplyResult> DisableAtomicAsync(CancellationToken ct);
    Task<PolicyAuditReport> AuditAndRepairAsync(CancellationToken ct);
    PolicySnapshot? LoadPersistedSnapshot();
    Task<int> CleanupOrphanedRulesAsync(CancellationToken ct);
}

/// <summary>
/// Manages NetShield firewall rules through the Windows Firewall COM API (HNetCfg.FwPolicy2).
/// This is language-independent (unlike parsing netsh output), fast (no process per rule)
/// and lets rules be created/removed atomically by name.
///
/// Protection model:
///  - Protected: allow the VPN endpoint and the config DNS servers, block DNS/DoT on the
///    physical adapters (so lookups cannot leak outside the tunnel) and optionally block IPv6.
///    The firewall does NOT block all outbound traffic: a Windows Firewall "block" rule always
///    wins over an "allow" rule, so a "block all" batch would also kill the VPN tunnel itself.
///  - EmergencyLockdown (Kill Switch): block all outbound traffic. Used only while the tunnel
///    is NOT running; before starting the tunnel the mode is switched to Protected, which
///    removes the block-all rule.
/// </summary>
public sealed class FirewallPolicyManager : IFirewallPolicyManager
{
    private const string MutexName = @"Global\NetShield.Firewall.Mutex";
    private const string RulePrefix = "NetShield_";
    private const int MutexTimeoutMs = 8000;

    // HNetCfg.FwPolicy2 / HNetCfg.FwRule COM class ids.
    private static readonly Guid PolicyClsid = new("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD");
    private static readonly Guid RuleClsid = new("2C5BC43E-3369-4C33-AB0C-BE9469677AF4");

    private const int DirectionOut = 2;
    private const int ActionBlock = 0;
    private const int ActionAllow = 1;
    private const int ProtocolTcp = 6;
    private const int ProtocolUdp = 17;
    private const int ProtocolAny = 256;
    private const int ProfilesAll = 0x7FFFFFFF;

    private static readonly string StateDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NetShield");
    private static readonly string StateFilePath = Path.Combine(StateDir, "policy-state.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>
    /// Removes all NetShield firewall rules left over from previous runs (old batches, lockdowns,
    /// rollbacks and the legacy IPv6 rule). Called at startup to prevent accumulation of stale rules.
    /// </summary>
    public Task<int> CleanupOrphanedRulesAsync(CancellationToken ct) => Task.Run(() =>
    {
        using MutexLease? lease = AcquireMutex();
        if (lease is null) return 0;

        try
        {
            object rules = OpenRules();
            int removed = RemoveRulesByPrefix(rules, RulePrefix, exceptTag: null);

            // Remove the orphaned _Block_IPv6_Out rule created without the prefix in older versions.
            dynamic comRules = rules;
            foreach (string name in ListRuleNames(rules))
            {
                if (string.Equals(name, "_Block_IPv6_Out", StringComparison.OrdinalIgnoreCase))
                {
                    try { comRules.Remove(name); removed++; } catch { /* best effort */ }
                }
            }

            return removed;
        }
        catch
        {
            return 0; // best effort
        }
    }, ct);

    public Task<PolicyApplyResult> ApplyAtomicAsync(PolicySnapshot snapshot, CancellationToken ct) => Task.Run(() =>
    {
        using MutexLease? lease = AcquireMutex();
        if (lease is null)
            return new PolicyApplyResult(false, snapshot.Mode, null, "Таймаут ожидания блокировки FirewallPolicyManager.");

        return ApplyAtomicCore(snapshot);
    }, ct);

    public Task<PolicyApplyResult> EnableEmergencyLockdownAsync(
        string reason,
        IReadOnlyList<string> allowedRemoteIps,
        CancellationToken ct) =>
        Task.Run(() =>
        {
            using MutexLease? lease = AcquireMutex();
            if (lease is null)
                return new PolicyApplyResult(false, ShieldMode.Disabled, null, "Таймаут ожидания блокировки FirewallPolicyManager.");

            return EnableEmergencyLockdownCore(reason, allowedRemoteIps);
        }, ct);

    public Task<PolicyApplyResult> DisableAtomicAsync(CancellationToken ct) => Task.Run(() =>
    {
        using MutexLease? lease = AcquireMutex();
        if (lease is null)
            return new PolicyApplyResult(false, ShieldMode.Disabled, null, "Таймаут ожидания блокировки FirewallPolicyManager.");

        return DisableAtomicCore();
    }, ct);

    public Task<PolicyAuditReport> AuditAndRepairAsync(CancellationToken ct) => Task.Run(() =>
    {
        using MutexLease? lease = AcquireMutex();
        if (lease is null)
            return new PolicyAuditReport(false, false, false, ["Таймаут ожидания блокировки FirewallPolicyManager."]);

        var issues = new List<string>();
        PolicySnapshot? snapshot = LoadPersistedSnapshot();
        bool stateValid = snapshot is not null && VerifySignature(snapshot);

        if (!stateValid)
        {
            issues.Add("Файл состояния отсутствует или повреждён.");
            return new PolicyAuditReport(true, false, true, issues);
        }

        List<string> ruleNames = ListRuleNames(OpenRules());
        HashSet<string> names = new(ruleNames, StringComparer.OrdinalIgnoreCase);

        bool rulesMatch = snapshot!.Mode switch
        {
            ShieldMode.Disabled => !names.Any(n => n.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase)),
            ShieldMode.Protected => names.Any(n => n.StartsWith($"{RulePrefix}Batch_{snapshot.BatchId:N}", StringComparison.OrdinalIgnoreCase)),
            ShieldMode.EmergencyLockdown => names.Any(n => n.StartsWith($"{RulePrefix}Lockdown_", StringComparison.OrdinalIgnoreCase)),
            _ => false
        };

        if (!rulesMatch)
        {
            issues.Add("Фактические правила не совпадают со снапшотом — выполняется восстановление.");
            PolicyApplyResult repair = snapshot.Mode switch
            {
                ShieldMode.EmergencyLockdown => EnableEmergencyLockdownCore("AuditRepair", snapshot.AllowedRemoteIps),
                ShieldMode.Disabled => DisableAtomicCore(),
                _ => ApplyAtomicCore(snapshot)
            };

            return new PolicyAuditReport(repair.Success, true, repair.Success,
                repair.Success ? Array.Empty<string>() : issues.Append(repair.Message).ToArray());
        }

        return new PolicyAuditReport(true, true, true, Array.Empty<string>());
    }, ct);

    public PolicySnapshot? LoadPersistedSnapshot() => ReadSnapshot();

    private static PolicySnapshot? ReadSnapshot()
    {
        if (!File.Exists(StateFilePath)) return null;
        try
        {
            return JsonSerializer.Deserialize<PolicySnapshot>(File.ReadAllText(StateFilePath, Encoding.UTF8), JsonOptions);
        }
        catch { return null; }
    }

    // ------------------------------------------------------------------ core operations

    private static PolicyApplyResult ApplyAtomicCore(PolicySnapshot snapshot)
    {
        PolicySnapshot? previous = ReadSnapshot();
        string batchTag = $"{RulePrefix}Batch_{snapshot.BatchId:N}";

        try
        {
            object rules = OpenRules();
            StageRules(rules, batchTag, snapshot);
            VerifyBatchRules(rules, batchTag, snapshot.Mode);

            RemoveRulesByPrefix(rules, $"{RulePrefix}Batch_", exceptTag: batchTag);
            RemoveRulesByPrefix(rules, $"{RulePrefix}Lockdown_", exceptTag: null);

            PolicySnapshot signed = SignSnapshot(snapshot);
            PersistSnapshot(signed);
            return new PolicyApplyResult(true, signed.Mode, signed.BatchId,
                signed.Mode == ShieldMode.Protected
                    ? "Политика защиты применена."
                    : "Политика применена.");
        }
        catch (Exception ex)
        {
            // Do not fall back to a full lockdown here: a failed rule update must never
            // leave the computer without internet. Clean up the partial batch and report the error.
            try { RemoveRulesByPrefix(OpenRules(), batchTag, exceptTag: null); } catch { /* best effort */ }

            if (previous is not null && previous.Mode != ShieldMode.Disabled)
            {
                try
                {
                    string fallbackTag = $"{RulePrefix}Rollback_{previous.BatchId:N}";
                    StageRules(OpenRules(), fallbackTag, previous);
                    return new PolicyApplyResult(false, previous.Mode, previous.BatchId,
                        $"Ошибка применения, восстановлена предыдущая политика: {ex.Message}");
                }
                catch { /* report the original error below */ }
            }

            return new PolicyApplyResult(false, previous?.Mode ?? ShieldMode.Disabled, previous?.BatchId,
                $"Не удалось применить правила файрвола: {ex.Message}");
        }
    }

    private static PolicyApplyResult DisableAtomicCore()
    {
        try
        {
            RemoveRulesByPrefix(OpenRules(), RulePrefix, exceptTag: null);

            PolicySnapshot disabled = SignSnapshot(new PolicySnapshot(
                Guid.NewGuid(),
                DateTimeOffset.UtcNow,
                ShieldMode.Disabled,
                null,
                Array.Empty<string>(),
                Array.Empty<string>(),
                false,
                string.Empty));
            PersistSnapshot(disabled);
            return new PolicyApplyResult(true, ShieldMode.Disabled, disabled.BatchId, "Защита отключена.");
        }
        catch (Exception ex)
        {
            return new PolicyApplyResult(false, ShieldMode.Disabled, null,
                $"Не удалось снять правила: {ex.Message}");
        }
    }

    private static PolicyApplyResult EnableEmergencyLockdownCore(string reason, IReadOnlyList<string> allowedRemoteIps)
    {
        try
        {
            string tag = $"{RulePrefix}Lockdown_{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}";
            var snapshot = new PolicySnapshot(
                Guid.NewGuid(),
                DateTimeOffset.UtcNow,
                ShieldMode.EmergencyLockdown,
                null,
                allowedRemoteIps,
                Array.Empty<string>(),
                true,
                string.Empty);

            object rules = OpenRules();
            RemoveRulesByPrefix(rules, RulePrefix, exceptTag: null);
            StageRules(rules, tag, snapshot);
            VerifyBatchRules(rules, tag, ShieldMode.EmergencyLockdown);

            PolicySnapshot signed = SignSnapshot(snapshot);
            PersistSnapshot(signed);
            return new PolicyApplyResult(true, ShieldMode.EmergencyLockdown, signed.BatchId,
                $"Аварийная блокировка активна ({reason}).");
        }
        catch (Exception ex)
        {
            return new PolicyApplyResult(false, ShieldMode.Disabled, null,
                $"Не удалось включить аварийную блокировку: {ex.Message}");
        }
    }

    // ------------------------------------------------------------------ rule staging

    private static void StageRules(object rules, string groupTag, PolicySnapshot snapshot)
    {
        if (snapshot.Mode == ShieldMode.EmergencyLockdown)
        {
            // Kill Switch: block everything outbound. Block rules win over allow rules in
            // Windows Firewall, so no allow rules are added in this mode.
            AddRule(rules, $"{groupTag}_Block_All_Out", DirectionOut, ActionBlock, ProtocolAny, "*");
            return;
        }

        // Protected (and any non-lockdown policy): explicit allows plus targeted blocks.
        // NOTE: the Firewall COM API rejects the IPv6 loopback address ("::1") with 0xD000000D
        // (loopback traffic is never filtered by Windows Firewall anyway), so IPv4 only here.
        AddRule(rules, $"{groupTag}_Allow_Loopback", DirectionOut, ActionAllow, ProtocolAny, "127.0.0.0/8");

        foreach (string ip in snapshot.AllowedRemoteIps.Where(s => !string.IsNullOrWhiteSpace(s)))
        {
            string? port = snapshot.VpnPort is > 0 and <= 65535 ? snapshot.VpnPort.Value.ToString() : null;
            AddRule(rules, $"{groupTag}_Allow_Endpoint_{RuleToken(ip)}", DirectionOut, ActionAllow,
                ProtocolUdp, ip.Trim(), port);
            if (port is not null)
            {
                // Some providers also pass the handshake over TCP; keep the port open for it too.
                AddRule(rules, $"{groupTag}_Allow_Endpoint_Tcp_{RuleToken(ip)}", DirectionOut, ActionAllow,
                    ProtocolTcp, ip.Trim(), port);
            }
        }

        // DHCP client (renew the lease on the physical adapter while the VPN is up).
        AddRule(rules, $"{groupTag}_Allow_Dhcp", DirectionOut, ActionAllow, ProtocolUdp, "*", "67", localPorts: "68");

        if (snapshot.Mode == ShieldMode.Protected)
        {
            foreach (string dns in snapshot.AllowedDnsServers.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                AddRule(rules, $"{groupTag}_Allow_Dns_Udp_{RuleToken(dns)}", DirectionOut, ActionAllow,
                    ProtocolUdp, dns.Trim(), "53");
                AddRule(rules, $"{groupTag}_Allow_Dns_Tcp_{RuleToken(dns)}", DirectionOut, ActionAllow,
                    ProtocolTcp, dns.Trim(), "53");
            }

            // Block DNS and DoT on the physical adapters so lookups cannot leak outside the tunnel.
            // Blocking by local address keeps the tunnel adapter (and its DNS) untouched, because a
            // block rule always takes precedence over allow rules on the same interface.
            string? physicalIps = GetPhysicalLocalAddresses(snapshot.VpnInterfaceAlias);
            if (physicalIps is not null)
            {
                AddRule(rules, $"{groupTag}_Block_Dns_Udp53", DirectionOut, ActionBlock, ProtocolUdp, "*", "53",
                    localAddresses: physicalIps);
                AddRule(rules, $"{groupTag}_Block_Dns_Tcp53", DirectionOut, ActionBlock, ProtocolTcp, "*", "53",
                    localAddresses: physicalIps);
                AddRule(rules, $"{groupTag}_Block_DoT_Tcp853", DirectionOut, ActionBlock, ProtocolTcp, "*", "853",
                    localAddresses: physicalIps);
            }
        }

        if (snapshot.BlockIpv6OutsideTunnel)
        {
            // Block global IPv6 outside the tunnel (link-local is left alone so NDP/DHCPv6 keep working).
            AddRule(rules, $"{groupTag}_Block_IPv6_Out", DirectionOut, ActionBlock, ProtocolAny, "2000::/3,fc00::/7");
        }
    }

    private static void AddRule(
        object rules,
        string name,
        int direction,
        int action,
        int protocol,
        string remoteAddresses,
        string? remotePorts = null,
        string? localAddresses = null,
        string? localPorts = null)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Пустое имя правила файрвола.");

        Type ruleType = Type.GetTypeFromCLSID(RuleClsid)
            ?? throw new InvalidOperationException("COM-класс HNetCfg.FwRule недоступен.");

        dynamic rule = Activator.CreateInstance(ruleType)!;
        rule.Name = name;
        rule.Description = "NetShield firewall policy rule";
        rule.Direction = direction;
        rule.Action = action;
        rule.Protocol = protocol;
        rule.RemoteAddresses = remoteAddresses;
        if (!string.IsNullOrWhiteSpace(remotePorts)) rule.RemotePorts = remotePorts;
        if (!string.IsNullOrWhiteSpace(localAddresses)) rule.LocalAddresses = localAddresses;
        if (!string.IsNullOrWhiteSpace(localPorts)) rule.LocalPorts = localPorts;
        rule.Profiles = ProfilesAll;
        rule.Enabled = true;

        dynamic comRules = rules;
        comRules.Add(rule);
    }

    private static void VerifyBatchRules(object rules, string groupTag, ShieldMode mode)
    {
        string expected = mode == ShieldMode.EmergencyLockdown
            ? $"{groupTag}_Block_All_Out"
            : $"{groupTag}_Allow_Loopback";

        List<string> names = ListRuleNames(rules);
        if (!names.Contains(expected, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Верификация пакета {groupTag} не прошла: правило {expected} не найдено.");
    }

    private static int RemoveRulesByPrefix(object rules, string prefix, string? exceptTag)
    {
        dynamic comRules = rules;
        int removed = 0;
        foreach (string name in ListRuleNames(rules))
        {
            if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            if (exceptTag is not null && name.StartsWith(exceptTag, StringComparison.OrdinalIgnoreCase)) continue;

            try
            {
                comRules.Remove(name);
                removed++;
            }
            catch { /* best effort: some rules may already be gone */ }
        }

        return removed;
    }

    private static List<string> ListRuleNames(object rules)
    {
        dynamic comRules = rules;
        var names = new List<string>();
        foreach (dynamic rule in comRules)
        {
            try
            {
                string? name = rule.Name;
                if (!string.IsNullOrEmpty(name)) names.Add(name);
            }
            catch { /* skip broken rule entries */ }
        }

        return names;
    }

    private static object OpenRules()
    {
        Type policyType = Type.GetTypeFromCLSID(PolicyClsid)
            ?? throw new InvalidOperationException("COM-класс HNetCfg.FwPolicy2 недоступен.");
        dynamic policy = Activator.CreateInstance(policyType)!;
        object rules = policy.Rules;
        return rules;
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>
    /// Local IP addresses of physical (non-VPN) adapters. Used to block DNS/DoT only on the
    /// direct path so the tunnel adapter keeps its DNS. Returns null when nothing is found.
    /// </summary>
    private static string? GetPhysicalLocalAddresses(string? vpnAlias)
    {
        try
        {
            var addresses = new List<string>();
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                if (adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (IsVpnAdapter(adapter, vpnAlias)) continue;

                foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
                {
                    IPAddress address = unicast.Address;
                    if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) continue;
                    // Link-local (zone-suffixed) and loopback addresses are rejected by the Firewall COM API.
                    if (address.IsIPv6LinkLocal || IPAddress.IsLoopback(address)) continue;
                    addresses.Add(address.ToString());
                }
            }

            addresses = addresses.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return addresses.Count == 0 ? null : string.Join(",", addresses);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsVpnAdapter(NetworkInterface adapter, string? vpnAlias)
    {
        if (!string.IsNullOrWhiteSpace(vpnAlias) &&
            string.Equals(adapter.Name, vpnAlias, StringComparison.OrdinalIgnoreCase))
            return true;

        string text = $"{adapter.Name} {adapter.Description}";
        return text.Contains("amnezia", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
            || text.Contains("netshield", StringComparison.OrdinalIgnoreCase)
            || text.Contains("wintun", StringComparison.OrdinalIgnoreCase);
    }

    private static string RuleToken(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (char c in value.Trim())
            builder.Append(char.IsLetterOrDigit(c) ? c : '_');
        return builder.ToString();
    }

    private static PolicySnapshot SignSnapshot(PolicySnapshot raw)
    {
        string payload = JsonSerializer.Serialize(raw with { Sha256 = string.Empty }, JsonOptions);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return raw with { Sha256 = Convert.ToHexString(hash) };
    }

    private static bool VerifySignature(PolicySnapshot snapshot)
    {
        if (string.IsNullOrWhiteSpace(snapshot.Sha256)) return false;
        string payload = JsonSerializer.Serialize(snapshot with { Sha256 = string.Empty }, JsonOptions);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Convert.ToHexString(hash)),
            Encoding.ASCII.GetBytes(snapshot.Sha256.ToUpperInvariant()));
    }

    private static void PersistSnapshot(PolicySnapshot snapshot)
    {
        Directory.CreateDirectory(StateDir);
        string tmp = Path.Combine(StateDir, $"policy-state.{Guid.NewGuid():N}.tmp");
        File.WriteAllText(tmp, JsonSerializer.Serialize(snapshot, JsonOptions), Encoding.UTF8);
        File.Move(tmp, StateFilePath, overwrite: true);
    }

    /// <summary>
    /// Acquires the cross-process firewall mutex. The returned lease releases the mutex on
    /// dispose (all callers run inside Task.Run and do their work synchronously, so the owning
    /// thread never changes between acquire and release).
    /// </summary>
    private static MutexLease? AcquireMutex()
    {
        var mutex = new Mutex(false, MutexName);
        try
        {
            if (mutex.WaitOne(MutexTimeoutMs))
                return new MutexLease(mutex);
        }
        catch (AbandonedMutexException)
        {
            // The previous owner died without releasing the mutex — we now own it.
            return new MutexLease(mutex);
        }
        catch
        {
            // fall through
        }

        mutex.Dispose();
        return null;
    }

    private sealed class MutexLease : IDisposable
    {
        private readonly Mutex _mutex;

        public MutexLease(Mutex mutex) => _mutex = mutex;

        public void Dispose()
        {
            try { _mutex.ReleaseMutex(); } catch { /* not owned / already released */ }
            _mutex.Dispose();
        }
    }
}
