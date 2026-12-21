using System.Diagnostics;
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

public sealed class FirewallPolicyManager : IFirewallPolicyManager
{
    private const string MutexName = @"Global\NetShield.Firewall.Mutex";
    private const string RulePrefix = "NetShield_";
    private static readonly string StateDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NetShield");
    private static readonly string StateFilePath = Path.Combine(StateDir, "policy-state.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>
    /// Removes all NetShield firewall rules and the orphaned IPv6 rule from previous runs.
    /// Called at startup to prevent accumulation of stale rules.
    /// </summary>
    public async Task<int> CleanupOrphanedRulesAsync(CancellationToken ct)
    {
        using var mutex = AcquireMutex();
        int removed = 0;

        try
        {
            // Remove all NetShield_ prefixed rules (old batches, lockdowns, rollbacks).
            removed += await RemoveRulesByPrefixAsync(RulePrefix, exceptTag: null, ct);

            // Remove the orphaned _Block_IPv6_Out rule (created without the NetShield_ prefix in older versions).
            string output = await RunNetshAsync("advfirewall firewall show rule name=all", ct);
            var ipv6Orphans = output.Split('\n')
                .Select(l => l.Trim())
                .Where(l => l.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase))
                .Select(l => l["Rule Name:".Length..].Trim())
                .Where(n => n.Equals("_Block_IPv6_Out", StringComparison.OrdinalIgnoreCase))
                .Distinct()
                .ToList();

            foreach (string name in ipv6Orphans)
            {
                try
                {
                    await RunNetshAsync($"advfirewall firewall delete rule name=\"{name}\"", ct);
                    removed++;
                }
                catch { /* best effort */ }
            }

            return removed;
        }
        catch
        {
            return removed; // best effort
        }
    }

    public async Task<PolicyApplyResult> ApplyAtomicAsync(PolicySnapshot snapshot, CancellationToken ct)
    {
        using var mutex = AcquireMutex();
        PolicySnapshot? previous = LoadPersistedSnapshot();
        string batchTag = $"{RulePrefix}Batch_{snapshot.BatchId:N}";

        try
        {
            await StageRulesAsync(batchTag, snapshot, ct);
            await VerifyBatchRulesAsync(batchTag, ct);

            await RemoveRulesByPrefixAsync($"{RulePrefix}Batch_", exceptTag: batchTag, ct);
            await RemoveRulesByPrefixAsync($"{RulePrefix}Lockdown_", exceptTag: null, ct);

            PolicySnapshot signed = SignSnapshot(snapshot);
            PersistSnapshot(signed);
            return new PolicyApplyResult(true, signed.Mode, signed.BatchId, "Политика применена атомарно.");
        }
        catch (Exception ex)
        {
            await SafeRemoveTagAsync(batchTag);

            if (previous is not null && previous.Mode != ShieldMode.Disabled)
            {
                try
                {
                    string fallbackTag = $"{RulePrefix}Rollback_{previous.BatchId:N}";
                    await StageRulesAsync(fallbackTag, previous, CancellationToken.None);
                    return new PolicyApplyResult(false, previous.Mode, previous.BatchId,
                        $"Ошибка применения, выполнен откат: {ex.Message}");
                }
                catch { /* fall through to emergency lockdown */ }
            }

            return await EnableEmergencyLockdownCoreAsync(
                $"RollbackFailed: {ex.Message}",
                snapshot.AllowedRemoteIps,
                CancellationToken.None);
        }
    }

    public async Task<PolicyApplyResult> EnableEmergencyLockdownAsync(
        string reason,
        IReadOnlyList<string> allowedRemoteIps,
        CancellationToken ct)
    {
        using var mutex = AcquireMutex();
        return await EnableEmergencyLockdownCoreAsync(reason, allowedRemoteIps, ct);
    }

    public async Task<PolicyApplyResult> DisableAtomicAsync(CancellationToken ct)
    {
        using var mutex = AcquireMutex();
        try
        {
            await RemoveRulesByPrefixAsync(RulePrefix, exceptTag: null, ct);
            var disabled = SignSnapshot(new PolicySnapshot(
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
            return new PolicyApplyResult(false, ShieldMode.EmergencyLockdown, null,
                $"Не удалось чисто снять правила: {ex.Message}");
        }
    }

    public async Task<PolicyAuditReport> AuditAndRepairAsync(CancellationToken ct)
    {
        using var mutex = AcquireMutex();
        var issues = new List<string>();
        PolicySnapshot? snapshot = LoadPersistedSnapshot();
        bool stateValid = snapshot is not null && VerifySignature(snapshot);

        if (!stateValid)
        {
            issues.Add("Файл состояния отсутствует или повреждён.");
            return new PolicyAuditReport(true, false, true, issues);
        }

        string existingRules = await RunNetshAsync("advfirewall firewall show rule name=all", ct);
        bool rulesMatch = snapshot!.Mode switch
        {
            ShieldMode.Disabled => !existingRules.Contains(RulePrefix, StringComparison.OrdinalIgnoreCase),
            ShieldMode.Protected => existingRules.Contains($"{RulePrefix}Batch_{snapshot.BatchId:N}", StringComparison.OrdinalIgnoreCase),
            ShieldMode.EmergencyLockdown => existingRules.Contains($"{RulePrefix}Lockdown_", StringComparison.OrdinalIgnoreCase),
            _ => false
        };

        if (!rulesMatch)
        {
            issues.Add("Фактические правила не совпадают со снапшотом — выполняется восстановление.");
            var repair = snapshot.Mode == ShieldMode.EmergencyLockdown
                ? await EnableEmergencyLockdownCoreAsync("AuditRepair", snapshot.AllowedRemoteIps, ct)
                : await ApplyAtomicAsync(snapshot, ct);
            return new PolicyAuditReport(repair.Success, true, repair.Success,
                repair.Success ? Array.Empty<string>() : issues.Append(repair.Message).ToArray());
        }

        return new PolicyAuditReport(true, true, true, Array.Empty<string>());
    }

    public PolicySnapshot? LoadPersistedSnapshot()
    {
        if (!File.Exists(StateFilePath)) return null;
        try
        {
            return JsonSerializer.Deserialize<PolicySnapshot>(File.ReadAllText(StateFilePath, Encoding.UTF8), JsonOptions);
        }
        catch { return null; }
    }

    private async Task<PolicyApplyResult> EnableEmergencyLockdownCoreAsync(
        string reason,
        IReadOnlyList<string> allowedRemoteIps,
        CancellationToken ct)
    {
        string tag = $"{RulePrefix}Lockdown_{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
        var snapshot = new PolicySnapshot(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            ShieldMode.EmergencyLockdown,
            null,
            allowedRemoteIps,
            Array.Empty<string>(),
            true,
            string.Empty);

        await RemoveRulesByPrefixAsync(RulePrefix, exceptTag: null, ct);
        await StageRulesAsync(tag, snapshot, ct);
        await VerifyBatchRulesAsync(tag, ct);

        PolicySnapshot signed = SignSnapshot(snapshot);
        PersistSnapshot(signed);
        return new PolicyApplyResult(true, ShieldMode.EmergencyLockdown, signed.BatchId,
            $"Аварийная блокировка активна ({reason}).");
    }

    private static async Task StageRulesAsync(string groupTag, PolicySnapshot snapshot, CancellationToken ct)
    {
        await AddRuleAsync($"{groupTag}_Allow_Loopback_v4", "out", "allow", "any", "127.0.0.1", null, ct);

        foreach (string ip in snapshot.AllowedRemoteIps.Where(s => !string.IsNullOrWhiteSpace(s)))
        {
            await AddRuleAsync($"{groupTag}_Allow_Endpoint_{ip.GetHashCode():X}", "out", "allow", "any", ip, null, ct);
        }

        // Allow UDP traffic to the VPN server port (e.g. AmneziaWG 51820).
        if (snapshot.VpnPort is > 0 and <= 65535)
        {
            foreach (string ip in snapshot.AllowedRemoteIps.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                await AddRuleAsync($"{groupTag}_Allow_Vpn_Udp_{ip.GetHashCode():X}_{snapshot.VpnPort}", "out", "allow", "udp", ip, snapshot.VpnPort.Value.ToString(), ct);
            }
        }

        if (snapshot.Mode == ShieldMode.Protected)
        {
            foreach (string dns in snapshot.AllowedDnsServers.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                await AddRuleAsync($"{groupTag}_Allow_Dns_Udp_{dns.GetHashCode():X}", "out", "allow", "udp", dns, "53", ct);
                await AddRuleAsync($"{groupTag}_Allow_Dns_Tcp_{dns.GetHashCode():X}", "out", "allow", "tcp", dns, "53", ct);
            }
        }

        await AddRuleAsync($"{groupTag}_Block_Dns_Udp53", "out", "block", "udp", "any", "53", ct);
        await AddRuleAsync($"{groupTag}_Block_Dns_Tcp53", "out", "block", "tcp", "any", "53", ct);
        await AddRuleAsync($"{groupTag}_Block_DoT_Tcp853", "out", "block", "tcp", "any", "853", ct);
        await AddRuleAsync($"{groupTag}_Block_All_Out", "out", "block", "any", "any", null, ct);

        if (snapshot.BlockIpv6OutsideTunnel || snapshot.Mode == ShieldMode.EmergencyLockdown)
        {
            // Use the NetShield_ prefix so the rule is removed together with the rest of the batch.
            await RunNetshAsync($"""advfirewall firewall add rule name="{groupTag}_Block_IPv6_Out" dir=out action=block protocol=any remoteip=2000::/3,fc00::/7,fe80::/10""", ct);
        }
    }

   private static Task AddRuleAsync(string name, string dir, string action, string protocol, string remoteIp, string? remotePort, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(dir) ||
            string.IsNullOrWhiteSpace(action) || string.IsNullOrWhiteSpace(protocol) ||
            string.IsNullOrWhiteSpace(remoteIp))
        {
            throw new ArgumentException($"Пустой параметр правила netsh: name='{name}', dir='{dir}', action='{action}', protocol='{protocol}', remoteIp='{remoteIp}'.");
        }

        var args = new StringBuilder();
        args.Append($"advfirewall firewall add rule name=\"{name}\" dir={dir} action={action} protocol={protocol} remoteip={remoteIp}");
        if (!string.IsNullOrWhiteSpace(remotePort))
            args.Append($" remoteport={remotePort}");

        return RunNetshAsync(args.ToString(), ct);
    }


    private static async Task VerifyBatchRulesAsync(string groupTag, CancellationToken ct)
    {
        string expectedName = $"{groupTag}_Block_All_Out";
        string output = await RunNetshAsync($"advfirewall firewall show rule name=\"{expectedName}\"", ct);
        if (!output.Contains(expectedName, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Верификация пакета {groupTag} не прошла.");
    }


    private static async Task<int> RemoveRulesByPrefixAsync(string prefix, string? exceptTag, CancellationToken ct)
    {
        string output = await RunNetshAsync("advfirewall firewall show rule name=all", ct);
        var names = output.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase))
            .Select(l => l["Rule Name:".Length..].Trim())
            .Where(n => n.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .Where(n => exceptTag is null || !n.StartsWith(exceptTag, StringComparison.OrdinalIgnoreCase))
            .Distinct()
            .ToList();

        int removed = 0;
        foreach (string name in names)
        {
            try
            {
                await RunNetshAsync($"advfirewall firewall delete rule name=\"{name}\"", ct);
                removed++;
            }
            catch { /* best effort: some rules may already be gone */ }
        }

        return removed;
    }

    private static async Task SafeRemoveTagAsync(string tag)
    {
        try { await RemoveRulesByPrefixAsync(tag, exceptTag: null, CancellationToken.None); }
        catch { /* best effort */ }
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

    private static Mutex AcquireMutex()
    {
        var mutex = new Mutex(false, MutexName);
        if (!mutex.WaitOne(TimeSpan.FromSeconds(15)))
            throw new TimeoutException("Таймаут ожидания блокировки FirewallPolicyManager.");
        return mutex;
    }

    private static async Task<string> RunNetshAsync(string arguments, CancellationToken ct)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };
        proc.Start();
        string stdout = await proc.StandardOutput.ReadToEndAsync(ct);
        string stderr = await proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        if (proc.ExitCode != 0 && !stderr.Contains("No rules match", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"netsh ({arguments}) завершился с кодом {proc.ExitCode}: {stderr}");
        return stdout;
    }
}
