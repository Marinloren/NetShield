using NetShield.Services;

Console.WriteLine("NetShield Watchdog 0.8 (v4) started.");
var policyManager = new FirewallPolicyManager();

var audit = await policyManager.AuditAndRepairAsync(CancellationToken.None);
Console.WriteLine($"Initial audit: healthy={audit.IsHealthy}, valid={audit.StateFileValid}, match={audit.RulesMatchSnapshot}");
foreach (var issue in audit.Issues)
    Console.WriteLine($"  - {issue}");

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

while (!cts.IsCancellationRequested)
{
    await Task.Delay(TimeSpan.FromSeconds(15), cts.Token);
    var check = await policyManager.AuditAndRepairAsync(cts.Token);
    if (!check.IsHealthy)
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Repair executed: {string.Join("; ", check.Issues)}");
}
