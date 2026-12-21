using System.Diagnostics;
using NetShield.Services;

// NetShield Watchdog — background process (WinExe, no console window).
// Single instance is enforced via a named mutex; logs go to a file.

const string MutexName = @"Global\NetShield.Watchdog.Mutex";
using var mutex = new Mutex(true, MutexName, out bool createdNew);
if (!createdNew)
{
    // Another watchdog is already running — exit silently.
    return;
}

string logPath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "NetShield", "watchdog.log");
Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);

void Log(string message)
{
    try { File.AppendAllText(logPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}"); }
    catch { /* logging must never crash the watchdog */ }
}

Log("Watchdog started.");

// Optional parent PID argument: exit when the parent (NetShield.exe) goes away.
int parentPid = args.Length > 0 && int.TryParse(args[0], out int p) ? p : -1;

var policyManager = new FirewallPolicyManager();
using var cts = new CancellationTokenSource();

// Stop when the parent process exits.
_ = Task.Run(async () =>
{
    if (parentPid <= 0) return;
    try
    {
        using var parent = Process.GetProcessById(parentPid);
        await parent.WaitForExitAsync(cts.Token);
    }
    catch (ArgumentException) { /* parent already gone */ }
    catch (OperationCanceledException) { return; }
    cts.Cancel();
});

try
{
    var audit = await policyManager.AuditAndRepairAsync(cts.Token);
    Log($"Initial audit: healthy={audit.IsHealthy}, valid={audit.StateFileValid}, match={audit.RulesMatchSnapshot}" +
        (audit.Issues.Count > 0 ? $"; issues: {string.Join("; ", audit.Issues)}" : ""));

    while (!cts.IsCancellationRequested)
    {
        await Task.Delay(TimeSpan.FromSeconds(15), cts.Token);
        var check = await policyManager.AuditAndRepairAsync(cts.Token);
        if (!check.IsHealthy)
            Log($"Repair executed: {string.Join("; ", check.Issues)}");
    }
}
catch (OperationCanceledException) { /* shutdown requested */ }
catch (Exception ex)
{
    Log($"Fatal error: {ex}");
}

Log("Watchdog stopped.");
