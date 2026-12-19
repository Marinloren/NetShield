using System.IO;

namespace NetShield.Services;

/// <summary>Persists the Kill Switch preference between launches.</summary>
public static class KillSwitchStore
{
    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetShield",
        "killswitch.enabled");

    public static bool Load()
    {
        try
        {
            return File.Exists(FilePath) && File.ReadAllText(FilePath).Trim() == "1";
        }
        catch
        {
            return false;
        }
    }

    public static void Save(bool enabled)
    {
        try
        {
            string? dir = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(FilePath, enabled ? "1" : "0");
        }
        catch { /* settings persistence is best effort */ }
    }
}
