namespace NetShield.Models;

/// <summary>
/// AmneziaWG obfuscation parameters (AWG 2.0/3.x). Configs come ready-made from the external
/// awgconfig.com generator, so these values are parsed from the config text for display and checks.
/// </summary>
public sealed record AmneziaObfuscation(
    int Jc = AmneziaObfuscation.DefaultJc,
    int Jmin = AmneziaObfuscation.DefaultJmin,
    int Jmax = AmneziaObfuscation.DefaultJmax,
    int S1 = AmneziaObfuscation.DefaultS1,
    int S2 = AmneziaObfuscation.DefaultS2,
    int S3 = AmneziaObfuscation.DefaultS3,
    int S4 = AmneziaObfuscation.DefaultS4,
    int H1 = AmneziaObfuscation.DefaultH1,
    int H2 = AmneziaObfuscation.DefaultH2,
    int H3 = AmneziaObfuscation.DefaultH3,
    int H4 = AmneziaObfuscation.DefaultH4,
    string? I1 = null)
{
    public const int DefaultJc = 4;
    public const int DefaultJmin = 40;
    public const int DefaultJmax = 70;
    public const int DefaultS1 = 0;
    public const int DefaultS2 = 0;
    public const int DefaultS3 = 0;
    public const int DefaultS4 = 0;
    public const int DefaultH1 = 1;
    public const int DefaultH2 = 2;
    public const int DefaultH3 = 3;
    public const int DefaultH4 = 4;

    public static AmneziaObfuscation Default => new();

    public bool HasCps => !string.IsNullOrWhiteSpace(I1);

    /// <summary>Short one-line summary for the UI and logs.</summary>
    public string Summary =>
        $"Jc={Jc} Jmin={Jmin} Jmax={Jmax} H={H1},{H2},{H3},{H4}" + (HasCps ? " · CPS I1" : string.Empty);

    /// <summary>Static validation of the obfuscation parameters (AWG 2.0/3.x bounds).</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();

        if (Jc is < 0 or > 128) problems.Add($"Jc={Jc} вне диапазона 0–128");
        if (Jmin is < 0 or > 1280) problems.Add($"Jmin={Jmin} вне диапазона 0–1280");
        if (Jmax is < 0 or > 1280) problems.Add($"Jmax={Jmax} вне диапазона 0–1280");
        if (Jmax < Jmin) problems.Add($"Jmax={Jmax} меньше Jmin={Jmin}");
        if (S1 is < 0 or > 64) problems.Add($"S1={S1} вне диапазона 0–64");
        if (S2 is < 0 or > 64) problems.Add($"S2={S2} вне диапазона 0–64");
        if (S3 is < 0 or > 64) problems.Add($"S3={S3} вне диапазона 0–64");
        if (S4 is < 0 or > 32) problems.Add($"S4={S4} вне диапазона 0–32");

        int[] headers = [H1, H2, H3, H4];
        if (headers.Any(h => h < 1)) problems.Add("H1–H4 должны быть положительными");
        if (headers.Distinct().Count() != headers.Length) problems.Add("H1–H4 должны быть разными");

        return problems;
    }
}

/// <summary>
/// AmneziaWG 3.x client parameters: encrypted payload padding, randomized timing ranges and
/// cookie handling. Configs from awgconfig.com (mode=awg31) always carry these fields.
/// </summary>
public sealed record Awg31Parameters(
    string? ContentPaddingAddition = null,
    string? RekeyAfterTime = null,
    string? RekeyTimeout = null,
    string? RejectAfterTime = null,
    string? KeepaliveTimeout = null,
    string? MaxHandshakeAttempts = null,
    string? PersistentKeepalive = null,
    string? DisableCookies = null)
{
    public static Awg31Parameters FromConfig(
        IReadOnlyDictionary<string, string> iface,
        IReadOnlyDictionary<string, string> peer) =>
        new(
            Value(iface, "ContentPaddingAddition"),
            Value(iface, "RekeyAfterTime"),
            Value(iface, "RekeyTimeout"),
            Value(iface, "RejectAfterTime"),
            Value(iface, "KeepaliveTimeout"),
            Value(iface, "MaxHandshakeAttempts"),
            Value(peer, "PersistentKeepalive"),
            Value(iface, "DisableCookies"));

    private static string? Value(IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? raw) && !string.IsNullOrWhiteSpace(raw) ? raw.Trim() : null;

    /// <summary>True when the config carries AWG 3.x-only parameters (padding or randomized timings).</summary>
    public bool IsAwg3 =>
        ContentPaddingAddition is not null ||
        RekeyAfterTime is not null ||
        RekeyTimeout is not null ||
        RejectAfterTime is not null ||
        KeepaliveTimeout is not null ||
        MaxHandshakeAttempts is not null;

    public bool HasAny => IsAwg3 || PersistentKeepalive is not null || DisableCookies is not null;

    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (ContentPaddingAddition is not null) parts.Add($"Padding {ContentPaddingAddition}");
            if (RekeyAfterTime is not null) parts.Add($"Rekey {RekeyAfterTime}");
            if (RekeyTimeout is not null) parts.Add($"RekeyTimeout {RekeyTimeout}");
            if (RejectAfterTime is not null) parts.Add($"Reject {RejectAfterTime}");
            if (KeepaliveTimeout is not null) parts.Add($"KeepaliveTimeout {KeepaliveTimeout}");
            if (MaxHandshakeAttempts is not null) parts.Add($"HandshakeAttempts {MaxHandshakeAttempts}");
            if (PersistentKeepalive is not null) parts.Add($"Keepalive {PersistentKeepalive}");
            if (DisableCookies is not null) parts.Add($"DisableCookies {DisableCookies}");
            return parts.Count == 0 ? "AWG 3.x параметры не заданы" : string.Join(" · ", parts);
        }
    }

    /// <summary>Static validation of AWG 3.x bounds (integer or min-max range values).</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        ValidateRange(problems, "ContentPaddingAddition", ContentPaddingAddition, 0, 65535, allowOff: true);
        ValidateRange(problems, "RekeyAfterTime", RekeyAfterTime, 1, 65535);
        ValidateRange(problems, "RekeyTimeout", RekeyTimeout, 1, 65535);
        ValidateRange(problems, "RejectAfterTime", RejectAfterTime, 1, 65535);
        ValidateRange(problems, "KeepaliveTimeout", KeepaliveTimeout, 1, 65535);
        ValidateRange(problems, "MaxHandshakeAttempts", MaxHandshakeAttempts, 1, 65535);
        ValidateRange(problems, "PersistentKeepalive", PersistentKeepalive, 0, 65535);

        if (DisableCookies is not null &&
            !DisableCookies.Equals("on", StringComparison.OrdinalIgnoreCase) &&
            !DisableCookies.Equals("off", StringComparison.OrdinalIgnoreCase) &&
            !DisableCookies.Equals("1", StringComparison.OrdinalIgnoreCase) &&
            !DisableCookies.Equals("0", StringComparison.OrdinalIgnoreCase) &&
            !DisableCookies.Equals("true", StringComparison.OrdinalIgnoreCase) &&
            !DisableCookies.Equals("false", StringComparison.OrdinalIgnoreCase))
            problems.Add($"DisableCookies={DisableCookies}: ожидается on/off");

        return problems;
    }

    private static void ValidateRange(
        List<string> problems, string name, string? raw, int min, int max, bool allowOff = false)
    {
        if (raw is null) return;
        if (allowOff && raw.Equals("off", StringComparison.OrdinalIgnoreCase)) return;

        string[] parts = raw.Split('-', 2, StringSplitOptions.TrimEntries);
        if (parts.Length == 0 || !int.TryParse(parts[0], out int start) || start < min || start > max)
        {
            problems.Add($"{name}={raw}: вне диапазона {min}–{max}");
            return;
        }

        if (parts.Length == 2)
        {
            if (!int.TryParse(parts[1], out int end) || end < min || end > max)
                problems.Add($"{name}={raw}: вне диапазона {min}–{max}");
            else if (end < start)
                problems.Add($"{name}={raw}: конец диапазона меньше начала");
        }
    }
}