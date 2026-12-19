namespace NetShield.Models;

/// <summary>
/// AmneziaWG obfuscation parameters (AWG 2.0). Configs come ready-made from the external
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

    /// <summary>Static validation of the obfuscation parameters (AWG 2.0 bounds).</summary>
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