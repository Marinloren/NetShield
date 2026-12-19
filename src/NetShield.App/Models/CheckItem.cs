namespace NetShield.Models;

/// <summary>Status of a single check. Used by every status card in the UI.</summary>
public enum CheckStatus
{
    Unknown,
    Ok,
    Warning,
    Fail,
    Info
}

public sealed record CheckItem(string Name, CheckStatus Status, string Details, string? Hint = null)
{
    public string Short => Status switch
    {
        CheckStatus.Ok => "OK",
        CheckStatus.Warning => "ВНИМАНИЕ",
        CheckStatus.Fail => "ОШИБКА",
        CheckStatus.Info => "ИНФО",
        _ => "—"
    };
}

public static class CheckItemSummary
{
    public static string Build(IReadOnlyList<CheckItem> items)
    {
        if (items.Count == 0) return "Проверок ещё не выполнялось";

        int ok = items.Count(i => i.Status == CheckStatus.Ok);
        int warn = items.Count(i => i.Status == CheckStatus.Warning);
        int fail = items.Count(i => i.Status == CheckStatus.Fail);

        var parts = new List<string>(3);
        if (ok > 0) parts.Add($"в норме: {ok}");
        if (warn > 0) parts.Add($"требует внимания: {warn}");
        if (fail > 0) parts.Add($"ошибок: {fail}");

        return parts.Count == 0 ? $"Проверок: {items.Count}" : string.Join(" · ", parts);
    }
}