namespace NetShield.Models;

public enum LogLevel
{
    Info,
    Success,
    Warning,
    Error
}

public sealed record LogEntry(DateTimeOffset TimestampUtc, LogLevel Level, string Text)
{
    public string Time => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");

    public string LevelLabel => Level switch
    {
        LogLevel.Success => "УСПЕХ",
        LogLevel.Warning => "ВНИМАНИЕ",
        LogLevel.Error => "ОШИБКА",
        _ => "ИНФО"
    };
}