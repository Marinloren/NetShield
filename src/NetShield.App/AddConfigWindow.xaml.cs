using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using NetShield.Models;
using NetShield.Services;

namespace NetShield;

/// <summary>Result of a successful save: the newly created country config.</summary>
public sealed record AddConfigResult(CountryConfig Country);

/// <summary>
/// Modal dialog for pasting a self-hosted AmneziaWG .conf (from the user's own server)
/// and saving it into the countries folder without touching the folder manually.
/// </summary>
public partial class AddConfigWindow : Window
{
    private readonly CountryConfigService _countries = new();
    private GeneratedConfig? _parsed;

    public AddConfigResult? Result { get; private set; }

    public AddConfigWindow()
    {
        InitializeComponent();
        Loaded += (_, _) => ConfigTextBox.Focus();
    }

    private void OnInputChanged(object sender, TextChangedEventArgs e)
    {
        string text = ConfigTextBox.Text;
        _parsed = null;
        SaveButton.IsEnabled = false;

        if (string.IsNullOrWhiteSpace(text))
        {
            SetStatus("Вставьте конфиг — поля проверятся автоматически.", brush: null);
            return;
        }

        if (!AmneziaConfigService.TryParse(text, out GeneratedConfig? config, out string error) || config is null)
        {
            SetStatus($"Конфиг не подходит: {error}.", brush: ResBrush("DangerBrush"));
            return;
        }

        _parsed = config;
        SaveButton.IsEnabled = true;
        SetStatus($"Конфиг корректен: {config.Host}:{config.Port}. Нажмите «Сохранить».", brush: ResBrush("SuccessBrush"));
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        if (TrySave()) DialogResult = true;
    }

    /// <summary>Validates the pasted config and saves it into the countries folder. Returns true on success.</summary>
    public bool TrySave()
    {
        if (_parsed is not { } config) return false;

        string title = string.IsNullOrWhiteSpace(CountryNameBox.Text)
            ? $"Конфиг {DateTime.Now:yyyy-MM-dd HH:mm}"
            : CountryNameBox.Text.Trim();

        string fileName = BuildUniqueFileName(title);
        string filePath = Path.Combine(CountryConfigService.CountriesDirectory, fileName);

        try
        {
            _countries.EnsureDirectory();
            File.WriteAllText(filePath, config.RawText, new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            SetStatus($"Не удалось сохранить файл: {ex.Message}", brush: ResBrush("DangerBrush"));
            return false;
        }

        Result = new AddConfigResult(new CountryConfig(fileName, filePath, CountryConfigService.DisplayName(Path.GetFileNameWithoutExtension(fileName))));
        return true;
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    /// <summary>Builds a safe, unique .conf file name from the typed country title.</summary>
    private string BuildUniqueFileName(string title)
    {
        // Prefer the canonical English key when the title is a known country ("Германия" -> "germany").
        string baseName = CountryConfigService.FileNameForTitle(title) ?? Sanitize(title);
        if (baseName.Length == 0) baseName = $"config-{DateTime.Now:yyyyMMddHHmmss}";

        string candidate = baseName;
        int counter = 2;
        while (File.Exists(Path.Combine(CountryConfigService.CountriesDirectory, candidate + ".conf")))
            candidate = $"{baseName}-{counter++}";

        return candidate + ".conf";
    }

    /// <summary>Lowercases, replaces spaces with dashes and removes characters invalid in file names.</summary>
    private static string Sanitize(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (char c in value.Trim().ToLowerInvariant())
        {
            if (char.IsLetterOrDigit(c) || c == '-' || c == '_') builder.Append(c);
            else if (c == ' ' || c == '.') builder.Append('-');
        }

        string result = builder.ToString();
        while (result.Contains("--")) result = result.Replace("--", "-");
        return result.Trim('-');
    }

    private void SetStatus(string text, System.Windows.Media.Brush? brush)
    {
        StatusText.Text = text;
        StatusText.Foreground = brush ?? (System.Windows.Media.Brush)FindResource("TextFaintBrush");
    }

    private System.Windows.Media.Brush? ResBrush(string key) => TryFindResource(key) as System.Windows.Media.Brush;
}
