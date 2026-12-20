using System.IO;
using System.Text;

namespace NetShield.Services;

/// <summary>AmneziaWG config of another country stored in the user's countries folder.</summary>
public sealed record CountryConfig(string FileName, string FilePath, string Title);

/// <summary>Item shown in the country switcher; a null file name means the default WARP option.</summary>
public sealed record CountryOption(string? FileName, string Title)
{
    public override string ToString() => Title;
}

/// <summary>
/// Stores and scans the countries folder (%LocalAppData%\NetShield\countries).
/// Every .conf file in it is an AmneziaWG config of some country; the file name defines the label.
/// </summary>
public sealed class CountryConfigService
{
    private static readonly Dictionary<string, string> KnownCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["germany"] = "Германия", ["de"] = "Германия", ["deutschland"] = "Германия", ["frankfurt"] = "Германия",
        ["netherlands"] = "Нидерланды", ["nl"] = "Нидерланды", ["holland"] = "Нидерланды", ["amsterdam"] = "Нидерланды",
        ["usa"] = "США", ["us"] = "США", ["america"] = "США", ["united-states"] = "США", ["new-york"] = "США",
        ["uk"] = "Великобритания", ["gb"] = "Великобритания", ["britain"] = "Великобритания", ["england"] = "Великобритания", ["london"] = "Великобритания",
        ["finland"] = "Финляндия", ["fi"] = "Финляндия", ["helsinki"] = "Финляндия",
        ["poland"] = "Польша", ["pl"] = "Польша", ["warsaw"] = "Польша",
        ["sweden"] = "Швеция", ["se"] = "Швеция", ["stockholm"] = "Швеция",
        ["norway"] = "Норвегия", ["no"] = "Норвегия", ["oslo"] = "Норвегия",
        ["denmark"] = "Дания", ["dk"] = "Дания", ["copenhagen"] = "Дания",
        ["france"] = "Франция", ["fr"] = "Франция", ["paris"] = "Франция",
        ["switzerland"] = "Швейцария", ["ch"] = "Швейцария", ["swiss"] = "Швейцария", ["zurich"] = "Швейцария",
        ["austria"] = "Австрия", ["at"] = "Австрия", ["vienna"] = "Австрия",
        ["czech"] = "Чехия", ["cz"] = "Чехия", ["czechia"] = "Чехия", ["prague"] = "Чехия",
        ["romania"] = "Румыния", ["ro"] = "Румыния", ["bucharest"] = "Румыния",
        ["lithuania"] = "Литва", ["lt"] = "Литва", ["vilnius"] = "Литва",
        ["latvia"] = "Латвия", ["lv"] = "Латвия", ["riga"] = "Латвия",
        ["estonia"] = "Эстония", ["ee"] = "Эстония", ["tallinn"] = "Эстония",
        ["turkey"] = "Турция", ["tr"] = "Турция", ["istanbul"] = "Турция",
        ["kazakhstan"] = "Казахстан", ["kz"] = "Казахстан", ["almaty"] = "Казахстан",
        ["japan"] = "Япония", ["jp"] = "Япония", ["tokyo"] = "Япония",
        ["singapore"] = "Сингапур", ["sg"] = "Сингапур",
        ["canada"] = "Канада", ["ca"] = "Канада", ["toronto"] = "Канада",
        ["australia"] = "Австралия", ["au"] = "Австралия", ["sydney"] = "Австралия",
        ["spain"] = "Испания", ["es"] = "Испания", ["madrid"] = "Испания",
        ["italy"] = "Италия", ["it"] = "Италия", ["milan"] = "Италия",
        ["ireland"] = "Ирландия", ["ie"] = "Ирландия", ["dublin"] = "Ирландия",
        ["hungary"] = "Венгрия", ["hu"] = "Венгрия", ["budapest"] = "Венгрия",
        ["bulgaria"] = "Болгария", ["bg"] = "Болгария", ["sofia"] = "Болгария",
        ["serbia"] = "Сербия", ["rs"] = "Сербия", ["belgrade"] = "Сербия",
        ["greece"] = "Греция", ["gr"] = "Греция", ["athens"] = "Греция",
        ["portugal"] = "Португалия", ["pt"] = "Португалия", ["lisbon"] = "Португалия",
        ["belgium"] = "Бельгия", ["be"] = "Бельгия", ["brussels"] = "Бельгия",
        ["luxembourg"] = "Люксембург", ["lu"] = "Люксембург",
        ["india"] = "Индия", ["in"] = "Индия", ["mumbai"] = "Индия",
        ["hong-kong"] = "Гонконг", ["hk"] = "Гонконг",
        ["korea"] = "Южная Корея", ["kr"] = "Южная Корея", ["south-korea"] = "Южная Корея", ["seoul"] = "Южная Корея",
        ["israel"] = "Израиль", ["il"] = "Израиль", ["tel-aviv"] = "Израиль",
        ["uae"] = "ОАЭ", ["ae"] = "ОАЭ", ["dubai"] = "ОАЭ",
        ["armenia"] = "Армения", ["am"] = "Армения", ["yerevan"] = "Армения",
        ["georgia"] = "Грузия", ["ge"] = "Грузия", ["tbilisi"] = "Грузия",
        ["moldova"] = "Молдова", ["md"] = "Молдова", ["chisinau"] = "Молдова",
        ["ukraine"] = "Украина", ["ua"] = "Украина", ["kyiv"] = "Украина",
        ["belarus"] = "Беларусь", ["by"] = "Беларусь", ["minsk"] = "Беларусь",
        ["kyrgyzstan"] = "Кыргызстан", ["kg"] = "Кыргызстан",
        ["uzbekistan"] = "Узбекистан", ["uz"] = "Узбекистан",
        ["azerbaijan"] = "Азербайджан", ["az"] = "Азербайджан"
    };

    private static string RootDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetShield");

    public static string CountriesDirectory => Path.Combine(RootDirectory, "countries");

    private static string SelectionPath => Path.Combine(RootDirectory, "selected-country.txt");

    /// <summary>Creates the countries folder (and a short readme) when it does not exist yet.</summary>
    public void EnsureDirectory()
    {
        Directory.CreateDirectory(CountriesDirectory);

        string readme = Path.Combine(CountriesDirectory, "README.txt");
        if (File.Exists(readme)) return;

        try
        {
            File.WriteAllText(readme,
                "Папка конфигов AmneziaWG для переключателя стран NetShield.\r\n\r\n" +
                "Положите сюда .conf файлы AmneziaWG из нужных стран и назовите их по стране:\r\n" +
                "  germany.conf, netherlands.conf, usa.conf, finland.conf, poland.conf ...\r\n\r\n" +
                "Имя файла определяет название страны в списке (поддерживаются английские названия,\r\n" +
                "коды стран и крупные города: de, nl, us, fi, pl, frankfurt, amsterdam, helsinki ...).\r\n" +
                "После добавления файла нажмите «Проверить снова» или перезапустите NetShield.\r\n",
                new UTF8Encoding(false));
        }
        catch { /* the readme is a convenience only */ }
    }

    /// <summary>Returns all country configs found in the countries folder, sorted by title.</summary>
    public IReadOnlyList<CountryConfig> Scan()
    {
        EnsureDirectory();

        var result = new List<CountryConfig>();
        try
        {
            foreach (string file in Directory.EnumerateFiles(CountriesDirectory, "*.conf"))
            {
                string fileName = Path.GetFileName(file);
                result.Add(new CountryConfig(fileName, file, DisplayName(Path.GetFileNameWithoutExtension(file))));
            }
        }
        catch { /* an unreadable folder simply means no countries */ }

        return result
            .OrderBy(c => c.Title, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(c => c.FileName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>File name of the selected country (null when the default WARP option is selected).</summary>
    public string? LoadSelected()
    {
        try
        {
            if (!File.Exists(SelectionPath)) return null;
            string value = File.ReadAllText(SelectionPath).Trim();
            return value.Length == 0 ? null : value;
        }
        catch
        {
            return null;
        }
    }

    public void SaveSelected(string? fileName)
    {
        try
        {
            Directory.CreateDirectory(RootDirectory);
            File.WriteAllText(SelectionPath, fileName ?? string.Empty, new UTF8Encoding(false));
        }
        catch { /* selection persistence is best effort */ }
    }

    /// <summary>
    /// Maps a human country title ("Германия", "Netherlands", "usa") back to a canonical
    /// file-name key ("germany", "netherlands", "usa") so pasted configs get stable names.
    /// Returns null when the title is not a known country.
    /// </summary>
    public static string? FileNameForTitle(string title)
    {
        string trimmed = title.Trim();
        if (trimmed.Length == 0) return null;

        foreach ((string key, string value) in KnownCountries)
        {
            if (string.Equals(value, trimmed, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(key, trimmed, StringComparison.OrdinalIgnoreCase))
                return key;
        }

        return null;
    }

    /// <summary>Turns a file name like "germany-frankfurt-awg" into a readable country title.</summary>
    public static string DisplayName(string fileName)
    {
        string normalized = fileName.Trim().ToLowerInvariant().Replace('_', '-').Replace(' ', '-');
        while (normalized.Contains("--")) normalized = normalized.Replace("--", "-");

        string[] suffixes = ["-amneziawg", "-amnezia", "-awg", "-wg", "-vpn", "-conf"];
        bool trimmed = true;
        while (trimmed)
        {
            trimmed = false;
            foreach (string suffix in suffixes)
            {
                if (normalized.EndsWith(suffix, StringComparison.Ordinal) && normalized.Length > suffix.Length)
                {
                    normalized = normalized[..^suffix.Length];
                    trimmed = true;
                }
            }
        }

        if (KnownCountries.TryGetValue(normalized, out string? exact)) return exact;

        // Try the first token ("germany-frankfurt" -> "germany", "de-1" -> "de").
        int dash = normalized.IndexOf('-');
        if (dash > 0 && KnownCountries.TryGetValue(normalized[..dash], out string? byPrefix)) return byPrefix;

        // Try any token ("my-germany-node" -> "germany").
        foreach (string token in normalized.Split('-', StringSplitOptions.RemoveEmptyEntries))
        {
            if (KnownCountries.TryGetValue(token, out string? byToken)) return byToken;
        }

        string title = fileName.Trim().Replace('_', ' ').Replace('-', ' ');
        return title.Length == 0 ? "Без названия" : char.ToUpperInvariant(title[0]) + title[1..];
    }
}
