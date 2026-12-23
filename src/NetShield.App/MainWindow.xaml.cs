using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using NetShield.Models;
using NetShield.Services;

namespace NetShield;

public partial class MainWindow : Window
{
    private const int MaxLogEntries = 500;

    private readonly IFirewallPolicyManager _policyManager = new FirewallPolicyManager();
    private readonly AmneziaApiService _api = new();
    private readonly AmneziaConfigService _configs = new();
    private readonly AmneziaTunnelService _tunnel = new();
    private readonly AmneziaInstallerService _installer = new();
    private readonly ConnectivityService _connectivityService = new();
    private readonly CountryConfigService _countries = new();
    private readonly WatchdogService _watchdog = new();
    private readonly RecentConfigStore _recentStore = new();
    private readonly TunnelProbeService _probes = new();

    private readonly List<LogEntry> _log = [];
    private List<RecentConfigEntry> _recentConfigs = [];
    /// <summary>Cards are kept between refreshes so probe results survive list rebuilds.</summary>
    private readonly Dictionary<string, RecentConfigCard> _recentCards = new(StringComparer.Ordinal);
    private CancellationTokenSource? _recentProbeCts;
    private DispatcherTimer? _recentProbeTimer;
    private ShieldMode _currentMode = ShieldMode.Disabled;
    private GeneratedConfig? _config;
    private bool _auditHealthy = true;
    private string _auditIssue = string.Empty;
    private bool _busy;
    private bool _killSwitch;
    private List<CountryConfig> _countryConfigs = [];
    private CountryConfig? _selectedCountry;
    private bool _countryPopulating;
    private string _activeSourceTitle = string.Empty;

    /// <summary>Periodically verifies that the tunnel service is really running while connected.</summary>
    private readonly DispatcherTimer _tunnelMonitor = new() { Interval = TimeSpan.FromSeconds(30) };
    private bool _checkingTunnel;
    private int _monitorTicks;
    private int _trafficProbeFailures;

    /// <summary>Set by App to wire tray icon events.</summary>
    public TrayIconService? TrayService { get; set; }

    public MainWindow()
    {
        InitializeComponent();
        Loaded += async (_, _) => await InitializeAsync();

        // Hide to tray instead of closing.
        Closing += OnWindowClosing;

        _tunnelMonitor.Tick += async (_, _) => await VerifyTunnelStateAsync();
        _tunnelMonitor.Start();

        // Re-check every saved config (availability + average latency) once a minute.
        _recentProbeTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(1) };
        _recentProbeTimer.Tick += (_, _) => QueueRecentProbe();
        _recentProbeTimer.Start();
    }

    private void OnWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (TrayService is null) return;

        e.Cancel = true;
        Hide();
        TrayService.ShowNotification("NetShield свёрнут в трей", "Дважды кликните по иконке, чтобы открыть окно.");
    }

    /// <summary>Stops the background watchdog. Called by App on application exit.</summary>
    public void StopWatchdog() => _watchdog.Stop();

    private async Task InitializeAsync()
    {
        _killSwitch = KillSwitchStore.Load();
        KillSwitchToggle.IsChecked = _killSwitch;
        LoadCountries();

        SetBusy(true, "Проверяем правила файрвола…");
        try
        {
            // Clean up orphaned rules from previous runs before auditing.
            try
            {
                int removed = await _policyManager.CleanupOrphanedRulesAsync(CancellationToken.None);
                if (removed > 0)
                    AppendLog($"Очистка файрвола: удалено устаревших правил: {removed}.", LogLevel.Info);
            }
            catch (Exception ex)
            {
                AppendLog($"Не удалось очистить устаревшие правила файрвола: {ex.Message}", LogLevel.Warning);
            }

            try
            {
                var audit = await _policyManager.AuditAndRepairAsync(CancellationToken.None);
                var persisted = _policyManager.LoadPersistedSnapshot();
                _currentMode = persisted?.Mode ?? ShieldMode.Disabled;
                _auditHealthy = audit.IsHealthy;
                _auditIssue = audit.Issues.Count > 0 ? string.Join("; ", audit.Issues) : string.Empty;
                AppendLog(
                    audit.IsHealthy
                        ? "Аудит файрвола: правила соответствуют сохранённой политике."
                        : $"Аудит файрвола: правила восстановлены. {_auditIssue}",
                    audit.IsHealthy ? LogLevel.Success : LogLevel.Warning);
            }
            catch (Exception ex)
            {
                _auditHealthy = false;
                _auditIssue = "нужны права администратора";
                AppendLog($"Аудит файрвола пропущен: {ex.Message}", LogLevel.Error);
            }

            // Verify the real tunnel state: restore protection, adopt an existing tunnel, or clean up a dead one.
            try
            {
                bool running = false;
                try { running = await _tunnel.IsRunningAsync(AmneziaConfigService.TunnelName, CancellationToken.None); }
                catch { /* treat as not running */ }

                if (_currentMode == ShieldMode.Protected)
                {
                    if (!running)
                    {
                        if (_killSwitch)
                        {
                            var locked = await _policyManager.EnableEmergencyLockdownAsync(
                                "KillSwitch: туннель не запущен", Array.Empty<string>(), CancellationToken.None);
                            _currentMode = locked.ActiveMode;
                            AppendLog("Туннель AmneziaWG не запущен — Kill Switch заблокировал интернет. Нажмите «Подключиться».", LogLevel.Warning);
                        }
                        else
                        {
                            var res = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                            _currentMode = res.ActiveMode;
                            AppendLog("Туннель AmneziaWG не запущен — защита файрвола снята. Нажмите «Подключиться».", LogLevel.Warning);
                        }
                    }
                    else
                    {
                        // Tunnel is still running from a previous session — re-adopt it so the
                        // firewall rules are rebuilt with the current adapters/endpoint.
                        await AdoptExistingTunnelAsync(fromInitialize: true);
                    }
                }
                else if (_currentMode == ShieldMode.EmergencyLockdown)
                {
                    if (!_killSwitch)
                    {
                        var res = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                        _currentMode = res.ActiveMode;
                    }
                }
                else if (running)
                {
                    // The tunnel service is still running from an earlier session — adopt the existing
                    // connection instead of starting a second one or reporting "не подключено".
                    AppendLog("Обнаружено уже существующее подключение AmneziaWG — проверяем и восстанавливаем защиту.", LogLevel.Info);
                    await AdoptExistingTunnelAsync(fromInitialize: true);
                }
                else if (_killSwitch)
                {
                    // Kill Switch is on: block direct traffic until the tunnel is connected.
                    var locked = await _policyManager.EnableEmergencyLockdownAsync(
                        "KillSwitch: запуск приложения", Array.Empty<string>(), CancellationToken.None);
                    _currentMode = locked.ActiveMode;
                    if (locked.Success)
                        AppendLog("Kill Switch включён — интернет заблокирован до подключения VPN.", LogLevel.Warning);
                }

                // Show the selected source config right away; ConnectAsync reuses it when it is still usable.
                if (_config is null)
                {
                    if (_selectedCountry is { } country)
                    {
                        _config = await LoadCountryFileAsync(country);
                        _activeSourceTitle = country.Title;
                    }
                    else
                    {
                        _config = await LoadWarpConfigAsync();
                        _activeSourceTitle = _config is null ? string.Empty : "WARP";
                    }
                }

                await LoadRecentConfigsAsync();
            }
            catch (Exception ex)
            {
                AppendLog($"Не удалось восстановить состояние защиты: {ex.Message}", LogLevel.Warning);
            }

            UpdateStatusUi();

            if (TrayService is not null)
                TrayService.ToggleShieldRequested = ToggleConnectionAsync;
        }
        finally
        {
            SetBusy(false, "Готово");
        }

        UpdateDetails();
        await ValidateConfigAsync(announce: false);
        await RunConnectivityCheckAsync(announce: false);
        FooterText.Text = "Готово. Нажмите «Подключиться».";
    }

    // ------------------------------------------------------------------ connection

    private async void OnConnectClick(object sender, RoutedEventArgs e)
    {
        await ToggleConnectionAsync();
    }

    /// <summary>Toggles the tunnel. Called from both the main button and the tray menu.</summary>
    private async Task ToggleConnectionAsync()
    {
        if (_busy) return;

        if (_currentMode == ShieldMode.Protected)
            await DisconnectAsync();
        else
            await ConnectAsync();
    }

    private async Task ConnectAsync()
    {
        SetBusy(true, "Подготавливаем конфигурацию AmneziaWG…");
        try
        {
            GeneratedConfig? config;
            string? endpointIp;

            if (_selectedCountry is { } country)
            {
                // The user picked a country: use its .conf file from the countries folder.
                var loaded = await LoadCountryConfigAsync(country);
                if (loaded is null)
                {
                    UpdateDetails();
                    await ValidateConfigAsync(announce: false);
                    UpdateStatusUi();
                    return;
                }

                (config, endpointIp) = loaded.Value;
                AppendLog($"Используем конфигурацию страны: {country.Title} ({config.Endpoint})", LogLevel.Success);
            }
            else
            {
                // Prefer the saved WARP config when it is still valid — no need to hit the generator again.
                var existing = await TryGetUsableConfigAsync();
                if (existing is { } usable)
                {
                    (config, endpointIp) = usable;
                    AppendLog($"Используем сохранённую конфигурацию: {config.Endpoint}", LogLevel.Success);
                }
                else
                {
                    (config, endpointIp) = await FetchAndSaveConfigAsync();
                }
            }

            UpdateDetails();
            await ValidateConfigAsync(announce: false);

            if (config is null || string.IsNullOrWhiteSpace(endpointIp))
            {
                UpdateStatusUi();
                return;
            }

            if (!await EnsureClientAsync())
            {
                UpdateStatusUi();
                return;
            }

            string path = AmneziaConfigService.DefaultConfigPath;
            string[] dnsServers = config.DnsServers
                .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToArray();

            // Firewall rules are applied only AFTER the tunnel is confirmed to work. In the
            // normal mode the computer keeps its usual internet access while connecting, so a
            // failed attempt never leaves the machine without internet.
            // The only exception is an active Kill Switch (EmergencyLockdown): it is switched to
            // Protected first so the VPN endpoint becomes reachable — otherwise the tunnel could
            // never start while the block-all rule is in place.
            bool wasLockedDown = _currentMode == ShieldMode.EmergencyLockdown;
            if (wasLockedDown)
            {
                SetBusy(true, "Готовим правила файрвола для подключения…");
                var pre = await _policyManager.ApplyAtomicAsync(
                    BuildProtectedSnapshot(config, endpointIp, dnsServers, ConnectivityService.FindVpnAdapterName()),
                    CancellationToken.None);
                AppendLog(pre.Success
                        ? "Kill Switch: блокировка снята на время установления туннеля."
                        : $"Не удалось подготовить правила файрвола: {pre.Message}",
                    pre.Success ? LogLevel.Info : LogLevel.Warning);
            }

            SetBusy(true, "Запускаем туннель AmneziaWG…");
            TunnelCommandResult started = await _tunnel.ConnectAsync(path, AmneziaConfigService.TunnelName, CancellationToken.None);
            bool up = started.Success && await WaitForTunnelAsync(TimeSpan.FromSeconds(25), dnsServers);

            if (!up)
            {
                AppendLog("Туннель не поднялся с первой попытки — перезапускаем службу и пробуем ещё раз…", LogLevel.Warning);
                await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
                await Task.Delay(1000, CancellationToken.None);
                started = await _tunnel.ConnectAsync(path, AmneziaConfigService.TunnelName, CancellationToken.None);
                up = started.Success && await WaitForTunnelAsync(TimeSpan.FromSeconds(25), dnsServers);
            }

            if (!up)
            {
                AppendLog("Не удалось поднять туннель AmneziaWG.", LogLevel.Error);
                AppendLog("Возможные причины: сервер недоступен, провайдер блокирует UDP, конфиг устарел. " +
                    "Попробуйте «Сгенерировать конфиг» или выберите другую страну.", LogLevel.Warning);
                await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);

                if (_killSwitch)
                {
                    var locked = await _policyManager.EnableEmergencyLockdownAsync(
                        "Туннель не поднялся", Array.Empty<string>(), CancellationToken.None);
                    _currentMode = locked.ActiveMode;
                    AppendLog(locked.Success
                            ? "Kill Switch активен — интернет заблокирован до подключения VPN."
                            : locked.Message,
                        locked.Success ? LogLevel.Warning : LogLevel.Error);
                }
                else
                {
                    // In normal mode no blocking rules were applied, so internet worked all along.
                    var cleanup = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                    _currentMode = cleanup.ActiveMode;
                    AppendLog(wasLockedDown
                            ? "Блокировка снята — интернет работает напрямую."
                            : "Правила файрвола не применялись — интернет работает напрямую.",
                        LogLevel.Info);
                }

                UpdateStatusUi();
                TrayService?.ShowNotification("NetShield: туннель не поднялся",
                    _killSwitch
                        ? "Kill Switch остаётся активным — интернет заблокирован до подключения VPN."
                        : "Интернет работает напрямую. Попробуйте другой конфиг или повторите подключение.");
                await RunConnectivityCheckAsync(announce: false);
                return;
            }

            // The tunnel really works: the service is running, the VPN adapter is up and a DNS
            // probe through the tunnel answered. Now apply the protection policy around it.
            SetBusy(true, "Применяем правила защиты…");
            string? vpnAlias = ConnectivityService.FindVpnAdapterName();
            PolicySnapshot snapshot = BuildProtectedSnapshot(config, endpointIp, dnsServers, vpnAlias);
            var apply = await _policyManager.ApplyAtomicAsync(snapshot, CancellationToken.None);
            if (!apply.Success)
            {
                AppendLog($"Не удалось применить правила файрвола: {apply.Message}", LogLevel.Error);
                await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
                var fallback = _killSwitch
                    ? await _policyManager.EnableEmergencyLockdownAsync("Правила не применены", Array.Empty<string>(), CancellationToken.None)
                    : await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = fallback.ActiveMode;
                UpdateStatusUi();
                return;
            }

            AppendLog(apply.Message, LogLevel.Success);
            _currentMode = ShieldMode.Protected;
            _monitorTicks = 0;
            _trafficProbeFailures = 0;
            AppendLog(started.Message, LogLevel.Success);
            UpdateDetails();
            UpdateStatusUi();
            QueueRecentProbe();
            TrayService?.ShowNotification("NetShield подключён", $"AmneziaWG · {config.Endpoint}");

            // Start the background watchdog while the tunnel is up (it audits firewall rules
            // every 15 s and exits automatically when this app closes).
            _watchdog.Start(msg => AppendLog(msg));

            await RunConnectivityCheckAsync(announce: false);
        }
        catch (Exception ex)
        {
            AppendLog($"Ошибка подключения: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            SetBusy(false, "Готово");
        }
    }

    /// <summary>Builds the Protected policy snapshot for a config (IPv6 is blocked only when the tunnel carries no IPv6).</summary>
    private static PolicySnapshot BuildProtectedSnapshot(
        GeneratedConfig config,
        string endpointIp,
        string[] dnsServers,
        string? vpnAlias)
    {
        bool configHasIpv6 = config.ClientAddress.Contains(':', StringComparison.Ordinal);
        return new PolicySnapshot(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            ShieldMode.Protected,
            vpnAlias,
            [endpointIp],
            dnsServers,
            BlockIpv6OutsideTunnel: !configHasIpv6,
            string.Empty,
            VpnPort: config.Port);
    }

    /// <summary>
    /// Returns the saved WARP config when it is still usable (keys, address, obfuscation pass validation
    /// and the endpoint resolves to an IP); otherwise returns null so a new config is generated.
    /// </summary>
    private async Task<(GeneratedConfig Config, string EndpointIp)?> TryGetUsableConfigAsync()
    {
        GeneratedConfig? config = await LoadWarpConfigAsync();
        if (config is null) return null;

        // WARP configs are now requested as AWG 3.1: an older saved AWG 2.0 config is replaced
        // with a fresh one instead of silently keeping the previous format.
        if (config.Awg31 is not { IsAwg3: true })
        {
            AppendLog("Сохранённый WARP-конфиг не в формате AmneziaWG 3.1 — генерируем новый.", LogLevel.Info);
            _config = null;
            return null;
        }

        // Validate and resolve in parallel: both touch the same host, and the shared DNS
        // cache makes the second lookup free.
        Task<IReadOnlyList<CheckItem>> validation = _configs.ValidateAsync(config, CancellationToken.None);
        Task<string?> resolution = ResolveEndpointIpAsync(config.Host, CancellationToken.None);
        await Task.WhenAll(validation, resolution);

        CheckItem? failed = validation.Result.FirstOrDefault(i => i.Status == CheckStatus.Fail);
        if (failed is not null)
        {
            AppendLog($"Сохранённая конфигурация не прошла проверку «{failed.Name}»: {failed.Details} — генерируем новую.", LogLevel.Warning);
            _config = null;
            return null;
        }

        string? endpointIp = resolution.Result;
        if (endpointIp is null)
        {
            AppendLog($"Endpoint {config.Host} не резолвится — генерируем новую конфигурацию.", LogLevel.Warning);
            _config = null;
            return null;
        }

        if (!IPAddress.TryParse(config.Host, out _))
        {
            // Store the resolved IP so the tunnel and firewall do not depend on DNS.
            config = AmneziaConfigService.RewriteEndpoint(config, endpointIp);
            AppendLog($"Endpoint заменён на IP {endpointIp}.", LogLevel.Info);
        }

        // Keep the working copy in sync with the WARP source before the tunnel starts.
        await _configs.SaveAsync(config, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);
        _config = config;
        _activeSourceTitle = "WARP";
        return (config, endpointIp);
    }

    /// <summary>Reads the saved WARP config; migrates the legacy working config into the WARP slot once.</summary>
    private async Task<GeneratedConfig?> LoadWarpConfigAsync()
    {
        if (!File.Exists(AmneziaConfigService.WarpConfigPath))
        {
            if (File.Exists(AmneziaConfigService.DefaultConfigPath))
            {
                try
                {
                    string legacy = await File.ReadAllTextAsync(AmneziaConfigService.DefaultConfigPath);
                    if (AmneziaConfigService.TryParse(legacy, out GeneratedConfig? old, out _) && old is not null)
                    {
                        await _configs.SaveAsync(old, AmneziaConfigService.WarpConfigPath, CancellationToken.None);
                        return old;
                    }
                }
                catch { /* a fresh config will be generated later */ }
            }
            return null;
        }

        try
        {
            string text = await File.ReadAllTextAsync(AmneziaConfigService.WarpConfigPath);
            if (AmneziaConfigService.TryParse(text, out GeneratedConfig? saved, out string error) && saved is not null)
                return saved;
            AppendLog($"Сохранённый WARP-конфиг не подходит ({error}) — генерируем новый.", LogLevel.Warning);
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось прочитать сохранённый WARP-конфиг: {ex.Message}", LogLevel.Warning);
        }

        return null;
    }

    /// <summary>Parses a country .conf without touching the working config (used for preview and connect).</summary>
    private async Task<GeneratedConfig?> LoadCountryFileAsync(CountryConfig country)
    {
        try
        {
            if (!File.Exists(country.FilePath))
            {
                AppendLog($"Конфиг страны {country.Title} не найден: {country.FilePath}", LogLevel.Error);
                return null;
            }

            string text = await File.ReadAllTextAsync(country.FilePath);
            if (AmneziaConfigService.TryParse(text, out GeneratedConfig? config, out string error) && config is not null)
                return config;

            AppendLog($"Конфиг страны {country.Title} не подходит: {error}", LogLevel.Error);
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось прочитать конфиг страны {country.Title}: {ex.Message}", LogLevel.Error);
        }

        return null;
    }

    /// <summary>
    /// Loads the selected country config, validates it, resolves its endpoint to an IP and saves
    /// the working copy that the tunnel service uses.
    /// </summary>
    private async Task<(GeneratedConfig Config, string EndpointIp)?> LoadCountryConfigAsync(CountryConfig country)
    {
        GeneratedConfig? config = await LoadCountryFileAsync(country);
        if (config is null) return null;

        // Validate and resolve in parallel (shared DNS cache).
        Task<IReadOnlyList<CheckItem>> validation = _configs.ValidateAsync(config, CancellationToken.None);
        Task<string?> resolution = ResolveEndpointIpAsync(config.Host, CancellationToken.None);
        await Task.WhenAll(validation, resolution);

        CheckItem? failed = validation.Result.FirstOrDefault(i => i.Status == CheckStatus.Fail);
        if (failed is not null)
        {
            AppendLog($"Конфиг страны {country.Title} не прошёл проверку «{failed.Name}»: {failed.Details}", LogLevel.Error);
            return null;
        }

        string? endpointIp = resolution.Result;
        if (endpointIp is null)
        {
            AppendLog($"Endpoint {config.Host} конфига страны {country.Title} не резолвится.", LogLevel.Error);
            return null;
        }

        if (!IPAddress.TryParse(config.Host, out _))
        {
            config = AmneziaConfigService.RewriteEndpoint(config, endpointIp);
            AppendLog($"Endpoint заменён на IP {endpointIp}.", LogLevel.Info);
        }

        await _configs.SaveAsync(config, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);
        _config = config;
        _activeSourceTitle = country.Title;
        return (config, endpointIp);
    }

    /// <summary>Fetches a fresh config from awgconfig.com, picks a resolvable endpoint and saves it.</summary>
    private async Task<(GeneratedConfig? Config, string? EndpointIp)> FetchAndSaveConfigAsync()
    {
        AppendLog("Запрашиваем готовую конфигурацию AmneziaWG на awgconfig.com…", LogLevel.Info);
        AmneziaFetchResult fetched = await _api.FetchAsync(AmneziaApiService.DefaultCount, CancellationToken.None);
        if (!fetched.Success || fetched.Configs.Count == 0)
        {
            AppendLog($"Не удалось получить конфигурацию: {fetched.Message}", LogLevel.Error);
            AppendLog("Генератор недоступен. Альтернатива: кнопка «Создать конфиг» — вставьте .conf AmneziaWG с вашего сервера другой страны.", LogLevel.Warning);
            return (null, null);
        }

        AppendLog(fetched.Message, LogLevel.Success);
        await AddRecentConfigsAsync(fetched.Configs);

        // Pick the first config whose endpoint resolves to an IP, so the firewall can allow it.
        GeneratedConfig? chosen = null;
        string? endpointIp = null;
        foreach (GeneratedConfig candidate in fetched.Configs)
        {
            string? ip = await ResolveEndpointIpAsync(candidate.Host, CancellationToken.None);
            if (ip is not null)
            {
                chosen = candidate;
                endpointIp = ip;
                break;
            }
        }

        chosen ??= fetched.Configs[0];
        endpointIp ??= chosen.Host;

        GeneratedConfig config = AmneziaConfigService.RewriteEndpoint(chosen, endpointIp);
        _config = config;
        _activeSourceTitle = "WARP";

        await _configs.SaveAsync(config, AmneziaConfigService.WarpConfigPath, CancellationToken.None);
        await _configs.SaveAsync(config, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);
        AppendLog($"Конфигурация сохранена: {AmneziaConfigService.DefaultConfigPath}", LogLevel.Info);
        return (config, endpointIp);
    }

    /// <summary>Installs AmneziaWG automatically when amneziawg.exe is missing.</summary>
    private async Task<bool> EnsureClientAsync()
    {
        if (_tunnel.IsInstalled) return true;

        SetBusy(true, "Устанавливаем клиент AmneziaWG…");
        InstallResult result = await _installer.EnsureInstalledAsync(
            message => AppendLog(message, LogLevel.Info), CancellationToken.None);
        UpdateDetails();

        if (result.Success)
        {
            AppendLog(result.Message, LogLevel.Success);
            return true;
        }

        AppendLog($"Не удалось установить AmneziaWG: {result.Message}", LogLevel.Error);
        AppendLog("Установите AmneziaWG for Windows вручную (https://github.com/amnezia-vpn/amneziawg-windows-client/releases) и повторите.", LogLevel.Warning);
        return false;
    }

    private async void OnGenerateConfigClick(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (_currentMode == ShieldMode.Protected)
        {
            AppendLog("Сначала отключитесь: новая конфигурация заменит текущую.", LogLevel.Warning);
            return;
        }

        SetBusy(true, "Генерируем конфигурацию AmneziaWG…");
        string footer = "Готово";
        try
        {
            (GeneratedConfig? config, _) = await FetchAndSaveConfigAsync();
            if (config is not null) SelectAutoWarp();
            UpdateDetails();
            await ValidateConfigAsync(announce: false);

            if (config is null)
            {
                footer = "Не удалось получить конфигурацию — смотрите журнал.";
                return;
            }

            if (!await EnsureClientAsync())
            {
                footer = "Конфигурация готова, но клиент AmneziaWG установить не удалось.";
                return;
            }

            footer = "Конфигурация готова. Нажмите «Подключиться».";
            AppendLog($"Конфигурация готова: {config.Endpoint}. Нажмите «Подключиться».", LogLevel.Success);
            UpdateStatusUi();
        }
        catch (Exception ex)
        {
            AppendLog($"Ошибка генерации конфигурации: {ex.Message}", LogLevel.Error);
            footer = "Ошибка генерации — смотрите журнал.";
        }
        finally
        {
            SetBusy(false, footer);
        }
    }

    // ------------------------------------------------------------------ recent configs

    private async Task LoadRecentConfigsAsync()
    {
        try
        {
            _recentConfigs = await _recentStore.LoadAsync(CancellationToken.None);
        }
        catch
        {
            _recentConfigs = [];
        }

        if (_recentConfigs.Count == 0)
        {
            // Seed the history with the already saved WARP config so the column is not empty on first run.
            GeneratedConfig? warp = await LoadWarpConfigAsync();
            if (warp is not null)
            {
                _recentConfigs.Add(new RecentConfigEntry(warp, DateTimeOffset.UtcNow));
                await SaveRecentAsync();
            }
        }

        RefreshRecentCards();
        QueueRecentProbe();
    }

    private async Task AddRecentConfigsAsync(IReadOnlyList<GeneratedConfig> configs)
    {
        if (configs.Count == 0) return;

        // The API returns several configs per request (one per endpoint) — keep all of them so the
        // user can switch to another one from the "latest configs" column without re-requesting.
        for (int i = configs.Count - 1; i >= 0; i--)
        {
            GeneratedConfig config = configs[i];
            _recentConfigs.RemoveAll(e => SameConfig(e.Config, config));
            _recentConfigs.Insert(0, new RecentConfigEntry(config, DateTimeOffset.UtcNow));
        }

        if (_recentConfigs.Count > RecentConfigStore.MaxItems)
            _recentConfigs.RemoveRange(RecentConfigStore.MaxItems, _recentConfigs.Count - RecentConfigStore.MaxItems);

        await SaveRecentAsync();
        RefreshRecentCards();
        QueueRecentProbe();
    }

    private async Task SaveRecentAsync()
    {
        try
        {
            await _recentStore.SaveAsync(_recentConfigs, CancellationToken.None);
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось сохранить историю конфигураций: {ex.Message}", LogLevel.Warning);
        }
    }

    private static bool SameConfig(GeneratedConfig a, GeneratedConfig b) =>
        !string.IsNullOrWhiteSpace(a.PrivateKey) &&
        string.Equals(a.PrivateKey, b.PrivateKey, StringComparison.Ordinal) &&
        string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.Port == b.Port;

    private bool IsActiveConfig(GeneratedConfig config) =>
        _config is not null &&
        !string.IsNullOrWhiteSpace(config.PrivateKey) &&
        string.Equals(config.PrivateKey, _config.PrivateKey, StringComparison.Ordinal);

    private void RefreshRecentCards()
    {
        if (RecentConfigList is null) return;

        List<RecentConfigCard> cards = new(_recentConfigs.Count);
        foreach (RecentConfigEntry entry in _recentConfigs)
        {
            string key = CardKey(entry.Config);
            if (!_recentCards.TryGetValue(key, out RecentConfigCard? card))
            {
                card = new RecentConfigCard(entry.Config, entry.ReceivedAtUtc);
                _recentCards[key] = card;
            }

            card.IsActive = IsActiveConfig(entry.Config);
            cards.Add(card);
        }

        RecentConfigList.ItemsSource = cards;
        RecentConfigCountText.Text = cards.Count == 0 ? "—" : cards.Count.ToString();
        RecentConfigEmptyText.Visibility = cards.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string CardKey(GeneratedConfig config) =>
        $"{config.PrivateKey}|{config.Host}|{config.Port}";

    /// <summary>
    /// Probes every saved config in the background (a few at a time) and updates the cards.
    /// Called on startup, after fetching new configs, after switching configs and once a minute.
    /// </summary>
    private void QueueRecentProbe()
    {
        if (_recentCards.Count == 0) return;

        _recentProbeCts?.Cancel();
        CancellationTokenSource cts = new();
        _recentProbeCts = cts;

        List<RecentConfigCard> cards = _recentCards.Values.ToList();
        foreach (RecentConfigCard card in cards)
            card.SetChecking();

        bool tunnelUp = _currentMode == ShieldMode.Protected && ConnectivityService.IsVpnAdapterUp();

        _ = Task.Run(async () =>
        {
            try
            {
                using var gate = new SemaphoreSlim(3);
                Task[] tasks = cards.Select(async card =>
                {
                    try
                    {
                        await gate.WaitAsync(cts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    try
                    {
                        // The active config while the tunnel is up is measured in two legs:
                        // a direct ping to the endpoint (me → tunnel) and a DNS round-trip through
                        // the tunnel to Google (tunnel → Google). Every other card gets a direct
                        // ping to its endpoint only.
                        if (tunnelUp && card.IsActive)
                        {
                            string[] dns = card.Config.DnsServers
                                .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                            TunnelProbeResult endpoint = await _probes.ProbeAsync(card.Config.Host, cts.Token);
                            TunnelProbeResult tunnel = await _probes.ProbeTunnelAsync(dns, cts.Token);
                            card.SetTunnelPair(endpoint, tunnel);
                        }
                        else
                        {
                            TunnelProbeResult result = await _probes.ProbeAsync(card.Config.Host, cts.Token);
                            card.SetEndpointResult(result);
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        // Superseded by a newer probe run.
                    }
                    catch
                    {
                        card.SetProbeFailed();
                    }
                    finally
                    {
                        gate.Release();
                    }
                }).ToArray();

                await Task.WhenAll(tasks);
            }
            catch
            {
                // Probing is best-effort; never crash the UI thread.
            }
        }, cts.Token);
    }

    private async void OnRecentConfigClick(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if ((sender as FrameworkElement)?.DataContext is not RecentConfigCard card || card.IsActive) return;

        await UseRecentConfigAsync(card.Config);
    }

    private async Task UseRecentConfigAsync(GeneratedConfig source)
    {
        SetBusy(true, "Применяем выбранную конфигурацию…");
        try
        {
            string? endpointIp = await ResolveEndpointIpAsync(source.Host, CancellationToken.None);
            if (endpointIp is null)
            {
                AppendLog($"Endpoint {source.Host} выбранной конфигурации не резолвится.", LogLevel.Error);
                return;
            }

            GeneratedConfig config = IPAddress.TryParse(source.Host, out _)
                ? source
                : AmneziaConfigService.RewriteEndpoint(source, endpointIp);

            await _configs.SaveAsync(config, AmneziaConfigService.WarpConfigPath, CancellationToken.None);
            await _configs.SaveAsync(config, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);

            _config = config;
            _activeSourceTitle = "WARP";
            SelectAutoWarp();
            AppendLog($"Выбрана конфигурация из истории: {config.Endpoint}.", LogLevel.Success);
            UpdateDetails();
            await ValidateConfigAsync(announce: false);
            QueueRecentProbe();

            if (_currentMode == ShieldMode.Protected)
            {
                AppendLog("Перезапускаю туннель с выбранной конфигурацией…", LogLevel.Info);
                await DisconnectAsync(runChecks: false);
                await ConnectAsync();
            }
            else
            {
                UpdateStatusUi();
            }
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось применить конфигурацию из истории: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            SetBusy(false, "Готово");
        }
    }

    // ------------------------------------------------------------------ tunnel state verification

    /// <summary>
    /// Waits until the tunnel really works: the service is running, a VPN adapter is Up AND a DNS
    /// probe through the tunnel answers. Polls every 500 ms so a slow handshake does not look like
    /// a failure, and a tunnel that is "up" without a working handshake is not accepted.
    /// </summary>
    private async Task<bool> WaitForTunnelAsync(TimeSpan timeout, string[] dnsServers)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            bool running;
            try { running = await _tunnel.IsRunningAsync(AmneziaConfigService.TunnelName, CancellationToken.None); }
            catch { running = false; }

            if (running && ConnectivityService.IsVpnAdapterUp() &&
                await ConnectivityService.ProbeTunnelTrafficAsync(dnsServers, CancellationToken.None))
            {
                return true;
            }

            await Task.Delay(500);
        }

        return false;
    }

    /// <summary>
    /// Periodic check while the window is open (also in the tray): verifies that the tunnel service is
    /// really running when connected, adopts an already running tunnel, or handles an unexpected drop.
    /// </summary>
    private async Task VerifyTunnelStateAsync()
    {
        if (_busy || _checkingTunnel) return;
        if (_currentMode is not (ShieldMode.Protected or ShieldMode.Disabled)) return;

        _checkingTunnel = true;
        try
        {
            bool running;
            try { running = await _tunnel.IsRunningAsync(AmneziaConfigService.TunnelName, CancellationToken.None); }
            catch { return; }

            if (_busy) return;

            if (_currentMode == ShieldMode.Protected && !running)
            {
                _trafficProbeFailures = 0;
                await HandleTunnelLostAsync("Туннель AmneziaWG остановился неожиданно (аварийное отключение)");
            }
            else if (_currentMode == ShieldMode.Disabled && running)
            {
                AppendLog("Обнаружено уже существующее подключение AmneziaWG — синхронизируем состояние.", LogLevel.Info);
                await AdoptExistingTunnelAsync();
            }
            else if (_currentMode == ShieldMode.Protected && running)
            {
                // Every ~30 seconds verify that traffic really flows through the tunnel: a running
                // service with a dead handshake reports "connected" but leaves the user offline.
                _monitorTicks++;
                if (_monitorTicks % 5 != 0) return;

                string[] dnsServers = (_config?.DnsServers ?? string.Empty)
                    .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                // A single lost DNS probe on a loaded WARP node is not a dead tunnel: use a
                // generous timeout and require three failures in a row (~90 s) before tearing it down.
                bool trafficOk = await ConnectivityService.ProbeTunnelTrafficAsync(
                    dnsServers, CancellationToken.None, TimeSpan.FromMilliseconds(2500));
                if (_busy) return;

                if (trafficOk)
                {
                    _trafficProbeFailures = 0;
                }
                else if (++_trafficProbeFailures >= 3)
                {
                    _trafficProbeFailures = 0;
                    await HandleTunnelLostAsync("Туннель AmneziaWG не пропускает трафик (DNS через туннель не отвечает)");
                }
            }
        }
        finally
        {
            _checkingTunnel = false;
        }
    }

    /// <summary>Handles an unexpected tunnel stop: disconnects the service and applies the correct firewall mode.</summary>
    private async Task HandleTunnelLostAsync(string reason)
    {
        _monitorTicks = 0;
        _trafficProbeFailures = 0;
        _tunnelMonitor.Stop();
        SetBusy(true, "Туннель AmneziaWG остановился…");
        try
        {
            AppendLog($"{reason}.", LogLevel.Warning);

            // The tunnel is gone — the watchdog has nothing to protect anymore.
            _watchdog.Stop();

            TunnelCommandResult stopped = await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
            if (stopped.Success)
                AppendLog("Служба туннеля остановлена.", LogLevel.Info);

            if (_killSwitch)
            {
                var locked = await _policyManager.EnableEmergencyLockdownAsync(
                    "Туннель AmneziaWG оборвался", Array.Empty<string>(), CancellationToken.None);
                _currentMode = locked.ActiveMode;
                AppendLog(locked.Success ? "Kill Switch активен — интернет заблокирован до восстановления VPN." : locked.Message,
                    locked.Success ? LogLevel.Warning : LogLevel.Error);
            }
            else
            {
                var res = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = res.ActiveMode;
                AppendLog(res.Success
                        ? "Отключение выполнено корректно: правила защиты сняты, интернет восстановлен. Нажмите «Подключиться» для повторного подключения."
                        : res.Message,
                    res.Success ? LogLevel.Warning : LogLevel.Error);
            }

            UpdateStatusUi();
            QueueRecentProbe();
            TrayService?.ShowNotification("NetShield: VPN отключён",
                _killSwitch ? "Туннель AmneziaWG оборвался — Kill Switch блокирует интернет." : "Туннель AmneziaWG оборвался — защита снята.");
            await RunConnectivityCheckAsync(announce: false);
        }
        catch (Exception ex)
        {
            AppendLog($"Ошибка обработки обрыва туннеля: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            SetBusy(false, "Готово");
            // The monitor interval/state is managed by UpdateMonitorInterval via UpdateStatusUi.
            UpdateMonitorInterval();
        }
    }

    /// <summary>
    /// Adopts a tunnel service that is already running (started in an earlier session or externally):
    /// verifies its config, applies firewall rules around it and switches the UI to "Подключено".
    /// </summary>
    private async Task AdoptExistingTunnelAsync(bool fromInitialize = false)
    {
        if (!fromInitialize) SetBusy(true, "Проверяем существующее подключение AmneziaWG…");
        try
        {
            GeneratedConfig? config = null;
            try
            {
                if (File.Exists(AmneziaConfigService.DefaultConfigPath))
                {
                    string text = await File.ReadAllTextAsync(AmneziaConfigService.DefaultConfigPath);
                    AmneziaConfigService.TryParse(text, out config, out _);
                }
            }
            catch { /* treated as missing config below */ }

            string? endpointIp = config is null ? null : await ResolveEndpointIpAsync(config.Host, CancellationToken.None);
            if (config is null || endpointIp is null)
            {
                AppendLog("Запущенный туннель AmneziaWG обнаружен, но рабочий конфиг не найден — останавливаем туннель.", LogLevel.Warning);
                await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
                var cleanup = _killSwitch
                    ? await _policyManager.EnableEmergencyLockdownAsync("KillSwitch: туннель без конфига", Array.Empty<string>(), CancellationToken.None)
                    : await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = cleanup.ActiveMode;
                UpdateStatusUi();
                return;
            }

            if (!IPAddress.TryParse(config.Host, out _))
            {
                config = AmneziaConfigService.RewriteEndpoint(config, endpointIp);
                await _configs.SaveAsync(config, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);
            }

            string[] dnsServers = config.DnsServers
                .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToArray();
            var snapshot = BuildProtectedSnapshot(config, endpointIp, dnsServers, ConnectivityService.FindVpnAdapterName());

            var apply = await _policyManager.ApplyAtomicAsync(snapshot, CancellationToken.None);
            if (!apply.Success)
            {
                AppendLog($"Не удалось восстановить правила файрвола для существующего туннеля: {apply.Message}", LogLevel.Error);
                await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
                var fallback = _killSwitch
                    ? await _policyManager.EnableEmergencyLockdownAsync("KillSwitch: правила не применены", Array.Empty<string>(), CancellationToken.None)
                    : await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = fallback.ActiveMode;
                UpdateStatusUi();
                return;
            }

            _config = config;
            _activeSourceTitle = _selectedCountry?.Title ?? "WARP";
            _currentMode = ShieldMode.Protected;
            _monitorTicks = 0;
            _trafficProbeFailures = 0;
            AppendLog("Существующее подключение AmneziaWG подтверждено: туннель работает, правила файрвола применены.", LogLevel.Success);

            UpdateDetails();
            await ValidateConfigAsync(announce: false);
            UpdateStatusUi();
            QueueRecentProbe();
            TrayService?.ShowNotification("NetShield подключён", $"AmneziaWG · {config.Endpoint} (существующее подключение)");

            // Keep the watchdog running for the adopted tunnel as well.
            _watchdog.Start(msg => AppendLog(msg));
            await RunConnectivityCheckAsync(announce: false);
        }
        catch (Exception ex)
        {
            AppendLog($"Ошибка проверки существующего подключения: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            if (!fromInitialize) SetBusy(false, "Готово");
        }
    }

    private async Task DisconnectAsync(bool runChecks = true)
    {
        _monitorTicks = 0;
        _trafficProbeFailures = 0;
        SetBusy(true, "Отключаемся…");
        try
        {
            // Stop the background watchdog first — the tunnel is going down.
            _watchdog.Stop();

            bool wasRunning = false;
            try { wasRunning = await _tunnel.IsRunningAsync(AmneziaConfigService.TunnelName, CancellationToken.None); }
            catch { /* treat as not running */ }

            TunnelCommandResult stopped = await _tunnel.DisconnectAsync(AmneziaConfigService.TunnelName, CancellationToken.None);
            if (!wasRunning)
                AppendLog("Туннель AmneziaWG уже не был запущен — выполняем корректное отключение.", LogLevel.Warning);
            AppendLog(stopped.Message, stopped.Success ? LogLevel.Success : LogLevel.Warning);

            if (_killSwitch)
            {
                // Kill Switch: keep blocking all outside traffic once the tunnel is gone.
                var locked = await _policyManager.EnableEmergencyLockdownAsync(
                    "KillSwitch: VPN отключён", Array.Empty<string>(), CancellationToken.None);
                _currentMode = locked.ActiveMode;
                AppendLog(locked.Success ? "Kill Switch активен — интернет заблокирован до подключения VPN." : locked.Message,
                    locked.Success ? LogLevel.Warning : LogLevel.Error);
            }
            else
            {
                var res = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = res.ActiveMode;
                AppendLog(res.Message, res.Success ? LogLevel.Success : LogLevel.Error);
            }

            UpdateStatusUi();
            QueueRecentProbe();
            if (runChecks) await RunConnectivityCheckAsync(announce: false);
        }
        catch (Exception ex)
        {
            AppendLog($"Ошибка отключения: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            SetBusy(false, "Готово");
        }
    }

    // ------------------------------------------------------------------ countries

    private void LoadCountries()
    {
        _countryConfigs = _countries.Scan().ToList();
        string? saved = _countries.LoadSelected();

        _countryPopulating = true;
        CountryComboBox.Items.Clear();
        CountryComboBox.Items.Add(new CountryOption(null, "Авто (WARP)"));
        foreach (CountryConfig config in _countryConfigs)
            CountryComboBox.Items.Add(new CountryOption(config.FileName, config.Title));

        _selectedCountry = _countryConfigs.FirstOrDefault(c =>
            string.Equals(c.FileName, saved, StringComparison.OrdinalIgnoreCase));
        CountryComboBox.SelectedItem = FindCountryOption(_selectedCountry);
        if (CountryComboBox.SelectedItem is null)
        {
            CountryComboBox.SelectedIndex = 0;
            if (saved is not null) _countries.SaveSelected(null);
        }
        _countryPopulating = false;

        UpdateCountryHint();
    }

    private CountryOption? FindCountryOption(CountryConfig? country) =>
        CountryComboBox.Items.Cast<CountryOption>().FirstOrDefault(o =>
            string.Equals(o.FileName, country?.FileName, StringComparison.OrdinalIgnoreCase));

    private void SelectAutoWarp()
    {
        _selectedCountry = null;
        _countries.SaveSelected(null);
        _countryPopulating = true;
        CountryComboBox.SelectedItem = FindCountryOption(null);
        _countryPopulating = false;
        UpdateCountryHint();
    }

    private void UpdateCountryHint()
    {
        if (_countryConfigs.Count == 0)
        {
            CountryHint.Text = "Конфигов стран пока нет — нажмите «Открыть папку» и положите туда .conf файлы AmneziaWG";
            return;
        }

        CountryHint.Text = _selectedCountry is { } country
            ? $"Выход через {country.Title} · файл {country.FileName}"
            : $"Найдено конфигов стран: {_countryConfigs.Count} · выберите страну или оставьте WARP";
    }

    private async void OnCountryChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_countryPopulating || !IsLoaded) return;

        CountryOption? option = CountryComboBox.SelectedItem as CountryOption;
        CountryConfig? selected = option?.FileName is null
            ? null
            : _countryConfigs.FirstOrDefault(c =>
                string.Equals(c.FileName, option.FileName, StringComparison.OrdinalIgnoreCase));

        if (selected is null && option?.FileName is not null)
        {
            // The file disappeared from the countries folder — fall back to WARP.
            AppendLog($"Конфиг страны {option.Title} больше не найден — выбран «Авто (WARP)».", LogLevel.Warning);
            SelectAutoWarp();
            return;
        }

        if (ReferenceEquals(selected, _selectedCountry)) return;

        if (_busy)
        {
            // Rules are being changed right now — revert the visual selection.
            _countryPopulating = true;
            CountryComboBox.SelectedItem = FindCountryOption(_selectedCountry);
            _countryPopulating = false;
            return;
        }

        _selectedCountry = selected;
        _countries.SaveSelected(selected?.FileName);
        UpdateCountryHint();

        AppendLog(selected is null
            ? "Источник выхода: Авто (WARP)."
            : $"Источник выхода: {selected.Title} ({selected.FileName}).", LogLevel.Info);

        if (_currentMode == ShieldMode.Protected)
        {
            // Reconnect through the newly selected source.
            await DisconnectAsync(runChecks: false);
            await ConnectAsync();
            return;
        }

        // Preview the selected config without connecting.
        if (selected is not null)
        {
            var loaded = await LoadCountryConfigAsync(selected);
            if (loaded is null) _config = null;
        }
        else
        {
            _config = await LoadWarpConfigAsync();
            _activeSourceTitle = _config is null ? string.Empty : "WARP";
        }

        UpdateDetails();
        await ValidateConfigAsync(announce: false);
    }

    private void OnOpenCountriesFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            _countries.EnsureDirectory();
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{CountryConfigService.CountriesDirectory}\"")
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось открыть папку конфигов стран: {ex.Message}", LogLevel.Warning);
        }
    }

    /// <summary>Opens the paste-a-config dialog and registers the new country config.</summary>
    private void OnAddConfigClick(object sender, RoutedEventArgs e)
    {
        if (_busy) return;

        var dialog = new AddConfigWindow { Owner = this };
        dialog.ShowDialog();
        if (dialog.Result is not { } result) return;

        AppendLog($"Конфиг страны сохранён: {result.Country.FileName} → {result.Country.FilePath}", LogLevel.Success);

        LoadCountries();
        CountryOption? option = FindCountryOption(result.Country);
        if (option is not null)
        {
            // Selecting the new country runs the normal preview/reconnect flow.
            CountryComboBox.SelectedItem = option;
        }
    }

    // ------------------------------------------------------------------ kill switch

    private async void OnKillSwitchToggled(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            // Rules are being changed right now — revert the visual state.
            KillSwitchToggle.IsChecked = _killSwitch;
            return;
        }

        bool enabled = KillSwitchToggle.IsChecked == true;
        if (enabled == _killSwitch) return;

        _killSwitch = enabled;
        KillSwitchStore.Save(enabled);
        AppendLog(enabled ? "Kill Switch включён." : "Kill Switch выключен.", LogLevel.Info);

        if (enabled && _currentMode == ShieldMode.Disabled)
        {
            SetBusy(true, "Включаем Kill Switch…");
            try
            {
                var locked = await _policyManager.EnableEmergencyLockdownAsync(
                    "KillSwitch", Array.Empty<string>(), CancellationToken.None);
                _currentMode = locked.ActiveMode;
                AppendLog(locked.Success ? "Kill Switch активен — интернет заблокирован до подключения VPN." : locked.Message,
                    locked.Success ? LogLevel.Warning : LogLevel.Error);
                UpdateStatusUi();
                await RunConnectivityCheckAsync(announce: false);
            }
            finally
            {
                SetBusy(false, "Готово");
            }
        }
        else if (!enabled && _currentMode == ShieldMode.EmergencyLockdown)
        {
            SetBusy(true, "Выключаем Kill Switch…");
            try
            {
                var res = await _policyManager.DisableAtomicAsync(CancellationToken.None);
                _currentMode = res.ActiveMode;
                AppendLog(res.Success ? "Kill Switch выключен — блокировка снята." : $"Не удалось снять блокировку: {res.Message}",
                    res.Success ? LogLevel.Success : LogLevel.Error);
                UpdateStatusUi();
                await RunConnectivityCheckAsync(announce: false);
            }
            finally
            {
                SetBusy(false, "Готово");
            }
        }
        else
        {
            UpdateStatusUi();
        }
    }

    /// <summary>Resolves a host to an IPv4 address (cached, shared with config validation).</summary>
    private static Task<string?> ResolveEndpointIpAsync(string host, CancellationToken ct) =>
        AmneziaConfigService.ResolveEndpointIpAsync(host, ct);

    // ------------------------------------------------------------------ state + checks

    private void UpdateStatusUi()
    {
        switch (_currentMode)
        {
            case ShieldMode.Protected:
                StatusTitleText.Text = "Подключено";
                StatusSubtitleText.Text = "Туннель AmneziaWG активен, трафик разрешён только к серверу и DNS";
                ConnectButton.Content = "Отключиться";
                ShieldDot.Fill = Res<SolidColorBrush>("SuccessBrush");
                break;
            case ShieldMode.EmergencyLockdown:
                if (_killSwitch)
                {
                    StatusTitleText.Text = "Kill Switch активен";
                    StatusSubtitleText.Text = "Интернет заблокирован, пока VPN не подключён — нажмите «Подключиться»";
                }
                else
                {
                    StatusTitleText.Text = "Аварийная блокировка";
                    StatusSubtitleText.Text = "Весь внешний трафик остановлен";
                }
                ConnectButton.Content = "Подключиться";
                ShieldDot.Fill = Res<SolidColorBrush>("DangerBrush");
                break;
            default:
                StatusTitleText.Text = "Не подключено";
                StatusSubtitleText.Text = "Нажмите «Подключиться» — конфигурация AmneziaWG создастся автоматически";
                ConnectButton.Content = "Подключиться";
                ShieldDot.Fill = Res<SolidColorBrush>("TextFaintBrush");
                break;
        }

        GenerateConfigButton.IsEnabled = !_busy && _currentMode != ShieldMode.Protected;
        TrayService?.UpdateState(_currentMode, _killSwitch);
        UpdateMonitorInterval();
    }

    /// <summary>
    /// Keeps the tunnel monitor cheap: fast polling while connected (quick drop detection),
    /// rare polling when idle (only looking for externally started tunnels), off during lockdown.
    /// </summary>
    private void UpdateMonitorInterval()
    {
        switch (_currentMode)
        {
            case ShieldMode.Protected:
                _tunnelMonitor.Interval = TimeSpan.FromSeconds(6);
                if (!_tunnelMonitor.IsEnabled) _tunnelMonitor.Start();
                break;
            case ShieldMode.Disabled:
                _tunnelMonitor.Interval = TimeSpan.FromSeconds(30);
                if (!_tunnelMonitor.IsEnabled) _tunnelMonitor.Start();
                break;
            default:
                // EmergencyLockdown: VerifyTunnelStateAsync does nothing in this mode.
                _tunnelMonitor.Stop();
                break;
        }
    }

    private void UpdateDetails()
    {
        ClientStatusText.Text = _tunnel.IsInstalled
            ? $"найден: {_tunnel.ExecutablePath}"
            : "не найден — установится автоматически";

        RefreshRecentCards();

        if (_config is null)
        {
            EndpointText.Text = "—";
            ObfuscationText.Text = "—";
            DnsText.Text = "—";
            MtuText.Text = "—";
            ConfigSummaryText.Text = "ещё не получена";
            ConfigTextBox.Text = string.Empty;
            TunnelStatusText.Text = _currentMode == ShieldMode.Protected ? "запущена" : "—";
            return;
        }

        EndpointText.Text = _config.Endpoint;
        ObfuscationText.Text = _config.Obfuscation?.Summary ?? "—";
        DnsText.Text = $"{_config.ClientAddress} · {_config.DnsServers}";
        MtuText.Text = $"MTU {_config.Mtu} · {_config.ClientKeySummary}";
        ConfigSummaryText.Text = _activeSourceTitle.Length > 0
            ? $"{_config.ProtocolLabel} · {_activeSourceTitle} · {_config.GeneratedAtLocal}"
            : $"{_config.ProtocolLabel} · {_config.GeneratedAtLocal}";
        ConfigTextBox.Text = _config.RawText;
        TunnelStatusText.Text = _currentMode == ShieldMode.Protected ? "запущена" : "остановлена";
    }

    private async Task ValidateConfigAsync(bool announce)
    {
        try
        {
            IReadOnlyList<CheckItem> items = await _configs.ValidateAsync(_config, CancellationToken.None);
            ConfigCheckList.ItemsSource = items;
            ConfigCheckSummary.Text = CheckItemSummary.Build(items);

            if (announce)
            {
                var problems = items.Where(i => i.Status is CheckStatus.Warning or CheckStatus.Fail).ToList();
                if (problems.Count == 0)
                    AppendLog("Проверка конфигурации: все проверки пройдены.", LogLevel.Success);
                else
                    foreach (CheckItem item in problems)
                        AppendLog($"Проверка конфигурации · {item.Name}: {item.Details}",
                            item.Status == CheckStatus.Fail ? LogLevel.Error : LogLevel.Warning);
            }
        }
        catch (Exception ex)
        {
            AppendLog($"Проверка конфигурации не удалась: {ex.Message}", LogLevel.Error);
        }
    }

    private async void OnRecheckClick(object sender, RoutedEventArgs e)
    {
        if (_busy) return;

        // Verify the real tunnel state first: adopt an existing tunnel or handle an unexpected drop.
        await VerifyTunnelStateAsync();
        if (_busy) return;

        SetBusy(true, "Проверяем…");
        try
        {
            // Pick up .conf files added to the countries folder since the last scan.
            LoadCountries();
            UpdateDetails();
            await ValidateConfigAsync(announce: true);
            await RunConnectivityCheckAsync(announce: true);
        }
        finally
        {
            SetBusy(false, "Готово");
        }
    }

    /// <summary>Opens the tunnel settings dialog and applies changes if the user saves.</summary>
    private async void OnTunnelSettingsClick(object sender, RoutedEventArgs e)
    {
        if (_busy || _config is null) return;

        var dialog = new TunnelSettingsWindow(_config) { Owner = this };
        dialog.ShowDialog();
        if (dialog.Result is not { } updated) return;

        // Patch the raw .conf text, keeping keys, obfuscation and all other fields intact.
        GeneratedConfig newConfig = AmneziaConfigService.ApplyTunnelSettings(
            _config, updated.Host, updated.Port, updated.Mtu, updated.DnsServers, updated.KeepAliveSeconds);

        try
        {
            // Persist to the source config as well, otherwise the next connect would reload the
            // old file (WARP slot or the country .conf) and silently discard the new settings.
            if (_selectedCountry is { } country && File.Exists(country.FilePath))
            {
                await _configs.SaveAsync(newConfig, country.FilePath, CancellationToken.None);
                AppendLog($"Параметры туннеля сохранены в конфиг страны {country.Title} ({country.FileName}).", LogLevel.Success);
            }
            else
            {
                await _configs.SaveAsync(newConfig, AmneziaConfigService.WarpConfigPath, CancellationToken.None);
                AppendLog("Параметры туннеля сохранены в WARP-конфиг.", LogLevel.Success);
            }

            await _configs.SaveAsync(newConfig, AmneziaConfigService.DefaultConfigPath, CancellationToken.None);
            _config = newConfig;
            UpdateDetails();
            await ValidateConfigAsync(announce: false);

            if (_currentMode == ShieldMode.Protected)
            {
                AppendLog("Перезапускаю туннель с новыми параметрами…", LogLevel.Info);
                await DisconnectAsync(runChecks: false);
                await ConnectAsync();
            }
            else
            {
                UpdateStatusUi();
            }
        }
        catch (Exception ex)
        {
            AppendLog($"Не удалось сохранить параметры туннеля: {ex.Message}", LogLevel.Error);
        }
    }

    private async Task RunConnectivityCheckAsync(bool announce)
    {
        bool owned = !_busy;
        if (owned) SetBusy(true, "Проверяем подключение к интернету…");

        try
        {
            // Pass the config's DNS servers so the tunnel DNS probe can use them.
            string? configDns = _config?.DnsServers;
            var report = await _connectivityService.CheckAsync(_currentMode, CancellationToken.None, configDns);
            ConnectivityList.ItemsSource = report.Items;
            ConnectivitySummary.Text = $"{CheckItemSummary.Build(report.Items)} · {report.CheckedAtLocal}";

            var failures = report.Items.Where(i => i.Status == CheckStatus.Fail).ToList();
            if (announce)
            {
                AppendLog(
                    $"Проверка интернета завершена: {CheckItemSummary.Build(report.Items)}.",
                    report.HasFailures ? LogLevel.Warning : LogLevel.Success);
            }

            foreach (var item in failures)
                AppendLog($"Проверка интернета · {item.Name}: {item.Details}", LogLevel.Warning);
        }
        catch (Exception ex)
        {
            AppendLog($"Проверка интернета не удалась: {ex.Message}", LogLevel.Error);
        }
        finally
        {
            if (owned) SetBusy(false, "Готово");
        }
    }

    // ------------------------------------------------------------------ log + helpers

    private void AppendLog(string message, LogLevel level = LogLevel.Info)
    {
        _log.Add(new LogEntry(DateTimeOffset.UtcNow, level, message));
        if (_log.Count > MaxLogEntries)
            _log.RemoveRange(0, _log.Count - MaxLogEntries);

        RenderLog();
    }

    private void RenderLog()
    {
        IEnumerable<LogEntry> view = _log;
        switch (LogFilterComboBox.SelectedIndex)
        {
            case 1:
                view = view.Where(l => l.Level is LogLevel.Warning or LogLevel.Error);
                break;
            case 2:
                view = view.Where(l => l.Level == LogLevel.Error);
                break;
        }

        LogList.ItemsSource = view.ToList();
        Dispatcher.BeginInvoke(new Action(() => LogScroller.ScrollToEnd()), DispatcherPriority.Background);
    }

    private void OnLogFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) RenderLog();
    }

    private void OnClearLogClick(object sender, RoutedEventArgs e)
    {
        _log.Clear();
        RenderLog();
    }

    private void SetBusy(bool busy, string? status = null)
    {
        _busy = busy;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        FooterText.Text = status ?? (busy ? "Выполняется…" : "Готово");

        UIElement[] controls = [ConnectButton, RecheckButton, TunnelSettingsButton, KillSwitchToggle, CountryComboBox, AddConfigButton, OpenCountriesFolderButton, RecentConfigList];
        foreach (UIElement control in controls)
            control.IsEnabled = !busy;

        GenerateConfigButton.IsEnabled = !busy && _currentMode != ShieldMode.Protected;
    }

    private static T Res<T>(string key) where T : class => (T)System.Windows.Application.Current.Resources[key];
}