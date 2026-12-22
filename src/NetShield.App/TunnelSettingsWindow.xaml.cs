using System.Net;
using System.Windows;
using NetShield.Models;

namespace NetShield;

/// <summary>
/// Modal dialog for editing tunnel parameters (endpoint, port, MTU, DNS, keepalive).
/// Returns a copy of the current config with the edited fields when the user saves;
/// keys, obfuscation and all other config fields are kept intact.
/// </summary>
public partial class TunnelSettingsWindow : Window
{
    private static readonly (string Name, string? Dns)[] DnsPresets =
    [
        ("Cloudflare (1.1.1.1, 1.0.0.1)", "1.1.1.1, 1.0.0.1"),
        ("Google (8.8.8.8, 8.8.4.4)", "8.8.8.8, 8.8.4.4"),
        ("Quad9 (9.9.9.9, 149.112.112.112)", "9.9.9.9, 149.112.112.112"),
        ("OpenDNS (208.67.222.222, 208.67.220.220)", "208.67.222.222, 208.67.220.220"),
        ("AdGuard DNS (94.140.14.14, 94.140.15.15)", "94.140.14.14, 94.140.15.15"),
        ("Свой DNS", null)
    ];

    private readonly GeneratedConfig _current;
    private bool _initializing;

    public GeneratedConfig? Result { get; private set; }

    public TunnelSettingsWindow(GeneratedConfig current)
    {
        InitializeComponent();
        _current = current;
        _initializing = true;

        foreach ((string name, string? _) in DnsPresets)
            DnsPresetComboBox.Items.Add(name);

        // Fill current values.
        HostTextBox.Text = current.Host;
        PortTextBox.Text = current.Port.ToString();
        MtuTextBox.Text = (current.Mtu > 0 ? current.Mtu : 1420).ToString();
        DnsTextBox.Text = current.DnsServers;
        KeepAliveTextBox.Text = current.KeepAliveSeconds.ToString();

        // Select the matching DNS preset (or "Свой DNS") without overwriting the field.
        string normalized = NormalizeDns(current.DnsServers);
        int presetIndex = Array.FindIndex(DnsPresets,
            p => p.Dns is not null && NormalizeDns(p.Dns) == normalized);
        DnsPresetComboBox.SelectedIndex = presetIndex >= 0 ? presetIndex : DnsPresets.Length - 1;

        _initializing = false;
    }

    private void OnDnsPresetChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_initializing || DnsPresetComboBox.SelectedIndex < 0) return;

        (string _, string? dns) = DnsPresets[DnsPresetComboBox.SelectedIndex];
        if (dns is not null)
            DnsTextBox.Text = dns;
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        string host = HostTextBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(host) ||
            host.Any(char.IsWhiteSpace) ||
            host.Contains("://", StringComparison.Ordinal) ||
            host.Contains('/'))
        {
            ShowWarning("Endpoint должен быть IP-адресом или доменом сервера без протокола и пути.");
            return;
        }

        if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
        {
            ShowWarning("Endpoint не похож на корректный IP-адрес или домен.");
            return;
        }

        if (!int.TryParse(PortTextBox.Text.Trim(), out int port) || port is <= 0 or > 65535)
        {
            ShowWarning("Некорректный порт. Введите число от 1 до 65535.");
            return;
        }

        if (!int.TryParse(MtuTextBox.Text.Trim(), out int mtu) || mtu is < 576 or > 9000)
        {
            ShowWarning("Некорректный MTU. Введите число от 576 до 9000 (обычно 1280–1420).");
            return;
        }

        if (!int.TryParse(KeepAliveTextBox.Text.Trim(), out int keepAlive) || keepAlive is < 0 or > 65535)
        {
            ShowWarning("Некорректный KeepAlive. Введите число от 0 до 65535 (0 — отключить).");
            return;
        }

        string dns = NormalizeDns(DnsTextBox.Text);
        if (string.IsNullOrWhiteSpace(dns))
        {
            ShowWarning("DNS-серверы не могут быть пустыми.");
            return;
        }

        string[] dnsEntries = dns.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string[] invalid = dnsEntries.Where(entry => !IPAddress.TryParse(entry, out _)).ToArray();
        if (invalid.Length > 0)
        {
            ShowWarning($"DNS-серверы должны быть IP-адресами. Некорректно: {string.Join(", ", invalid)}.");
            return;
        }

        // Build the updated config from the current one: keys, address, obfuscation and all
        // other fields are preserved. RawText is rebuilt by AmneziaConfigService.ApplyTunnelSettings.
        Result = _current with
        {
            Host = host,
            Port = port,
            Mtu = mtu,
            DnsServers = dns,
            KeepAliveSeconds = keepAlive
        };

        DialogResult = true;
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private static string NormalizeDns(string? dns) =>
        string.Join(", ",
            (dns ?? string.Empty)
                .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    private static void ShowWarning(string message) =>
        System.Windows.MessageBox.Show(message, "Ошибка",
            System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
}
