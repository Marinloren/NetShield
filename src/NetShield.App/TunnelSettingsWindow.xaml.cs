using System.Windows;
using NetShield.Models;
using NetShield.Services;

namespace NetShield;

/// <summary>
/// Modal dialog for editing tunnel parameters (endpoint, port, MTU, DNS, keepalive).
/// Returns the updated config when the user saves.
/// </summary>
public partial class TunnelSettingsWindow : Window
{
    private static readonly (string Name, string Dns)[] DnsPresets =
    [
        ("Cloudflare (1.1.1.1, 1.0.0.1)", "1.1.1.1, 1.0.0.1"),
        ("Google (8.8.8.8, 8.8.4.4)", "8.8.8.8, 8.8.4.4"),
        ("Quad9 (9.9.9.9, 149.112.112.112)", "9.9.9.9, 149.112.112.112"),
        ("OpenDNS (208.67.222.222, 208.67.220.220)", "208.67.222.222, 208.67.220.220"),
        ("AdGuard DNS (94.140.14.14, 94.140.15.15)", "94.140.14.14, 94.140.15.15"),
        ("Свой DNS", null!)
    ];

    public GeneratedConfig? Result { get; private set; }

    public TunnelSettingsWindow(GeneratedConfig current)
    {
        InitializeComponent();

        // Populate DNS presets.
        foreach ((string name, string _) in DnsPresets)
            DnsPresetComboBox.Items.Add(name);
        DnsPresetComboBox.SelectedIndex = 0;

        // Fill current values.
        HostTextBox.Text = current.Host;
        PortTextBox.Text = current.Port.ToString();
        MtuTextBox.Text = current.Mtu > 0 ? current.Mtu.ToString() : "1420";
        DnsTextBox.Text = current.DnsServers;
        KeepAliveTextBox.Text = current.KeepAliveSeconds.ToString();
    }

    private void OnDnsPresetChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (DnsPresetComboBox.SelectedIndex < 0) return;

        (string _, string? dns) = DnsPresets[DnsPresetComboBox.SelectedIndex];
        if (dns is not null)
            DnsTextBox.Text = dns;
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        // Validate and parse inputs.
        if (!int.TryParse(PortTextBox.Text.Trim(), out int port) || port is <= 0 or > 65535)
        {
            System.Windows.MessageBox.Show("Некорректный порт. Введите число от 1 до 65535.", "Ошибка",
                System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(MtuTextBox.Text.Trim(), out int mtu) || mtu is <= 0 or > 9000)
        {
            System.Windows.MessageBox.Show("Некорректный MTU. Введите число от 1 до 9000.", "Ошибка",
                System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(KeepAliveTextBox.Text.Trim(), out int keepAlive) || keepAlive < 0)
        {
            System.Windows.MessageBox.Show("Некорректный KeepAlive. Введите число ≥ 0.", "Ошибка",
                System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        string host = HostTextBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            System.Windows.MessageBox.Show("Endpoint не может быть пустым.", "Ошибка",
                System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        string dns = DnsTextBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(dns))
        {
            System.Windows.MessageBox.Show("DNS-серверы не могут быть пустыми.", "Ошибка",
                System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        // Build updated config. We need to regenerate the raw .conf text.
        // For simplicity, we'll use the existing RawText and replace the changed fields.
        GeneratedConfig current = Result ?? new GeneratedConfig(
            host, port, "", "", "", dns, keepAlive, "", DateTimeOffset.UtcNow);

        // Update the config record.
        Result = current with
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
}
