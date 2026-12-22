using System.Drawing;
using System.Drawing.Drawing2D;
using WinForms = System.Windows.Forms;

namespace NetShield.Services;

/// <summary>
/// Manages the system tray icon: minimize-to-tray, context menu, shield state indicator.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private readonly WinForms.NotifyIcon _icon;
    private readonly Icon _protectedIcon;
    private readonly Icon _disabledIcon;
    private readonly Icon _lockdownIcon;
    private bool _disposed;

    /// <summary>Raised when the user clicks "Show" or double-clicks the tray icon.</summary>
    public event Action? ShowRequested;

    /// <summary>Handler for "Toggle shield" menu item. Set by MainWindow.</summary>
    public Func<Task>? ToggleShieldRequested { get; set; }

    /// <summary>Raised when the user clicks "Exit".</summary>
    public event Action? ExitRequested;

    public TrayIconService()
    {
        _protectedIcon = CreateShieldIcon(Color.FromArgb(52, 211, 153));   // green
        _disabledIcon = CreateShieldIcon(Color.FromArgb(148, 163, 184));  // gray
        _lockdownIcon = CreateShieldIcon(Color.FromArgb(248, 113, 113));  // red (Kill Switch / lockdown)

        var menu = new WinForms.ContextMenuStrip();
        var showItem = new WinForms.ToolStripMenuItem("Показать NetShield");
        showItem.Click += (_, _) => ShowRequested?.Invoke();

        var toggleItem = new WinForms.ToolStripMenuItem("Подключиться");
        toggleItem.Click += async (_, _) =>
        {
            if (ToggleShieldRequested is not null)
                await ToggleShieldRequested();
        };

        var exitItem = new WinForms.ToolStripMenuItem("Выход");
        exitItem.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(showItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(toggleItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(exitItem);

        _icon = new WinForms.NotifyIcon
        {
            Icon = _disabledIcon,
            Text = "NetShield — не подключено",
            Visible = true,
            ContextMenuStrip = menu
        };

        _icon.DoubleClick += (_, _) => ShowRequested?.Invoke();

        // Store menu items for later updates.
        ToggleMenuItem = toggleItem;
    }

    private WinForms.ToolStripMenuItem ToggleMenuItem { get; }

    /// <summary>Updates the icon and tooltip to reflect the current shield mode.</summary>
    public void UpdateState(ShieldMode mode, bool killSwitch = false)
    {
        _icon.Icon = mode switch
        {
            ShieldMode.Protected => _protectedIcon,
            ShieldMode.EmergencyLockdown => _lockdownIcon,
            _ => _disabledIcon
        };
        _icon.Text = mode switch
        {
            ShieldMode.Protected => "NetShield — подключено",
            ShieldMode.EmergencyLockdown => killSwitch ? "NetShield — Kill Switch активен" : "NetShield — аварийная блокировка",
            _ => "NetShield — не подключено"
        };

        ToggleMenuItem.Text = mode == ShieldMode.Protected ? "Отключиться" : "Подключиться";
    }

    /// <summary>Shows a balloon tip notification.</summary>
    public void ShowNotification(string title, string message)
    {
        if (_disposed) return;
        _icon.ShowBalloonTip(3000, title, message, WinForms.ToolTipIcon.Info);
    }

    private static Icon CreateShieldIcon(Color color)
    {
        // Create a simple shield-shaped icon programmatically.
        using var bitmap = new Bitmap(32, 32);
        using var graphics = Graphics.FromImage(bitmap);
        graphics.SmoothingMode = SmoothingMode.AntiAlias;
        graphics.Clear(Color.Transparent);

        // Shield outline: rounded top, pointed bottom.
        var path = new GraphicsPath();
        path.AddBezier(16, 2, 8, 2, 4, 8, 4, 14);
        path.AddBezier(4, 14, 4, 22, 10, 28, 16, 30);
        path.AddBezier(16, 30, 22, 28, 28, 22, 28, 14);
        path.AddBezier(28, 14, 28, 8, 24, 2, 16, 2);
        path.CloseFigure();

        using var brush = new SolidBrush(color);
        graphics.FillPath(brush, path);

        using var pen = new Pen(Color.FromArgb(255, Color.White), 1.5f);
        graphics.DrawPath(pen, path);

        // Checkmark inside the shield.
        graphics.DrawLine(pen, 11, 16, 14, 20);
        graphics.DrawLine(pen, 14, 20, 21, 12);

        return Icon.FromHandle(bitmap.GetHicon());
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _icon.Visible = false;
        _icon.Dispose();
        _protectedIcon.Dispose();
        _disabledIcon.Dispose();
        _lockdownIcon.Dispose();
    }
}