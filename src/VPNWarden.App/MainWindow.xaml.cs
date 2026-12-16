using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using VPNWarden.Core;

namespace VPNWarden.App;

public partial class MainWindow : Window
{
    private static readonly Geometry Tick = Geometry.Parse("M10,16 L14.5,20.5 L22.5,11.5");
    private static readonly Geometry Alert = Geometry.Parse("M16,9 L16,17 M16,22 L16,22.1");
    private static readonly Geometry Bars = Geometry.Parse("M12.5,11 L12.5,21 M19.5,11 L19.5,21");
    private static readonly Geometry Dots = Geometry.Parse("M10,16 L10,16.1 M16,16 L16,16.1 M22,16 L22,16.1");

    private readonly App _app;
    private bool _updating;
    private NetworkInfo? _trustable;
    private bool _paused, _adminTaskOpen;

    public MainWindow(App app)
    {
        _app = app;
        InitializeComponent();
    }

    public void Show(Status? s)
    {
        _updating = true;
        try
        {
            var view = StatusView.From(s);
            Shield.Fill = (Brush)new BrushConverter().ConvertFromString(view.Color)!;
            Mark.Data = view.Tone switch { Tone.Bad => Alert, Tone.Idle => Bars, Tone.Busy => Dots, _ => Tick };
            Headline.Text = view.Headline;
            Detail.Text = view.Detail;
            Controls.IsEnabled = s is not null;

            Traffic.Visibility = s?.Phase == Phase.Protected ? Visibility.Visible : Visibility.Collapsed;
            if (s is null)
            {
                SetupButton.Visibility = TrustButton.Visibility = PauseButton.Visibility = Visibility.Collapsed;
                return;
            }
            Traffic.Text = $"{Size(s.BytesReceived)} received, {Size(s.BytesSent)} sent";

            var needsTunnel = s.Phase is Phase.NoWireGuard or Phase.NoTunnel && s.Tunnels.Count == 0;
            var canChange = !_adminTaskOpen && s.SetupProgress is null;
            SetupButton.Visibility = needsTunnel ? Visibility.Visible : Visibility.Collapsed;
            SetupButton.IsEnabled = AddTunnelButton.IsEnabled = WireGuardButton.IsEnabled = canChange;
            RemoveTunnelButton.IsEnabled = canChange && s.Settings.TunnelName is { } name && s.Tunnels.Contains(name);
            WireGuardButton.Content = s.WireGuardVersion is null ? "Install" : "Check for update";
            WireGuardText.Text = s.SetupProgress is { } progress ? $"{progress}..." :
                s.SetupResult ?? (s.WireGuardVersion is { } version ? $"WireGuard {version}" : "WireGuard isn't installed");

            _trustable = needsTunnel ? null : s.Networks.FirstOrDefault(n => n.GatewayMac.Length > 0 && !s.Settings.Trusts(n));
            TrustButton.Visibility = _trustable is null ? Visibility.Collapsed : Visibility.Visible;
            if (_trustable is not null) TrustButton.Content = $"Trust {NetworkName.Normalize(_trustable.Name)}";

            _paused = s.Phase == Phase.Paused;
            PauseButton.Content = _paused ? "Resume now" : "Pause 15 min";
            PauseButton.Visibility = s.Phase is Phase.Off or Phase.Trusted or Phase.NoWireGuard or Phase.NoTunnel ? Visibility.Collapsed : Visibility.Visible;

            ModeAuto.IsChecked = s.Settings.Mode == GuardMode.Auto;
            ModeAlways.IsChecked = s.Settings.Mode == GuardMode.AlwaysOn;
            ModeOff.IsChecked = s.Settings.Mode == GuardMode.Off;
            KillSwitch.IsChecked = s.Settings.KillSwitch;

            // Only replace lists that changed, so a refresh doesn't close a menu or move keyboard focus.
            if (TrustedList.ItemsSource is not IEnumerable<TrustedNetwork> t || !t.SequenceEqual(s.Settings.Trusted))
                TrustedList.ItemsSource = s.Settings.Trusted;
            NoTrusted.Visibility = s.Settings.Trusted.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (Tunnels.ItemsSource is not IEnumerable<string> u || !u.SequenceEqual(s.Tunnels)) Tunnels.ItemsSource = s.Tunnels;
            if (!Tunnels.IsDropDownOpen) Tunnels.SelectedItem = s.Settings.TunnelName;
            var events = s.Events.Select(e => $"{e.Time.ToLocalTime():ddd HH:mm}  {e.Message}").ToList();
            if (Activity.ItemsSource is not IEnumerable<string> a || !a.SequenceEqual(events)) Activity.ItemsSource = events;
        }
        finally { _updating = false; }
    }

    private void ShowError(string? error)
    {
        ErrorText.Text = error ?? "";
        ErrorText.Visibility = error is null ? Visibility.Collapsed : Visibility.Visible;
    }

    private async void Send(Request request)
    {
        var error = await _app.SendAsync(request);
        ShowError(error);
        // Put the controls back to what the service actually has.
        if (error is not null) Show(_app.Status);
    }

    private void Trust_Click(object sender, RoutedEventArgs e)
    {
        if (_trustable is { } n) Send(new(Command.Trust) { Text = n.GatewayMac });
    }

    private void Pause_Click(object sender, RoutedEventArgs e) =>
        Send(_paused ? new(Command.Resume) : new(Command.Pause) { Minutes = 15 });

    // These follow the value rather than the click, so screen readers and other assistive tools work too.
    private void Mode_Checked(object sender, RoutedEventArgs e)
    {
        if (!_updating) Send(new(Command.SetMode) { Mode = Enum.Parse<GuardMode>((string)((RadioButton)sender).Tag) });
    }

    private void KillSwitch_Changed(object sender, RoutedEventArgs e)
    {
        if (!_updating) Send(new(Command.SetKillSwitch) { On = KillSwitch.IsChecked == true });
    }

    private void Untrust_Click(object sender, RoutedEventArgs e) =>
        Send(new(Command.Untrust) { Network = (TrustedNetwork)((Button)sender).DataContext });

    private void Tunnel_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_updating && Tunnels.SelectedItem is string name) Send(new(Command.SetTunnel) { Text = name });
    }

    private void AddTunnel_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose your WireGuard config", Filter = "WireGuard config (*.conf)|*.conf" };
        if (dialog.ShowDialog(this) == true) AddTunnel(dialog.FileName);
    }

    private static string? DroppedConfig(DragEventArgs e) =>
        e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } files &&
        Path.GetExtension(files[0]).Equals(".conf", StringComparison.OrdinalIgnoreCase) ? files[0] : null;

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = DroppedConfig(e) is null || !AddTunnelButton.IsEnabled ? DragDropEffects.None : DragDropEffects.Copy;
        e.Handled = true;
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        // Answer the drag first, so the program it came from isn't stuck while a question is open.
        if (DroppedConfig(e) is { } file && AddTunnelButton.IsEnabled) Dispatcher.BeginInvoke(() => AddTunnel(file));
    }

    private void AddTunnel(string file)
    {
        var name = TunnelConfig.SuggestName(file);
        try
        {
            // Find mistakes before asking for approval.
            if (new FileInfo(file).Length > TunnelConfig.MaxLength) throw new InvalidDataException("That file is too big to be a WireGuard config.");
            TunnelConfig.Clean(File.ReadAllText(file), out _);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            ShowError(e.Message);
            return;
        }
        if (_app.Status?.Tunnels.Contains(name, StringComparer.OrdinalIgnoreCase) == true &&
            !Confirm($"Replace {name} with this config?\n\nThe old one can't be brought back unless you have a copy of its file.")) return;
        RunAdminTask(() => AdminTask.AddAsync(file, name));
    }

    private void RemoveTunnel_Click(object sender, RoutedEventArgs e)
    {
        if (Tunnels.SelectedItem is string name &&
            Confirm($"Remove {name} from this PC?\n\nYou can't bring it back unless you have a copy of its config file."))
            RunAdminTask(() => AdminTask.RemoveAsync(name));
    }

    private void WireGuard_Click(object sender, RoutedEventArgs e) => RunAdminTask(AdminTask.InstallAsync);

    private bool Confirm(string question) =>
        MessageBox.Show(this, question, "VPNWarden", MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) == MessageBoxResult.OK;

    private async void RunAdminTask(Func<Task> task)
    {
        ShowError(null);
        _adminTaskOpen = true;
        Show(_app.Status);
        try { await task(); }
        finally { _adminTaskOpen = false; }
        Send(new(Command.Status));
    }

    private static string Size(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        _ => $"{bytes / 1024.0:0} KB"
    };
}
