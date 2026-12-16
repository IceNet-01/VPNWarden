using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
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
    private bool _paused;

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
                TrustButton.Visibility = PauseButton.Visibility = Visibility.Collapsed;
                return;
            }
            Traffic.Text = $"{Size(s.BytesReceived)} received, {Size(s.BytesSent)} sent";

            _trustable = s.Networks.FirstOrDefault(n => n.GatewayMac.Length > 0 && !s.Settings.Trusts(n));
            TrustButton.Visibility = _trustable is null ? Visibility.Collapsed : Visibility.Visible;
            if (_trustable is not null) TrustButton.Content = $"Trust {NetworkName.Normalize(_trustable.Name)}";

            _paused = s.Phase == Phase.Paused;
            PauseButton.Content = _paused ? "Resume now" : "Pause 15 min";
            PauseButton.Visibility = s.Phase is Phase.Off or Phase.Trusted ? Visibility.Collapsed : Visibility.Visible;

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

    private async void Send(Request request)
    {
        var error = await _app.SendAsync(request);
        ErrorText.Text = error ?? "";
        ErrorText.Visibility = error is null ? Visibility.Collapsed : Visibility.Visible;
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

    private static string Size(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        _ => $"{bytes / 1024.0:0} KB"
    };
}
