using System.IO;
using System.Windows;
using System.Windows.Threading;
using VPNWarden.Core;

namespace VPNWarden.App;

/// <summary>Tray icon and window. It only shows status and passes on choices; the service does the work.</summary>
public partial class App : Application
{
    private static readonly TimeSpan AlertAfter = TimeSpan.FromSeconds(15);

    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private Mutex? _single;
    private EventWaitHandle? _show;
    private Tray? _tray;
    private MainWindow? _window;
    private bool _busy;
    private DateTime? _troubleSince;
    private bool _alerted;

    /// <summary>The latest status, or null when the service can't be reached.</summary>
    public Status? Status { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is [AdminTask.Argument, .. var task])
        {
            RunAdminTask(task);
            return;
        }
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + Ipc.Id + ".Show");
        _single = new Mutex(true, @"Local\" + Ipc.Id + ".App", out var first);
        if (!first)
        {
            _show.Set();
            Shutdown();
            return;
        }
        ThreadPool.RegisterWaitForSingleObject(_show, (_, _) => Dispatcher.BeginInvoke(ShowWindow), null, -1, false);

        _tray = new Tray(ShowWindow, minutes => _ = SendAsync(new(Command.Pause) { Minutes = minutes }),
            () => _ = SendAsync(new(Command.Resume)), Shutdown);
        _timer.Tick += async (_, _) => await SendAsync(new(Command.Status));
        _timer.Start();
        _ = SendAsync(new(Command.Status));
        if (!e.Args.Contains("--tray")) ShowWindow();
    }

    private async void RunAdminTask(string[] task) => Shutdown(await AdminTask.RunAsync(task));

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        base.OnExit(e);
    }

    private void ShowWindow()
    {
        if (_window is null)
        {
            _window = new MainWindow(this);
            _window.Closed += (_, _) => _window = null;
        }
        _window.Show(Status);
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    /// <summary>Sends a command and refreshes everything with the reply. Returns an error to show, if any.</summary>
    public async Task<string?> SendAsync(Request request)
    {
        // Skip a routine poll if the last one is still running, but never a person's choice.
        if (request.Command == Command.Status && _busy) return null;
        _busy = true;
        string? error = null;
        try { Status = await Ipc.SendAsync(request); }
        catch (InvalidOperationException e) { error = e.Message; }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException or IOException or UnauthorizedAccessException)
        {
            Status = null;
            if (request.Command != Command.Status) error = "VPNWarden's service isn't responding.";
        }
        finally { _busy = false; }

        var view = StatusView.From(Status);
        _tray?.Update(view, Status?.Phase == Phase.Paused);
        _window?.Show(Status);
        Alert(view);
        if (request.Command != Command.Status) _ = RefreshSoonAsync();
        return error;
    }

    // The service replies before it has acted on a change, so look again without waiting for the next poll.
    private async Task RefreshSoonAsync()
    {
        await Task.Delay(400);
        await SendAsync(new(Command.Status));
    }

    // Brief reconnects are normal, so only speak up when trouble lasts, and once it has passed.
    private void Alert(StatusView view)
    {
        if (view.Tone == Tone.Bad)
        {
            _troubleSince ??= DateTime.UtcNow;
            if (_alerted || DateTime.UtcNow - _troubleSince < AlertAfter) return;
            _alerted = true;
            _tray?.Notify(view.Headline, view.Detail, warning: true);
        }
        else if (view.Tone != Tone.Busy)
        {
            if (_alerted) _tray?.Notify(view.Headline, view.Detail, warning: false);
            _alerted = false;
            _troubleSince = null;
        }
    }
}
