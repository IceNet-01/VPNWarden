using System.Net.NetworkInformation;
using VPNWarden.Core;
using VPNWarden.Service;

const string serviceName = "VPNWarden";

switch (args.FirstOrDefault())
{
    case "--check": return Check();
    case "--dry-run": DryRun(args.Contains("--empty")); return 0;
    case "--install-wireguard": return InstallWireGuard(); // used by the installer
}

var started = ServiceControl.Run(serviceName, ct =>
{
    var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VPNWarden");
    Directory.CreateDirectory(folder);
    SettingsStore.Secure(folder);
    Log.Folder = folder;
    Log.Write("Service started");
    using var killSwitch = new KillSwitch();
    Run(new WireGuard(), new WireGuardSetup(), killSwitch, folder, ct);
    Log.Write("Service stopped");
});
if (!started) Console.WriteLine("This runs as a Windows service. To try it: --dry-run (changes nothing) or --check (needs admin).");
return started ? 0 : 1;

static void Run(ITunnelController tunnel, IWireGuardSetup setup, IKillSwitch killSwitch, string folder, CancellationToken ct)
{
    var engine = new Engine(tunnel, setup, new NetworkProbe(), killSwitch, new SettingsStore(folder), TimeProvider.System, Log.Write);
    // Not disposed: a late network event could still try to signal it.
    var wake = new AutoResetEvent(false);
    engine.Changed += () => wake.Set();
    NetworkAddressChangedEventHandler changed = (_, _) => wake.Set();
    NetworkChange.NetworkAddressChanged += changed;
    var server = new ControlServer(engine).RunAsync(ct);
    try
    {
        while (!ct.IsCancellationRequested)
        {
            engine.Tick();
            var settled = engine.Status.Phase is Phase.Protected or Phase.Trusted or Phase.Paused or Phase.Off;
            WaitHandle.WaitAny([wake, ct.WaitHandle], TimeSpan.FromSeconds(settled ? 10 : 3));
        }
    }
    finally { NetworkChange.NetworkAddressChanged -= changed; }
    server.Wait(TimeSpan.FromSeconds(5));
}

// Real network detection and control pipe, pretend tunnel and kill switch.
static void DryRun(bool empty)
{
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    var folder = Path.Combine(Path.GetTempPath(), "VPNWarden-dry-run");
    Directory.CreateDirectory(folder);
    Log.Write($"Dry run, nothing will change. Settings in {folder}");
    var fake = new Pretend(empty);
    Run(fake, fake, fake, folder, stop.Token);
}

static int InstallWireGuard()
{
    try
    {
        Console.WriteLine(new WireGuardSetup().Install(Console.WriteLine, install => install()));
        return 0;
    }
    catch (Exception e)
    {
        Console.Error.WriteLine($"WireGuard wasn't installed: {e.Message}");
        return 1;
    }
}

static int Check()
{
    var failures = 0;
    var wg = new WireGuard();
    Try("WireGuard tunnels", () => string.Join(", ", wg.List()));
    Try("Tunnel state", () => string.Join(", ", wg.List().Select(n =>
        wg.GetState(n) == TunnelState.Up ? $"{n}: up, {wg.GetStats(n)}" : $"{n}: {wg.GetState(n)}")));
    Try("Networks", () => string.Join(", ", new NetworkProbe().GetNetworks()));
    Try("Kill switch rules", () => { KillSwitch.Check(); return "accepted by Windows, not applied"; });
    Try("WireGuard download", WireGuardSetup.CheckDownload);
    Try("Signature check refuses other signers", () => Refused(Environment.ProcessPath!) && Refused(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe")) ? "yes" : throw new Exception("accepted one"));
    return failures;

    static bool Refused(string file)
    {
        try { WireGuardSetup.RequireSigner(file); return false; }
        catch (System.Security.Cryptography.CryptographicException e) { Console.WriteLine($"      {Path.GetFileName(file)}: {e.Message}"); return true; }
    }

    void Try(string what, Func<string> test)
    {
        try { Console.WriteLine($"ok    {what}: {test()}"); }
        catch (Exception e) { failures++; Console.WriteLine($"FAIL  {what}: {e.Message}"); }
    }
}

/// <param name="empty">Start like a new PC, without WireGuard or a tunnel.</param>
sealed class Pretend(bool empty) : ITunnelController, IWireGuardSetup, IKillSwitch
{
    private DateTimeOffset? _up;
    private List<string> _tunnels = empty ? [] : ["Pretend-tunnel"];
    public string? InstalledVersion { get; private set; } = empty ? null : "1.0";
    public IReadOnlyList<string> List() => _tunnels;
    public void Add(string name, string config) => _tunnels = [.. _tunnels.Where(t => t != name), name];
    public void Remove(string name) => _tunnels = [.. _tunnels.Where(t => t != name)];
    public string Install(Action<string> progress, Action<Action> exclusive)
    {
        progress("Downloading WireGuard (pretend)");
        Thread.Sleep(3000);
        InstalledVersion = "1.0";
        return "WireGuard 1.0 is installed.";
    }
    public TunnelState GetState(string name) => _up is null ? TunnelState.Down : TunnelState.Up;
    public TunnelStats GetStats(string name)
    {
        var s = (long)(DateTimeOffset.UtcNow - _up!.Value).TotalSeconds;
        return s < 2 ? default : new(DateTimeOffset.UtcNow.AddSeconds(-s % 120), s * 48_000, s * 9_000);
    }
    public void Up(string name) => _up = DateTimeOffset.UtcNow;
    public void Down(string name) => _up = null;
    public void Arm(string tunnelName) { }
    public void Disarm() { }
}
