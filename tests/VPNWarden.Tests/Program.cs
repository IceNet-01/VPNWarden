using VPNWarden.Core;

// A small console runner, so the tests need no packages. Exit code is the number of failures.
var home = new NetworkInfo("HomeWiFi 7", "AA-BB-CC-DD-EE-FF", "wifi", true);
var cafe = new NetworkInfo("Cafe", "11-22-33-44-55-66", "wifi", true);
var portal = cafe with { HasInternet = false };
var trustHome = new Settings { TunnelName = "wg", Trusted = [new("HomeWiFi", "aa-bb-cc-dd-ee-ff")] };

var tests = new (string Name, Action Body)[]
{
    ("home turns the VPN off", () => { var r = new Rig(trustHome, home) { State = TunnelState.Up }; r.Tick(); Is(r.Phase, Phase.Trusted); Is(r.State, TunnelState.Down); }),
    ("other networks turn it on", () => { var r = new Rig(trustHome, cafe); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("leaving home turns it on", () => { var r = new Rig(trustHome, home); r.Tick(); r.Nets = []; r.Tick(); Is(r.Phase, Phase.Offline); r.Nets = [cafe]; r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("same name, other router is not home", () => { var r = new Rig(trustHome, home with { GatewayMac = "00-00-00-00-00-01" }); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("same router, other name is not home", () => { var r = new Rig(trustHome, home with { Name = "Evil" }); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("unidentified router is not home", () => { var r = new Rig(trustHome with { Trusted = [new("HomeWiFi", "")] }, home with { GatewayMac = "" }); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("home plus another network is not home", () => { var r = new Rig(trustHome, home, cafe); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("Always on ignores trust", () => { var r = new Rig(trustHome with { Mode = GuardMode.AlwaysOn }, home); r.Connect(); Is(r.Phase, Phase.Protected); }),
    ("trust and untrust take effect", () =>
    {
        var r = new Rig(trustHome, cafe); r.Connect();
        r.Engine.Trust(cafe.GatewayMac); r.Tick(); Is(r.Phase, Phase.Trusted);
        r.Engine.Untrust(new("Cafe", cafe.GatewayMac)); r.Connect(); Is(r.Phase, Phase.Protected);
    }),
    ("can't trust a network you're not on", () => { var r = new Rig(trustHome, cafe); r.Tick(); Throws(() => r.Engine.Trust(home.GatewayMac)); }),
    ("pause ends by itself", () =>
    {
        var r = new Rig(trustHome, cafe); r.Connect();
        r.Engine.Pause(TimeSpan.FromMinutes(5)); r.Tick(); Is(r.Phase, Phase.Paused); Is(r.State, TunnelState.Down);
        r.Advance(301); r.Connect(); Is(r.Phase, Phase.Protected);
    }),
    ("kill switch covers untrusted networks only", () =>
    {
        var r = new Rig(trustHome with { KillSwitch = true }, cafe); r.Connect(); Is(r.Armed, true);
        r.Nets = []; r.Tick(); Is(r.Armed, true);
        r.Nets = [home]; r.Tick(); Is(r.Armed, false);
    }),
    ("kill switch is armed before connecting", () => { var r = new Rig(trustHome with { KillSwitch = true }, cafe); r.OnUp = () => Is(r.Armed, true); r.Tick(); Is(r.Ups, 1); }),
    ("kill switch releases while paused", () => { var r = new Rig(trustHome with { KillSwitch = true }, cafe); r.Connect(); r.Engine.Pause(TimeSpan.FromMinutes(5)); r.Tick(); Is(r.Armed, false); }),
    ("kill switch stays off by default", () => { var r = new Rig(trustHome, cafe); r.Connect(); Is(r.Armed, false); }),
    ("a broken kill switch doesn't stop the VPN", () => { var r = new Rig(trustHome with { KillSwitch = true }, cafe) { ArmFails = true }; r.Connect(); Is(r.Phase, Phase.Protected); Is(r.Engine.Status.KillSwitchActive, false); Is(r.Engine.Status.Detail.Length > 0, true); }),
    ("no tunnel never blocks traffic", () => { var r = new Rig(trustHome with { TunnelName = "gone", KillSwitch = true }, cafe); r.Tick(); Is(r.Phase, Phase.NoTunnel); Is(r.Armed, false); }),
    ("dead tunnel is restarted", () =>
    {
        var r = new Rig(trustHome, cafe); r.Connect();
        r.Silent(200, 25); Is(r.Phase, Phase.Reconnecting); Is(r.State, TunnelState.Down);
        r.Advance(6); r.Connect(); Is(r.Phase, Phase.Protected); Is(r.Ups, 2);
    }),
    ("idle tunnel is left alone", () => { var r = new Rig(trustHome, cafe); r.Connect(); r.Advance(3600); r.Tick(); r.Advance(30); r.Tick(); Is(r.Phase, Phase.Protected); Is(r.Ups, 1); }),
    ("waits for Wi-Fi sign-in, then connects", () =>
    {
        var r = new Rig(trustHome, portal); r.Tick(); r.Silent(5, 25);
        r.Advance(6); r.Tick(); Is(r.Phase, Phase.WaitingForSignIn); Is(r.State, TunnelState.Down);
        r.Nets = [cafe]; r.Connect(); Is(r.Phase, Phase.Protected);
    }),
    ("sign-in wait gives up and retries", () => { var r = new Rig(trustHome, portal); r.Tick(); r.Silent(5, 25); r.Advance(130); r.Tick(); Is(r.Ups, 2); }),
    ("kill switch never waits with the tunnel down", () => { var r = new Rig(trustHome with { KillSwitch = true }, portal); r.Tick(); r.Silent(5, 25); r.Advance(6); r.Tick(); Is(r.Ups, 2); Is(r.Armed, true); }),
    ("no WireGuard is its own state and never blocks", () => { var r = new Rig(trustHome with { KillSwitch = true }, cafe) { Names = [], Version = null }; r.Tick(); Is(r.Phase, Phase.NoWireGuard); Is(r.Armed, false); }),
    ("a new tunnel is used straight away", () =>
    {
        var r = new Rig(new Settings(), cafe) { Names = [] }; r.Tick(); Is(r.Phase, Phase.NoTunnel);
        r.Engine.AddTunnel("home", Config(), false); r.Connect(); Is(r.Phase, Phase.Protected); Is(r.Saved.TunnelName, "home");
    }),
    ("adding never replaces without asking", () => { var r = new Rig(trustHome, cafe); Throws(() => r.Engine.AddTunnel("WG", Config(), false)); Is(r.Added, null); r.Engine.AddTunnel("wg", Config(), true); Is(r.Added is null, false); }),
    ("replacing the tunnel in use restarts it", () => { var r = new Rig(trustHome, cafe); r.Connect(); r.Engine.AddTunnel("wg", Config(), true); Is(r.State, TunnelState.Down); r.Connect(); Is(r.Phase, Phase.Protected); Is(r.Ups, 2); }),
    ("adding needs WireGuard", () => { var r = new Rig(trustHome, cafe) { Version = null }; Throws(() => r.Engine.AddTunnel("x", Config(), false)); }),
    ("removing turns the tunnel off first", () => { var r = new Rig(trustHome, cafe); r.Connect(); r.Engine.RemoveTunnel("wg"); Is(r.State, TunnelState.Down); Is(r.Saved.TunnelName, null); r.Tick(); Is(r.Phase, Phase.NoTunnel); }),
    ("a WireGuard install reports how it ended", () =>
    {
        var r = new Rig(trustHome, cafe); r.Engine.InstallWireGuard();
        SpinWait.SpinUntil(() => r.Engine.Status.SetupProgress is null, 5000);
        Is(r.Engine.Status.SetupResult, "installed"); Is(r.Engine.Status.SetupFailed, false);
        r.SetupError = "no internet"; r.Engine.InstallWireGuard();
        SpinWait.SpinUntil(() => r.Engine.Status.SetupProgress is null, 5000);
        Is(r.Engine.Status.SetupFailed, true); Is(r.Engine.Status.SetupResult!.Contains("no internet"), true);
    }),
    ("a normal config is kept as it is", () => { Is(TunnelConfig.Clean("\uFEFF" + Config(), out var skipped), Config().ReplaceLineEndings("\r\n")); Is(skipped, false); }),
    ("commands are left out of configs", () => { var c = TunnelConfig.Clean(Config("postup = calc.exe\nPreDown=x"), out var skipped); Is(skipped, true); Is(c.Contains("calc") || c.Contains("PreDown"), false); }),
    ("broken configs are refused", () =>
    {
        foreach (var bad in new[] { "", "hello", "[Other]\nA = b", Config().Replace("PrivateKey", "Private"), Config().Replace("Endpoint", "End"),
                     Config().Replace("PublicKey = B", "PublicKey = "), Config()[..Config().IndexOf("[Peer]")], new string('#', 70000) })
            Throws(() => TunnelConfig.Clean(bad, out _));
    }),
    ("tunnel names follow WireGuard's rules", () =>
    {
        foreach (var bad in new[] { "", "a b", "a/b", "..\\x", "con", "NUL.x", ".a", "a.", "a$b", "a\n", new string('a', 33) }) Is(TunnelConfig.IsValidName(bad), false);
        Is(TunnelConfig.IsValidName("wg-home_1"), true);
        Is(TunnelConfig.SuggestName(@"C:\x\My VPN (laptop).conf"), "My-VPN-laptop"); Is(TunnelConfig.SuggestName("con.conf"), "VPN");
    }),
    ("failed start backs off", () =>
    {
        var r = new Rig(trustHome, cafe) { OnUp = () => throw new Exception("boom") };
        r.Tick(); Is(r.Phase, Phase.Error); r.Tick(); Is(r.Ups, 1);
        r.Advance(6); r.Tick(); Is(r.Ups, 2); r.Advance(6); r.Tick(); Is(r.Ups, 2);
    }),
    ("the tunnel in use is picked from several", () => { var r = new Rig(trustHome with { TunnelName = null }, home) { Names = ["wg", "other"], State = TunnelState.Up }; r.Tick(); Is(r.Saved.TunnelName, "wg"); Is(r.Phase, Phase.Trusted); }),
    ("asks which tunnel, even at home", () => { var r = new Rig(trustHome with { TunnelName = null }, home) { Names = ["wg", "other"] }; r.Tick(); Is(r.Saved.TunnelName, null); Is(r.Phase, Phase.NoTunnel); }),
    ("only tunnel is picked automatically", () => { var r = new Rig(trustHome with { TunnelName = null }, cafe); r.Connect(); Is(r.Phase, Phase.Protected); Is(r.Saved.TunnelName, "wg"); }),
};

var failed = 0;
foreach (var (name, body) in tests)
{
    try { body(); Console.WriteLine($"ok    {name}"); }
    catch (Exception e) { failed++; Console.WriteLine($"FAIL  {name}: {e.Message}"); }
}
Console.WriteLine($"{tests.Length - failed}/{tests.Length} passed");
return failed;

// Made-up keys.
static string Config(string extra = "MTU = 1420") => $"""
    # example
    [Interface]
    PrivateKey = {new string('A', 43)}=
    Address = 10.0.0.2/32
    {extra}

    [Peer]
    PublicKey = {new string('B', 42)}A=
    AllowedIPs = 0.0.0.0/0
    Endpoint = vpn.example.com:51820
    """;
static void Is<T>(T actual, T expected)
{
    if (!EqualityComparer<T>.Default.Equals(actual, expected)) throw new Exception($"expected {expected}, got {actual}");
}
static void Throws(Action a)
{
    try { a(); } catch { return; }
    throw new Exception("expected an error");
}

sealed class Rig : TimeProvider, ITunnelController, IWireGuardSetup, INetworkProbe, IKillSwitch, ISettingsStore
{
    private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private TunnelStats _stats;

    public Rig(Settings s, params NetworkInfo[] nets)
    {
        Saved = s; Nets = nets;
        Engine = new Engine(this, this, this, this, this, this, _ => { });
    }

    public Engine Engine { get; }
    public Settings Saved { get; private set; }
    public NetworkInfo[] Nets { get; set; }
    public TunnelState State { get; set; }
    public bool Armed { get; private set; }
    public int Ups { get; private set; }
    public Action? OnUp { get; set; }
    public Phase Phase => Engine.Status.Phase;

    public void Tick() => Engine.Tick();
    public void Advance(int seconds) => _now = _now.AddSeconds(seconds);
    /// <summary>Starts the tunnel if needed, then has the server answer.</summary>
    public void Connect() { Tick(); _stats = new(_now, _stats.Received + 100, _stats.Sent + 100); Tick(); }
    /// <summary>Keeps sending with no reply.</summary>
    public void Silent(int first, int then)
    {
        foreach (var wait in new[] { first, then }) { Advance(wait); _stats = _stats with { Sent = _stats.Sent + 148 }; Tick(); }
    }

    public override DateTimeOffset GetUtcNow() => _now;
    public string[] Names { get; set; } = ["wg"];
    public string? Version { get; init; } = "1.0";
    public string? InstalledVersion => Version;
    public string? SetupError { get; set; }
    public string? Added { get; private set; }
    public void Add(string name, string config) { Added = config; Names = [name, .. Names.Where(n => n != name)]; }
    public void Remove(string name) => Names = [.. Names.Where(n => n != name)];
    public string Install(Action<string> progress, Action<Action> exclusive)
    {
        exclusive(() => progress("installing"));
        return SetupError is null ? "installed" : throw new Exception(SetupError);
    }
    public IReadOnlyList<string> List() => Names;
    public TunnelState GetState(string name) => name == Names.FirstOrDefault() ? State : TunnelState.Down;
    public TunnelStats GetStats(string name) => _stats;
    public void Up(string name) { Ups++; OnUp?.Invoke(); _stats = default; State = TunnelState.Up; }
    public void Down(string name) => State = TunnelState.Down;
    public IReadOnlyList<NetworkInfo> GetNetworks() => Nets;
    public bool ArmFails { get; init; }
    public void Arm(string tunnelName) => Armed = ArmFails ? throw new Exception("firewall") : true;
    public void Disarm() => Armed = false;
    public Settings Load() => Saved;
    public void Save(Settings s) => Saved = s;
}
