namespace VPNWarden.Core;

public enum TunnelState { Down, Starting, Up }

public interface ITunnelController
{
    IReadOnlyList<string> List();
    TunnelState GetState(string name);
    TunnelStats GetStats(string name);
    void Up(string name);
    void Down(string name);
    void Add(string name, string config);
    void Remove(string name);
}

public interface IWireGuardSetup
{
    string? InstalledVersion { get; }
    /// <summary>Downloads and installs WireGuard if there is a newer version, and returns how it went.</summary>
    /// <param name="exclusive">Runs the part that replaces files while nothing else is using WireGuard.</param>
    string Install(Action<string> progress, Action<Action> exclusive);
}

public interface INetworkProbe { IReadOnlyList<NetworkInfo> GetNetworks(); }

public interface IKillSwitch
{
    /// <summary>Blocks traffic outside the tunnel. Safe to call repeatedly; follows the tunnel if it restarts.</summary>
    void Arm(string tunnelName);
    void Disarm();
}

public interface ISettingsStore { Settings Load(); void Save(Settings s); }

/// <summary>Moves the VPN towards what <see cref="Policy"/> wants. Safe to use from any thread.</summary>
public sealed class Engine(
    ITunnelController tunnel, IWireGuardSetup setup, INetworkProbe probe, IKillSwitch killSwitch,
    ISettingsStore store, TimeProvider clock, Action<string> log)
{
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan SignInHold = TimeSpan.FromMinutes(2);

    private readonly Lock _gate = new(); // guards the fields below, only ever held briefly
    private readonly Lock _work = new(); // held while WireGuard is being used or changed; taken before _gate
    private readonly Queue<GuardEvent> _events = new();
    private readonly HealthTracker _health = new();
    private Settings _settings = store.Load();
    private DateTimeOffset? _pausedUntil;
    private Status _status = new();
    private string? _setupProgress, _setupResult;
    private bool _setupFailed;

    // Only touched while holding _work.
    private string? _managed;
    private string _networkKey = "";
    private int _failures;
    private DateTimeOffset _nextAttempt, _signInHoldUntil;
    private DateTimeOffset? _startingSince;
    private bool _armed;
    private Phase _lastPhase = Phase.Starting;
    private string _lastError = "", _guardError = "";

    /// <summary>Raised when a command changes something, so the host can tick straight away.</summary>
    public event Action? Changed;

    public Status Status
    {
        get
        {
            lock (_gate) return _status with
            {
                Settings = _settings, PausedUntil = _pausedUntil, Events = [.. _events.Reverse()],
                SetupProgress = _setupProgress, SetupResult = _setupResult, SetupFailed = _setupFailed
            };
        }
    }

    public void SetMode(GuardMode mode) => Update(s => s with { Mode = mode });
    public void SetKillSwitch(bool on) => Update(s => s with { KillSwitch = on });

    public void SetTunnel(string name)
    {
        if (!tunnel.List().Contains(name)) throw new InvalidOperationException("WireGuard has no tunnel with that name.");
        Update(s => s with { TunnelName = name });
    }

    /// <summary>Trusts a network the PC is on now. The router address guards against a network change mid-click.</summary>
    public void Trust(string gatewayMac)
    {
        NetworkInfo? n;
        lock (_gate) n = _status.Networks.FirstOrDefault(x => x.GatewayMac.Length > 0 && x.GatewayMac == gatewayMac);
        if (n is null) throw new InvalidOperationException("You're no longer connected to that network.");
        Update(s => s.Trusts(n) ? s : s with { Trusted = [.. s.Trusted, new(NetworkName.Normalize(n.Name), n.GatewayMac)] });
        Log($"Trusted {NetworkName.Normalize(n.Name)}");
    }

    public void Untrust(TrustedNetwork network)
    {
        Update(s => s with { Trusted = [.. s.Trusted.Where(t => t != network)] });
        Log($"Stopped trusting {network.Name}");
    }

    public void Pause(TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero || duration > TimeSpan.FromHours(24)) throw new ArgumentOutOfRangeException(nameof(duration));
        lock (_gate) _pausedUntil = clock.GetUtcNow() + duration;
        Changed?.Invoke();
    }

    public void Resume()
    {
        lock (_gate) _pausedUntil = null;
        Changed?.Invoke();
    }

    /// <summary>Starts installing or updating WireGuard. Progress and the result show up in <see cref="Status"/>.</summary>
    public void InstallWireGuard()
    {
        lock (_gate)
        {
            if (_setupProgress is not null) throw new InvalidOperationException("WireGuard is already being installed.");
            _setupProgress = "Starting";
            _setupResult = null;
            _setupFailed = false;
        }
        Task.Run(() =>
        {
            string result;
            var failed = false;
            try
            {
                result = setup.Install(
                    p => { lock (_gate) _setupProgress = p; },
                    install => { lock (_work) install(); });
            }
            catch (Exception e)
            {
                failed = true;
                result = $"WireGuard wasn't installed: {e.Message}";
            }
            Log(result);
            lock (_gate) (_setupProgress, _setupResult, _setupFailed) = (null, result, failed);
            Changed?.Invoke();
        });
    }

    /// <summary>Stores a config in WireGuard and starts using it.</summary>
    public void AddTunnel(string name, string config, bool replace)
    {
        if (!TunnelConfig.IsValidName(name)) throw new InvalidOperationException("WireGuard can't use that tunnel name.");
        var clean = TunnelConfig.Clean(config, out var skipped);
        lock (_work)
        {
            if (setup.InstalledVersion is null) throw new InvalidOperationException("Install WireGuard first.");
            if (!replace && tunnel.List().Contains(name, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException($"There's already a tunnel called {name}.");
            if (tunnel.GetState(name) != TunnelState.Down) tunnel.Down(name);
            tunnel.Add(name, clean);
            ClearFailures();
            Log($"Added tunnel {name}" + (skipped ? ", without the commands in its config" : ""));
            Update(s => s with { TunnelName = name });
        }
    }

    public void RemoveTunnel(string name)
    {
        lock (_work)
        {
            if (!tunnel.List().Contains(name)) throw new InvalidOperationException("WireGuard has no tunnel with that name.");
            if (tunnel.GetState(name) != TunnelState.Down) tunnel.Down(name);
            tunnel.Remove(name);
            Log($"Removed tunnel {name}");
            Update(s => s.TunnelName == name ? s with { TunnelName = null } : s);
        }
    }

    private void Update(Func<Settings, Settings> change)
    {
        lock (_gate)
        {
            var next = change(_settings);
            store.Save(next);
            _settings = next;
        }
        Changed?.Invoke();
    }

    public void Tick()
    {
        lock (_work) TickCore();
    }

    private void TickCore()
    {
        var now = clock.GetUtcNow();
        Settings s;
        bool paused;
        lock (_gate)
        {
            if (_pausedUntil <= now) _pausedUntil = null;
            paused = _pausedUntil is not null;
            s = _settings;
        }

        IReadOnlyList<NetworkInfo> networks = [];
        IReadOnlyList<string> tunnels = [];
        TunnelStats stats = default;
        string? version = null;
        Phase phase;
        var detail = "";
        try
        {
            networks = probe.GetNetworks();
            version = setup.InstalledVersion;
            tunnels = tunnel.List();

            if (s.TunnelName is null && PickTunnel(tunnels) is { } pick)
            {
                Update(x => x with { TunnelName = x.TunnelName ?? pick });
                s = s with { TunnelName = pick };
            }

            // A new network deserves an immediate attempt, whatever happened on the last one.
            var key = string.Join('|', networks.Select(n => $"{n.Adapter}/{n.Name}/{n.GatewayMac}"));
            if (key != _networkKey)
            {
                _networkKey = key;
                ClearFailures();
            }

            var d = Policy.Decide(s, networks, paused);
            if (s.TunnelName is not { } name || !tunnels.Contains(name))
            {
                // Never block traffic for a tunnel that can't come up.
                Guard(false, null);
                phase = s.Mode == GuardMode.Off ? Phase.Off : version is null ? Phase.NoWireGuard : Phase.NoTunnel; // say so at home, not once you've left
            }
            else
            {
                if (_managed is { } old && old != name && tunnel.GetState(old) != TunnelState.Down) tunnel.Down(old);
                _managed = name;

                Guard(d.Guard && s.KillSwitch, name);
                phase = d.IdlePhase;
                if (d.Action == VpnAction.Off)
                {
                    ClearFailures();
                    if (tunnel.GetState(name) != TunnelState.Down) tunnel.Down(name);
                }
                else if (d.Action == VpnAction.On)
                {
                    (phase, stats) = KeepUp(name, s, networks, now);
                    Guard(s.KillSwitch, name); // the tunnel's interface may have just appeared
                }
            }
            _lastError = "";
            if (_guardError.Length > 0) detail = $"Kill switch isn't working: {_guardError}";
        }
        catch (Exception e)
        {
            phase = Phase.Error;
            detail = e.Message;
            if (e.Message != _lastError) Log($"Problem: {e.Message}");
            _lastError = e.Message;
        }

        if (phase != _lastPhase && phase != Phase.Error) Log(Describe(phase, networks));
        _lastPhase = phase;
        lock (_gate)
            _status = new Status
            {
                Phase = phase, Detail = detail, Networks = networks, Tunnels = tunnels,
                LastHandshake = stats.LastHandshake, BytesReceived = stats.Received, BytesSent = stats.Sent,
                KillSwitchActive = _armed, WireGuardVersion = version
            };
    }

    // The only tunnel, or the only one in use. Otherwise it's the person's call.
    private string? PickTunnel(IReadOnlyList<string> tunnels)
    {
        if (tunnels.Count == 1) return tunnels[0];
        var up = tunnels.Where(t => tunnel.GetState(t) == TunnelState.Up).ToList();
        return up.Count == 1 ? up[0] : null;
    }

    private (Phase, TunnelStats) KeepUp(string name, Settings s, IReadOnlyList<NetworkInfo> networks, DateTimeOffset now)
    {
        switch (tunnel.GetState(name))
        {
            case TunnelState.Up:
                _startingSince = null;
                var stats = tunnel.GetStats(name);
                switch (_health.Update(now, stats))
                {
                    case Health.Healthy:
                        _failures = 0;
                        return (Phase.Protected, stats);
                    case Health.Connecting:
                        return (_failures > 0 ? Phase.Reconnecting : Phase.Connecting, stats);
                }
                // Restarting also looks the server's address up again. With the kill switch off it also lets
                // Wi-Fi sign-in pages through, because WireGuard itself blocks other traffic while a full tunnel is up.
                Fail(now);
                tunnel.Down(name);
                return (Phase.Reconnecting, default);

            case TunnelState.Starting:
                _startingSince ??= now;
                if (now - _startingSince > StartTimeout)
                {
                    Fail(now);
                    tunnel.Down(name);
                }
                return (_failures > 0 ? Phase.Reconnecting : Phase.Connecting, default);

            default:
                _startingSince = null;
                if (now < _nextAttempt) return (Phase.Reconnecting, default);
                if (!s.KillSwitch && _failures > 0 && now < _signInHoldUntil && !networks.Any(n => n.HasInternet))
                    return (Phase.WaitingForSignIn, default);
                _health.Reset();
                try { tunnel.Up(name); }
                catch { Fail(now); throw; }
                return (_failures > 0 ? Phase.Reconnecting : Phase.Connecting, default);
        }
    }

    private void Fail(DateTimeOffset now)
    {
        _failures++;
        _startingSince = null;
        _nextAttempt = now + TimeSpan.FromSeconds(Math.Min(60, 5 * Math.Pow(2, Math.Min(_failures - 1, 5))));
        _signInHoldUntil = now + SignInHold;
        _health.Reset();
    }

    private void ClearFailures()
    {
        _failures = 0;
        _nextAttempt = _signInHoldUntil = default;
        _startingSince = null;
    }

    private void Guard(bool on, string? name)
    {
        var armed = on;
        try
        {
            if (on) killSwitch.Arm(name!);
            else if (_armed) killSwitch.Disarm();
            _guardError = "";
        }
        catch (Exception e)
        {
            // The VPN still has to come up, so report this rather than giving up on the whole tick.
            armed = _armed;
            if (e.Message != _guardError) Log($"Kill switch problem: {e.Message}");
            _guardError = e.Message;
        }
        if (armed != _armed) Log(armed ? "Kill switch on: traffic outside the VPN is blocked" : "Kill switch released");
        _armed = armed;
    }

    private void Log(string message)
    {
        log(message);
        lock (_gate)
        {
            _events.Enqueue(new(clock.GetUtcNow(), message));
            while (_events.Count > 50) _events.Dequeue();
        }
    }

    private static string Describe(Phase phase, IReadOnlyList<NetworkInfo> networks)
    {
        var where = networks.Count == 0 ? "" : " on " + string.Join(" + ", networks.Select(n => NetworkName.Normalize(n.Name)));
        return phase switch
        {
            Phase.Protected => "VPN connected" + where,
            Phase.Connecting => "Connecting VPN" + where,
            Phase.Reconnecting => "VPN not responding, retrying" + where,
            Phase.WaitingForSignIn => "No internet yet, waiting for Wi-Fi sign-in" + where,
            Phase.Trusted => "Trusted network, VPN off" + where,
            Phase.Paused => "Paused",
            Phase.Off => "Turned off",
            Phase.Offline => "No network",
            Phase.NoWireGuard => "WireGuard isn't installed yet",
            Phase.NoTunnel => "No WireGuard tunnel selected",
            _ => phase.ToString()
        };
    }
}
