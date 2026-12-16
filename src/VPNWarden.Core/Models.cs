using System.Text.RegularExpressions;

namespace VPNWarden.Core;

public enum GuardMode { Auto, AlwaysOn, Off }

/// <summary>A network where the VPN is not needed: both the name and the router must match.</summary>
public sealed record TrustedNetwork(string Name, string GatewayMac);

/// <summary>A physical network the PC is connected to. GatewayMac is empty if the router can't be identified.</summary>
public sealed record NetworkInfo(string Name, string GatewayMac, string Adapter, bool HasInternet);

public sealed record Settings
{
    public string? TunnelName { get; init; }
    public GuardMode Mode { get; init; } = GuardMode.Auto;
    public bool KillSwitch { get; init; }
    public IReadOnlyList<TrustedNetwork> Trusted { get; init; } = [];

    public bool Trusts(NetworkInfo n) =>
        n.GatewayMac.Length > 0 &&
        Trusted.Any(t => NetworkName.Same(t.Name, n.Name) &&
                         string.Equals(t.GatewayMac, n.GatewayMac, StringComparison.OrdinalIgnoreCase));
}

public static partial class NetworkName
{
    // Windows numbers repeat profiles ("HomeWiFi 7"), and the number can change, so ignore it.
    [GeneratedRegex(@"\s+\d+$")]
    private static partial Regex Suffix();

    public static string Normalize(string name) => Suffix().Replace(name.Trim(), "");

    public static bool Same(string a, string b) =>
        string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase);
}

public enum Phase
{
    Starting, Protected, Connecting, Reconnecting, WaitingForSignIn,
    Trusted, Paused, Off, Offline, NoWireGuard, NoTunnel, Error
}

public sealed record GuardEvent(DateTimeOffset Time, string Message);

public sealed record Status
{
    public Phase Phase { get; init; } = Phase.Starting;
    public string Detail { get; init; } = "";
    public Settings Settings { get; init; } = new();
    public IReadOnlyList<NetworkInfo> Networks { get; init; } = [];
    public IReadOnlyList<string> Tunnels { get; init; } = [];
    public DateTimeOffset? PausedUntil { get; init; }
    public DateTimeOffset? LastHandshake { get; init; }
    public long BytesReceived { get; init; }
    public long BytesSent { get; init; }
    public bool KillSwitchActive { get; init; }
    /// <summary>The installed WireGuard version, or null if it isn't installed.</summary>
    public string? WireGuardVersion { get; init; }
    /// <summary>What the WireGuard install is doing, or null when it isn't running.</summary>
    public string? SetupProgress { get; init; }
    /// <summary>How the last WireGuard install ended.</summary>
    public string? SetupResult { get; init; }
    public bool SetupFailed { get; init; }
    public IReadOnlyList<GuardEvent> Events { get; init; } = [];
}
