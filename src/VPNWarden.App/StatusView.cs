using VPNWarden.Core;

namespace VPNWarden.App;

public enum Tone { Good, Home, Busy, Idle, Bad }

/// <summary>Turns the service's status into words and a colour, shared by the window and the tray icon.</summary>
public sealed record StatusView(Tone Tone, string Headline, string Detail)
{
    public string Color => Tone switch
    {
        Tone.Good => "#1F9D63",
        Tone.Home => "#2F7BD9",
        Tone.Busy => "#C98A12",
        Tone.Bad => "#D0453E",
        _ => "#7A828C"
    };

    public static StatusView From(Status? s)
    {
        if (s is null) return new(Tone.Bad, "Service not running", "VPNWarden can't manage the VPN until its service is started.");

        var where = s.Networks.Count == 0 ? "this network" : string.Join(" and ", s.Networks.Select(n => NetworkName.Normalize(n.Name)));
        var blocked = s.KillSwitchActive ? "The kill switch is blocking other traffic." : "Your traffic is not protected right now.";
        StatusView view = s.Phase switch
        {
            Phase.Protected => new(Tone.Good, "Protected", $"VPN is on. You're on {where}."),
            Phase.Trusted => new(Tone.Home, "Trusted network", $"VPN is off because you trust {where}."),
            Phase.Starting => new(Tone.Busy, "Starting", "Checking your network."),
            Phase.Connecting => new(Tone.Busy, "Connecting", $"Turning the VPN on for {where}."),
            Phase.Reconnecting => new(Tone.Bad, "VPN not connecting", $"Still trying on {where}. {blocked} If this Wi-Fi has a sign-in page, pause VPNWarden to open it."),
            Phase.WaitingForSignIn => new(Tone.Bad, "Wi-Fi sign-in needed?", $"{where} has no internet yet. Open a browser to sign in, and the VPN will follow."),
            Phase.Paused => new(Tone.Idle, "Paused", s.PausedUntil is { } t ? $"VPN is off until {t.ToLocalTime():t}." : "VPN is off."),
            Phase.Off => new(Tone.Idle, "Turned off", "VPN is off on every network."),
            Phase.Offline => new(Tone.Idle, "No network", "Waiting for a connection."),
            Phase.NoWireGuard or Phase.NoTunnel when s.SetupProgress is { } p => new(Tone.Busy, "Setting up", $"{p}."),
            Phase.NoWireGuard => new(Tone.Bad, "Let's set up your VPN", "Choose your VPN's config file (.conf), or drop it here. VPNWarden gets WireGuard from wireguard.com and does the rest."),
            Phase.NoTunnel when s.Tunnels.Count == 0 => new(Tone.Bad, "Add your VPN", "Choose your VPN's config file (.conf), or drop it here."),
            Phase.NoTunnel => new(Tone.Bad, "Choose a VPN", "Pick which one to use below."),
            _ => new(Tone.Bad, "Something went wrong", s.Detail)
        };
        return s.Detail.Length > 0 && s.Phase != Phase.Error ? view with { Tone = Tone.Bad, Detail = s.Detail } : view;
    }
}
