namespace VPNWarden.Core;

public enum VpnAction { On, Off, Leave }

/// <param name="Guard">True when traffic should be blocked outside the VPN, if the kill switch is enabled.</param>
public readonly record struct Decision(VpnAction Action, bool Guard, Phase IdlePhase);

/// <summary>Decides what the VPN should be doing. Anything unrecognised counts as untrusted.</summary>
public static class Policy
{
    public static Decision Decide(Settings s, IReadOnlyList<NetworkInfo> networks, bool paused)
    {
        if (s.Mode == GuardMode.Off) return new(VpnAction.Off, false, Phase.Off);
        if (paused) return new(VpnAction.Off, false, Phase.Paused);

        // Offline: nothing to connect to, so leave the tunnel alone but stay guarded for the next network.
        if (networks.Count == 0) return new(VpnAction.Leave, true, Phase.Offline);

        // Every connected network has to be trusted, so home Ethernet plus a phone hotspot is not "home".
        if (s.Mode == GuardMode.Auto && networks.All(s.Trusts))
            return new(VpnAction.Off, false, Phase.Trusted);

        return new(VpnAction.On, true, Phase.Connecting);
    }
}
