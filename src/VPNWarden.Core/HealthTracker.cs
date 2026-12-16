namespace VPNWarden.Core;

public readonly record struct TunnelStats(DateTimeOffset? LastHandshake, long Received, long Sent);

public enum Health { Connecting, Healthy, Stalled }

/// <summary>
/// Tells an idle tunnel from a dead one. WireGuard only handshakes when there is traffic, so an old
/// handshake alone is fine; sending without hearing anything back is not.
/// </summary>
public sealed class HealthTracker
{
    public static readonly TimeSpan HandshakeLifetime = TimeSpan.FromSeconds(180);
    public static readonly TimeSpan StallAfter = TimeSpan.FromSeconds(20);

    private long _received, _sent;
    private DateTimeOffset? _unansweredSince;

    public void Reset()
    {
        _received = _sent = 0;
        _unansweredSince = null;
    }

    public Health Update(DateTimeOffset now, TunnelStats s)
    {
        var fresh = s.LastHandshake is { } h && now - h < HandshakeLifetime;
        if (fresh || s.Received > _received) _unansweredSince = null;
        else if (s.Sent > _sent) _unansweredSince ??= now;
        (_received, _sent) = (s.Received, s.Sent);

        if (fresh) return Health.Healthy;
        if (_unansweredSince is { } since && now - since >= StallAfter) return Health.Stalled;
        return s.LastHandshake is null ? Health.Connecting : Health.Healthy;
    }
}
