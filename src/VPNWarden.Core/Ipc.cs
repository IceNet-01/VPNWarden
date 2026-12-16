using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VPNWarden.Core;

public enum Command
{
    Status, SetMode, SetKillSwitch, SetTunnel, Trust, Untrust, Pause, Resume,
    // These need an administrator: they decide what software is installed and where traffic goes.
    InstallWireGuard, AddTunnel, RemoveTunnel
}

public sealed record Request(Command Command)
{
    public GuardMode Mode { get; init; }
    public bool On { get; init; }
    public string? Text { get; init; }
    public TrustedNetwork? Network { get; init; }
    public int Minutes { get; init; }
    public string? Config { get; init; }
}

public sealed record Response(Status? Status, string? Error);

public static class Ipc
{
    /// <summary>Differs in development builds, so they never talk to the installed copy.</summary>
#if DEBUG
    public const string Id = "VPNWarden.Debug";
#else
    public const string Id = "VPNWarden";
#endif
    public const string PipeName = Id + ".Control";
    public const int MaxMessage = 256 * 1024;

    public static readonly JsonSerializerOptions Json = new()
    {
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = false
    };

    public static async Task WriteAsync<T>(Stream s, T message, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        await s.WriteAsync(BitConverter.GetBytes(body.Length), ct);
        await s.WriteAsync(body, ct);
        await s.FlushAsync(ct);
    }

    public static async Task<T> ReadAsync<T>(Stream s, CancellationToken ct)
    {
        var head = new byte[4];
        await s.ReadExactlyAsync(head, ct);
        var length = BitConverter.ToInt32(head);
        if (length is <= 0 or > MaxMessage) throw new InvalidDataException("Bad message length.");
        var body = new byte[length];
        await s.ReadExactlyAsync(body, ct);
        return JsonSerializer.Deserialize<T>(body, Json) ?? throw new InvalidDataException("Empty message.");
    }

    public static async Task<Status> SendAsync(Request request, int timeoutSeconds = 5)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        await using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification); // lets the service see who is asking, but not act as them
        await pipe.ConnectAsync(1000, timeout.Token);
        await WriteAsync(pipe, request, timeout.Token);
        var response = await ReadAsync<Response>(pipe, timeout.Token);
        return response.Error is { } e ? throw new InvalidOperationException(e) : response.Status!;
    }
}
