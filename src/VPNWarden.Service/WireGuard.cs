using System.Diagnostics;
using System.Globalization;
using VPNWarden.Core;

namespace VPNWarden.Service;

/// <summary>Drives WireGuard for Windows through its documented command line.</summary>
internal sealed class WireGuard : ITunnelController
{
    private static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard");
    private static readonly string Configs = Path.Combine(Folder, "Data", "Configurations");
    private const string Extension = ".conf.dpapi";
    public static readonly string Exe = Path.Combine(Folder, "wireguard.exe");
    private static readonly string Wg = Path.Combine(Folder, "wg.exe");

    private static string ServiceName(string tunnel) => "WireGuardTunnel$" + tunnel;

    public IReadOnlyList<string> List() => File.Exists(Exe) && Directory.Exists(Configs)
        ? [.. Directory.EnumerateFiles(Configs, "*" + Extension).Select(f => Path.GetFileName(f)[..^Extension.Length]).Order()]
        : [];

    public void Add(string name, string config) => TunnelStore.Save(Configs, Path.Combine(Configs, name + Extension), name, config);

    public void Remove(string name) => File.Delete(Path.Combine(Configs, name + Extension));

    public TunnelState GetState(string name) => ServiceControl.Query(ServiceName(name)) switch
    {
        ServiceControl.State.Running => TunnelState.Up,
        ServiceControl.State.StartPending or ServiceControl.State.StopPending => TunnelState.Starting,
        _ => TunnelState.Down
    };

    // Asks for each value by name: "wg show dump" would include the private key.
    public TunnelStats GetStats(string name)
    {
        DateTimeOffset? handshake = null;
        foreach (var f in Fields(Run(Wg, 5, "show", name, "latest-handshakes")))
        {
            var seconds = Number(f[1]);
            if (seconds == 0) continue;
            var at = DateTimeOffset.FromUnixTimeSeconds(seconds);
            if (handshake is null || at > handshake) handshake = at;
        }

        long received = 0, sent = 0;
        foreach (var f in Fields(Run(Wg, 5, "show", name, "transfer")))
        {
            received += Number(f[1]);
            sent += Number(f[2]);
        }
        return new(handshake, received, sent);

        static IEnumerable<string[]> Fields(string text) =>
            text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split('\t'));
        static long Number(string s) => long.Parse(s, CultureInfo.InvariantCulture);
    }

    public void Up(string name)
    {
        Run(Exe, 30, "/installtunnelservice", Path.Combine(Configs, name + Extension));
        if (!WaitFor(() => ServiceControl.Query(ServiceName(name)) != ServiceControl.State.Missing, 5))
            throw new InvalidOperationException("WireGuard didn't start the tunnel.");
    }

    public void Down(string name)
    {
        Run(Exe, 30, "/uninstalltunnelservice", name);
        if (!WaitFor(() => ServiceControl.Query(ServiceName(name)) == ServiceControl.State.Missing, 20))
            throw new InvalidOperationException("WireGuard didn't stop the tunnel.");
    }

    private static bool WaitFor(Func<bool> done, int seconds)
    {
        var watch = Stopwatch.StartNew();
        while (!done())
        {
            if (watch.Elapsed.TotalSeconds > seconds) return false;
            Thread.Sleep(200);
        }
        return true;
    }

    private static string Run(string exe, int timeoutSeconds, params string[] args)
    {
        var info = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var a in args) info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        var output = p.StandardOutput.ReadToEndAsync();
        var error = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(TimeSpan.FromSeconds(timeoutSeconds)))
        {
            // wireguard.exe reports some errors in a message box, which nobody can see or close from a service.
            p.Kill();
            throw new InvalidOperationException($"WireGuard didn't finish \"{args[0]}\" in time.");
        }
        if (p.ExitCode != 0)
            throw new InvalidOperationException($"WireGuard failed \"{args[0]}\" (code {p.ExitCode}). {error.Result.Trim()}".Trim());
        return output.Result;
    }
}
