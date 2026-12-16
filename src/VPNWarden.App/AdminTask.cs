using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using VPNWarden.Core;

namespace VPNWarden.App;

/// <summary>
/// Changes that need an administrator. The app starts a second copy of itself through the Windows admin prompt,
/// which passes the request to the service, shows any problem and closes.
/// </summary>
internal static class AdminTask
{
    public const string Argument = "--admin";
    private const string InstallName = "install", AddName = "add", RemoveName = "remove";

    public static Task InstallAsync() => StartAsync(InstallName);
    /// <summary>Also installs WireGuard first if it's missing, so a new PC needs only one approval.</summary>
    public static Task AddAsync(string file, string name) => StartAsync(AddName, file, name);
    public static Task RemoveAsync(string name) => StartAsync(RemoveName, name);

    private static async Task StartAsync(params string[] args)
    {
        const int declined = 1223;
        var info = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
        info.ArgumentList.Add(Argument);
        foreach (var a in args) info.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(info);
            if (p is not null) await p.WaitForExitAsync();
        }
        catch (Win32Exception e) when (e.NativeErrorCode == declined) { } // they said no, which is fine
    }

    /// <summary>Runs in the approved copy.</summary>
    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            switch (args)
            {
                case [InstallName]:
                    await InstallWireGuardAsync();
                    break;
                case [AddName, var file, var name]:
                    var config = await File.ReadAllTextAsync(file);
                    if ((await Ipc.SendAsync(new(Command.Status))).WireGuardVersion is null) await InstallWireGuardAsync();
                    // The app has already asked about replacing a tunnel with the same name.
                    await Ipc.SendAsync(new(Command.AddTunnel) { Text = name, Config = config, On = true }, timeoutSeconds: 120);
                    break;
                case [RemoveName, var name]:
                    await Ipc.SendAsync(new(Command.RemoveTunnel) { Text = name }, timeoutSeconds: 120);
                    break;
                default:
                    return 2;
            }
            return 0;
        }
        catch (Exception e)
        {
            var message = e is OperationCanceledException or TimeoutException ? "VPNWarden's service isn't responding." : e.Message;
            MessageBox.Show(message, "VPNWarden", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 1;
        }
    }

    private static async Task InstallWireGuardAsync()
    {
        var status = await Ipc.SendAsync(new(Command.InstallWireGuard));
        while (status.SetupProgress is not null)
        {
            await Task.Delay(500);
            status = await Ipc.SendAsync(new(Command.Status));
        }
        if (status.SetupFailed) throw new InvalidOperationException(status.SetupResult);
    }
}
