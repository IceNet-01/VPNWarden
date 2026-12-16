using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using VPNWarden.Core;

namespace VPNWarden.Service;

internal static class Log
{
    private static readonly Lock Gate = new();
    public static string? Folder { get; set; }

    public static void Write(string message)
    {
        var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss} {message}";
        if (Folder is null)
        {
            Console.WriteLine(line);
            return;
        }
        try
        {
            lock (Gate)
            {
                var file = Path.Combine(Folder, "vpnwarden.log");
                if (new FileInfo(file) is { Exists: true, Length: > 1_000_000 }) File.Move(file, file + ".old", true);
                File.AppendAllText(file, line + Environment.NewLine);
            }
        }
        catch (IOException) { } // a full disk mustn't stop the VPN
    }
}

internal sealed class SettingsStore(string folder) : ISettingsStore
{
    private static readonly JsonSerializerOptions Json = new(Ipc.Json) { WriteIndented = true };
    private readonly string _file = Path.Combine(folder, "settings.json");

    /// <summary>Makes the folder writable only by Windows and administrators, since it decides when the VPN is off.</summary>
    public static void Secure(string folder)
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        void Allow(WellKnownSidType who, FileSystemRights rights) => acl.AddAccessRule(new(
            new SecurityIdentifier(who, null), rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        Allow(WellKnownSidType.LocalSystemSid, FileSystemRights.FullControl);
        Allow(WellKnownSidType.BuiltinAdministratorsSid, FileSystemRights.FullControl);
        Allow(WellKnownSidType.BuiltinUsersSid, FileSystemRights.ReadAndExecute);
        // An owner can always change permissions, so make sure that isn't whoever created the folder.
        acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        new DirectoryInfo(folder).SetAccessControl(acl);
    }

    public Settings Load()
    {
        if (!File.Exists(_file)) return new();
        try { return JsonSerializer.Deserialize<Settings>(File.ReadAllText(_file), Json) ?? new(); }
        catch (JsonException e)
        {
            // Defaults trust nothing, so the VPN stays on.
            Log.Write($"Settings were unreadable, starting fresh: {e.Message}");
            File.Copy(_file, _file + ".bad", true);
            return new();
        }
    }

    public void Save(Settings s)
    {
        File.WriteAllText(_file + ".new", JsonSerializer.Serialize(s, Json));
        File.Move(_file + ".new", _file, true);
    }
}
