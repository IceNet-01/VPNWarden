using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using VPNWarden.Core;

namespace VPNWarden.Service;

/// <summary>Installs WireGuard from its official site. Nothing runs unless Windows confirms that WireGuard LLC signed it.</summary>
internal sealed unsafe partial class WireGuardSetup : IWireGuardSetup
{
    private const string Site = "https://download.wireguard.com/windows-client/";
    private const string Signer = "WireGuard LLC";
    private const long MaxDownload = 100 * 1024 * 1024;

    // A line looks like: <hash>  wireguard-amd64-1.1.1.msi
    [GeneratedRegex(@"\s(wireguard-(\w+)-(\d+(?:\.\d+)+)\.msi)\s*$", RegexOptions.Multiline)]
    private static partial Regex Listed();

    public string? InstalledVersion =>
        File.Exists(WireGuard.Exe) ? FileVersionInfo.GetVersionInfo(WireGuard.Exe).ProductVersion ?? "unknown" : null;

    public string Install(Action<string> progress, Action<Action> exclusive)
    {
        using var http = Connect();
        progress("Looking up the latest WireGuard");
        var (file, latest) = FindLatest(http);
        if (Version.TryParse(InstalledVersion, out var have) && have >= latest) return $"WireGuard {have} is up to date.";

        var folder = CreatePrivateFolder();
        try
        {
            progress($"Downloading WireGuard {latest}");
            var msi = Path.Combine(folder.FullName, file);
            // Stays open, and not writable by others, so what was checked is what gets installed.
            using var held = Download(http, file, msi);
            progress("Checking WireGuard's signature");
            RequireSigner(msi);
            progress($"Installing WireGuard {latest}");
            exclusive(() => RunInstaller(msi));
        }
        finally
        {
            try { folder.Delete(recursive: true); } catch (IOException) { }
        }
        if (InstalledVersion is null) throw new InvalidOperationException("the installer finished, but WireGuard isn't there.");
        return $"WireGuard {latest} is installed.";
    }

    /// <summary>Downloads and checks the installer without running it.</summary>
    public static string CheckDownload()
    {
        using var http = Connect();
        var (file, latest) = FindLatest(http);
        var folder = Directory.CreateTempSubdirectory("VPNWarden-");
        try
        {
            var msi = Path.Combine(folder.FullName, file);
            using var held = Download(http, file, msi);
            RequireSigner(msi);
            return $"{file}, {held.Length / 1024} KB, signed by {Signer}";
        }
        finally { folder.Delete(recursive: true); }
    }

    private static HttpClient Connect() => new() { Timeout = TimeSpan.FromMinutes(5), MaxResponseContentBufferSize = 64 * 1024 };

    private static (string File, Version Version) FindLatest(HttpClient http)
    {
        var arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        var list = http.GetStringAsync(Site + "latest.sig").GetAwaiter().GetResult();
        var found = Listed().Matches(list).FirstOrDefault(m => m.Groups[2].Value == arch)
            ?? throw new InvalidOperationException("wireguard.com didn't list an installer for this PC.");
        return (found.Groups[1].Value, Version.Parse(found.Groups[3].Value));
    }

    private static FileStream Download(HttpClient http, string file, string path)
    {
        using (var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var response = http.GetAsync(Site + file, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult())
        {
            response.EnsureSuccessStatusCode();
            using var source = response.Content.ReadAsStream();
            var buffer = new byte[81920];
            for (int n; (n = source.Read(buffer)) > 0;)
            {
                if (target.Length + n > MaxDownload) throw new InvalidDataException("the download was far bigger than expected.");
                target.Write(buffer, 0, n);
            }
        }
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private static DirectoryInfo CreatePrivateFolder()
    {
        var folder = new DirectoryInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", $"VPNWarden-{Guid.NewGuid():N}"));
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        folder.Create(acl);
        return folder;
    }

    private static void RunInstaller(string msi)
    {
        const int restartNeeded = 3010;
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe")) { UseShellExecute = false };
        foreach (var a in new[] { "/i", msi, "/qn", "/norestart", "DO_NOT_LAUNCH=1" }) info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        // Not killed on a timeout: stopping Windows Installer halfway can leave a broken install.
        if (!p.WaitForExit(TimeSpan.FromMinutes(5))) throw new InvalidOperationException("Windows Installer is taking too long.");
        if (p.ExitCode is not (0 or restartNeeded)) throw new InvalidOperationException($"Windows Installer reported error {p.ExitCode}.");
    }

    /// <summary>Throws unless the file has a signature Windows trusts, from WireGuard LLC.</summary>
    public static void RequireSigner(string path)
    {
        fixed (char* p = path)
        {
            var file = new TrustFile { Size = (uint)sizeof(TrustFile), Path = p };
            var data = new TrustData
            {
                Size = (uint)sizeof(TrustData), Ui = 2 /* none */, Choice = 1 /* file */, File = &file, State = 1 /* verify */
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // standard signature check
            var result = WinVerifyTrust(-1, &action, &data);
            data.State = 2; // close
            WinVerifyTrust(-1, &action, &data);
            if (result != 0) throw new CryptographicException($"the download's signature isn't valid (0x{result:X8}).");
        }
#pragma warning disable SYSLIB0057 // the replacement API can't read a signed file's certificate
        using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
        const string organization = "2.5.4.10";
        var names = certificate.SubjectName.EnumerateRelativeDistinguishedNames()
            .Where(n => !n.HasMultipleElements && n.GetSingleElementType().Value == organization).Select(n => n.GetSingleElementValue());
        if (!names.SequenceEqual([Signer])) throw new CryptographicException($"the download isn't signed by {Signer}.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile { public uint Size; public char* Path; public nint Handle; public Guid* Subject; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public nint Policy, Sip;
        public uint Ui, Revocation, Choice;
        public TrustFile* File;
        public uint State;
        public nint StateData;
        public char* Url;
        public uint Flags, UiContext;
        public nint SignatureSettings;
    }

    [LibraryImport("wintrust")]
    private static partial int WinVerifyTrust(nint window, Guid* action, TrustData* data);
}
