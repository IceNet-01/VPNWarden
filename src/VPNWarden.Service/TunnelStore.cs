using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

namespace VPNWarden.Service;

/// <summary>
/// Saves configs the way WireGuard for Windows does: encrypted so only Windows itself (SYSTEM) on this PC can read
/// them, with the tunnel's name as the description. Must run as SYSTEM.
/// </summary>
internal static unsafe partial class TunnelStore
{
    public static void Save(string folder, string path, string name, string config)
    {
        CreateFolder(folder);
        var bytes = Encoding.UTF8.GetBytes(config);
        var temp = path + ".tmp";
        try
        {
            var acl = new FileSecurity();
            acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:PAI(A;;FA;;;SY)(A;;SD;;;BA)");
            File.Delete(temp);
            using (var f = new FileInfo(temp).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, acl))
                f.Write(Encrypt(bytes, name));
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            File.Delete(temp);
        }
    }

    // WireGuard makes this folder the first time its own window opens, which may never happen here.
    private static void CreateFolder(string folder)
    {
        var data = new DirectoryInfo(Path.GetDirectoryName(folder)!);
        if (!data.Exists)
        {
            var acl = new DirectorySecurity();
            acl.SetSecurityDescriptorSddlForm("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            data.Create(acl);
        }
        Directory.CreateDirectory(folder);
    }

    private static byte[] Encrypt(byte[] data, string name)
    {
        const uint noPrompts = 1;
        Blob result;
        fixed (byte* d = data)
        fixed (char* n = name)
        {
            var input = new Blob { Size = (uint)data.Length, Data = d };
            if (CryptProtectData(&input, n, null, 0, 0, noPrompts, &result) == 0) throw new Win32Exception();
        }
        try { return new ReadOnlySpan<byte>(result.Data, (int)result.Size).ToArray(); }
        finally { Marshal.FreeHGlobal((nint)result.Data); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public uint Size; public byte* Data; }

    [LibraryImport("crypt32", SetLastError = true)]
    private static partial int CryptProtectData(Blob* data, char* description, Blob* entropy, nint reserved, nint prompt, uint flags, Blob* result);
}
