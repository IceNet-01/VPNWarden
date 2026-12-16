using System.ComponentModel;
using System.Runtime.InteropServices;
using VPNWarden.Core;

namespace VPNWarden.Service;

/// <summary>
/// Blocks outgoing traffic that isn't going through the tunnel, using the Windows Filtering Platform.
/// The filters belong to a dynamic session, so Windows removes them if this process ends for any reason
/// and the PC can't be left without internet.
/// </summary>
internal sealed unsafe partial class KillSwitch : IKillSwitch, IDisposable
{
    private static readonly Guid ConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid ConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid LocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid TrafficFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid AppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid LocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b"); // also the ICMP type

    private const uint U8 = 1, U16 = 2, U32 = 3, U64 = 4, Blob = 12;
    private const uint Equal = 0, AllSet = 6;
    private const uint Block = 0x1001, Permit = 0x1002;
    private const byte Udp = 17, Icmpv6 = 58;

    private nint _session;
    private ulong? _tunnel;

    public void Arm(string tunnelName)
    {
        ulong? luid = ConvertInterfaceAliasToLuid(tunnelName, out var l) == 0 ? l : null;
        if (_session != 0 && luid == _tunnel) return;

        // The new rules go in before the old ones go away, so there is no gap.
        var next = Open(luid, keep: true);
        Disarm();
        (_session, _tunnel) = (next, luid);
    }

    public void Disarm()
    {
        if (_session != 0) FwpmEngineClose0(_session);
        _session = 0;
        _tunnel = null;
    }

    public void Dispose() => Disarm();

    /// <summary>Has Windows validate every rule, then discards them without applying any.</summary>
    public static void Check()
    {
        FwpmEngineClose0(Open(1, keep: false));
        FwpmEngineClose0(Open(null, keep: false));
    }

    private static nint Open(ulong? tunnel, bool keep)
    {
        fixed (char* label = "VPNWarden kill switch")
        {
            var session = new Session { Flags = 1 /* dynamic */ };
            session.Display.Name = label;
            Ok(FwpmEngineOpen0(null, 10 /* Windows authentication */, 0, &session, out var engine));
            try
            {
                Ok(FwpmTransactionBegin0(engine, 0));
                var sublayer = new SubLayer { Key = Guid.NewGuid(), Weight = ushort.MaxValue };
                sublayer.Display.Name = label;
                Ok(FwpmSubLayerAdd0(engine, &sublayer, 0));
                AddRules(engine, sublayer.Key, label, tunnel);
                Ok(keep ? FwpmTransactionCommit0(engine) : FwpmTransactionAbort0(engine));
                return engine;
            }
            catch
            {
                FwpmEngineClose0(engine);
                throw;
            }
        }
    }

    private static void AddRules(nint engine, Guid sublayer, char* label, ulong? tunnel)
    {
        void* wireguard = null, svchost = null;
        var luid = tunnel.GetValueOrDefault();
        try
        {
            Ok(FwpmGetAppIdFromFileName0(WireGuard.Exe, &wireguard));
            Ok(FwpmGetAppIdFromFileName0(Path.Combine(Environment.SystemDirectory, "svchost.exe"), &svchost));

            foreach (var layer in new[] { ConnectV4, ConnectV6 })
            {
                Add(engine, sublayer, label, layer, Permit, new Condition(TrafficFlags, AllSet, U32, 1 /* loopback */));
                Add(engine, sublayer, label, layer, Permit, new Condition(AppId, Equal, Blob, (ulong)wireguard));
                if (tunnel is not null)
                    Add(engine, sublayer, label, layer, Permit, new Condition(LocalInterface, Equal, U64, (ulong)&luid));
                else
                    // Until the tunnel is up, Windows has to be able to look up the VPN server's address.
                    Add(engine, sublayer, label, layer, Permit,
                        new Condition(AppId, Equal, Blob, (ulong)svchost), new Condition(RemotePort, Equal, U16, 53));
                Add(engine, sublayer, label, layer, Block);
            }

            // Getting an address from the network (DHCP), and IPv6 router and neighbour discovery.
            Add(engine, sublayer, label, ConnectV4, Permit,
                new Condition(Protocol, Equal, U8, Udp), new Condition(LocalPort, Equal, U16, 68), new Condition(RemotePort, Equal, U16, 67));
            Add(engine, sublayer, label, ConnectV6, Permit,
                new Condition(Protocol, Equal, U8, Udp), new Condition(LocalPort, Equal, U16, 546), new Condition(RemotePort, Equal, U16, 547));
            for (ushort type = 133; type <= 136; type++)
                Add(engine, sublayer, label, ConnectV6, Permit,
                    new Condition(Protocol, Equal, U8, Icmpv6), new Condition(LocalPort, Equal, U16, type));
        }
        finally
        {
            if (wireguard != null) FwpmFreeMemory0(&wireguard);
            if (svchost != null) FwpmFreeMemory0(&svchost);
        }
    }

    private static void Add(nint engine, Guid sublayer, char* label, Guid layer, uint action, params Condition[] conditions)
    {
        fixed (Condition* c = conditions)
        {
            var filter = new Filter
            {
                Layer = layer, SubLayer = sublayer,
                Weight = new Value { Type = U8, Data = action == Permit ? 15u : 0u },
                ConditionCount = (uint)conditions.Length, Conditions = c, Action = action
            };
            filter.Display.Name = label;
            Ok(FwpmFilterAdd0(engine, &filter, 0, out _));
        }
    }

    private static void Ok(uint error)
    {
        if (error != 0) throw new Win32Exception((int)error);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DisplayData { public char* Name, Description; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Value { public uint Type; public ulong Data; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByteBlob { public uint Size; public byte* Data; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Condition(Guid field, uint match, uint type, ulong data)
    {
        public Guid Field = field;
        public uint Match = match;
        public Value Value = new() { Type = type, Data = data };
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Session
    {
        public Guid Key;
        public DisplayData Display;
        public uint Flags, Timeout, ProcessId;
        public void* Sid;
        public char* Username;
        public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SubLayer
    {
        public Guid Key;
        public DisplayData Display;
        public uint Flags;
        public Guid* Provider;
        public ByteBlob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Filter
    {
        public Guid Key;
        public DisplayData Display;
        public uint Flags;
        public Guid* Provider;
        public ByteBlob ProviderData;
        public Guid Layer, SubLayer;
        public Value Weight;
        public uint ConditionCount;
        public Condition* Conditions;
        public uint Action;
        public Guid ActionFilter;
        public ulong Context, ContextHigh;
        public Guid* Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    [LibraryImport("iphlpapi", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint ConvertInterfaceAliasToLuid(string alias, out ulong luid);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmEngineOpen0(char* server, uint auth, nint identity, Session* session, out nint engine);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmEngineClose0(nint engine);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmTransactionBegin0(nint engine, uint flags);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmTransactionCommit0(nint engine);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmTransactionAbort0(nint engine);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmSubLayerAdd0(nint engine, SubLayer* sublayer, nint security);
    [LibraryImport("fwpuclnt")]
    private static partial uint FwpmFilterAdd0(nint engine, Filter* filter, nint security, out ulong id);
    [LibraryImport("fwpuclnt", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint FwpmGetAppIdFromFileName0(string file, void** id);
    [LibraryImport("fwpuclnt")]
    private static partial void FwpmFreeMemory0(void** memory);
}
