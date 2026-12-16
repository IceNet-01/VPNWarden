using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using VPNWarden.Core;

namespace VPNWarden.Service;

/// <summary>Lists the real networks the PC is on, named by Windows and identified by the router's hardware address.</summary>
internal sealed partial class NetworkProbe : INetworkProbe
{
    private static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(30);
    private readonly Dictionary<string, (string Mac, DateTimeOffset Seen)> _macs = [];

    public IReadOnlyList<NetworkInfo> GetNetworks()
    {
        Dictionary<Guid, (string Name, bool Internet)>? names = null;
        var found = new List<NetworkInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                nic.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)) continue;

            var ip = nic.GetIPProperties();
            var gateways = ip.GatewayAddresses.Select(g => g.Address)
                .Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)).ToList();
            if (gateways.Count == 0) continue; // not a route to the internet, e.g. a virtual machine switch

            names ??= NetworkList.GetConnections();
            var (name, internet) = Guid.TryParse(nic.Id, out var id) && names.TryGetValue(id, out var n) ? n : (nic.Name, false);
            var gateway = gateways.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            var local = ip.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
            var mac = gateway is null || local is null ? "" : FindMac($"{nic.Id}/{name}/{gateway}", gateway, local);
            found.Add(new(name, mac, nic.Name, internet));
        }
        return found;
    }

    // A router that misses one reply shouldn't make home look like a strange network, so remember it briefly.
    private string FindMac(string key, IPAddress gateway, IPAddress local)
    {
        var now = DateTimeOffset.UtcNow;
        var mac = Arp(gateway, local);
        if (mac.Length > 0) _macs[key] = (mac, now);
        else if (_macs.TryGetValue(key, out var last) && now - last.Seen < CacheFor) mac = last.Mac;
        return mac;
    }

    private static string Arp(IPAddress gateway, IPAddress local)
    {
        var buffer = new byte[8];
        var length = (uint)buffer.Length;
        var result = SendARP(BitConverter.ToUInt32(gateway.GetAddressBytes()), BitConverter.ToUInt32(local.GetAddressBytes()), buffer, ref length);
        return result == 0 && length == 6 ? BitConverter.ToString(buffer, 0, 6) : "";
    }

    [LibraryImport("iphlpapi")]
    private static partial uint SendARP(uint destination, uint source, [Out] byte[] mac, ref uint length);
}

/// <summary>Windows' own network list. Unlike asking for the Wi-Fi name, this needs no location permission.</summary>
internal static class NetworkList
{
    public static Dictionary<Guid, (string Name, bool Internet)> GetConnections()
    {
        var result = new Dictionary<Guid, (string, bool)>();
        var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"), true)!;
        var manager = (INetworkListManager)Activator.CreateInstance(type)!;
        var connections = manager.GetNetworkConnections();
        while (connections.Next(1, out var c, out var fetched) == 0 && fetched == 1 && c is not null)
            result[c.GetAdapterId()] = (c.GetNetwork().GetName(), c.IsConnectedToInternet);
        return result;
    }

    // Members up to the last one used, in their COM order.
    [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetworkListManager
    {
        [return: MarshalAs(UnmanagedType.IDispatch)] object GetNetworks(int flags);
        INetwork GetNetwork(Guid id);
        IEnumNetworkConnections GetNetworkConnections();
    }

    [ComImport, Guid("DCB00006-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IEnumNetworkConnections
    {
        [return: MarshalAs(UnmanagedType.IUnknown)] object NewEnum();
        [PreserveSig] int Next(uint count, out INetworkConnection? connection, out uint fetched);
    }

    [ComImport, Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetworkConnection
    {
        INetwork GetNetwork();
        bool IsConnectedToInternet { [return: MarshalAs(UnmanagedType.VariantBool)] get; }
        bool IsConnected { [return: MarshalAs(UnmanagedType.VariantBool)] get; }
        int GetConnectivity();
        Guid GetConnectionId();
        Guid GetAdapterId();
    }

    [ComImport, Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetwork
    {
        [return: MarshalAs(UnmanagedType.BStr)] string GetName();
    }
}
