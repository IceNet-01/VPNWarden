using System.ComponentModel;
using System.Runtime.InteropServices;

namespace VPNWarden.Service;

/// <summary>Reads Windows service state and hosts this process as a service.</summary>
internal static unsafe partial class ServiceControl
{
    public enum State { Missing = 0, Stopped = 1, StartPending = 2, StopPending = 3, Running = 4 }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type, State, Accepts, ExitCode, SpecificExitCode, CheckPoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TableEntry { public char* Name; public delegate* unmanaged<uint, char**, void> Main; }

    [LibraryImport("advapi32", EntryPoint = "OpenSCManagerW", SetLastError = true)]
    private static partial nint OpenSCManager(nint machine, nint database, uint access);
    [LibraryImport("advapi32", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint OpenService(nint manager, string name, uint access);
    [LibraryImport("advapi32", SetLastError = true)]
    private static partial int QueryServiceStatus(nint service, out ServiceStatus status);
    [LibraryImport("advapi32")]
    private static partial int CloseServiceHandle(nint handle);
    [LibraryImport("advapi32", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    private static partial int StartServiceCtrlDispatcher(TableEntry* table);
    [LibraryImport("advapi32", EntryPoint = "RegisterServiceCtrlHandlerExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint RegisterServiceCtrlHandlerEx(string name, delegate* unmanaged<uint, uint, nint, nint, uint> handler, nint context);
    [LibraryImport("advapi32", SetLastError = true)]
    private static partial int SetServiceStatus(nint handle, ServiceStatus* status);

    public static State Query(string name)
    {
        const int serviceDoesNotExist = 1060;
        var manager = OpenSCManager(0, 0, 0x1);
        if (manager == 0) throw new Win32Exception();
        try
        {
            var service = OpenService(manager, name, 0x4);
            if (service == 0)
                return Marshal.GetLastPInvokeError() == serviceDoesNotExist ? State.Missing : throw new Win32Exception();
            try
            {
                return QueryServiceStatus(service, out var s) != 0 ? (State)s.State : throw new Win32Exception();
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    private static string _name = "";
    private static Action<CancellationToken>? _body;
    private static nint _handle;
    private static readonly CancellationTokenSource Stopping = new();

    /// <summary>Runs <paramref name="body"/> as the named service. Returns false if not started by Windows as a service.</summary>
    public static bool Run(string name, Action<CancellationToken> body)
    {
        const int notAService = 1063;
        (_name, _body) = (name, body);
        fixed (char* n = name)
        {
            var table = stackalloc TableEntry[2];
            table[0] = new TableEntry { Name = n, Main = &ServiceMain };
            table[1] = default;
            if (StartServiceCtrlDispatcher(table) != 0) return true;
            return Marshal.GetLastPInvokeError() == notAService ? false : throw new Win32Exception();
        }
    }

    [UnmanagedCallersOnly]
    private static void ServiceMain(uint argc, char** argv)
    {
        _handle = RegisterServiceCtrlHandlerEx(_name, &Handle, 0);
        if (_handle == 0) return;
        Report(State.Running);
        uint exitCode = 0;
        try { _body!(Stopping.Token); }
        catch (OperationCanceledException) { }
        catch (Exception e)
        {
            // A non-zero exit lets the service's recovery settings restart it.
            Log.Write($"Service failed: {e}");
            exitCode = 1;
        }
        Report(State.Stopped, exitCode);
    }

    [UnmanagedCallersOnly]
    private static uint Handle(uint control, uint type, nint data, nint context)
    {
        const uint stop = 1, interrogate = 4, shutdown = 5, notImplemented = 120;
        switch (control)
        {
            case stop or shutdown:
                Report(State.StopPending);
                Stopping.Cancel();
                return 0;
            case interrogate: return 0;
            default: return notImplemented;
        }
    }

    private static void Report(State state, uint exitCode = 0)
    {
        const uint ownProcess = 0x10, acceptStopAndShutdown = 0x1 | 0x4, serviceSpecificError = 1066;
        var s = new ServiceStatus
        {
            Type = ownProcess,
            State = (uint)state,
            Accepts = state == State.Running ? acceptStopAndShutdown : 0,
            ExitCode = exitCode == 0 ? 0 : serviceSpecificError,
            SpecificExitCode = exitCode,
            WaitHint = state == State.StopPending ? 45_000u : 0
        };
        SetServiceStatus(_handle, &s);
    }
}
