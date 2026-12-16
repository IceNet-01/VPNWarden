using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using VPNWarden.Core;

namespace VPNWarden.Service;

/// <summary>Takes commands from the tray app over a named pipe that only people signed in to this PC can open.</summary>
internal sealed class ControlServer(Engine engine)
{
    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = Create();
                await pipe.WaitForConnectionAsync(ct);
                _ = ServeAsync(pipe, ct);
            }
            catch (OperationCanceledException) { pipe?.Dispose(); }
            catch (Exception e)
            {
                pipe?.Dispose();
                Log.Write($"Control pipe: {e.Message}");
                try { await Task.Delay(1000, ct); } catch (OperationCanceledException) { }
            }
        }
    }

    private static NamedPipeServerStream Create()
    {
        var acl = new PipeSecurity();
        void Rule(WellKnownSidType who, PipeAccessRights rights, AccessControlType type) =>
            acl.AddAccessRule(new(new SecurityIdentifier(who, null), rights, type));
        Rule(WellKnownSidType.NetworkSid, PipeAccessRights.FullControl, AccessControlType.Deny);
        Rule(WellKnownSidType.InteractiveSid, PipeAccessRights.ReadWrite, AccessControlType.Allow);
        Rule(WellKnownSidType.LocalSystemSid, PipeAccessRights.FullControl, AccessControlType.Allow);
        acl.AddAccessRule(new(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Ipc.PipeName, PipeDirection.InOut, 16, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 0, 0, acl);
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                var request = await Ipc.ReadAsync<Request>(pipe, timeout.Token);
                Response response;
                try
                {
                    Apply(request);
                    response = new(engine.Status, null);
                }
                catch (Exception e) { response = new(null, e.Message); }
                await Ipc.WriteAsync(pipe, response, timeout.Token);
            }
            catch (Exception) { } // the app went away or sent nonsense; it will ask again
        }
    }

    private void Apply(Request r)
    {
        switch (r.Command)
        {
            case Command.Status: break;
            case Command.SetMode when Enum.IsDefined(r.Mode): engine.SetMode(r.Mode); break;
            case Command.SetKillSwitch: engine.SetKillSwitch(r.On); break;
            case Command.SetTunnel: engine.SetTunnel(r.Text ?? ""); break;
            case Command.Trust: engine.Trust(r.Text ?? ""); break;
            case Command.Untrust when r.Network is not null: engine.Untrust(r.Network); break;
            case Command.Pause: engine.Pause(TimeSpan.FromMinutes(r.Minutes)); break;
            case Command.Resume: engine.Resume(); break;
            default: throw new InvalidOperationException("Unknown command.");
        }
    }
}
