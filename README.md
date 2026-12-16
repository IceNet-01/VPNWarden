# VPNWarden

Keeps [WireGuard](https://www.wireguard.com/) on everywhere except the networks you trust, on Windows 11.

Leave the house and the VPN turns on. Come home and it turns off. A Windows service does the work, so there are no admin prompts after installing. A tray app shows what's happening and takes your choices.

- Trust a network with one click. The router has to match as well as the name, so a hotspot that copies your Wi-Fi's name doesn't count.
- Reconnects by itself, and alerts you if the VPN stays down.
- Optional kill switch that blocks traffic outside the VPN.
- Pause for a few minutes to get through Wi-Fi sign-in pages.
- No account and no telemetry. VPNWarden itself makes no internet connections, and it never reads your private keys.

> **Early release.** Automatic switching has been used on one Windows 11 PC. Windows accepts the kill switch's rules, but blocking during a real VPN drop hasn't been tested yet. Don't depend on it where a leak would put you at risk.

## Install

1. Install [WireGuard for Windows](https://www.wireguard.com/install/) and add at least one tunnel.
2. Download the setup file from the [latest release](https://github.com/IceNet-01/VPNWarden/releases/latest) and run it.

Everything else is included. The installer isn't code-signed, so Windows may warn about an unknown publisher: choose **More info**, then **Run anyway**. To check your download first, compare the output of this with the SHA-256 on the release page:

```powershell
Get-FileHash .\VPNWarden-*-setup.exe
```

No network is trusted at first, so the VPN turns on. At home, open VPNWarden from the shield near the clock and choose **Trust**. If you have several tunnels, pick the one to use in the same window.

To update, run a newer setup file. Your settings are kept. To remove VPNWarden, use **Settings > Apps > Installed apps** in Windows. After that, the VPN stays as it was and you control it from the WireGuard app.

## How it decides

| Situation | VPN |
|---|---|
| Every connected network is trusted | Off |
| Any other network | On |
| No network | Left as it is |
| Paused, or set to Never | Off |

- If you replace your router, trust the network again.
- If the server stops answering for 20 seconds, the tunnel is restarted, waiting longer each time (up to a minute).
- **Kill switch off:** traffic can go out unprotected while the VPN reconnects, and for a moment after joining a new network. Sign-in pages work.
- **Kill switch on:** only the VPN, DHCP, and DNS lookups while the tunnel is down get out. Printers and other devices on that network are blocked too. Windows removes the block if the service stops.

While VPNWarden runs, use it instead of the WireGuard app to turn the tunnel on or off, or it will change it back.

## Security notes

- The service runs as SYSTEM, because controlling WireGuard needs it.
- Anyone signed in to the PC can change VPNWarden's settings, including turning the VPN off.
- A router's hardware address can be copied. Someone who copies both it and your network's name could make a network look trusted. If that matters to you, choose **Always, even at home**.
- Settings and the log are in `C:\ProgramData\VPNWarden`. They contain your network names and router addresses, so check them before sharing.

## Develop

`src\VPNWarden.Core` holds the decisions and has no Windows calls. `src\VPNWarden.Service` handles WireGuard, network detection and the kill switch. `src\VPNWarden.App` is the tray app and window. There are no third-party packages.

```powershell
dotnet run --project tests\VPNWarden.Tests
dotnet run --project src\VPNWarden.Service -- --dry-run    # real network detection, pretend VPN
dotnet run --project src\VPNWarden.Service -- --check      # as admin: checks WireGuard and the kill switch rules
```

To build the installer, install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) and [Inno Setup 6](https://jrsoftware.org/isinfo.php), then run:

```powershell
powershell -ExecutionPolicy Bypass -File installer\build.ps1
```

Stop the installed service before a dry run, since both use the same control pipe.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md). You can use, change and share VPNWarden for noncommercial purposes. Commercial use isn't allowed. The installer also includes the .NET runtime, which has its own license in the `licenses` folder.

VPNWarden is an independent project, not affiliated with or endorsed by the WireGuard project. "WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld.
