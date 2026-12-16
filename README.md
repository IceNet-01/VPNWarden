# VPNWarden

Keeps [WireGuard](https://www.wireguard.com/) on everywhere except the networks you trust, on Windows 11.

Leave the house and the VPN turns on. Come home and it turns off. A Windows service does the work, so there are no admin prompts after installing. A tray app shows what's happening and takes your choices.

- Trust a network with one click. The router has to match as well as the name, so a hotspot that copies your Wi-Fi's name doesn't count.
- Reconnects by itself, and alerts you if the VPN stays down.
- Optional kill switch that blocks traffic outside the VPN.
- Pause for a few minutes to get through Wi-Fi sign-in pages.
- The only app you need to open: it installs WireGuard and loads your config file for you.
- No account and no telemetry. VPNWarden only goes online to get WireGuard from wireguard.com, when you install it or check for an update.

> **Early release.** Automatic switching has been used on one Windows 11 PC. Windows accepts the kill switch's rules, but blocking during a real VPN drop hasn't been tested yet. Installing WireGuard on a PC that doesn't have it hasn't been tested either; if that fails, install it from [wireguard.com](https://www.wireguard.com/install/) and carry on. Don't depend on it where a leak would put you at risk.

## Install

1. Get a WireGuard config file (`.conf`) from your VPN provider, or from your own server or router.
2. Download the setup file from the [latest release](https://github.com/IceNet-01/VPNWarden/releases/latest) and run it. It also installs WireGuard if you don't have it.
3. In VPNWarden, choose your config file or drop it on the window.

If you already use WireGuard, VPNWarden finds your existing tunnels and you can skip step 3. The installer isn't code-signed, so Windows may warn about an unknown publisher: choose **More info**, then **Run anyway**. To check your download first, compare the output of this with the SHA-256 on the release page:

```powershell
Get-FileHash .\VPNWarden-*-setup.exe
```

No network is trusted at first, so the VPN turns on. At home, open VPNWarden from the shield near the clock and choose **Trust**. If you have several VPNs, pick the one to use in the same window.

To update, run a newer setup file. Your settings are kept. To remove VPNWarden, use **Settings > Apps > Installed apps** in Windows. WireGuard and your tunnels stay, and you control them from the WireGuard app.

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
- Anyone signed in to the PC can change VPNWarden's settings, including turning the VPN off. Adding or removing a VPN, and installing WireGuard, needs an administrator.
- The WireGuard download only runs if Windows confirms that WireGuard LLC signed it.
- Config files contain your private key. VPNWarden hands yours to WireGuard's own encrypted storage and keeps no copy. Your original file stays where it was, so delete it or keep it somewhere safe.
- `PreUp`, `PostUp`, `PreDown` and `PostDown` commands are left out of configs you add, because they would run with full control of the PC.
- A router's hardware address can be copied. Someone who copies both it and your network's name could make a network look trusted. If that matters to you, choose **Always, even at home**.
- Settings and the log are in `C:\ProgramData\VPNWarden`. They contain your network names and router addresses, so check them before sharing.

## Develop

`src\VPNWarden.Core` holds the decisions and has no Windows calls. `src\VPNWarden.Service` handles WireGuard, network detection and the kill switch. `src\VPNWarden.App` is the tray app and window. There are no third-party packages.

```powershell
dotnet run --project tests\VPNWarden.Tests
dotnet run --project src\VPNWarden.Service -- --dry-run    # real network detection, pretend VPN (add --empty to start like a new PC)
dotnet run --project src\VPNWarden.Service -- --check      # as admin: checks WireGuard, its download and the kill switch rules
```

To build the installer, install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) and [Inno Setup 6](https://jrsoftware.org/isinfo.php), then run:

```powershell
powershell -ExecutionPolicy Bypass -File installer\build.ps1
```

Development builds use their own control pipe, so they never talk to an installed copy.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md). You can use, change and share VPNWarden for noncommercial purposes. Commercial use isn't allowed. The installer also includes the .NET runtime, which has its own license in the `licenses` folder.

VPNWarden is an independent project, not affiliated with or endorsed by the WireGuard project. "WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld.
