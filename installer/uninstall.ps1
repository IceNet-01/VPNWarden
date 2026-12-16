# Removes VPNWarden. WireGuard and its tunnels stay. Add -RemoveSettings to forget trusted networks too.
param([switch]$RemoveSettings, [switch]$Elevated)
$ErrorActionPreference = 'Stop'
$target = Join-Path $env:ProgramFiles 'VPNWarden'

if (-not $Elevated) {
    $extra = if ($RemoveSettings) { '-RemoveSettings' } else { '' }
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Elevated $extra"
    if ($p.ExitCode -ne 0) { throw 'Uninstalling failed.' }
    Write-Host 'VPNWarden is removed. The VPN is now manual: turn it on or off in the WireGuard app.'
    return
}

try {
    if (Get-Service VPNWarden -ErrorAction SilentlyContinue) {
        Stop-Service VPNWarden
        sc.exe delete VPNWarden | Out-Null
    }
    Get-Process VPNWarden -ErrorAction SilentlyContinue | Where-Object Path -eq "$target\VPNWarden.exe" | Stop-Process -Force
    Start-Sleep 1
    Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' VPNWarden -ErrorAction SilentlyContinue
    Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\VPNWarden.lnk" -ErrorAction SilentlyContinue
    if (Test-Path $target) { Remove-Item $target -Recurse -Force }
    if ($RemoveSettings -and (Test-Path "$env:ProgramData\VPNWarden")) { Remove-Item "$env:ProgramData\VPNWarden" -Recurse -Force }
}
catch {
    Write-Host $_ -ForegroundColor Red
    Read-Host 'Press Enter to close'
    exit 1
}
