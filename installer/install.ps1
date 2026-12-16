# Builds VPNWarden and installs or updates it. Asks for admin approval once, for the install step.
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$publish = Join-Path $root 'publish'
$target = Join-Path $env:ProgramFiles 'VPNWarden'

if (-not $Elevated) {
    if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
    foreach ($project in 'VPNWarden.Service', 'VPNWarden.App') {
        & "$env:ProgramFiles\dotnet\dotnet.exe" publish "$root\src\$project" -c Release -o $publish --nologo -v quiet
        if ($LASTEXITCODE -ne 0) { throw "Building $project failed." }
    }
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Elevated"
    if ($p.ExitCode -ne 0) { throw 'Installing failed.' }
    Start-Process "$target\VPNWarden.exe"
    Write-Host 'VPNWarden is installed and running. Look for the shield near the clock.'
    return
}

try {
    if (Get-Service VPNWarden -ErrorAction SilentlyContinue) { Stop-Service VPNWarden }
    Get-Process VPNWarden -ErrorAction SilentlyContinue | Where-Object Path -eq "$target\VPNWarden.exe" | Stop-Process -Force
    Start-Sleep 1

    New-Item $target -ItemType Directory -Force | Out-Null
    Copy-Item "$publish\*" $target -Recurse -Force

    if (-not (Get-Service VPNWarden -ErrorAction SilentlyContinue)) {
        New-Service VPNWarden -BinaryPathName "`"$target\VPNWarden.Service.exe`"" -DisplayName 'VPNWarden' `
            -Description 'Keeps WireGuard on, except on trusted networks.' -StartupType Automatic -DependsOn BFE, netprofm | Out-Null
    }
    # Restart after a crash or a failed exit.
    sc.exe failure VPNWarden reset= 86400 actions= restart/2000/restart/5000/restart/30000 | Out-Null
    sc.exe failureflag VPNWarden 1 | Out-Null

    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' VPNWarden "`"$target\VPNWarden.exe`" --tray"
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\VPNWarden.lnk")
    $shortcut.TargetPath = "$target\VPNWarden.exe"
    $shortcut.Save()

    Start-Service VPNWarden
}
catch {
    Write-Host $_ -ForegroundColor Red
    Read-Host 'Press Enter to close'
    exit 1
}
