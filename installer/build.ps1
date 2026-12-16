# Builds publish\VPNWarden-<version>-setup.exe. Needs the .NET 10 SDK and Inno Setup 6.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$publish = Join-Path $root 'publish'
$files = Join-Path $publish 'files'
$dotnet = "$env:ProgramFiles\dotnet\dotnet.exe"
$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Install Inno Setup 6 first: https://jrsoftware.org/isinfo.php' }
$version = ([xml](Get-Content "$root\Directory.Build.props")).Project.PropertyGroup.Version

if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }

& $dotnet run --project "$root\tests\VPNWarden.Tests"
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }

# .NET is included, so people don't have to install it. Symbols are left out because they contain this PC's folder names.
foreach ($project in 'VPNWarden.Service', 'VPNWarden.App') {
    & $dotnet publish "$root\src\$project" -c Release -r win-x64 --self-contained -p:DebugType=none -o $files --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw "Building $project failed." }
}

# The included .NET runtime's own license and notices.
$packages = ((& $dotnet nuget locals global-packages --list) -replace '^global-packages:\s*', '').Trim()
$runtime = (Get-Content "$files\VPNWarden.runtimeconfig.json" | ConvertFrom-Json).runtimeOptions.includedFrameworks
New-Item "$files\licenses" -ItemType Directory | Out-Null
Copy-Item "$root\LICENSE.md" "$files\licenses\VPNWarden.md"
foreach ($f in $runtime) {
    $folder = Join-Path $packages "$($f.name.ToLower()).runtime.win-x64\$($f.version)"
    Get-ChildItem $folder -File | Where-Object Name -match '^(LICENSE|THIRD-PARTY-NOTICES)' |
        ForEach-Object { Copy-Item $_.FullName "$files\licenses\$($f.name)-$($_.Name)" }
}

& $iscc /Qp "/DVersion=$version" "/DSourceFiles=$files" "$PSScriptRoot\VPNWarden.iss"
if ($LASTEXITCODE -ne 0) { throw 'Building the installer failed.' }
Get-FileHash "$publish\VPNWarden-$version-setup.exe" -Algorithm SHA256 | Format-List Path, Hash
