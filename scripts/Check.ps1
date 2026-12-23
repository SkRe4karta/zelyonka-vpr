#requires -Version 7.3
[CmdletBinding()]
param([switch]$Offline, [switch]$WithCores, [switch]$Loopback,
    [ValidateSet('Debug','Release')][string]$Configuration = 'Debug')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $repo
try {
    if ($Loopback -and !$WithCores) { throw 'Use -Loopback with -WithCores.' }
    & (Join-Path $PSScriptRoot 'Check-Wfp.ps1')
    $source = 'https://api.nuget.org/v3/index.json'
    $extra = @()
    if ($Offline) {
        $source = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $HOME '.nuget/packages' }
        $extra = @('-p:NuGetAudit=false')
    }
    dotnet restore Zelyonka.slnx -m:1 --locked-mode --source $source @extra
    dotnet build Zelyonka.slnx -c $Configuration --no-restore -p:UseSharedCompilation=false -m:1 -v:minimal
    dotnet "$repo/tests/Zelyonka.UiChecks/bin/$Configuration/net10.0-windows/Zelyonka.UiChecks.dll"
    $flags = @()
    if ($WithCores) {
        $helper = Join-Path $repo 'artifacts/zv-verify.exe'
        if ((Get-FileHash -LiteralPath $helper).Hash -ne '2A60558627261CAA10010681ACA4C0291C3B064A1C47807CA49A582A7A4AF1E8') {
            throw 'Unexpected olcRTC validator. Build with the pinned Go toolchain.'
        }
        $pair = Join-Path $repo 'artifacts/zv-pair.exe'
        if ((Get-FileHash -LiteralPath $pair).Hash -ne '39A652DDC85E507FC4E7BD2C7125BB8255254CAE87DB4DE81AA652BF97E40FC2') {
            throw 'Unexpected WireGuard test helper. Build with the pinned Go toolchain.'
        }
        $flags = @('--cores', (Join-Path $repo 'artifacts/cores'), $helper, $pair)
    }
    dotnet "$repo/tests/Zelyonka.Checks/bin/$Configuration/net10.0-windows/Zelyonka.Checks.dll" @flags
    if ($WithCores) {
        if ($Loopback) {
            dotnet "$repo/tests/Zelyonka.Checks/bin/$Configuration/net10.0-windows/Zelyonka.Checks.dll" --hy2-loopback (Join-Path $repo 'artifacts/cores')
            $fixture = Join-Path $repo 'artifacts/zv-ssh.exe'
            if ((Get-FileHash -LiteralPath $fixture).Hash -ne 'C4E97B2C49F304163E1F77CC501B42A3DD655A6608955C642B8D0A78D5F8A37E') {
                throw 'Unexpected SSH test fixture. Build with the pinned Go toolchain.'
            }
            dotnet "$repo/tests/Zelyonka.Checks/bin/$Configuration/net10.0-windows/Zelyonka.Checks.dll" --ssh (Join-Path $repo 'artifacts/cores') $fixture
            $peer = Join-Path $repo 'artifacts/zv-loopback.exe'
            dotnet "$repo/tests/Zelyonka.Checks/bin/$Configuration/net10.0-windows/Zelyonka.Checks.dll" --transport-matrix (Join-Path $repo 'artifacts/cores') $peer
        }
        & (Join-Path $PSScriptRoot 'Check-Deploy.ps1')
        & (Join-Path $PSScriptRoot 'Check-Desktop.ps1') -Executable "$repo/src/Zelyonka.Windows/bin/$Configuration/net10.0-windows/zelenoglasska.exe" -Loopback:$Loopback
    }
} finally { Pop-Location }
