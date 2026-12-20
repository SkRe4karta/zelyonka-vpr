#requires -Version 7.3
[CmdletBinding()]
param([string]$Folder = (Join-Path $env:LOCALAPPDATA 'zelyonka-vpr-dev'))
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use PowerShell 7 x64 on Windows.' }

# Use already installed, trusted tools for this PowerShell process only.
# No registry writes, profile updates or downloads.
$Folder = (Resolve-Path -LiteralPath $Folder).Path
$sdk = Join-Path $Folder 'sdk'
$go = Join-Path $Folder 'go/bin'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
foreach ($file in "$sdk/dotnet.exe","$sdk/sdk/10.0.405/dotnet.dll","$go/go.exe") {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required development tool missing: $file" }
}
if ((Get-Content -LiteralPath "$Folder/go/VERSION" -First 1) -cne 'go1.27.5') {
    throw 'Expected Go 1.27.5 in the local development folder.'
}

$other = @($env:PATH.Split(';') | Where-Object { $_ -and $_ -notin @($sdk,$go) })
$env:PATH = (@($sdk,$go) + $other) -join ';'
$env:DOTNET_ROOT = $sdk
$env:DOTNET_CLI_HOME = Join-Path $repo '.cache'
$env:NUGET_PACKAGES = Join-Path $env:DOTNET_CLI_HOME 'nuget'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'
$env:DOTNET_ADD_GLOBAL_TOOLS_TO_PATH = '0'
$env:GOPATH = Join-Path $Folder 'gopath'
$env:GOCACHE = Join-Path $Folder 'gocache'
$env:GOTOOLCHAIN = 'local'
Write-Host "Local SDKs ready for this PowerShell session in $Folder"
