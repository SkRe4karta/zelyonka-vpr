#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable, [Alias('Capture')][switch]$Render, [switch]$Loopback)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$output = Join-Path $PSScriptRoot ('../artifacts/checks/' + [guid]::NewGuid().ToString('N'))
$dir = (New-Item -ItemType Directory -Force -Path $output).FullName
$modes = if ($Render) { '--audit','--snapshots' } else { '--audit' }
if ($Loopback) { $modes = @($modes) + '--loopback-check' }
foreach ($mode in $modes) {
    & "$PSScriptRoot/Invoke-IsolatedCheck.ps1" -Executable $Executable -Mode $mode -OutputDirectory $dir
}
Get-Content -LiteralPath (Join-Path $dir 'audit.log')
if ($Loopback) { Get-Content -LiteralPath (Join-Path $dir 'loopback.log') }
Write-Host "Desktop checks in $dir"
