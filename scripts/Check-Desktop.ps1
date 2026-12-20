#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable, [switch]$Capture)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$output = Join-Path $PSScriptRoot ('../artifacts/checks/' + [guid]::NewGuid().ToString('N'))
$dir = (New-Item -ItemType Directory -Force -Path $output).FullName
$modes = if ($Capture) { '--audit','--snapshots' } else { '--audit' }
foreach ($mode in $modes) {
    $proc = Start-Process -FilePath $Executable -ArgumentList ($mode + ' "' + $dir + '"') -PassThru -WindowStyle Hidden
    if (!$proc.WaitForExit(120000)) { throw "Desktop check timeout. See $dir" }
    if ($proc.ExitCode -ne 0) { throw "Desktop check failed. See $dir/failure.log" }
}
Get-Content -LiteralPath (Join-Path $dir 'audit.log')
Write-Host "Desktop checks in $dir"
