#requires -Version 7.3
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$folder = (Resolve-Path (Join-Path $PSScriptRoot '../src/Zelyonka.Core/Deploy')).Path
if ($IsWindows) {
    $gitRoot = Split-Path (Split-Path (Get-Command git.exe).Source)
    $shell = Join-Path $gitRoot 'usr/bin/sh.exe'
    $awk = Join-Path $gitRoot 'usr/bin/awk.exe'
} else {
    $shell = (Get-Command sh).Source
    $awk = (Get-Command awk).Source
}
# Parse only. No shell is ever invoked in execution mode.
$program = Get-Content -Raw -LiteralPath (Join-Path $folder 'net-check.awk')
if ($program.Contains("'")) { throw 'Inline program has a quote character.' }
foreach ($script in Get-ChildItem -LiteralPath $folder -Filter '*.sh' -File) {
    $content = (Get-Content -Raw -LiteralPath $script.FullName).Replace('@NETCHECK@', $program.Trim())
    $content | & $shell -n
    if ($LASTEXITCODE -ne 0) { throw "Invalid shell syntax in $($script.Name)" }
    Write-Output "PASS  syntax $($script.Name)"
    if ($script.Name -eq 'guest-trial.sh') {
        # A shell only parses the outer script. The recovery script is
        # written from literal here-document text and must be checked too.
        $parts = $content.Replace("`r`n", "`n").Split("<<'ZV_REVERT'`n", [StringSplitOptions]::None)
        if ($parts.Length -ne 2) { throw 'Expected one guest recovery script.' }
        $parts = $parts[1].Split("`nZV_REVERT`n", [StringSplitOptions]::None)
        if ($parts.Length -ne 2 -or !$parts[0].StartsWith('#!/bin/sh')) { throw 'Missing guest recovery script.' }
        $parts[0] | & $shell -n
        if ($LASTEXITCODE -ne 0) { throw 'Invalid syntax in guest recovery script.' }
        Write-Output 'PASS  syntax guest recovery script'
    }
}
$routes = @(
    @('default via 203.0.113.1 dev eth0', 0),
    @('10.76.255.0/24 dev wg0', 0),
    @('10.77.1.0/24 dev wg0', 0),
    @('192.168.10.0/24 dev eth1', 0),
    @('local 127.0.0.1 dev lo table local', 0),
    @('10.77.0.0/24 dev ens3', 28),
    @('10.77.0.128/25 dev ens3', 28),
    @('10.77.0.255 dev ens3', 28),
    @('local 10.77.0.4 dev tun1 table local', 28),
    @('blackhole 10.77.0.0/16 metric 1', 28),
    @('prohibit 10.0.0.0/8', 28),
    @('15: tun0    inet 10.77.0.100/24 scope global tun0', 28),
    @('16: tun1    inet 10.77.1.1/23 scope global tun1', 28),
    @('malformed route', 28),
    @('172.16.0.0/77', 28)
)
foreach ($case in $routes) {
    $case[0] | & $awk -v net=10.77.0.0/24 -f (Join-Path $folder 'net-check.awk')
    if ($LASTEXITCODE -ne $case[1]) { throw "Subnet predicate failed for $($case[0])" }
}
Write-Output "PASS  $($routes.Count) offline VPS route fixtures"
$global:LASTEXITCODE = 0
