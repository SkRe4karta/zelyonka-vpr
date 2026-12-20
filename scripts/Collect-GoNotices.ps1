#requires -Version 7.3
[CmdletBinding()]
param([string]$Cores = (Join-Path $PSScriptRoot '../artifacts/cores'))
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$Cores = (Resolve-Path -LiteralPath $Cores).Path
$cache = go env GOMODCACHE
$root = go env GOROOT
$modules = @{}
$notices = [System.Text.StringBuilder]::new()
$null = $notices.AppendLine('Go runtime and linked dependency notices').AppendLine()
$null = $notices.AppendLine([IO.File]::ReadAllText((Join-Path $root 'LICENSE')))
foreach ($file in 'xray.exe', 'zv-awg.exe', 'olcrtc.exe', 'olcrtc-linux-amd64', 'amneziawg-go', 'zv-telemost.exe', 'zv-telemost-linux-amd64') {
    $metadata = go version -m -json (Join-Path $Cores $file) | ConvertFrom-Json
    $null = $notices.AppendLine().AppendLine("$file ($($metadata.GoVersion))")
    foreach ($dep in $metadata.Deps) {
        if ($dep.Replace) { $dep = $dep.Replace }
        if ($dep.Version -notmatch '^v[0-9]' -or $dep.Path.Contains('..')) { throw 'Unexpected Go module' }
        $name = $dep.Path + '@' + $dep.Version
        $null = $notices.AppendLine($name + ' ' + $dep.Sum)
        $modules[$name] = $dep
    }
}
foreach ($name in ($modules.Keys | Sort-Object)) {
    $escaped = [regex]::Replace($name, '[A-Z]', { param($m) '!' + $m.Value.ToLowerInvariant() })
    $folder = Join-Path $cache $escaped
    $null = $notices.AppendLine().AppendLine("---- $name ----")
    if (!(Test-Path -LiteralPath $folder -PathType Container)) { throw "Missing pinned module $name from GOMODCACHE." }
    $licenses = @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS)([._-].*)?$' })
    if ($licenses.Count -eq 0) { Write-Warning "No top-level license in $name" }
    foreach ($license in $licenses) {
        if ($license.Length -gt 2000000 -or $license.LinkType) { throw 'Unexpected license file' }
        $null = $notices.AppendLine($license.Name).AppendLine([IO.File]::ReadAllText($license.FullName))
    }
}
[IO.File]::WriteAllText((Join-Path $Cores 'NOTICE-Go.txt'), $notices.ToString())
Write-Host "Collected $($modules.Count) Go dependency records."
