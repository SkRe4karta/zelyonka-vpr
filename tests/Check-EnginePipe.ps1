#requires -Version 7.6
# Load the tested Core DLL from a Release build in an isolated pwsh process.
[CmdletBinding()]
param([string]$Core = "$PSScriptRoot/../src/Zelyonka.Core/bin/Release/net10.0/Zelyonka.Core.dll")
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Environment]::Version.Major -lt 10) { throw 'Requires Windows and .NET 10+.' }
$path = (Resolve-Path -LiteralPath $Core).Path
$null = [Reflection.Assembly]::LoadFrom($path)
if ([Zelyonka.Core.CoreKit].Assembly.Location -ne $path) { throw 'Another CoreKit is loaded.' }
foreach ($mode in 'cancel','timeout') {
    # This process is the only writer target. It never consumes redirected stdin.
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WindowStyle = 'Hidden'
    $info.RedirectStandardInput = $true
    foreach ($arg in '-NoProfile','-NonInteractive','-NoLogo','-Command','Start-Sleep -Seconds 30') {
        $info.ArgumentList.Add($arg)
    }
    $child = [Diagnostics.Process]::Start($info)
    $stop = [Threading.CancellationTokenSource]::new()
    $time = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($mode -eq 'cancel') { $stop.CancelAfter(600) }
        $caught = $null
        try {
            [Zelyonka.Core.CoreKit]::SendConfigAsync($child,('x' * 1048576),$stop.Token).GetAwaiter().GetResult()
        } catch { $caught = $_.Exception.GetBaseException() }
        if ($mode -eq 'cancel') {
            if ($caught -isnot [OperationCanceledException] -or $time.Elapsed.TotalSeconds -gt 6) { throw 'Cancellation failed' }
        } elseif ($caught -isnot [Zelyonka.Core.ClientException] -or $time.Elapsed.TotalSeconds -lt 14 -or $time.Elapsed.TotalSeconds -gt 23) {
            throw 'Timeout failed'
        }
        if (!$child.WaitForExit(3000)) { throw 'Blocked test reader still running.' }
        Write-Output "PASS  stalled config writer $mode, own reader stopped in $($time.ElapsedMilliseconds) ms"
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.Dispose()
        $stop.Dispose()
    }
}
