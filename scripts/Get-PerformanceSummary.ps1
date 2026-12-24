#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Results)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Results).Path
$runs = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'run-*')
if (!$runs.Count) { throw 'No completed measurements.' }

function Get-PerfMedian([double[]]$Values) {
    if (!$Values.Count) { throw 'No measurements in series.' }
    $ordered = @($Values | Sort-Object)
    $middle = $ordered.Count -shr 1
    if ($ordered.Count % 2 -eq 1) { return $ordered[$middle] }
    [Math]::Round(($ordered[$middle] + $ordered[$middle-1]) / 2, 3)
}

$resultsByRun = @(foreach ($run in $runs) {
    $data = Get-Content -Raw -LiteralPath (Join-Path $run.FullName 'results.json') | ConvertFrom-Json
    if ($data.transfer.checkedExits -ne $data.transfer.rounds -or $data.transfer.requests -lt 1 -or
        $data.transfer.connectMs.Count -ne $data.transfer.rounds -or $data.transfer.closeMs.Count -ne $data.transfer.rounds) {
        throw 'Incomplete run.'
    }
    $data
})
if (($resultsByRun.source | Select-Object -Unique).Count -ne 1) { throw 'Mixed versions.' }
$connect = @($resultsByRun | ForEach-Object { $_.transfer.connectMs } | Sort-Object)
$close = @($resultsByRun | ForEach-Object { $_.transfer.closeMs } | Sort-Object)
$last = @($resultsByRun | ForEach-Object { $_.transfer.milestones[-1] })
$summary = [ordered]@{
    source = $resultsByRun[0].source
    runs = $resultsByRun.Count
    rounds = $connect.Count
    checkedExits = ($resultsByRun.transfer.checkedExits | Measure-Object -Sum).Sum
    requests = ($resultsByRun.transfer.requests | Measure-Object -Sum).Sum
    # Each verified response has exactly 64 KiB. Sum once, before rounding.
    receivedMiB = ($resultsByRun.transfer.requests | Measure-Object -Sum).Sum / 16
    coldMs = Get-PerfMedian $resultsByRun.coldMs
    renderMs = Get-PerfMedian $resultsByRun.firstRenderMs
    ticks = Get-PerfMedian $resultsByRun.idle.ticks
    idleWSMiB = Get-PerfMedian $resultsByRun.idle.workingMiB
    idlePrivateMiB = Get-PerfMedian $resultsByRun.idle.privateMiB
    idleCpu = Get-PerfMedian $resultsByRun.idle.oneCpuPercent
    activeCpu = Get-PerfMedian $resultsByRun.transfer.oneCpuPercent
    activeWSMiB = Get-PerfMedian @($last | ForEach-Object { $_.hostMiB + $_.xrayMiB })
    activePrivateMiB = Get-PerfMedian $last.combinedPrivateMiB
    activeHandles = Get-PerfMedian $last.handles
    idleProcesses = Get-PerfMedian $resultsByRun.idle.processes
    activeProcesses = Get-PerfMedian $last.processes
    connectMs = Get-PerfMedian $connect
    connectP95Ms = $connect[[Math]::Ceiling($connect.Count * 0.95) - 1]
    launchMs = Get-PerfMedian @($resultsByRun | ForEach-Object { $_.transfer.launchMs })
    closeMs = Get-PerfMedian $close
    closeP95Ms = $close[[Math]::Ceiling($close.Count * 0.95) - 1]
    knownBytes = Get-PerfMedian $resultsByRun.known.bytesPerCall
    chunkedBytes = Get-PerfMedian $resultsByRun.chunked.bytesPerCall
    copyBytes = Get-PerfMedian @($resultsByRun | ForEach-Object { $_.clone.bytesPerCall })
    copyMs = Get-PerfMedian @($resultsByRun | ForEach-Object { $_.clone.meanMs })
    validateBytes = Get-PerfMedian $resultsByRun.validate.bytesPerCall
    validateMs = Get-PerfMedian $resultsByRun.validate.meanMs
    refreshBytes = Get-PerfMedian $resultsByRun.refresh.bytesPerCall
    refreshMs = Get-PerfMedian $resultsByRun.refresh.meanMs
}
if ($null -ne $resultsByRun[0].profiles) {
    $nodes = $resultsByRun[0].profiles.count
    if ($resultsByRun.Where({ $_.profiles.count -ne $nodes }).Count) { throw 'Mixed profile workloads.' }
    $summary.profileCount = $nodes
    foreach ($operation in 'parse','merge','tray') {
        $summary[$operation + 'Ms'] = Get-PerfMedian @($resultsByRun | ForEach-Object { $_.profiles.$operation.meanMs })
        $summary[$operation + 'Bytes'] = Get-PerfMedian @($resultsByRun | ForEach-Object { $_.profiles.$operation.bytesPerCall })
    }
}
if ($runs.Count -eq 1 -and $null -ne $resultsByRun[0].transfer.retainedBeforeMiB) {
    $traffic = $resultsByRun[0].transfer
    $summary.longSeconds = $traffic.duration
    $summary.longBatch = $traffic.batch
    $summary.retainedBeforeMiB = $traffic.retainedBeforeMiB
    $summary.retainedAfterMiB = $traffic.retainedAfterMiB
    $summary.handlesMin = ($traffic.milestones.handles | Measure-Object -Minimum).Minimum
    $summary.handlesMax = ($traffic.milestones.handles | Measure-Object -Maximum).Maximum
}
if (Test-Path -LiteralPath (Join-Path $root 'bundle.json')) {
    $bundle = Get-Content -Raw -LiteralPath (Join-Path $root 'bundle.json') | ConvertFrom-Json
    if ($bundle.ProductVersion) { $summary.packageVersion = $bundle.ProductVersion }
    $summary.exeSha256 = $bundle.ExeSha256
    $summary.exeMiB = [Math]::Round($bundle.ExeSize / 1MB, 3)
    if ($null -ne $bundle.CoreSize) { $summary.coresMiB = [Math]::Round($bundle.CoreSize / 1MB, 3) }
    $summary.folderMiB = [Math]::Round($bundle.FolderSize / 1MB, 3)
    $summary.packageCycleMs = Get-PerfMedian @(foreach ($run in $runs) {
        (Get-Content -Raw -LiteralPath (Join-Path $run.FullName 'package.json') | ConvertFrom-Json).PackageCycleMs
    })
}
[pscustomobject]$summary
