#requires -Version 7.3
[CmdletBinding()]
param(
    [string]$Kit = (Join-Path $PSScriptRoot '../artifacts/cores'),
    [string]$Bundle,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}$')][string]$Label = 'local',
    [ValidateRange(1,20)][int]$Runs = 3,
    [ValidateRange(1,300)][int]$IdleSeconds = 15,
    [ValidateRange(1,3600)][int]$LoadSeconds = 60,
    [ValidateRange(1,100)][int]$Rounds = 5,
    [switch]$Offline
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'PowerShell 7 x64 on Windows required.' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$folder = Join-Path $repo "artifacts/perf/$Label"
if (Test-Path -LiteralPath $folder) { throw 'Choose a new label to preserve previous runs.' }
$Kit = (Resolve-Path -LiteralPath $Kit).Path
if (!(Test-Path -LiteralPath (Join-Path $Kit 'xray.exe'))) { throw 'Missing local Xray core.' }
$dotnet = (Get-Command 'dotnet.exe').Source
$bench = Join-Path $repo 'tools/Zelyonka.Perf/bin/Release/net10.0-windows/Zelyonka.Perf.exe'
$extra = @()
if ($Offline) {
    $source = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $HOME '.nuget/packages' }
    $extra = @('--source', $source, '-p:NuGetAudit=false')
}
$project = Join-Path $repo 'tools/Zelyonka.Perf/Zelyonka.Perf.csproj'
& $dotnet restore $project -m:1 --locked-mode @extra
& $dotnet build $project -c Release --no-restore -p:UseSharedCompilation=false -m:1 -v:quiet
$null = New-Item -ItemType Directory -Force -Path $folder

function Invoke-PerfChild([string]$Exe, [string[]]$Params, [string]$Cwd, [int]$MaxSeconds) {
    $info = [Diagnostics.ProcessStartInfo]::new($Exe)
    $info.UseShellExecute = $false
    $info.WindowStyle = 'Hidden'
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $Cwd
    $info.Environment['DOTNET_DISABLE_GUI_ERRORS'] = '1'
    $info.Environment['DOTNET_ROOT_X64'] = Split-Path -Parent $dotnet
    foreach ($arg in $Params) { $info.ArgumentList.Add($arg) }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $proc = [Diagnostics.Process]::Start($info)
    try {
        if (!$proc.WaitForExit($MaxSeconds * 1000)) {
            # Never enumerate or terminate other processes.
            $proc.Kill($false)
            throw 'Isolated performance run timed out.'
        }
        if ($proc.ExitCode -ne 0) { throw "Run failed with exit code $($proc.ExitCode). Check $Cwd." }
        [Math]::Round($watch.Elapsed.TotalMilliseconds, 2)
    } finally { $proc.Dispose() }
}

# The optional bundle is the trusted local build, never an installer.
if ($Bundle) {
    $Bundle = (Resolve-Path -LiteralPath $Bundle).Path
    $candidates = @(Get-ChildItem -LiteralPath $Bundle -File -Filter '*.exe' |
        Where-Object Name -In 'Zelyonka-VPR.exe', 'zelenoglasska.exe')
    if ($candidates.Count -ne 1) { throw 'Select the folder with exactly one application executable.' }
    $app = $candidates[0]
    # A release folder can contain a second copy of the app in its ZIP and
    # installer. Compare the unpacked files only, and the EXE plus cores alone.
    $bundleFiles = Get-ChildItem -LiteralPath $Bundle -Recurse -File | Where-Object {
        $_.Extension -ne '.zip' -and $_.Name -notlike 'Zelyonka-VPR-Setup-*.exe' -and $_.Name -notlike 'zelenoglasska-Setup-*.exe'
    }
    $coreFiles = Get-ChildItem -LiteralPath (Join-Path $Bundle 'cores') -Recurse -File
    $package = @{
        ExeSize = $app.Length
        ProductVersion = $app.VersionInfo.ProductVersion
        CoreSize = ($coreFiles | Measure-Object -Property Length -Sum).Sum
        FolderSize = ($bundleFiles | Measure-Object -Property Length -Sum).Sum
        ExeSha256 = (Get-FileHash -LiteralPath $app.FullName).Hash
    }
    $package | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder 'bundle.json') -Encoding utf8
}
for ($run = 1; $run -le $Runs; ++$run) {
    $output = (New-Item -ItemType Directory -Path (Join-Path $folder "run-$run")).FullName
    $seconds = 120 + $IdleSeconds + $LoadSeconds + 35 * $Rounds
    # Run the WinExe apphost directly, so the benchmark has the client's
    # console lifetime rather than inheriting the SDK's console.
    $ms = Invoke-PerfChild $bench @($output,$Kit,$IdleSeconds,$LoadSeconds,$Rounds) $output $seconds
    $metrics = Get-Content -Raw -LiteralPath (Join-Path $output 'results.json') | ConvertFrom-Json
    if ($metrics.transfer.checkedExits -ne $Rounds -or $metrics.transfer.requests -lt 1) { throw 'Incomplete transfer check.' }
    Write-Output "PASS $Label run $run ($ms ms). Verified $($metrics.transfer.requests) requests and $Rounds releases."
    if ($Bundle) {
        $loop = (New-Item -ItemType Directory -Path (Join-Path $output 'package')).FullName
        $bundleMs = Invoke-PerfChild $app.FullName @('--loopback-check',$loop) $loop 90
        $log = Get-Content -LiteralPath (Join-Path $loop 'loopback.log')
        if (!($log -match 'PASS child stopped and local port released')) { throw 'Package check incomplete.' }
        @{ PackageCycleMs = $bundleMs } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'package.json') -Encoding utf8
        Write-Output "PASS package loopback in $bundleMs ms."
    }
}
& (Join-Path $PSScriptRoot 'Get-PerformanceSummary.ps1') -Results $folder |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding utf8
Write-Output "Results under $folder"
