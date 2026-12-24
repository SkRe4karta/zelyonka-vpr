#requires -Version 7.3
[CmdletBinding()]
param([switch]$Offline, [switch]$Loopback, [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}$')][string]$Label = 'release')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$stage = Join-Path $repo ('artifacts/' + $Label)
$folder = Join-Path $stage 'zelenoglasska'
$props = ([xml](Get-Content -LiteralPath "$repo/Directory.Build.props" -Raw)).Project.PropertyGroup
$version = $props.VersionPrefix
$display = $version + $(if ($props.VersionSuffix) { '-' + $props.VersionSuffix } else { '' })
$archive = Join-Path $stage "zelenoglasska-$display-Windows-x64.zip"
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use PowerShell 7 x64 on Windows.' }
if (Test-Path -LiteralPath $stage) { throw "Folder $stage already exists. Supply a new -Label." }
Push-Location -LiteralPath $repo
try {
    foreach ($item in 'LICENSE','LICENSE-Wintun','LICENSE-sing-box','LICENSE-tun2proxy','LICENSE-amneziawg-go','LICENSE-olcRTC','LICENSE-Telemost','NOTICE-olcRTC','NOTICE-Go.txt') {
        if (!(Test-Path -LiteralPath "$repo/artifacts/cores/$item" -PathType Leaf)) { throw 'Run Prepare-Cores.ps1 first.' }
    }
    & "$PSScriptRoot/Check.ps1" -Configuration Release -WithCores -Offline:$Offline -Loopback:$Loopback
    $packages = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $HOME '.nuget/packages' }
    $source = 'https://api.nuget.org/v3/index.json'
    $extra = @()
    if ($Offline) {
        $source = $packages
        $extra = @('-p:NuGetAudit=false')
    }
    $flags = @('-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true',
        '-p:EnableCompressionInSingleFile=true', '-p:DebugType=None', '-p:UseSharedCompilation=false',
        '-p:NuGetLockFilePath=obj/publish.lock.json', '-m:1', '-v:minimal')
    dotnet publish src/Zelyonka.Windows -c Release -r win-x64 --self-contained true -o $folder --source $source @flags @extra

    # Compare resolved libraries with the committed lock file even for RID-specific restores.
    $assets = Get-Content -Raw -LiteralPath 'src/Zelyonka.Windows/obj/project.assets.json' | ConvertFrom-Json -AsHashtable
    $locked = Get-Content -Raw -LiteralPath 'src/Zelyonka.Windows/packages.lock.json' | ConvertFrom-Json -AsHashtable
    $lib = $assets.libraries
    foreach ($framework in $locked.dependencies.Values) {
        foreach ($dep in $framework.GetEnumerator()) {
            if ($dep.Value.type -eq 'Project') { continue }
            $resolved = $lib[$dep.Key + '/' + $dep.Value.resolved]
            if (!$resolved -or $resolved.sha512 -cne $dep.Value.contentHash) { throw "Lock mismatch for $($dep.Key)" }
        }
    }
    $notices = Join-Path $folder 'licenses'
    $null = New-Item -ItemType Directory -Path $notices
    foreach ($entry in $lib.GetEnumerator()) {
        if ($entry.Value.type -ne 'package') { continue }
        $base = Join-Path $packages $entry.Value.path
        $id = $entry.Key.Split('/')[0]
        if ($id -eq 'SSH.NET') { continue }
        foreach ($name in 'LICENSE.TXT','LICENSE.md','LICENSE','THIRD-PARTY-NOTICES.TXT') {
            $inputFile = Join-Path $base $name
            if (Test-Path -LiteralPath $inputFile) { Copy-Item -LiteralPath $inputFile -Destination (Join-Path $notices "$id-$name") }
        }
    }
    foreach ($id in 'microsoft.netcore.app.runtime.win-x64','microsoft.windowsdesktop.app.runtime.win-x64') {
        $runtime = @($assets.project.frameworks.Values.downloadDependencies | Where-Object { $_.name -eq $id })[0]
        if (!$runtime -or $runtime.version -notmatch '\[(\d+\.\d+\.\d+)') { throw "Cannot find pinned $id" }
        $base = Join-Path $packages "$id/$($Matches[1])"
        foreach ($name in 'LICENSE.TXT','LICENSE','THIRD-PARTY-NOTICES.TXT') {
            $inputFile = Join-Path $base $name
            if (Test-Path -LiteralPath $inputFile) { Copy-Item -LiteralPath $inputFile -Destination (Join-Path $notices "$id-$name") }
        }
    }
    Copy-Item -LiteralPath 'docs/licenses/SSH.NET.txt','docs/licenses/YamlDotNet.txt' -Destination $notices
    # Ship the offline guide. The repository landing page links to screenshots and source files.
    Copy-Item -LiteralPath 'docs/START.md' -Destination (Join-Path $folder 'README.md')
    foreach ($pattern in 'microsoft.netcore.app.runtime*LICENSE*','microsoft.windowsdesktop.app.runtime*LICENSE*','BouncyCastle*LICENSE*','Microsoft.Extensions.Logging*LICENSE*') {
        if (!(Get-ChildItem -LiteralPath $notices -File -Filter $pattern)) { throw "Missing $pattern" }
    }

    . "$PSScriptRoot/ServerImages.ps1"
    Compress-ServerImages $repo "$folder/cores"
    & "$PSScriptRoot/Check-Desktop.ps1" -Executable "$folder/zelenoglasska.exe" -Render -Loopback:$Loopback
    $hashes = [ordered]@{}
    foreach ($file in (Get-ChildItem -LiteralPath $folder -Recurse -File | Sort-Object FullName)) {
        $relative = [IO.Path]::GetRelativePath($folder, $file.FullName).Replace('\','/')
        if ($relative -cnotmatch '^(zelenoglasska\.exe|README\.md|THIRD-PARTY\.md|scripts/(?:xray-awg|olcrtc-telemost)\.patch|licenses/[\w.-]+|cores/(?:LICENSE[\w.-]*|NOTICE[\w.-]*|xray\.exe|sing-box\.exe|tun2proxy\.dll|zv-awg\.exe|olcrtc\.exe|wintun\.dll|zv-telemost\.exe|(?:olcrtc-linux-amd64|zv-telemost-linux-amd64|amneziawg-go)\.br))$') {
            throw "Unexpected file $relative in output"
        }
        $hashes[$relative] = (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant()
    }
    # Keep immutable build inputs separate from measurement reports and the final wrapper.
    $exe = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $folder 'zelenoglasska.exe'))
    if ($exe.FileVersion -ne "$version.0" -or $exe.ProductName -cne 'zelenoglasska') { throw 'Incorrect release metadata' }
    $manifest = Join-Path $folder 'SHA256SUMS.txt'
    @($hashes.GetEnumerator() | ForEach-Object { $_.Value + '  ' + $_.Key }) | Set-Content -LiteralPath $manifest -Encoding ascii
    $hashes['SHA256SUMS.txt'] = (Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
    [IO.Compression.ZipFile]::CreateFromDirectory($folder, $archive, [IO.Compression.CompressionLevel]::SmallestSize, $true)
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $prefix = [IO.Path]::GetFileName($folder) + '/'
        $count = 0
        foreach ($entry in $zip.Entries) {
            if (!$entry.FullName.StartsWith($prefix, [StringComparison]::Ordinal)) { throw 'ZIP directory mismatch' }
            $name = $entry.FullName.Substring($prefix.Length)
            $stream = $entry.Open()
            try { $sha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) } finally { $stream.Dispose() }
            if ($sha -ne $hashes[$name]) { throw "ZIP validation failed for $name" }
            $hashes.Remove($name)
            $count++
        }
        if ($hashes.Count -ne 0) { throw 'ZIP incomplete' }
    } finally { $zip.Dispose() }
    $digest = (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant()
    ($digest + '  ' + [IO.Path]::GetFileName($archive)) | Set-Content -Encoding ascii -LiteralPath ($archive + '.sha256')
    Write-Host "Verified $count entries. Archive $archive"
    Write-Host "SHA-256 $digest"
} finally { Pop-Location }
