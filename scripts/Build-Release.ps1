#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Portable,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}$')][string]$Label
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use PowerShell 7 x64 on Windows.' }
$repo = (Resolve-Path -LiteralPath "$PSScriptRoot/..").Path
$portable = (Resolve-Path -LiteralPath $Portable).Path
$props = ([xml](Get-Content -Raw -LiteralPath "$repo/Directory.Build.props")).Project.PropertyGroup
$v = $props.VersionPrefix
$display = $v + $(if ($props.VersionSuffix) { '-' + $props.VersionSuffix } else { '' })
if ($display -cnotmatch '^\d+\.\d+\.\d+(-rc\.\d+)?$') { throw 'Unexpected release version' }
$exe = 'zelenoglasska.exe'
$zip = "zelenoglasska-$display-Windows-x64.zip"
$setup = "zelenoglasska-Setup-$display.exe"
$out = if ($Label) { "$repo/artifacts/$Label" } else { "$repo/Release" }
if (Test-Path -LiteralPath $out) { throw 'Destination exists. Select a fresh label.' }
$work = (New-Item -ItemType Directory -Path "$repo/artifacts/package-$([guid]::NewGuid().ToString('N'))").FullName
$stage = Join-Path $work 'zelenoglasska'
$null = New-Item -ItemType Directory -Path $stage
$hashes = [Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
function Get-Digest([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
function Add-Checked([string]$Source,[string]$Relative,[string]$Digest) {
    if ($Relative -cnotmatch '^(?:zelenoglasska\.exe|(?:README|THIRD-PARTY|CHANGELOG|RELEASE_NOTES|TEST_REPORT|PROTOCOLS_REPORT|PERFORMANCE_REPORT|COMMITS)\.md|scripts/(?:xray-awg|olcrtc-telemost)\.patch|licenses/[a-zA-Z0-9._-]+\.(?:txt|TXT|md)|licenses/microsoft.windowsdesktop.app.runtime.win-x64-LICENSE|cores/(?:LICENSE(?:-(?:Wintun|Telemost|olcRTC|tun2proxy|sing-box|amneziawg-go))?|NOTICE-(?:olcRTC|Go\.txt)|xray\.exe|sing-box\.exe|tun2proxy\.dll|zv-awg\.exe|olcrtc\.exe|wintun\.dll|olcrtc-linux-amd64|zv-telemost\.exe|zv-telemost-linux-amd64|amneziawg-go))$' -or
        $Relative.Contains('..') -or !$names.Add($Relative)) { throw "Unexpected or duplicate entry $Relative" }
    $sourceFile = Get-Item -LiteralPath $Source
    if ($sourceFile.LinkType -or $sourceFile.PSIsContainer -or $sourceFile.Length -eq 0 -or
        $sourceFile.Length -gt 140MB -or (Get-Digest $Source) -ne $Digest) { throw "Invalid release input $Relative" }
    $dest = Join-Path $stage $Relative
    $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $dest))
    [IO.File]::Copy($sourceFile.FullName,$dest,$false)
    if ((Get-Digest $dest) -ne $Digest) { throw "Copy failed $Relative" }
    $hashes.Add($Relative,$Digest.ToUpperInvariant())
}
function Write-Manifest([string]$Path) {
    $rows = foreach ($pair in $hashes.GetEnumerator()) { $pair.Value.ToLowerInvariant() + '  ' + $pair.Key }
    [IO.File]::WriteAllLines($Path,[string[]]$rows,[Text.Encoding]::ASCII)
}
function Confirm-Tree([string]$Directory) {
    $seen = 0
    foreach ($item in (Get-ChildItem -LiteralPath $Directory -Recurse -File -Force)) {
        $rel = [IO.Path]::GetRelativePath($Directory,$item.FullName).Replace('\','/')
        if (!$hashes.ContainsKey($rel) -or (Get-Digest $item.FullName) -cne $hashes[$rel]) { throw "Digest mismatch $rel" }
        $seen++
    }
    if ($seen -ne $hashes.Count) { throw 'File missing after extraction' }
    Write-Output "PASS  $seen expected files and SHA-256 values"
}
foreach ($line in Get-Content -LiteralPath (Join-Path $portable 'SHA256SUMS.txt')) {
    if ($line -cnotmatch '^([0-9a-f]{64})  (\S+)$') { throw 'Invalid portable manifest' }
    $key=$Matches[2]; $digest=$Matches[1]
    if ($key -eq 'README.md') { continue }
    Add-Checked (Join-Path $portable $key) $key $digest
}
$pins = [IO.File]::ReadAllText("$repo/src/Zelyonka.Core/CoreKit.cs")
foreach ($match in [regex]::Matches($pins, '\[(\w+)\] = "([0-9A-F]{64})"')) {
    $id = $match.Groups[1].Value
    if ($pins -cnotmatch ("\b" + $id + ' = "([a-z0-9.-]+)"')) { throw 'Missing core name' }
    if ($hashes["cores/"+$Matches[1]] -cne $match.Groups[2].Value) { throw "Mismatched or missing $id" }
}
if ($hashes.Keys.Where({$_ -like 'cores/*' -and $_ -notmatch 'cores/(LICENSE|NOTICE)'}).Count -ne 10) { throw 'Incomplete cores' }
foreach ($doc in 'README.md','CHANGELOG.md','RELEASE_NOTES.md','TEST_REPORT.md','docs/PROTOCOLS_REPORT.md','docs/PERFORMANCE_REPORT.md','COMMITS.md') {
    $source = Join-Path $repo $doc
    Add-Checked $source ([IO.Path]::GetFileName($doc)) (Get-Digest $source)
}
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo("$stage/$exe")
if ($info.ProductName -cne 'zelenoglasska' -or $info.FileVersion -cne "$v.0" -or $info.ProductVersion.Split('+')[0] -cne $display) {
    throw 'Wrong application metadata'
}
# Only the explicit release documentation, pinned engines and notices can enter the package.
foreach ($path in $hashes.Keys) {
    if ($path -match '^(?:.*\.(?:exe|dll)|cores/(?:amneziawg-go|olcrtc-linux-amd64|zv-telemost-linux-amd64))$') { continue }
    $contents = [IO.File]::ReadAllText((Join-Path $stage $path))
    if ($contents -match '(?i)([a-z]:[\\/]Users[\\/]|BEGIN [A-Z ]*PRIVATE KEY|(?:vless|vmess|olcrtc|hysteria2|hy2|trojan|ss)://\S+|https?://telemost\.yandex\.ru/j/[0-9]+|\b(?:access_token|token|secret|password)\s*[:=]\s*[a-z0-9+/=_-]{8,})') {
        throw "Sensitive text detected in $path"
    }
}
Write-Manifest "$stage/SHA256SUMS.txt"
$hashes.Add('SHA256SUMS.txt',(Get-Digest "$stage/SHA256SUMS.txt"))
Confirm-Tree $stage
$archive = Join-Path $work $zip
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$archive,[IO.Compression.CompressionLevel]::Optimal,$true)
$zipHash = Get-Digest $archive
$unpack = Join-Path $work 'unpacked'
[IO.Compression.ZipFile]::ExtractToDirectory($archive,$unpack)
Confirm-Tree "$unpack/zelenoglasska"
$lines = foreach ($entry in $hashes.GetEnumerator()) { '        {"' + $entry.Key + '","' + $entry.Value + '"},' }
$code = @"
using System.Collections.Generic;
using System.Reflection;
[assembly: AssemblyVersion("$v.0")]
[assembly: AssemblyFileVersion("$v.0")]
[assembly: AssemblyInformationalVersion("$display")]
internal static class Package {
    public const string Version = "$display";
    public const string ArchiveHash = "$zipHash";
    public static readonly Dictionary<string,string> Files = new Dictionary<string,string> {
$($lines -join [Environment]::NewLine)
    };
}
"@
[IO.File]::WriteAllText("$work/Package.cs",$code)
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$installer = Join-Path $work $setup
Push-Location $work
try {
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /debug- /warnaserror+ /codepage:65001 /utf8output `
        /r:System.Windows.Forms.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:Microsoft.CSharp.dll `
        "/win32icon:$repo\src\Zelyonka.Windows\Assets\zelyonka.ico" "/win32manifest:$repo\src\Zelyonka.Windows\app.manifest" `
        "/resource:$zip,payload.zip" "/out:$setup" "$repo\tools\Setup\Setup.cs" Package.cs
} finally { Pop-Location }
$setupInfo=[Diagnostics.FileVersionInfo]::GetVersionInfo($installer)
if ($setupInfo.FileVersion -ne "$v.0" -or $setupInfo.ProductVersion -cne $display) { throw 'Invalid installer metadata.' }
Add-Type -AssemblyName System.Drawing
foreach ($program in "$stage/$exe",$installer) {
    $icon = [Drawing.Icon]::ExtractAssociatedIcon($program)
    if (!$icon) { throw 'Missing application icon.' }
    $icon.Dispose()
}
Write-Host 'PASS  EXE and installer product version, file version and icons'
# Use only the bundled runtime in a fresh extraction directory. Changes to
# environment variables are limited to this verification process and children.
$before=@{}
try {
    foreach ($pair in @{PATH="$env:SystemRoot/System32;$env:SystemRoot";DOTNET_ROOT="$work/no-runtime";
        DOTNET_ROOT_X64="$work/no-runtime";DOTNET_MULTILEVEL_LOOKUP='0';DOTNET_DISABLE_GUI_ERRORS='1';
        DOTNET_BUNDLE_EXTRACT_BASE_DIR="$work/runtime";DOTNET_CLI_HOME="$work/cli"}.GetEnumerator()) {
        $before[$pair.Key]=[Environment]::GetEnvironmentVariable($pair.Key)
        [Environment]::SetEnvironmentVariable($pair.Key,$pair.Value)
    }
    # Include spaces, Cyrillic and deep nesting to exercise the longest licence name.
    $testInstall = Join-Path $work 'install-test/проверка установки Windows'
    & "$PSScriptRoot/Invoke-IsolatedCheck.ps1" -Executable $installer -Mode '--verify-package' -OutputDirectory $testInstall
    Confirm-Tree "$testInstall/zelenoglasska/$display"
    # A previous installation with unknown content must remain untouched.
    # Only the installer runs. The placeholder is an inert text file in a new tree.
    $conflict = Join-Path $work 'install-refusal'
    $other = (New-Item -ItemType Directory -Path "$conflict/zelenoglasska/$display").FullName
    $placeholder = (New-Item -ItemType File -Path "$other/$exe" -Value 'unrecognized test file').FullName
    $original = Get-Digest $placeholder
    $refusal = [Zelyonka.IsolatedCheck]::Run($installer, '--verify-package', $conflict, 90)
    if ($refusal -ne 11 -or (Get-Digest $placeholder) -cne $original -or
        @(Get-ChildItem -LiteralPath $conflict -File -Recurse -Force).Count -ne 1) {
        throw 'Installer did not preserve the unknown file in the simulated installation.'
    }
    Write-Host 'PASS  installer rejects a conflicting destination without overwriting its contents'
    foreach ($folder in "$unpack/zelenoglasska","$testInstall/zelenoglasska/$display") {
        & "$PSScriptRoot/Check-Desktop.ps1" -Executable "$folder/$exe" -Loopback
    }
    Confirm-Tree "$unpack/zelenoglasska"
    Confirm-Tree "$testInstall/zelenoglasska/$display"
} finally { foreach ($key in $before.Keys) { [Environment]::SetEnvironmentVariable($key,$before[$key]) } }
$hashes.Remove('SHA256SUMS.txt') | Out-Null
$hashes.Add($zip,$zipHash)
$hashes.Add($setup,(Get-Digest $installer))
[IO.File]::Move($archive,"$stage/$zip")
[IO.File]::Move($installer,"$stage/$setup")
Write-Manifest "$stage/SHA256SUMS.txt"
$hashes.Add('SHA256SUMS.txt',(Get-Digest "$stage/SHA256SUMS.txt"))
Confirm-Tree $stage
[IO.Directory]::Move($stage,$out)
# Only discard the isolated test copies after both deliverables have passed
# verification and have left the scratch tree. Keep failed runs for inspection.
$scratch = Get-Item -LiteralPath $work
$artifacts = Get-Item -LiteralPath "$repo/artifacts"
if ($artifacts.LinkType -or $scratch.LinkType -or $scratch.Parent.FullName -ne $artifacts.FullName -or
    $scratch.Name -cnotmatch '^package-[0-9a-f]{32}$' -or
    (Get-ChildItem -LiteralPath $work -Force | Where-Object Name -NotIn 'Package.cs','runtime','install-test','install-refusal','unpacked') -or
    (Get-ChildItem -LiteralPath $work -Recurse -Force -Attributes ReparsePoint)) {
    Write-Warning "Unexpected content in $work. Skipping cleanup."
} else {
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
Write-Output "PASS  $display at $out"
