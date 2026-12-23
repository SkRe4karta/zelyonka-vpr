#requires -Version 7.3
[CmdletBinding()]
param(
    [string]$Work = (Join-Path $env:LOCALAPPDATA 'zelyonka-vpr-build'),
    [string]$Output = (Join-Path $PSScriptRoot '../artifacts/cores')
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$env:CGO_ENABLED = "0"
$env:GOTOOLCHAIN = "local"
$env:GOARCH = "amd64"
$env:GOOS = "windows"
$env:GOAMD64 = "v1"
if ((go version) -ne 'go version go1.27.5 windows/amd64') { throw 'Use the pinned go1.27.5 toolchain on Windows x64.' }
$path = Join-Path $Work ([guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Force $path,$Output
$Output = (Resolve-Path $Output).Path
$src = Join-Path $PSScriptRoot '../src/Zelyonka.Core/CoreKit.cs'
function Get-PinnedSource([string]$Repo,[string]$Name,[string]$Tag,[string]$Revision,[string]$Crlf) {
    $target = Join-Path $path $Name
    git clone -c "core.autocrlf=$Crlf" --quiet --depth=1 --branch $Tag --single-branch "https://github.com/$Repo.git" $target
    if ((git -C $target rev-parse HEAD) -cne $Revision) { throw "Unexpected commit for $Repo" }
}
Get-PinnedSource 'ghostlane-project/olcrtc' 'olcrtc' 'v0.19.0' 'ff6a3511d89898098df9f4ca93edcefe468193e9' 'false'
Get-PinnedSource 'amnezia-vpn/amneziawg-go' 'amneziawg-go' 'v3.1.20261116' '08fe3d33bbb116be09a6183d02609311b8b0c9e8' 'true'
Get-PinnedSource 'XTLS/Xray-core' 'xray' 'v26.11.9' '676eaf66f8f05d4d558ee7a74b4736623d3feeb9' 'false'
$archive = Join-Path $path 'xray.zip'
Invoke-WebRequest -Uri 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip' -OutFile $archive
if ((Get-FileHash $archive).Hash -ne '1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d') { throw 'Invalid Xray release digest' }
$stage = Join-Path $path 'out'
$null = New-Item -ItemType Directory -Path $stage
tar.exe -xf $archive -C $stage xray.exe wintun.dll LICENSE-Wintun LICENSE
Copy-Item -LiteralPath "$path\olcrtc\LICENSE" -Destination "$stage\LICENSE-olcRTC"
Copy-Item -LiteralPath "$path\olcrtc\NOTICE" -Destination "$stage\NOTICE-olcRTC"
Copy-Item -LiteralPath "$path\amneziawg-go\LICENSE" -Destination "$stage\LICENSE-amneziawg-go"
git -C "$path\olcrtc" apply --check "$PSScriptRoot\olcrtc-telemost.patch"
git -C "$path\olcrtc" apply "$PSScriptRoot\olcrtc-telemost.patch"
go test -C "$path\olcrtc" -mod=readonly ./internal/transport/vp8channel ./internal/engine/goolom
git -C "$path\xray" apply --check "$PSScriptRoot\xray-awg.patch"
git -C "$path\xray" apply "$PSScriptRoot\xray-awg.patch"
$null = New-Item -ItemType Directory "$path\olcrtc\cmd\zv-verify"
Copy-Item -LiteralPath "$PSScriptRoot\verify-olcrtc.go" -Destination "$path\olcrtc\cmd\zv-verify\main.go"
function Build-Transport([string]$Folder,[string]$Package,[string]$Target) {
    go build -C "$path\$Folder" '-mod=readonly' -trimpath '-buildvcs=false' -ldflags '-s -w' -o $Target $Package
}
Build-Transport 'xray' './main' "$stage\zv-awg.exe"
Build-Transport 'xray' "$PSScriptRoot\verify-wire.go" "$path\zv-pair.exe"
Build-Transport 'xray' "$PSScriptRoot\verify-transport.go" "$path\zv-loopback.exe"
Build-Transport 'xray' "$PSScriptRoot\verify-ssh.go" "$path\zv-ssh.exe"
Build-Transport 'olcrtc' './cmd/olcrtc' "$stage\olcrtc.exe"
Build-Transport 'olcrtc' './cmd/zv-verify' "$path\zv-verify.exe"
$env:GOOS = 'linux'
try {
    Build-Transport 'olcrtc' './cmd/olcrtc' "$stage\olcrtc-linux-amd64"
    Build-Transport 'amneziawg-go' '.' "$stage\amneziawg-go"
} finally { $env:GOOS = 'windows' }
$pins = Get-Content -Raw -LiteralPath $src
$expected = @{Xray='xray.exe'; Wintun='wintun.dll'; Awg='zv-awg.exe'; Rtc='olcrtc.exe'; RtcServer='olcrtc-linux-amd64'; AwgServer='amneziawg-go'}
foreach ($id in $expected.Keys) {
    $name = $expected[$id]
    $hash = (Get-FileHash -LiteralPath (Join-Path $stage $name)).Hash
    if ($pins -notmatch ('\['+$id+'\]\s*=\s*"'+$hash+'"')) { throw "Unexpected SHA-256 for $name. Check compiler, source and line endings." }
}
& "$PSScriptRoot\Build-Telemost.ps1" -Output $stage
& "$PSScriptRoot\Collect-GoNotices.ps1" -Cores $stage
& "$PSScriptRoot\Prepare-Tun.ps1" -Output $stage
Copy-Item -Path "$stage\*" -Destination $Output -Force
Copy-Item -LiteralPath "$path\zv-verify.exe" -Destination (Join-Path $Output '..\zv-verify.exe') -Force
Copy-Item -LiteralPath "$path\zv-pair.exe" -Destination (Join-Path $Output '..\zv-pair.exe') -Force
Copy-Item -LiteralPath "$path\zv-loopback.exe" -Destination (Join-Path $Output '..\zv-loopback.exe') -Force
Copy-Item -LiteralPath "$path\zv-ssh.exe" -Destination (Join-Path $Output '..\zv-ssh.exe') -Force
Write-Host "Verified Windows amd64 and Linux amd64 transports in $Output"
