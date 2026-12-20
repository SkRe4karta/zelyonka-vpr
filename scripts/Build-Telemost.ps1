#requires -Version 7.3
[CmdletBinding()]
param([string]$Output = (Join-Path $PSScriptRoot '../artifacts/cores'))
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ((go version) -ne 'go version go1.27.5 windows/amd64') { throw 'Use the pinned go1.27.5 toolchain on Windows x64.' }
$source = (Resolve-Path "$PSScriptRoot/../src/Zelyonka.Telemost").Path
$pins = Get-Content -Raw -LiteralPath "$PSScriptRoot/../src/Zelyonka.Core/CoreKit.cs"
$null = New-Item -ItemType Directory -Force $Output
$Output = (Resolve-Path -LiteralPath $Output).Path
$saved = @{}
foreach ($name in 'GOOS','GOARCH','GOAMD64','GOTOOLCHAIN','CGO_ENABLED','GOWORK') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
try {
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v1'
    $env:GOTOOLCHAIN = 'local'
    $env:CGO_ENABLED = '0'
    $env:GOWORK = 'off'
    go test -C $source '-mod=readonly' -count=1 ./...
    go vet -C $source '-mod=readonly' ./...
    foreach ($target in 'windows','linux') {
        $env:GOOS = $target
        $id = if ($target -eq 'windows') { 'Guest' } else { 'GuestServer' }
        $file = if ($target -eq 'windows') { 'zv-telemost.exe' } else { 'zv-telemost-linux-amd64' }
        $path = Join-Path $Output $file
        $stage = $path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
        try {
            go build -C $source '-mod=readonly' -trimpath '-buildvcs=false' -ldflags '-s -w' -o $stage .
            $hash = (Get-FileHash -LiteralPath $stage).Hash
            if ($pins -notmatch ('\['+$id+'\]\s*=\s*"'+$hash+'"')) { throw "Unexpected SHA-256 for $file" }
            Move-Item -LiteralPath $stage -Destination $path -Force
            Write-Host "Verified $file $hash"
        } finally {
            if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage }
        }
    }
    Copy-Item -LiteralPath "$source/LICENSE.upstream" -Destination "$Output/LICENSE-Telemost" -Force
} finally {
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key,$saved[$key]) }
}
