#requires -Version 7.3
[CmdletBinding()]
param([string]$Output = (Join-Path $PSScriptRoot '../artifacts/cores'),
      [string]$Cache = (Join-Path $PSScriptRoot '../artifacts/tun-deps-016'), [switch]$Offline)
$ErrorActionPreference = 'Stop'
foreach ($folder in $Cache,$Output) {
    if (!(Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
}
function Get-VerifiedAsset([string]$Name,[string]$Url,[string]$Hash) {
    $out = Join-Path $Cache $Name
    if (!(Test-Path -LiteralPath $out) -and !$Offline) { Invoke-WebRequest -Uri $Url -OutFile $out -TimeoutSec 120 }
    if ((Get-FileHash -LiteralPath $out).Hash -ne $Hash) { throw "Invalid release asset $Name" }
    return $out
}
function Copy-TunAsset([string]$Zip,[string]$Entry,[string]$Name,[string]$Sha) {
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $item = $archive.GetEntry($Entry)
        if (!$item -or $item.Length -gt 128MB) { throw "Missing or oversized $Name" }
        $inputStream = $item.Open()
        try {
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inputStream)) -ne $Sha) {
                throw "Invalid file hash for $Name"
            }
        } finally { $inputStream.Dispose() }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($item, (Join-Path $Output $Name), $true)
    } finally { $archive.Dispose() }
}
$sing = Get-VerifiedAsset 'sing-box.zip' 'https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip' 'd7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77'
$tun = Get-VerifiedAsset 'tun2proxy.zip' 'https://github.com/tun2proxy/tun2proxy/releases/download/v0.8.10/tun2proxy-x86_64-pc-windows-msvc.zip' '552e2057f1d7af6970fce0ffe83009ae691eae2bea80e6fca48bb45d07a6386e'
$license = Get-VerifiedAsset 'LICENSE' 'https://raw.githubusercontent.com/tun2proxy/tun2proxy/v0.8.10/LICENSE' '8CDDC80CCBBB14A8A3D7FEE1FC1795D7FCD647F4C7063AD95246F9FF24B407C7'
Copy-TunAsset $sing 'sing-box-1.14.10-windows-amd64/sing-box.exe' 'sing-box.exe' '60B7336156E510111D69EBE58A82D3CEF4F96450EE1C4AA65927BD2C4BF4F663'
Copy-TunAsset $sing 'sing-box-1.14.10-windows-amd64/LICENSE' 'LICENSE-sing-box' 'BB3805862B583AEE73AD6F7805EC634747A37257A637A3069857843F05EA589C'
Copy-TunAsset $tun 'tun2proxy.dll' 'tun2proxy.dll' '32B5A6BC2F06B675867F1F41C5A65DE2CD74EB06B467FEF37D57B7AD663A8FA7'
Copy-Item -LiteralPath $license -Destination (Join-Path $Output 'LICENSE-tun2proxy') -Force
