#requires -Version 7.3
[CmdletBinding()]
param(
    [string]$Guard = (Join-Path $PSScriptRoot '../src/Zelyonka.Windows/Networking/WfpGuard.cs'),
    [string]$Header
)
$ErrorActionPreference = 'Stop'
# Fixed offline fixture extracted from Microsoft's numeric DEFINE_GUID declarations.
# https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/fwpmu.h
# -Header optionally compares the fixture with a local copy of the SDK header.
$reference = @(
    'Connect4 FWPM_LAYER_ALE_AUTH_CONNECT_V4 c38d57d1-05a7-4c33-904f-7fbceee60e82'
    'Connect6 FWPM_LAYER_ALE_AUTH_CONNECT_V6 4a72393b-319f-44bc-84c3-ba54dcb3b6b4'
    'Flags FWPM_CONDITION_FLAGS 632ce23b-5167-435c-86d7-e903684aa80c'
    'Protocol FWPM_CONDITION_IP_PROTOCOL 3971ef2b-623e-4f9a-8cb1-6e79b806b9a7'
    'LocalPort FWPM_CONDITION_IP_LOCAL_PORT 0c1ba1af-5765-453f-af22-a8f791ac775b'
    'RemotePort FWPM_CONDITION_IP_REMOTE_PORT c35a604d-d22b-4e1a-91b4-68f674ee674b'
    'RemoteAddress FWPM_CONDITION_IP_REMOTE_ADDRESS b235ae9a-1d64-49b8-a44c-5ff3d9095045'
    'AppId FWPM_CONDITION_ALE_APP_ID d78e1e87-8644-4ea5-9437-d809ecefc971'
    'LocalInterface FWPM_CONDITION_IP_LOCAL_INTERFACE 4cd62a49-59c3-4969-b7f3-bda5d32890a4'
    'NextHop FWPM_CONDITION_IP_NEXTHOP_INTERFACE 93ae8f5b-7f6f-4719-98c8-14e97429ef04'
)
$source = Get-Content -LiteralPath $Guard -Raw
$actual = @{}
foreach ($m in [regex]::Matches($source, 'static\s+readonly\s+Guid\s+(\w+)\s*=\s*new\("([a-fA-F0-9-]+)"\)')) {
    $actual.Add($m.Groups[1].Value, [Guid]::ParseExact($m.Groups[2].Value,'D'))
}
if ($Header) { $sdk = Get-Content -LiteralPath $Header -Raw }
$problems = @()
foreach ($row in $reference) {
    $field,$name,$expected = $row.Split(' ')
    if ($Header) {
        $definition = [regex]::Match($sdk, 'DEFINE_GUID\(\s*' + $name + ',\s*([^)]+)\)')
        if (!$definition.Success) { throw "SDK definition not found for $name" }
        $parts = $definition.Groups[1].Value.Split(',') | ForEach-Object { [Convert]::ToUInt32($_.Trim(),16) }
        if ($parts.Count -ne 11) { throw "Unexpected SDK definition for $name" }
        $fromSdk = '{0:x8}-{1:x4}-{2:x4}-{3:x2}{4:x2}-{5:x2}{6:x2}{7:x2}{8:x2}{9:x2}{10:x2}' -f $parts
        if ($fromSdk -cne $expected) { throw "Check the offline SDK fixture for $name" }
    }
    if ($actual[$field] -ne [guid]$expected) { $problems += "$field ($name)" }
}
if ($problems.Count) { throw ('Invalid Windows Filtering Platform keys: ' + ($problems -join ', ')) }
if ($actual.Count -ne $reference.Count) { throw 'Update the Windows Filtering Platform key coverage.' }
Write-Output "PASS  WFP $($reference.Count) Windows SDK layer and condition keys"
