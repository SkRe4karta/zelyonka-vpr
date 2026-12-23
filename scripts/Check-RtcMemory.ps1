#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [ValidateRange(0,900)][int]$SoakSeconds = 0
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$sourceTree = (Resolve-Path -LiteralPath $Source).Path
$rev = git -C $sourceTree rev-parse HEAD
if ($rev -cnotin @('8e99b6fc6fe2d7ac4a57c82471a0ff6eb0060ec9','ff6a3511d89898098df9f4ca93edcefe468193e9')) {
    throw 'Expected a local olcRTC v0.18.0 or v0.19.0 checkout.'
}
git -C $sourceTree diff --quiet HEAD -- internal/e2e
$modified = git -C $sourceTree status --porcelain --untracked-files=no
if ($modified) { Write-Warning 'Tracked source changes are present. Results apply only to this working tree.' }
$testFile = Join-Path $sourceTree 'internal/e2e/tunnel_test.go'
$text = [IO.File]::ReadAllText($testFile)
$run = [guid]::NewGuid().ToString('N')
$cache = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '../.cache')).FullName
$testCopy = Join-Path $cache "rtc-$run-test.go"
$overlay = Join-Path $cache "rtc-$run.json"
$original = @{}
$tests = @(
    'TestBuiltInProviderTransportMatrixValidates','TestTransportCreatesAllProviderTransportCombinations',
    'TestTransportConnectsFastProviderTransportMatrix','TestClientServerSOCKSTunnelOverMemoryDatachannel',
    'TestFrequentReconnectsStillAllowNewSOCKSConnections','TestSupervisorFailoverProfilesReachWorkingSOCKS',
    'TestLargeTransferOverTunnel','TestClientServerSOCKSUDPOverMemoryVP8Channel',
    'TestClientServerSOCKSUDPBlocksPrivateTargetByDefault','TestSOCKSUDPAssociateIsRefusedWhenTheRelayIsOff',
    'TestMultiKeySecondRingKeyPairsAndRelays','TestMultiKeyUnknownKeyNeverPairs',
    'TestDeadLinkDetectionWindow','TestEndedCallbackStopsClientAndServer'
)

function Invoke-OfflineCases([string[]]$Names, [string[]]$Flags, [int]$TimeoutSeconds) {
    $filter = '^(' + ($Names -join '|') + ')$'
    $passed = [Collections.Generic.HashSet[string]]::new()
    go test -C $sourceTree "-overlay=$overlay" '-mod=readonly' -p 2 '-count=1' "-timeout=$($TimeoutSeconds)s" -run $filter -json ./internal/e2e -args @Flags |
        ForEach-Object {
            $entry = $_ | ConvertFrom-Json
            if ($entry.Action -eq 'pass' -and $entry.Test -cin $Names) {
                $null = $passed.Add($entry.Test)
                Write-Output "PASS $($entry.Test) $($entry.Elapsed)s"
            } elseif ($entry.Action -in 'fail','skip') {
                Write-Output "$($entry.Action.ToUpperInvariant()) $($entry.Test)"
            } elseif ($entry.Output -match '\[soak\] DONE transport=[a-z0-9]+ [a-z0-9A-Z= ./]+') {
                Write-Output $Matches[0]
            }
        }
    if ($passed.Count -ne $Names.Count) { throw 'Some requested olcRTC tests failed or did not run.' }
}

try {
    foreach ($pair in @{
        GOPROXY='off'; GOTOOLCHAIN='local'; GOWORK='off'; GOFLAGS='-buildvcs=false'; CGO_ENABLED='0'; GOMAXPROCS='2'
    }.GetEnumerator()) {
        $original[$pair.Key] = [Environment]::GetEnvironmentVariable($pair.Key)
        [Environment]::SetEnvironmentVariable($pair.Key, $pair.Value)
    }
    # Keep the upstream memory room but constrain the Pion test peer to
    # loopback IPv4. No changes to the checkout or distributed binaries.
    $setup = @'
    iceSettings := webrtc.SettingEngine{}
    iceSettings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
    iceSettings.SetIncludeLoopbackCandidate(true)
    iceSettings.SetIPFilter(func(ip net.IP) bool { return ip.Equal(net.IPv4(127,0,0,1)) })
    iceSettings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
    api := webrtc.NewAPI(
        webrtc.WithSettingEngine(iceSettings),
'@
    $text = $text.Replace('"github.com/pion/webrtc/v4"', ('"github.com/pion/webrtc/v4"' + [Environment]::NewLine + '"github.com/pion/ice/v4"'))
    $text = $text.Replace('api := webrtc.NewAPI(', $setup)
    if (!$text.Contains('WithSettingEngine(iceSettings)')) { throw 'Unrecognized Pion test setup.' }
    [IO.File]::WriteAllText($testCopy, $text)
    [IO.File]::WriteAllText($overlay, (@{Replace=@{$testFile=$testCopy}} | ConvertTo-Json -Compress))
    Write-Output "Testing olcRTC $rev with an in-memory meeting on 127.0.0.1"
    Invoke-OfflineCases $tests @('-olcrtc.deadlink') 240
    if ($SoakSeconds -gt 0) {
        $flags = @('-olcrtc.local-soak',"-olcrtc.local-soak-duration=$($SoakSeconds)s",'-olcrtc.local-soak-verify=true')
        Write-Output 'Loopback traffic with the upstream presets including the tile video codec'
        Invoke-OfflineCases @('TestLocalThroughputSoak') ($flags + '-olcrtc.local-soak-transport=all') (4*$SoakSeconds + 240)
        $qr = $text.Replace('Width:      1080,','Width:      1920,').Replace('QRSize:     512,','QRSize:     0,').Replace('Codec:      "tile",','Codec:      "qrcode",')
        if (!$qr.Contains('Codec:      "qrcode",')) { throw 'Missing video test options.' }
        [IO.File]::WriteAllText($testCopy, $qr)
        Write-Output 'Loopback traffic with the application QR video preset'
        Invoke-OfflineCases @('TestLocalThroughputSoak') ($flags + '-olcrtc.local-soak-transport=videochannel') ($SoakSeconds + 60)
    }
} finally {
    foreach ($pair in $original.GetEnumerator()) { [Environment]::SetEnvironmentVariable($pair.Key, $pair.Value) }
    foreach ($path in $overlay,$testCopy) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
    }
}
