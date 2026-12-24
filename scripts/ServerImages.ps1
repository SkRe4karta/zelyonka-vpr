# The original Linux image is pinned in the client. Check the same bytes
# before packing and again from the staged, compressed copy during release.
function Get-PinnedCores([string]$RepoRoot) {
    $src = [IO.File]::ReadAllText("$RepoRoot/src/Zelyonka.Core/CoreKit.cs")
    $cores = @{}
    foreach ($match in [regex]::Matches($src, '\[(\w+)\] = "([0-9A-F]{64})"')) {
        $id = $match.Groups[1].Value
        if ($src -cnotmatch ("\b" + $id + ' = "([a-z0-9.-]+)"')) { throw "Missing core name $id" }
        $name = $Matches[1]
        $size = if ($src -cmatch ("\b" + $id + ' => (\d+),')) { [int]$Matches[1] } else { 0 }
        $cores.Add($name, @{ Hash = $match.Groups[2].Value; ImageSize = $size })
    }
    if ($cores.Count -ne 10 -or $cores.Values.Where({ $_.ImageSize -gt 0 }).Count -ne 3) { throw 'Incomplete core pins' }
    return $cores
}

function Assert-ServerImage([string]$Path, $Pin) {
    $source = [IO.File]::OpenRead($Path)
    try {
        if ($source.Length -gt $Pin.ImageSize) { throw "Oversized compressed image $Path" }
        $decoder = [IO.Compression.BrotliStream]::new($source, [IO.Compression.CompressionMode]::Decompress)
        try {
            $data = [byte[]]::new($Pin.ImageSize)
            $decoder.ReadExactly($data, 0, $data.Length)
            if ($decoder.ReadByte() -ne -1 -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)) -cne $Pin.Hash) {
                throw "Invalid server image $Path"
            }
        } finally { $decoder.Dispose() }
    } finally { $source.Dispose() }
}

function Compress-ServerImages([string]$RepoRoot, [string]$Folder) {
    $pins = Get-PinnedCores $RepoRoot
    foreach ($name in $pins.Keys) {
        $pin = $pins[$name]
        if (!$pin.ImageSize) { continue }
        $raw = Get-Item -LiteralPath (Join-Path $Folder $name)
        if ($raw.LinkType -or $raw.Length -ne $pin.ImageSize -or (Get-FileHash -LiteralPath $raw.FullName).Hash -cne $pin.Hash) {
            throw "Unexpected server image $name"
        }
        $dest = $raw.FullName + '.br'
        $output = [IO.File]::Open($dest, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try {
            $options = if ('IO.Compression.BrotliCompressionOptions' -as [type]) {
                [IO.Compression.BrotliCompressionOptions]@{ Quality = 8 }
            } else { [IO.Compression.CompressionLevel]::Optimal }
            $encoder = [IO.Compression.BrotliStream]::new($output, $options, $true)
            try {
                $inputFile = $raw.OpenRead()
                try { $inputFile.CopyTo($encoder) } finally { $inputFile.Dispose() }
            } finally { $encoder.Dispose() }
        } finally { $output.Dispose() }
        Assert-ServerImage $dest $pin
        Remove-Item -LiteralPath $raw.FullName
        Write-Output "PASS  $name $($pin.ImageSize) -> $((Get-Item -LiteralPath $dest).Length) bytes"
    }
}
