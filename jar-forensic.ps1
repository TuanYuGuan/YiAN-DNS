$ErrorActionPreference = 'Stop'
$jar = Join-Path $PSScriptRoot 'dns-proxy\target\dns-proxy-1.2.0-Beta.3.jar'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [IO.Compression.ZipFile]::OpenRead($jar)

Write-Host '=== MANIFEST ==='
$m = $z.GetEntry('META-INF/MANIFEST.MF')
$mf = (New-Object IO.StreamReader($m.Open())).ReadToEnd()
$mf -split "`r?`n" | Where-Object { $_ -match 'Implementation-Version|Main-Class' }

Write-Host '=== WEB STATIC (bundle/robots/index.html) ==='
$z.Entries | Where-Object { $_.FullName -match '^static/' } | ForEach-Object {
    Write-Host ("{0}  {1}" -f $_.FullName, $_.Length)
}

function Get-EntryBytes($entry) {
    $ms = New-Object IO.MemoryStream
    $entry.Open().CopyTo($ms)
    return $ms.ToArray()
}

Write-Host '=== ZoneController.class export symbols ==='
$zc = $z.GetEntry('com/example/dns/web/controller/ZoneController.class')
$txt = [Text.Encoding]::ASCII.GetString((Get-EntryBytes $zc))
foreach ($needle in @('ZONE_EXPORT', '/api/v1/zones/export/{view}/{zoneName}', 'exportScopedZip', 'ZipOutputStream', 'exportAllZones')) {
    Write-Host ("{0} -> {1}" -f $needle, $txt.Contains($needle))
}

Write-Host '=== bundle export-copy (UTF8 needle) ==='
$js = $z.Entries | Where-Object { $_.FullName -match '^static/assets/index-.*\.js$' } | Select-Object -First 1
$bundle = [Text.Encoding]::UTF8.GetString((Get-EntryBytes $js))
foreach ($needle in @('ZONE_EXPORT_PLACEHOLDER_NO', '导出全部', '导出当前 Zone', '导出此视图', '/api/v1/zones/export')) {
    Write-Host ("{0} -> {1}" -f $needle, $bundle.Contains($needle))
}

Write-Host '=== robots.txt LF bytes ==='
$rb = $z.Entries | Where-Object { $_.FullName -match '^static/robots.txt$' } | Select-Object -First 1
if ($rb) {
    $bytes = Get-EntryBytes $rb
    Write-Host ("size={0} hasCR={1} sha256={2}" -f $bytes.Length, ($bytes -contains 13), ((Get-FileHash -InputStream ([IO.MemoryStream]::new($bytes)) -Algorithm SHA256).Hash.ToLower()))
} else {
    Write-Host 'ROBOTS_MISSING'
}
$z.Dispose()