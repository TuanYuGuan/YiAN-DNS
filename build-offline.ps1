$ErrorActionPreference = "Continue"
$root = $PSScriptRoot
$javac = "javac"
$env:JAVA_TOOL_OPTIONS = ""

$modules = @(
    @{ name = "dns-server-api"; deps = @() },
    @{ name = "dns-core";       deps = @("dns-server-api") },
    @{ name = "plugin-api";     deps = @("dns-server-api") },
    @{ name = "config";         deps = @() },
    @{ name = "logging";        deps = @() },
    @{ name = "metrics";        deps = @() },
    @{ name = "filter-engine";  deps = @("dns-server-api", "dns-core") },
    @{ name = "upstream-resolver"; deps = @("dns-server-api") },
    @{ name = "cache";          deps = @("dns-server-api") },
    @{ name = "dns-proxy";      deps = @("dns-server-api", "dns-core", "plugin-api", "filter-engine", "upstream-resolver", "cache", "logging", "metrics", "config") },
    @{ name = "web-admin";      deps = @("dns-server-api", "config", "metrics", "filter-engine", "dns-core", "cache") }
)

$outRoot = Join-Path $root "out"
if (Test-Path $outRoot) { Remove-Item $outRoot -Recurse -Force }
New-Item -ItemType Directory -Path $outRoot | Out-Null

$failed = $false
foreach ($m in $modules) {
    $name = $m.name
    $srcDir = Join-Path $root "$name\src\main\java"
    $outDir = Join-Path $outRoot "$name\classes"
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null

    $sources = Get-ChildItem -Path $srcDir -Recurse -Filter *.java | Select-Object -ExpandProperty FullName
    if (-not $sources) {
        Write-Host "SKIP $name (no sources)"
        continue
    }

    $cpParts = @()
    foreach ($d in $m.deps) {
        $cpParts += (Join-Path $outRoot "$d\classes")
    }
    $cp = $cpParts -join ";"

    $argList = @("--release", "21", "-encoding", "UTF-8", "-d", $outDir)
    if ($cp) { $argList += @("-classpath", $cp) }
    $argList += $sources

    $compileOutput = & $javac @argList 2>&1 | Where-Object { $_ -notmatch "Picked up JAVA_TOOL_OPTIONS" }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAIL $name"
        $compileOutput | ForEach-Object { Write-Host $_ }
        $failed = $true
        break
    }
    Write-Host "OK   $name ($($sources.Count) files)"
}

if ($failed) { exit 1 }
Write-Host "ALL MODULES COMPILED OK"