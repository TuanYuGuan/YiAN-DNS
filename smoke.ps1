$ErrorActionPreference = "Continue"
$env:JAVA_TOOL_OPTIONS = ""
$root = $PSScriptRoot
$repo = Join-Path $root ".m2\repository"

$moduleClasses = @(
    "dns-server-api", "dns-core", "plugin-api", "config", "logging",
    "metrics", "filter-engine", "upstream-resolver", "cache", "dns-proxy"
) | ForEach-Object { Join-Path $root "$_\target\classes" }

$jars = @(
    (Join-Path $repo "dnsjava\dnsjava\3.6.1\dnsjava-3.6.1.jar"),
    (Join-Path $repo "org\slf4j\slf4j-api\1.7.36\slf4j-api-1.7.36.jar")
)

$missing = @($moduleClasses + $jars) | Where-Object { -not (Test-Path $_) }
if ($missing) {
    Write-Host "缺少构件，请先运行 build.ps1 package:"
    $missing | ForEach-Object { Write-Host "  $_" }
    exit 2
}

$cp = ($moduleClasses + $jars) -join ";"
$out = Join-Path $root "tools\smoke\classes"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Path $out -Force | Out-Null

& javac -encoding UTF-8 -cp $cp -d $out (Join-Path $root "tools\smoke\DnsCoreSmoke.java") 2>&1 |
    Where-Object { $_ -notmatch "Picked up JAVA_TOOL_OPTIONS" }
if ($LASTEXITCODE -ne 0) {
    Write-Host "smoke compile FAILED"
    exit 1
}

& java -cp "$out;$cp" DnsCoreSmoke 2>&1 |
    Where-Object { $_ -notmatch "Picked up JAVA_TOOL_OPTIONS" }
exit $LASTEXITCODE