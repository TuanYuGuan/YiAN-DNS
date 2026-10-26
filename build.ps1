Set-Location $PSScriptRoot
$env:MAVEN_OPTS = "-Daether.syncContext.named.factory=noop"
mvn -s "$PSScriptRoot\maven-settings.xml" -B @args
$code = $LASTEXITCODE
$env:MAVEN_OPTS = $null
exit $code