$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root
$Ucrt = 'C:\msys64\ucrt64\bin'
if (Test-Path -LiteralPath $Ucrt) {
    $env:PATH = $Ucrt + ';' + $env:PATH
}
$Binary = Join-Path $Root 'server\src\http\wormhole.exe'
if (-not (Test-Path -LiteralPath $Binary)) {
    $Make = 'make'
    if (-not (Get-Command -Name $Make -ErrorAction SilentlyContinue)) {
        $Make = 'mingw32-make'
    }
    & $Make -C server/src/http
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
& $Binary --demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db wormhole.sqlite --web web
exit $LASTEXITCODE
