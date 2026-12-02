# Usage: .\scripts\start.ps1 [run|test]
# run (default) serves the local demo in the foreground.
# test runs the proxy suite, then a short smoke of the same demo flags.
param(
    [Parameter(Position = 0)]
    [ValidateSet('run', 'test')]
    [string]$Mode = 'run'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root
$Ucrt = 'C:\msys64\ucrt64\bin'
if (Test-Path -LiteralPath $Ucrt) {
    $env:PATH = $Ucrt + ';' + $env:PATH
}

function Invoke-Make {
    param([string[]]$MakeArgs)
    $Make = 'make'
    if (-not (Get-Command -Name $Make -ErrorAction SilentlyContinue)) {
        $Make = 'mingw32-make'
    }
    & $Make @MakeArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$Binary = Join-Path $Root 'server\src\http\wormhole.exe'

if ($Mode -eq 'run') {
    if (-not (Test-Path -LiteralPath $Binary)) {
        Invoke-Make -MakeArgs @('-C', 'server/src/http')
    }
    & $Binary --demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db wormhole.sqlite --web web
    exit $LASTEXITCODE
}

Invoke-Make -MakeArgs @('-C', 'server/src/http', 'test')

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('wormhole-smoke-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $Tmp | Out-Null
$Db = Join-Path $Tmp 'wormhole.sqlite'
$proc = $null
try {
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo.FileName = $Binary
    $proc.StartInfo.WorkingDirectory = $Root
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardError = $true
    $proc.StartInfo.CreateNoWindow = $true
    $proc.StartInfo.Arguments = "--demo --listen 127.0.0.1:8080 --public-origin http://127.0.0.1:8080 --db `"$Db`" --web web"
    if (-not $proc.Start()) {
        throw 'the server process did not start'
    }
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $ready = $false
    $deadline = (Get-Date).AddSeconds(30)
    $lineTask = $proc.StandardOutput.ReadLineAsync()
    while ((Get-Date) -lt $deadline) {
        if ($lineTask.IsCompleted) {
            $line = $lineTask.Result
            if ($null -eq $line) {
                break
            }
            if ($line -match '^listening ') {
                $ready = $true
                break
            }
            $lineTask = $proc.StandardOutput.ReadLineAsync()
            continue
        }
        if ($proc.HasExited) {
            if ($lineTask.Wait(500) -and $lineTask.Result -match '^listening ') {
                $ready = $true
            }
            break
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) {
        $errText = ''
        if ($stderrTask.Wait(1000)) {
            $errText = $stderrTask.Result
        }
        throw "server did not listen`n$errText"
    }

    function Get-Local([string]$Url) {
        $text = & curl.exe --noproxy '*' -fsS --path-as-is --max-time 5 $Url | Out-String
        if ($LASTEXITCODE -ne 0) {
            throw "request failed: $Url"
        }
        return $text
    }
    $Page = Get-Local 'http://127.0.0.1:8080/p/demo/https://fixture.local/page'
    if ($Page -notmatch 'fixture-ok' -or $Page -notmatch '/p/demo/https://fixture\.local/next') {
        throw 'fixture response was not rewritten'
    }
    $Js = Get-Local 'http://127.0.0.1:8080/backend.js'
    if ($Js -notmatch 'http://127\.0\.0\.1:8080') {
        throw 'backend.js did not publish the local origin'
    }
    Write-Output 'smoke ok'
}
finally {
    if ($proc -and -not $proc.HasExited) {
        try {
            $proc.Kill()
        }
        catch {
        }
        $proc.WaitForExit(5000) | Out-Null
    }
    if (Test-Path -LiteralPath $Tmp) {
        Remove-Item -LiteralPath $Tmp -Recurse -Force
    }
}
