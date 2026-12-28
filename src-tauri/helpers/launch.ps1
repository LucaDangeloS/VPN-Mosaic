# -Started: the VPNMosaic helper service already started the elevated half; only the browser
# sign-in is left to this (unelevated) script, so the browser opens with the person's profile.
param([switch]$Started)
$ErrorActionPreference = 'Stop'
$statusPath = Join-Path $PSScriptRoot 'status.txt'
$worker = $null
try {
    $connection = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'request.json') -Raw | ConvertFrom-Json).connection
    if (-not $Started) {
        $script = Join-Path $PSScriptRoot 'session.ps1'
        $arguments = '-NoProfile -File "{0}"' -f $script
        $worker = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -PassThru
    }
} catch {
    [IO.File]::WriteAllText($statusPath, "failed`nWindows elevation was cancelled or failed.")
    return
}
function Test-WorkerRunning {
    if ($worker) { return -not $worker.HasExited }
    # Started by the helper service: running while the session says it is starting.
    $state = (Get-Content -LiteralPath $statusPath -TotalCount 1 -ErrorAction SilentlyContinue)
    return $state -eq 'starting'
}

if ($connection.authentication -ne 'saml') { return }
$browserPath = Join-Path $PSScriptRoot 'saml-browser'
$stopPath = Join-Path $PSScriptRoot 'stop'
while ((Test-WorkerRunning) -and -not (Test-Path -LiteralPath $stopPath)) {
    if (Test-Path -LiteralPath $browserPath) {
        try {
            $port = [int]$connection.port
            if ($connection.host -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or
                $port -lt 1 -or $port -gt 65535) { throw 'Invalid VPN gateway.' }
            $url = 'https://{0}:{1}/remote/saml/start?redirect=1' -f $connection.host, $port
            Start-Process -FilePath $url
        } catch {
            [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'saml-browser-failed'), '')
        }
        break
    }
    Start-Sleep -Milliseconds 250
}
