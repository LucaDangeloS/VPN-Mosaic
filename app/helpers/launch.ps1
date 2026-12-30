# Asks Windows for approval and starts the elevated half of a WSL session. Only used when the
# helper service did not start it. The app opens the browser for browser sign-in.
$ErrorActionPreference = 'Stop'
try {
    $arguments = '-NoProfile -File "{0}"' -f (Join-Path $PSScriptRoot 'session.ps1')
    Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden
} catch {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'status.txt'), "failed`nWindows elevation was cancelled or failed.")
}
