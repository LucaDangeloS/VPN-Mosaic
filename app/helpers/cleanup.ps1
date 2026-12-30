# Removes Windows objects left by VPNMosaic sessions whose helper is gone (crash, kill, power loss):
# their DNS policies (which persist in the registry across reboots) and the routes they recorded.
# Live sessions of either app keep theirs. session.ps1 dot-sources this file before connecting;
# the desktop app runs it elevated with -Run when the user asks to remove leftovers.
# The helper service runs the installed copy and names where to report a failure (-Report).
# -UserToken: a handle to the caller's unelevated token, inherited from the helper service.
param([switch]$Run, [string]$Base, [string]$Report = (Join-Path $PSScriptRoot 'cleanup-failed.txt'), [long]$UserToken = 0)

# Only Windows' own modules: the default path starts with a folder the user can write to.
$env:PSModulePath = "$PSHOME\Modules"

# Session folders belong to the user, so any program of theirs can replace a file or folder there
# with a link. Elevated code touches them only as the unelevated user (when the helper service
# passed that identity): a redirected path then reaches nothing the user could not already change.
$script:user = if ($UserToken) { [Security.Principal.WindowsIdentity]::new([IntPtr]$UserToken) } else { $null }
function Invoke-AsUser([scriptblock]$Action) {
    if (-not $script:user) { return (& $Action) }
    $context = $script:user.Impersonate()
    # Collected first: nothing downstream may run while impersonating.
    try { $result = & $Action } finally { $context.Undo(); $context.Dispose() }
    return $result
}
function Test-File([string]$Path) { Invoke-AsUser { [IO.File]::Exists($Path) } }
# The whole text, or $null when the file is missing.
function Read-Text([string]$Path) {
    Invoke-AsUser {
        if ([IO.File]::Exists($Path)) {
            # The app and WSL may be replacing it right now.
            $reader = [IO.StreamReader]::new([IO.FileStream]::new($Path, 'Open', 'Read', 'ReadWrite, Delete'))
            try { $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
    }
}
function Write-Text([string]$Path, [string]$Text) { Invoke-AsUser { [IO.File]::WriteAllText($Path, $Text) } }
function Remove-File([string]$Path) { Invoke-AsUser { if ([IO.File]::Exists($Path)) { [IO.File]::Delete($Path) } } }

function Test-SessionLive([string]$Folder, [string]$Current) {
    if ($Current -and $Folder -eq $Current) { return $true }
    $lock = Join-Path $Folder 'session.lock'
    if (-not (Test-Path -LiteralPath $lock)) { return $false }
    try {
        ([IO.File]::Open($lock, 'Open', 'ReadWrite', 'None')).Dispose()
        return $false
    } catch {
        return $true
    }
}

function Get-SessionClaims([string]$Folder) {
    $claims = @{ Prefixes = @(); Hop = $null; Gateway = $null }
    $request = Join-Path $Folder 'request.json'
    if (Test-Path -LiteralPath $request) {
        try {
            $saved = Get-Content -LiteralPath $request -Raw | ConvertFrom-Json
            $claims.Prefixes = @($saved.mappings | ForEach-Object { if ($_.alias) { $_.alias } else { $_.original } })
            if ($saved.dns -and $saved.dns.address) { $claims.Prefixes += $saved.dns.address }
        } catch { }
    }
    $installed = Join-Path $Folder 'windows-routes.txt'
    if (Test-Path -LiteralPath $installed) {
        $claims.Prefixes += @([IO.File]::ReadAllLines($installed) | Where-Object { $_ -match '^\d+(\.\d+){3}/\d+$' })
    }
    $ready = Join-Path $Folder 'linux-ready.txt'
    if (Test-Path -LiteralPath $ready) { $claims.Hop = (Get-Content -LiteralPath $ready -Raw).Trim() }
    # "prefix next-hop interface-index" of the gateway route this session created itself.
    $gateway = Join-Path $Folder 'gateway-route.txt'
    if (Test-Path -LiteralPath $gateway) {
        $fields = (Get-Content -LiteralPath $gateway -Raw).Trim() -split ' '
        if ($fields.Count -eq 3) { $claims.Gateway = @{ Prefix = $fields[0]; Hop = $fields[1]; Index = [int]$fields[2] } }
    }
    $mode = Join-Path $Folder 'windows-mode.txt'
    if ((Test-Path -LiteralPath $mode) -and ((Get-Content -LiteralPath $mode -Raw).Trim() -in 'full', 'learn')) {
        $claims.Prefixes += '0.0.0.0/1', '128.0.0.0/1'
    }
    return $claims
}

# $Base is %LOCALAPPDATA%; $Current is the session folder that is starting now (or empty).
function Clear-StaleWindowsObjects([string]$Base, [string]$Current) {
    # Everything read from the session folders, gathered as the user.
    $records = Invoke-AsUser {
        $folders = @('local.vpnrelay.desktop', 'local.vpnrelay.desktop.dev') | ForEach-Object {
            Get-ChildItem -LiteralPath (Join-Path (Join-Path $Base $_) 'sessions') -Directory -ErrorAction SilentlyContinue
        }
        $live = @(); $stale = @()
        foreach ($folder in $folders) {
            if (Test-SessionLive $folder.FullName $Current) { $live += $folder } else { $stale += $folder }
        }
        # The app moves a profile's previous session records here before starting a new one.
        $previous = @($folders | ForEach-Object { Get-Item -LiteralPath (Join-Path $_.FullName 'previous') -ErrorAction SilentlyContinue })
        $stale += $previous
        $others = @($live | Where-Object { $_.FullName -ne $Current })
        @{
            Others = @($others | ForEach-Object { @{ Name = $_.Name; Claims = Get-SessionClaims $_.FullName } })
            Stale = @($stale | ForEach-Object { @{ Path = $_.FullName; Claims = Get-SessionClaims $_.FullName } })
            Previous = @($previous | ForEach-Object FullName)
        }
    }
    $liveProfiles = @($records.Others | ForEach-Object { $_.Name })
    foreach ($rule in @(Get-DnsClientNrptRule | Where-Object { $_.DisplayName -match '^VPN(Mosaic|Relay) vpn[1-9][0-9]{0,2}( |$)' })) {
        $owner = ($rule.DisplayName -split ' ')[1]
        if ($owner -notin $liveProfiles) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
    }
    $claimed = @($records.Others | ForEach-Object {
        $_.Claims.Prefixes
        if ($_.Claims.Gateway) { $_.Claims.Gateway.Prefix }
    })
    foreach ($folder in $records.Stale) {
        $claims = $folder.Claims
        # A session never creates a default route, so a record naming one is not ours to act on.
        $targets = @($claims.Prefixes + '0.0.0.0/1', '128.0.0.0/1') | Where-Object { $_ -and $_ -ne '0.0.0.0/0' -and $_ -notin $claimed }
        if ($claims.Hop) {
            Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
                Where-Object { $_.NextHop -eq $claims.Hop -and $_.DestinationPrefix -in $targets } |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        }
        $gateway = $claims.Gateway
        if ($gateway -and $gateway.Prefix -match '/32$' -and $gateway.Prefix -notin $claimed) {
            Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix $gateway.Prefix -ErrorAction SilentlyContinue |
                Where-Object { $_.NextHop -eq $gateway.Hop -and $_.InterfaceIndex -eq $gateway.Index } |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        }
        # Stale sessions keep only their status for the app; their claims are now released.
        foreach ($name in 'linux-ready.txt', 'gateway-route.txt', 'windows-mode.txt', 'windows-routes.txt') {
            try { Remove-File (Join-Path $folder.Path $name) } catch { }
        }
    }
    Invoke-AsUser {
        foreach ($folder in $records.Previous) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

if ($Run) {
    try {
        Clear-StaleWindowsObjects $Base ''
        Clear-DnsClientCache
    } catch {
        Write-Text $Report $_.Exception.Message
        exit 1
    }
}
