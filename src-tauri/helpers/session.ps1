# The elevated Windows half of a WSL session. Started from the session folder through a UAC
# prompt (launch.ps1), or by the VPNMosaic helper service from the installation's own helpers
# folder with -Session naming the caller's session folder.
param([string]$Session = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$statusPath = Join-Path $Session 'status.txt'
$stopPath = Join-Path $Session 'stop'
$linuxStopPath = Join-Path $Session 'linux-stop'
$readyPath = Join-Path $Session 'linux-ready.txt'
$endingPath = Join-Path $Session 'linux-ending'
$endedPath = Join-Path $Session 'linux-ended'
$routes = @()
$planRoutes = @{}
$appliedPlan = ''
$dnsRule = $null
$child = $null
$failure = $null
$samlListener = $null
$samlWait = $null
$detecting = $false
$modePath = Join-Path $Session 'tunnel-mode.txt'
$modeAckPath = Join-Path $Session 'windows-mode.txt'
$linuxModePath = Join-Path $Session 'linux-mode.txt'
$fullRoutes = @()
$catchAll = $null
$appliedMode = 'split'
$splitDetail = ''
$chainRule = $null
$foundRule = $null
$sessionsPath = Split-Path -Parent $Session

function Set-Status($State, $Detail) {
    [IO.File]::WriteAllText($statusPath, "$State`n$Detail")
}

. (Join-Path $PSScriptRoot 'cleanup.ps1')

# Another VPN client (FortiClient, OpenVPN, WireGuard...) that carries all traffic owns the
# defaults: a full tunnel here would capture its traffic. Its default or half-default routes on
# an interface that is not WSL's, and is a tunnel adapter, give it away.
function Get-ForeignFullTunnel {
    $pattern = 'forti|vpn|tap-windows|tap0901|wintun|wireguard|anyconnect|cisco|pangp|palo ?alto|globalprotect|juniper|pulse|zscaler|sonicwall|check ?point|f5 |ppp'
    $tunnels = @{}
    foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        # FortiClient and others attach NDIS filters to every adapter (Wi-Fi included): those
        # entries describe the filter, not a tunnel.
        if ($adapter.Description -match 'Filter|Scheduler|Packet Driver' -or $adapter.OperationalStatus -ne 'Up') { continue }
        try { $index = $adapter.GetIPProperties().GetIPv4Properties().Index } catch { continue }
        if ("$($adapter.Name) $($adapter.Description)" -match $pattern -or
            $adapter.NetworkInterfaceType -in 'Ppp', 'Tunnel') { $tunnels[$index] = "$($adapter.Name) ($($adapter.Description))" }
    }
    $ours = @($script:fullRoutes | ForEach-Object { "$($_.DestinationPrefix)|$($_.InterfaceIndex)" })
    foreach ($route in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object DestinationPrefix -in '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1')) {
        if ("$($route.DestinationPrefix)|$($route.InterfaceIndex)" -in $ours) { continue }
        if ($route.DestinationPrefix -ne '0.0.0.0/0') { return "a route to $($route.DestinationPrefix) on interface $($route.InterfaceIndex)" }
        if ($tunnels.ContainsKey([int]$route.InterfaceIndex)) { return $tunnels[[int]$route.InterfaceIndex] }
    }
    return $null
}

# Windows publishes exactly what WSL published (linux-routes.txt): WSL leaves out planned ranges
# the VPN does not route, and the app re-plans while connected (merges, conflicts, new routes).
function Sync-Routes([switch]$Initial) {
    $listing = Join-Path $Session 'linux-routes.txt'
    $wanted = @()
    if (Test-Path -LiteralPath $listing) {
        $wanted = @([IO.File]::ReadAllLines($listing) | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    foreach ($prefix in @($script:planRoutes.Keys)) {
        if ($prefix -notin $wanted) {
            Remove-NetRoute -InputObject $script:planRoutes[$prefix] -Confirm:$false -ErrorAction SilentlyContinue
            $script:planRoutes.Remove($prefix)
        }
    }
    $added = @($wanted | Where-Object { -not $script:planRoutes.ContainsKey($_) })
    if ($added.Count) {
        # Default routes and a full tunnel's two halves cover everything: they are not collisions.
        $live = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
            Where-Object { $_.DestinationPrefix -notin '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1' -and
                -not ($_.NextHop -eq $nextHop.IPAddressToString -and $_.InterfaceIndex -eq $wslRoute.InterfaceIndex) } |
            ForEach-Object { @{ Prefix = $_.DestinationPrefix; Range = Get-CidrRange $_.DestinationPrefix } })
    }
    $skipped = @()
    foreach ($destination in $added) {
        $range = Get-CidrRange $destination
        $conflict = $live | Where-Object { $_.Range.Low -lt $range.High -and $range.Low -lt $_.Range.High } | Select-Object -First 1
        if ($conflict) {
            # At connect the user reviewed the plan: a new overlap means it is stale. While
            # connected, the app re-plans around it within seconds; skip until then.
            if ($Initial) { throw "Windows route $($conflict.Prefix) now overlaps $destination. Refresh the preview." }
            $skipped += $destination
            continue
        }
        $script:planRoutes[$destination] = New-NetRoute -PolicyStore ActiveStore -DestinationPrefix $destination `
            -NextHop $nextHop.IPAddressToString -InterfaceIndex $wslRoute.InterfaceIndex
    }
    # The crash cleanup (Clear-StaleWindowsObjects) removes exactly these.
    [IO.File]::WriteAllLines((Join-Path $Session 'windows-routes.txt'), [string[]]@($script:planRoutes.Keys))
    if ($skipped.Count) { Write-Host "Waiting for a new plan: $($skipped -join ', ') overlap other routes." }
}

# The DNS servers of the interface that holds the internet default route (not WSL's).
function Get-SystemDns {
    $default = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object InterfaceIndex -ne $wslRoute.InterfaceIndex | Sort-Object RouteMetric | Select-Object -First 1
    if (-not $default) { return @() }
    $servers = (Get-DnsClientServerAddress -InterfaceIndex $default.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    return @($servers | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -ne $nextHop.IPAddressToString -and $_ -notlike '127.*' } |
        Select-Object -First 3)
}

# The Windows hosts file comes first, also for clients that ask the relays directly: chain.py and
# dns.py answer its names from this copy (sessions/windows-hosts.txt) before any DNS server.
function Sync-HostsCopy {
    $source = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $copy = Join-Path $sessionsPath 'windows-hosts.txt'
    $text = ''
    if (Test-Path -LiteralPath $source) { $text = [IO.File]::ReadAllText($source) }
    $current = $null
    if (Test-Path -LiteralPath $copy) { $current = [IO.File]::ReadAllText($copy) }
    if ($current -cne $text) {
        $temporary = "$copy.tmp"
        [IO.File]::WriteAllText($temporary, $text, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $temporary -Destination $copy -Force
    }
}

# DNS chain: in split mode, names no VPN domain rule covers go to chain.py in WSL, which asks the
# system DNS first and the enabled VPNs second. The same catch-all rule lists the system DNS
# servers after it, so Windows still resolves if WSL or VPNMosaic is gone. Never while any VPN
# (this one or another session) is in full or learn mode: that VPN's own catch-all rule applies.
function Sync-ChainRule([switch]$Off) {
    $servers = @()
    $addressPath = Join-Path $Session 'chain-address.txt'
    $orderPath = Join-Path $sessionsPath 'dns-chain.json'
    if (-not $Off -and $script:appliedMode -eq 'split' -and (Test-Path -LiteralPath $addressPath) -and (Test-Path -LiteralPath $orderPath)) {
        $order = @()
        try { $order = @((Get-Content -LiteralPath $orderPath -Raw | ConvertFrom-Json).order) } catch { }
        $full = @(Get-ChildItem -LiteralPath $sessionsPath -Directory -ErrorAction SilentlyContinue | Where-Object {
            $mode = Join-Path $_.FullName 'windows-mode.txt'
            (Test-Path -LiteralPath $mode) -and ([IO.File]::ReadAllText($mode).Trim() -in 'full', 'learn')
        })
        $address = [IO.File]::ReadAllText($addressPath).Trim()
        if ($order.Count -and -not $full.Count -and $address -match '^\d{1,3}(\.\d{1,3}){3}$') {
            $system = @(Get-SystemDns)
            [IO.File]::WriteAllLines((Join-Path $sessionsPath 'system-dns.txt'), [string[]]$system)
            $servers = @($address) + $system
        }
    }
    $current = if ($script:chainRule) { @($script:chainRule.NameServers) -join ',' } else { '' }
    if ($current -eq ($servers -join ',')) { return }
    if ($script:chainRule) {
        Remove-DnsClientNrptRule -Name $script:chainRule.Name -Force -ErrorAction Stop
        $script:chainRule = $null
    }
    if ($servers.Count) {
        $script:chainRule = Add-DnsClientNrptRule -Namespace '.' -NameServers $servers `
            -DisplayName "VPNMosaic $($request.profile) chain" -PassThru
    }
    Clear-DnsClientCache
}

# Names the DNS chain found on this VPN alone (chain-names.txt, written by chain.py in WSL): an
# exact-name NRPT rule sends them straight to this VPN's relay. Behind the catch-all chain rule,
# Windows asks the system DNS servers too when the chain is slow, and caches their "no such name".
function Sync-FoundRule([switch]$Off) {
    $names = @()
    $listPath = Join-Path $Session 'chain-names.txt'
    $resolver = if ($request -and $request.dns -and $request.dns.address) { ($request.dns.address -split '/')[0] } else { '' }
    if (-not $Off -and $resolver -match '^\d{1,3}(\.\d{1,3}){3}$' -and (Test-Path -LiteralPath $listPath)) {
        $suffixes = @($request.dns.suffixes)
        $ours = if ($script:foundRule) { @($script:foundRule.Namespace) } else { @() }
        $taken = @(Get-DnsClientNrptRule | Where-Object { $_.Name -ne $script:foundRule.Name } | ForEach-Object { $_.Namespace })
        $names = @([IO.File]::ReadAllLines($listPath) | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object {
            $name = $_
            $name.Length -le 253 -and $name -match '^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))+$' -and
                -not ($suffixes | Where-Object { $name -eq $_ -or $name.EndsWith(".$_") }) -and
                ($ours -contains $name -or $taken -notcontains $name)
        } | Sort-Object -Unique | Select-Object -First 64)
    }
    $current = if ($script:foundRule) { @($script:foundRule.Namespace | Sort-Object) -join ',' } else { '' }
    if ($current -eq ($names -join ',')) { return }
    if ($script:foundRule) {
        Remove-DnsClientNrptRule -Name $script:foundRule.Name -Force -ErrorAction Stop
        $script:foundRule = $null
    }
    if ($names.Count) {
        $script:foundRule = Add-DnsClientNrptRule -Namespace $names -NameServers @($resolver) `
            -DisplayName "VPNMosaic $($request.profile) found" -PassThru
    }
    # Also drops the "no such name" Windows cached for them from the public DNS servers.
    Clear-DnsClientCache
}

function Remove-FullTunnel {
    if ($script:catchAll) {
        Remove-DnsClientNrptRule -Name $script:catchAll.Name -Force -ErrorAction Stop
        $script:catchAll = $null
        Clear-DnsClientCache
    }
    foreach ($route in $script:fullRoutes) { Remove-NetRoute -InputObject $route -Confirm:$false -ErrorAction Stop }
    $script:fullRoutes = @()
}

# split: only the planned routes. full: all Windows traffic through this VPN (0.0.0.0/1 and
# 128.0.0.0/1, more specific than any default route) and all DNS through its relay. learn: full,
# while WSL records the destinations and names for the app to suggest as split settings.
function Set-TunnelMode([string]$Mode) {
    if ($Mode -notin 'full', 'learn') { $Mode = 'split' }
    $note = ''
    if ($Mode -ne 'split' -and -not $script:fullRoutes.Count) {
        $taken = Get-ForeignFullTunnel
        if ($taken) {
            $Mode = 'split'
            $note = " Another VPN carries all traffic ($taken). Split tunnel keeps both working."
            [IO.File]::WriteAllText($modePath, 'split')
        } else {
            Sync-ChainRule -Off
            foreach ($half in '0.0.0.0/1', '128.0.0.0/1') {
                $script:fullRoutes += New-NetRoute -PolicyStore ActiveStore -DestinationPrefix $half `
                    -NextHop $nextHop.IPAddressToString -InterfaceIndex $wslRoute.InterfaceIndex
            }
            if ($request.dns) {
                try {
                    $script:catchAll = Add-DnsClientNrptRule -Namespace '.' -NameServers @(($request.dns.address -split '/')[0]) `
                        -DisplayName "VPNMosaic $($request.profile) full tunnel" -PassThru
                } catch {
                    $note = " Windows keeps its own DNS: $($_.Exception.Message)"
                }
            } else {
                $note = ' Windows keeps its own DNS.'
            }
            Clear-DnsClientCache
        }
    } elseif ($Mode -eq 'split' -and $script:fullRoutes.Count) {
        Remove-FullTunnel
    }
    $script:appliedMode = $Mode
    [IO.File]::WriteAllText($modeAckPath, $Mode)
    $detail = switch ($Mode) {
        'full' { 'All traffic and DNS go through this VPN.' }
        'learn' { 'All traffic goes through this VPN. Recording routes and names.' }
        default { $script:splitDetail }
    }
    Set-Status connected ($detail + $note)
}

function Get-CidrRange([string]$Cidr) {
    if ($Cidr -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
        throw "Invalid IPv4 route $Cidr."
    }
    $ip = [ipaddress]::Parse($Matches[1])
    $bits = [int]$Matches[2]
    if ($bits -gt 32) { throw "Invalid IPv4 prefix $Cidr." }
    $octets = $ip.GetAddressBytes()
    [array]::Reverse($octets)
    $start = [int64][BitConverter]::ToUInt32($octets, 0)
    $size = [int64]1 -shl (32 - $bits)
    if ($start % $size -ne 0) { throw "Route has host bits set: $Cidr." }
    return @{ Low = $start; High = $start + $size }
}

$guard = $null
try {
    $guard = [IO.File]::Open((Join-Path $Session 'session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    if (Test-Path -LiteralPath $stopPath) { return }
    $request = Get-Content -LiteralPath (Join-Path $Session 'request.json') -Raw | ConvertFrom-Json
    # Connection slots vpn1 to vpn250; the name goes into NRPT rule names and the WSL command line.
    if ("$($request.profile)" -cnotmatch '^vpn([1-9][0-9]{0,2})$' -or [int]$Matches[1] -gt 250) { throw 'Unknown VPN profile.' }
    if ($request.connection.kind -ceq 'openvpn') {
        if ($request.connection.ovpn.hash -cnotmatch '^[0-9a-f]{64}$' -or
            $request.connection.authentication -cne 'password') { throw 'Invalid OpenVPN profile.' }
    } elseif ($request.pin -cnotmatch '^[0-9a-f]{64}$') {
        throw 'The gateway certificate has not been approved.'
    }
    if ($request.connection.authentication -eq 'saml') {
        . (Join-Path $PSScriptRoot 'saml.ps1')
        $samlPort = [int]$request.connection.samlPort
        if ($samlPort -lt 1 -or $samlPort -gt 65535) { throw 'Invalid browser callback port.' }
        $samlListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $samlPort)
        $samlListener.ExclusiveAddressUse = $true
        try {
            $samlListener.Start()
        } catch {
            throw "Could not listen on Windows loopback port $samlPort. Close the other app using that port and reconnect."
        }
    }
    # The desktop app starts the WSL side (as WSL root, without a window) and relays its prompts
    # into its own UI. It answers windows-started with the process ID of that wsl.exe.
    $wsl = (Get-Command wsl.exe -CommandType Application | Select-Object -First 1).Source
    try { Sync-HostsCopy } catch { Write-Host "Could not copy the hosts file: $($_.Exception.Message)" }
    $pidPath = Join-Path $Session 'wsl-pid.txt'
    [IO.File]::WriteAllText((Join-Path $Session 'windows-started'), '')
    $waited = [Diagnostics.Stopwatch]::StartNew()
    while (-not $child) {
        if (Test-Path -LiteralPath $stopPath) { return }
        if (Test-Path -LiteralPath $pidPath) {
            $child = Get-Process -Id ([int]([IO.File]::ReadAllText($pidPath).Trim())) -ErrorAction SilentlyContinue
            if (-not $child) { throw 'The WSL tunnel stopped before it started. Check the session log in VPNMosaic.' }
        } elseif ($waited.Elapsed.TotalSeconds -ge 20) {
            throw 'VPNMosaic did not start the WSL tunnel. Keep the app open while connecting.'
        } else {
            Start-Sleep -Milliseconds 100
        }
    }
    if ($samlListener) {
        Set-Status starting 'Preparing browser sign-in.'
    } else {
        Set-Status starting 'Signing in to the VPN gateway.'
    }
    # Crash leftovers go while the user signs in: no route is installed before linux-ready.txt.
    # This also pays the slow first NetTCPIP and DnsClient calls off the critical path.
    try {
        Clear-StaleWindowsObjects (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $Session))) $Session
    } catch {
        Add-Content -LiteralPath (Join-Path $Session 'session.log') -Value "Could not remove objects left by an earlier session: $($_.Exception.Message)" -ErrorAction SilentlyContinue
    }
    $null = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $null = Get-DnsClientNrptRule -ErrorAction SilentlyContinue
    while (-not (Test-Path -LiteralPath $readyPath)) {
        if (Test-Path -LiteralPath $stopPath) { return }
        if ($child.HasExited -or (Test-Path -LiteralPath $endingPath)) {
            throw 'The WSL tunnel stopped before it was ready. Check the session log in VPNMosaic.'
        }
        if (-not $detecting -and (Test-Path -LiteralPath (Join-Path $Session 'detected.json'))) {
            $detecting = $true
            Set-Status starting 'Signed in. Planning routes.'
        }
        if ($samlListener) {
            if (-not $samlWait -and (Test-Path -LiteralPath (Join-Path $Session 'saml-ready'))) {
                Set-Status starting 'Complete VPN sign-in in your browser.'
                [IO.File]::WriteAllText((Join-Path $Session 'saml-browser'), '')
                $samlWait = [Diagnostics.Stopwatch]::StartNew()
            }
            if ($samlWait) {
                if (Test-Path -LiteralPath (Join-Path $Session 'saml-browser-failed')) {
                    throw 'Could not open the Windows default browser. Check the default HTTPS app and reconnect.'
                }
                if ($samlWait.Elapsed.TotalMinutes -ge 5) { throw 'Browser sign-in timed out. Connect again to retry.' }
                if ($samlListener.Pending()) {
                    $browser = $samlListener.AcceptTcpClient()
                    try {
                        $stream = $browser.GetStream()
                        try { $id = Read-SamlCallback $stream $samlPort } catch { $id = $null }
                        if (-not $id) {
                            Send-SamlResponse $stream '400 Bad Request' 'This request did not contain a valid VPN sign-in response.'
                        } else {
                            if (Test-Path -LiteralPath $stopPath) { return }
                            [IO.File]::WriteAllText((Join-Path $Session 'saml-start'), '')
                            try { $forwarded = Send-SamlToWsl $wsl $request.profile $samlPort $id } catch { $forwarded = $false }
                            $id = $null
                            if (-not $forwarded) {
                                Send-SamlResponse $stream '502 Bad Gateway' 'VPNMosaic could not deliver sign-in to the tunnel. Reconnect in the app.'
                                throw 'Could not deliver browser sign-in to OpenFortiVPN. Check the session log in VPNMosaic.'
                            }
                            Send-SamlResponse $stream '200 OK' 'Sign-in returned to VPNMosaic. Check the app for tunnel status. You can close this tab.'
                            $samlListener.Stop()
                            $samlListener = $null
                            Set-Status starting 'Waiting for the VPN tunnel.'
                        }
                    } finally {
                        $browser.Dispose()
                    }
                }
            }
        }
        Start-Sleep -Milliseconds 250
    }

    if ($child.HasExited -or (Test-Path -LiteralPath $endingPath)) {
        throw 'The WSL tunnel stopped before its Windows routes were installed.'
    }
    $nextHop = [ipaddress](Get-Content -LiteralPath $readyPath -Raw).Trim()
    if ($nextHop.AddressFamily -ne 'InterNetwork') { throw 'The WSL tunnel reported an invalid IPv4 next hop.' }
    $wslRoute = Find-NetRoute -RemoteIPAddress $nextHop.IPAddressToString |
        Where-Object { $_.DestinationPrefix -and $_.NextHop -eq '0.0.0.0' } | Select-Object -First 1
    if (-not $wslRoute) { throw "Windows cannot reach WSL directly at $nextHop." }

    # Auto-detection rewrites the mappings and DNS plan after the tunnel comes up.
    $request = Get-Content -LiteralPath (Join-Path $Session 'request.json') -Raw | ConvertFrom-Json
    # Check again after login: a route may have appeared since the UI preview.
    Sync-Routes -Initial
    # The tunnel's own transport must never enter a full tunnel (this one's or another profile's).
    $gatewayIp = [ipaddress](Get-Content -LiteralPath (Join-Path $Session 'gateway-ip.txt') -Raw).Trim()
    $gatewayPrefix = "$($gatewayIp.IPAddressToString)/32"
    $uplink = Find-NetRoute -RemoteIPAddress $gatewayIp.IPAddressToString | Where-Object { $_.DestinationPrefix } | Select-Object -First 1
    if (-not $uplink -or $uplink.InterfaceIndex -eq $wslRoute.InterfaceIndex) {
        $uplink = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0' |
            Where-Object InterfaceIndex -ne $wslRoute.InterfaceIndex | Sort-Object RouteMetric | Select-Object -First 1
    }
    if ($uplink -and $uplink.DestinationPrefix -ne $gatewayPrefix) {
        $routes += New-NetRoute -PolicyStore ActiveStore -DestinationPrefix $gatewayPrefix -NextHop $uplink.NextHop -InterfaceIndex $uplink.InterfaceIndex
        # Recorded so a crash can be cleaned up without touching another client's route.
        [IO.File]::WriteAllText((Join-Path $Session 'gateway-route.txt'), "$gatewayPrefix $($uplink.NextHop) $($uplink.InterfaceIndex)")
    }
    if ($request.dns -and @($request.dns.suffixes).Count) {
        $namespaces = @($request.dns.suffixes | ForEach-Object { $_; ".$_" })
        $configured = @(Get-DnsClientNrptRule | ForEach-Object { $_.Namespace })
        $effective = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object { $_.Namespace })
        foreach ($name in $namespaces) {
            if ($configured -contains $name -or $effective -contains $name) {
                throw "A Windows DNS policy already owns $name. Choose a different suffix or resolve the existing rule."
            }
        }
        $resolver = ($request.dns.address -split '/')[0]
        $dnsRule = Add-DnsClientNrptRule -Namespace $namespaces -NameServers @($resolver) -DisplayName "VPNMosaic $($request.profile)" -PassThru
        Clear-DnsClientCache
    }
    $splitDetail = if ($dnsRule) { 'Routes and split DNS active.' }
        elseif (@($request.mappings).Count) { 'Routes active.' }
        else { 'No routes yet. Use Full or Learn.' }
    Set-TunnelMode 'split'
    $planAck = Join-Path $Session 'linux-plan.txt'
    $foreignCheck = [Diagnostics.Stopwatch]::StartNew()
    $chainCheck = [Diagnostics.Stopwatch]::StartNew()
    try { Sync-ChainRule } catch { Write-Host "Could not set the DNS chain: $($_.Exception.Message)" }
    while (-not $child.HasExited -and -not (Test-Path -LiteralPath $stopPath) -and -not (Test-Path -LiteralPath $endingPath)) {
        $wanted = 'split'
        if (Test-Path -LiteralPath $modePath) { $wanted = ([IO.File]::ReadAllText($modePath)).Trim() }
        if ($wanted -notin 'full', 'learn') { $wanted = 'split' }
        $linuxMode = ''
        if (Test-Path -LiteralPath $linuxModePath) { $linuxMode = ([IO.File]::ReadAllText($linuxModePath)).Trim() }
        # Windows sends everything to WSL only once WSL took it on (it refuses a VPN without an
        # internet route, and falls back from learn to full when the learner fails).
        $target = if ($wanted -eq 'split') { 'split' } elseif ($linuxMode -in 'full', 'learn') { $linuxMode } else { $null }
        if ($target -and $target -ne $appliedMode) {
            try { Set-TunnelMode $target } catch { Set-Status connected "Could not switch the tunnel mode. $($_.Exception.Message)" }
        }
        if ($linuxMode -eq 'refused') {
            [IO.File]::WriteAllText($linuxModePath, 'split')
            Set-Status connected "$splitDetail This VPN has no internet route: staying in Split."
        }
        if (Test-Path -LiteralPath $planAck) {
            $version = [IO.File]::ReadAllText($planAck).Trim()
            if ($version -ne $appliedPlan) {
                try { Sync-Routes } catch { Write-Host "Could not apply the new route plan: $($_.Exception.Message)" }
                $appliedPlan = $version
                [IO.File]::WriteAllText((Join-Path $Session 'windows-plan.txt'), $version)
            }
        }
        # Every 2 s: the DNS chain follows mode changes (any session's), its settings and the system DNS.
        if ($chainCheck.Elapsed.TotalSeconds -ge 2) {
            $chainCheck.Restart()
            try { Sync-ChainRule } catch { Write-Host "Could not update the DNS chain: $($_.Exception.Message)" }
            try { Sync-FoundRule } catch { Write-Host "Could not update the DNS rule for names found on this VPN: $($_.Exception.Message)" }
            try { Sync-HostsCopy } catch { Write-Host "Could not copy the hosts file: $($_.Exception.Message)" }
        }
        # Every 10 s in full or learn mode: yield to another VPN client that took all traffic.
        if ($appliedMode -ne 'split' -and $foreignCheck.Elapsed.TotalSeconds -ge 10) {
            $foreignCheck.Restart()
            $taken = Get-ForeignFullTunnel
            if ($taken) {
                [IO.File]::WriteAllText($modePath, 'split')
                Set-TunnelMode 'split'
                Set-Status connected "$splitDetail Back to Split: another VPN carries all traffic ($taken)."
            }
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Path -LiteralPath $stopPath)) {
        throw 'The VPN disconnected.'
    }
} catch {
    $failure = $_.Exception.Message
    Write-Host $failure -ForegroundColor Red
} finally {
    if ($samlListener) { $samlListener.Stop() }
    if ($guard) {
        Set-Status stopping 'Disconnecting.'
        try { Sync-ChainRule -Off } catch { $failure = "Could not remove the DNS chain rule. $($_.Exception.Message)" }
        try { Sync-FoundRule -Off } catch { $failure = "Could not remove the DNS rule for names found on this VPN. $($_.Exception.Message)" }
        try {
            Remove-FullTunnel
        } catch {
            $failure = "Could not remove the full tunnel routes. $($_.Exception.Message)"
        }
        if (Test-Path -LiteralPath $modeAckPath) { Remove-Item -LiteralPath $modeAckPath -Force }
        if ($dnsRule) {
            try {
                Remove-DnsClientNrptRule -Name $dnsRule.Name -Force -ErrorAction Stop
                Clear-DnsClientCache
            } catch {
                $failure = "Could not remove the VPNMosaic DNS policy. $($_.Exception.Message)"
            }
        }
        $routesLeft = $false
        foreach ($route in @($routes) + @($planRoutes.Values)) {
            try {
                Remove-NetRoute -InputObject $route -Confirm:$false
            } catch {
                $routesLeft = $true
                $failure = "Could not remove $($route.DestinationPrefix). $($_.Exception.Message)"
            }
        }
        # Keep the records only when something is left for the next connection to clean.
        if (-not $routesLeft) {
            foreach ($record in 'gateway-route.txt', 'windows-routes.txt') {
                Remove-Item -LiteralPath (Join-Path $Session $record) -Force -ErrorAction SilentlyContinue
            }
        }
        if ($child -and -not $child.HasExited) {
            # Acknowledge route cleanup before WSL withdraws its routes.
            [IO.File]::WriteAllText($linuxStopPath, '')
            # Keep ownership of this session while an interactive sudo prompt or VPN process is open.
            while (-not $child.HasExited -and -not (Test-Path -LiteralPath $endedPath)) {
                Start-Sleep -Milliseconds 250
            }
        }
        if ($failure) { Set-Status failed $failure } else { Set-Status idle 'Disconnected.' }
        $guard.Dispose()
    }
}
