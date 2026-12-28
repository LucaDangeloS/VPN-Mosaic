param([switch]$UseVpnDns)

$ErrorActionPreference = 'Stop'

# Read routing settings before launching WSL or requesting elevation.
$configPath = Join-Path $PSScriptRoot 'vpnrelay.local.json'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw 'Create vpnrelay.local.json with the VPN routes described in docs/guide.md.'
}
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$networks = @($config.networks)
$ipv4 = '(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}'
if ($null -eq $config.networks -or -not $networks.Count) {
    throw 'Set at least one IPv4 CIDR in the networks list.'
}
foreach ($network in $networks) {
    if ($network -isnot [string] -or $network -notmatch "\A($ipv4)/(?:[12]?[0-9]|3[0-2])\z" -or
        -not ($Matches[1] -as [ipaddress])) {
        throw 'Every entry in the networks list must be an IPv4 CIDR.'
    }
}
$dnsServers = @()
if ($UseVpnDns) {
    $dnsServers = @($config.dnsServers)
    if ($null -eq $config.dnsServers -or -not $dnsServers.Count) {
        throw 'Set at least one IPv4 address in the dnsServers list.'
    }
    foreach ($server in $dnsServers) {
        if ($server -isnot [string] -or $server -notmatch "\A$ipv4\z" -or -not ($server -as [ipaddress])) {
            throw 'Every entry in the dnsServers list must be an IPv4 address.'
        }
    }
}

$PSNativeCommandUseErrorActionPreference = $false

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $hostExe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    $arguments = '-NoExit -NoProfile -File "{0}"' -f $PSCommandPath
    if ($UseVpnDns) {
        $arguments += ' -UseVpnDns'
    }
    Start-Process -FilePath (Join-Path $PSHOME $hostExe) -ArgumentList $arguments -Verb RunAs -WorkingDirectory $PSScriptRoot
    return
}

$wsl = (Get-Command wsl.exe -CommandType Application | Select-Object -First 1).Source
$sessionDir = & $wsl --exec mktemp -d /tmp/vpnrelay.XXXXXXXX
if ($LASTEXITCODE -ne 0 -or @($sessionDir).Count -ne 1 -or $sessionDir -cnotmatch '^/tmp/vpnrelay\.[A-Za-z0-9]{8}$') {
    throw 'Could not create a VPNRelay session in the default WSL distribution.'
}

$addedRoutes = @()
$dnsToRestore = $null
$originalDns = @()
$vpnWindow = $null
$relayState = @()
try {
    & $wsl --exec touch -- "$sessionDir/status"
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not initialize the VPNRelay session status.'
    }

    Write-Host 'Complete VPN authentication in the WSL window. Waiting for the tunnel to come up...' -ForegroundColor Cyan
    $launch = @{
        FilePath = $wsl
        WorkingDirectory = $PSScriptRoot
        WindowStyle = 'Normal'
        PassThru = $true
        ArgumentList = @('--exec', 'bash', './forti_tunnel.sh', '--session-dir', $sessionDir) + $dnsServers
    }
    $vpnWindow = Start-Process @launch

    do {
        $relayState = @(& $wsl --exec cat -- "$sessionDir/status")
        if ($LASTEXITCODE -ne 0 -or $vpnWindow.HasExited -or $relayState[0] -in 'failed', 'closed') {
            throw 'The WSL tunnel stopped before it was ready. Check the WSL window for the OpenFortiVPN error.'
        }
        if ($relayState[0] -ne 'ready') {
            Start-Sleep -Seconds 1
        }
    } until ($relayState[0] -eq 'ready')

    $wslIp = $relayState[1] -as [ipaddress]
    if (-not $wslIp -or $wslIp.AddressFamily -ne 'InterNetwork') {
        throw 'VPNRelay could not determine the pre-tunnel WSL IPv4 address.'
    }
    $wslRoute = Find-NetRoute -RemoteIPAddress $wslIp.IPAddressToString |
        Where-Object { $_.DestinationPrefix -and $_.NextHop -eq '0.0.0.0' } |
        Select-Object -First 1
    if (-not $wslRoute) {
        throw "Windows cannot reach WSL directly at $wslIp. VPNRelay requires WSL NAT networking."
    }

    foreach ($network in $networks) {
        $routeParams = @{
            DestinationPrefix = $network
            InterfaceIndex = $wslRoute.InterfaceIndex
            NextHop = $wslIp.IPAddressToString
            PolicyStore = 'ActiveStore'
        }
        $addedRoutes += New-NetRoute @routeParams
        Write-Host "Routing $network via $wslIp." -ForegroundColor Green
    }

    if ($UseVpnDns) {
        $vpnDns = @($relayState | Select-Object -Skip 2)
        if ($vpnDns.Count -eq 0) {
            throw 'The WSL tunnel did not report any VPN DNS servers.'
        }
        $defaultRoute = Find-NetRoute -RemoteIPAddress '1.1.1.1' |
            Where-Object DestinationPrefix -eq '0.0.0.0/0' |
            Select-Object -First 1
        if (-not $defaultRoute) {
            throw 'Could not find the Windows default IPv4 route for VPN DNS.'
        }

        $adapter = Get-NetAdapter -InterfaceIndex $defaultRoute.InterfaceIndex -IncludeHidden
        $guid = ([guid]$adapter.InterfaceGuid).ToString('B')
        $interfaceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
        # Effective DNS from DHCP must be restored by resetting the override.
        $originalDns = @((Get-Item -LiteralPath $interfaceKey).GetValue('NameServer') -split '[,\s]+' |
            Where-Object { $_ })
        $dnsToRestore = Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4
        Set-DnsClientServerAddress -InputObject $dnsToRestore -ServerAddresses $vpnDns
        Clear-DnsClientCache
        Write-Host "Using VPN DNS on $($adapter.Name)." -ForegroundColor Green
    }

    Write-Host 'Press Enter to disconnect and restore Windows networking.' -ForegroundColor Cyan
    while (-not $vpnWindow.HasExited) {
        if ([Console]::IsInputRedirected) {
            [void][Console]::ReadLine()
            break
        }
        if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter') {
            break
        }
        $relayState = @(& $wsl --exec cat -- "$sessionDir/status")
        if ($LASTEXITCODE -ne 0 -or $relayState[0] -in 'failed', 'closed') {
            Write-Host 'The WSL tunnel ended.'
            break
        }
        Start-Sleep -Seconds 1
    }
} finally {
    if ($dnsToRestore) {
        try {
            if ($originalDns.Count -gt 0) {
                Set-DnsClientServerAddress -InputObject $dnsToRestore -ServerAddresses $originalDns
            } else {
                Set-DnsClientServerAddress -InputObject $dnsToRestore -ResetServerAddresses
            }
            Clear-DnsClientCache
        } catch {
            Write-Warning "Could not restore Windows DNS settings. $($_.Exception.Message)"
        }
    }
    foreach ($route in $addedRoutes) {
        try {
            Remove-NetRoute -InputObject $route -Confirm:$false
        } catch {
            Write-Warning "Could not remove the Windows route for $($route.DestinationPrefix). $($_.Exception.Message)"
        }
    }

    if ($vpnWindow -and -not $vpnWindow.HasExited -and $relayState[0] -notin 'failed', 'closed') {
        & $wsl --exec touch -- "$sessionDir/stop"
        if ($LASTEXITCODE -ne 0) {
            Write-Warning 'Could not request WSL tunnel shutdown. Close the WSL window to disconnect.'
        } else {
            if (-not $vpnWindow.WaitForExit(5000)) {
                Write-Warning 'WSL has not exited yet. Close the WSL window if it is still waiting for input.'
            }
        }
    }
    if ($null -eq $vpnWindow -or $vpnWindow.HasExited -or $relayState[0] -in 'failed', 'closed') {
        & $wsl --exec rm -f -- "$sessionDir/status" "$sessionDir/stop"
        & $wsl --exec rmdir -- $sessionDir
    }
}
