[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?$')]
    [string]$Name,
    # The connection's slot (vpn1, vpn2, ...): its session folder name.
    [ValidatePattern('^vpn[1-9][0-9]{0,2}$')]
    [string]$Profile = 'vpn1',
    [switch]$Dev
)

$ErrorActionPreference = 'Stop'
$hostname = $Name.TrimEnd('.')
$hostsPath = Join-Path $env:SystemRoot 'System32/drivers/etc/hosts'
$hostsAddresses = @(Get-Content -LiteralPath $hostsPath | ForEach-Object {
    $record = (($_ -split '#', 2)[0]).Trim() -split '\s+'
    if ($record.Count -gt 1 -and ($record[1..($record.Count - 1)] | Where-Object { $_.TrimEnd('.') -eq $hostname })) {
        $address = $null
        if ([ipaddress]::TryParse($record[0], [ref]$address)) {
            $address.IPAddressToString
        }
    }
})
Write-Output "Active Windows hosts entries for $hostname"
if ($hostsAddresses.Count) {
    Write-Output $hostsAddresses
    Write-Output 'Windows resolver and selected routes'
    try {
        [Net.Dns]::GetHostAddresses($hostname) | ForEach-Object {
            $address = $_.IPAddressToString
            $route = Find-NetRoute -RemoteIPAddress $address -ErrorAction SilentlyContinue |
                Where-Object DestinationPrefix | Select-Object -First 1
            [pscustomobject]@{
                Address = $address
                DestinationPrefix = $route.DestinationPrefix
                InterfaceAlias = $route.InterfaceAlias
                NextHop = $route.NextHop
            }
        } | Format-Table
    } catch {
        Write-Output $_.Exception.GetBaseException().Message
    }
} else {
    Write-Output 'None'
}

$identifier = if ($Dev) { 'local.vpnrelay.desktop.dev' } else { 'local.vpnrelay.desktop' }
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $identifier
$session = Join-Path $root "sessions/$Profile"
$status = Join-Path $session 'status.txt'
if (-not (Test-Path -LiteralPath $status) -or (Get-Content -LiteralPath $status -TotalCount 1) -ne 'connected') {
    Write-Output "Connect $Profile in $identifier to run the relay and upstream checks."
    return
}

$request = Get-Content -Raw -LiteralPath (Join-Path $session 'request.json') | ConvertFrom-Json
if (-not $request.dns) { throw 'Split DNS is disabled on this session.' }
$belongs = @($request.dns.suffixes | Where-Object { $hostname -eq $_ -or $hostname.EndsWith(".$_", [StringComparison]::OrdinalIgnoreCase) })
if ($belongs.Count -eq 0) { throw "$hostname is outside the DNS suffixes for $Profile." }
$resolver = ([ipaddress]($request.dns.address -split '/')[0]).IPAddressToString
$windowsAddress = (Find-NetRoute -RemoteIPAddress $resolver -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
$namespace = "vpnrelay-$Profile"
$wsl = (Get-Command wsl.exe -CommandType Application | Select-Object -First 1).Source

Write-Output "Windows DNS policy for $Profile"
$policies = @(Get-DnsClientNrptRule | Where-Object {
        $_.DisplayName -in @("VPNMosaic $Profile", "VPNRelay $Profile") -and $_.NameServers -contains $resolver
})
$policies | Format-List Namespace, NameServers

if ($windowsAddress) {
    Write-Output 'Relay return route to the Windows source address'
    & $wsl --user root --exec ip -n $namespace -4 route get $windowsAddress from $resolver
}

if (-not $hostsAddresses.Count -and $policies.Count) {
    Write-Output 'Windows lookup through its normal resolver'
    try {
        Resolve-DnsName -Name $hostname -Type A -DnsOnly -QuickTimeout |
            Format-Table Name, Type, IPAddress, NameHost
    } catch {
        Write-Output $_.Exception.Message
    }
} elseif (-not $hostsAddresses.Count) {
    Write-Output "No VPNMosaic DNS policy for $resolver. Skipping the system lookup."
}

Write-Output "DNS-only Windows lookup through relay $resolver (hosts file skipped)"
try {
    Resolve-DnsName -Name $hostname -Server $resolver -Type A -DnsOnly -NoHostsFile -QuickTimeout |
        Format-Table Name, Type, IPAddress, NameHost
} catch {
    Write-Output $_.Exception.Message
}

foreach ($server in $request.dns.servers) {
    $upstream = ([ipaddress]$server).IPAddressToString
    Write-Output "Direct lookup through VPN nameserver $upstream"
    & $wsl --user root --exec ip netns exec $namespace dig "+time=2" "+tries=1" "+noall" "+comments" "+answer" "@$upstream" $hostname A
    if ($LASTEXITCODE -eq 127) {
        Write-Output 'The direct nameserver check requires dig from the WSL dnsutils package.'
        break
    }
}
