$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$adapters = @{}
Get-NetAdapter -IncludeHidden | ForEach-Object { $adapters[[int]$_.InterfaceIndex] = $_.InterfaceDescription }
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
    $description = $adapters[[int]$_.InterfaceIndex]
    @{
        prefix = $_.DestinationPrefix
        interface = if ($description) { "$($_.InterfaceAlias) ($description)" } else { $_.InterfaceAlias }
        nextHop = $_.NextHop
    }
})
ConvertTo-Json -InputObject $routes -Compress
