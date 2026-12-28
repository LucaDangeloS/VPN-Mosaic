# Tests the Windows side of browser SSO: parsing the IdP redirect to http://127.0.0.1:<port>/?id=...
# Run with Windows PowerShell (powershell.exe), which is what the elevated session helper uses.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\src-tauri\helpers\saml.ps1')

function Invoke-Callback([string]$Request) {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect([Net.IPAddress]::Loopback, $port)
        $bytes = [Text.Encoding]::ASCII.GetBytes(($Request -f $port))
        $client.GetStream().Write($bytes, 0, $bytes.Length)
        $server = $listener.AcceptTcpClient()
        try {
            $stream = $server.GetStream()
            $id = Read-SamlCallback $stream $port
            Send-SamlResponse $stream '200 OK' 'test'
            return $id
        } finally { $server.Dispose() }
    } finally {
        $client.Dispose()
        $listener.Stop()
    }
}

$crlf = "`r`n"
$cases = @(
    @{ Name = 'valid 127.0.0.1 callback'; Expect = 'Ab-12-cd'; Request = "GET /?id=Ab-12-cd HTTP/1.1${crlf}Host: 127.0.0.1:{0}${crlf}${crlf}" }
    @{ Name = 'valid localhost callback with extra query'; Expect = 'xyz'; Request = "GET /?id=xyz&foo=bar HTTP/1.1${crlf}Host: localhost:{0}${crlf}${crlf}" }
    @{ Name = 'foreign Host header'; Expect = $null; Request = "GET /?id=xyz HTTP/1.1${crlf}Host: evil.example:{0}${crlf}${crlf}" }
    @{ Name = 'duplicate Host header'; Expect = $null; Request = "GET /?id=xyz HTTP/1.1${crlf}Host: 127.0.0.1:{0}${crlf}Host: 127.0.0.1:{0}${crlf}${crlf}" }
    @{ Name = 'invalid id characters'; Expect = $null; Request = "GET /?id=a%22b HTTP/1.1${crlf}Host: 127.0.0.1:{0}${crlf}${crlf}" }
    @{ Name = 'POST instead of GET'; Expect = $null; Request = "POST /?id=xyz HTTP/1.1${crlf}Host: 127.0.0.1:{0}${crlf}${crlf}" }
)
$failed = 0
foreach ($case in $cases) {
    $got = Invoke-Callback $case.Request
    if ($got -ceq $case.Expect -or (-not $got -and -not $case.Expect)) {
        Write-Output "PASS: $($case.Name)"
    } else {
        Write-Output "FAIL: $($case.Name) (got '$got')"
        $failed++
    }
}
exit $failed
