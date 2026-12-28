function Read-SamlCallback([System.Net.Sockets.NetworkStream]$Stream, [int]$Port) {
    $buffer = New-Object byte[] 16384
    $length = 0
    $crlf = [string][char]13 + [char]10
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($length -lt $buffer.Length -and $deadline.ElapsedMilliseconds -lt 2000) {
        $Stream.ReadTimeout = [Math]::Max(1, 2000 - [int]$deadline.ElapsedMilliseconds)
        $received = $Stream.Read($buffer, $length, $buffer.Length - $length)
        if ($received -eq 0) { return }
        $length += $received
        $headers = [Text.Encoding]::ASCII.GetString($buffer, 0, $length)
        $end = $headers.IndexOf($crlf + $crlf, [StringComparison]::Ordinal)
        if ($end -lt 0) { continue }
        $lines = $headers.Substring(0, $end) -split '\r\n'
        if ($lines[0] -cnotmatch '\AGET /\?id=([A-Za-z0-9-]{1,950})(?:&[!-~]*)? HTTP/1\.[01]\z') { return }
        $id = $Matches[1]
        $hosts = @($lines | Where-Object { $_ -match '^Host:' })
        if ($hosts.Count -eq 1 -and $hosts[0] -match ('^Host:[ \t]*(127\.0\.0\.1|localhost):{0}[ \t]*$' -f $Port)) {
            return $id
        }
        return
    }
}

function Send-SamlResponse([System.Net.Sockets.NetworkStream]$Stream, [string]$Status, [string]$Message) {
    $body = "<!doctype html><meta charset=utf-8><title>VPNMosaic</title><p>$Message</p>" +
        "<script>history.replaceState(null, '', '/')</script>"
    $length = [Text.Encoding]::UTF8.GetByteCount($body)
    $headers = @(
        "HTTP/1.1 $Status"
        'Content-Type: text/html; charset=utf-8'
        "Content-Length: $length"
        'Cache-Control: no-store'
        'Referrer-Policy: no-referrer'
        'Connection: close'
        ''
        ''
    ) -join ([string][char]13 + [char]10)
    $bytes = [Text.Encoding]::UTF8.GetBytes($headers + $body)
    try {
        $Stream.WriteTimeout = 1000
        $Stream.Write($bytes, 0, $bytes.Length)
    } catch {
        # The browser can close the tab before the response is written.
    }
}

function Send-SamlToWsl([string]$Wsl, [string]$Profile, [int]$Port, [string]$Id) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Wsl
    $start.Arguments = "--user root --exec ip netns exec vpnrelay-$Profile python3 ./saml-callback.py $Port"
    # saml-callback.py lives in the session folder (session.ps1 sets $Session).
    $start.WorkingDirectory = $(if ($Session) { $Session } else { $PSScriptRoot })
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.WriteLine($Id)
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(15000)) {
            $process.Kill()
            return $false
        }
        return ($process.ExitCode -eq 0)
    } finally {
        $process.Dispose()
    }
}
