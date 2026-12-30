param(
    [Parameter(Mandatory)][string]$GatewayName,
    [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$socket = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
try {
    if (-not $socket.ConnectAsync($GatewayName, $Port).Wait(6000)) {
        throw "The gateway $GatewayName did not answer on port $Port."
    }
    $socket.ReceiveTimeout = 6000
    $socket.SendTimeout = 6000
    # This connection only inspects the public certificate and sends no credentials.
    $inspect = [Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $certificate, $chain, $errors)
        $script:policyErrors = $errors
        $null -ne $certificate
    }
    $tls = [Net.Security.SslStream]::new($socket.GetStream(), $false, $inspect)
    try {
        # No revocation check: trust comes from the pinned fingerprint, and an unreachable CRL
        # endpoint can stall the handshake for ~10 s.
        $tls.AuthenticateAsClient($GatewayName, $null, [Security.Authentication.SslProtocols]::None, $false)
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($tls.RemoteCertificate)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $fingerprint = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
        $now = Get-Date
        @{
            fingerprint = $fingerprint
            subject = $cert.Subject
            issuer = $cert.Issuer
            expires = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
            validNow = ($cert.NotBefore -le $now -and $now -le $cert.NotAfter)
            nameMatches = -not ($policyErrors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)
            chainTrusted = -not ($policyErrors -band [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors)
        } | ConvertTo-Json -Compress
    } finally {
        $tls.Dispose()
    }
} finally {
    $socket.Dispose()
}
