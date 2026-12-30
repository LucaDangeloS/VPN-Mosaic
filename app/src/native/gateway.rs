//! Fortinet SSL VPN gateway client: TLS with the approved leaf certificate pinned (no CA store,
//! as in the WSL backend), the HTTP sign-in (password with optional one-time code, or browser
//! SAML), the tunnel configuration and the TLS stream that carries PPP.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring as provider, verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, String>;

/// Accepts exactly one leaf certificate, by SHA-256 of its DER bytes, and still checks that the
/// server holds its key (handshake signatures). CA chains and names are not consulted: the user
/// approved this leaf for this gateway, like OpenFortiVPN's --trusted-cert with an empty CA store.
#[derive(Debug)]
struct Pinned {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|byte| format!("{byte:02x}")).collect()
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref())[..] == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("The gateway certificate is not the approved one.".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// How the sign-in talks to the person: questions, progress and the browser.
pub trait Ui {
    fn ask(&mut self, question: &str) -> Result<String>;
    fn log(&mut self, line: &str);
    fn progress(&mut self, detail: &str);
    fn open_browser(&mut self, url: &str);
    fn cancelled(&self) -> bool;
}

pub struct Gateway {
    host: String,
    port: u16,
    address: SocketAddr,
    config: Arc<ClientConfig>,
    cookies: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn form(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(key, value)| format!("{key}={}", encode_component(value))).collect::<Vec<_>>().join("&")
}

pub fn encode_component(value: &str) -> String {
    value.bytes().map(|byte| match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
        _ => format!("%{byte:02X}"),
    }).collect()
}

/// The "ret=2,reqid=...,polid=..." answer of /remote/logincheck, as key/value pairs.
pub fn login_fields(body: &str) -> BTreeMap<String, String> {
    body.trim().split(',').filter_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        Some((key.trim().to_owned(), value.trim().to_owned()))
    }).collect()
}

impl Gateway {
    pub fn new(host: &str, port: u16, pin: &str) -> Result<Self> {
        if !valid_host(host) || port == 0 {
            return Err("Invalid VPN gateway.".into());
        }
        let mut fingerprint = [0u8; 32];
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("The approved certificate fingerprint is missing or invalid.".into());
        }
        for (index, byte) in fingerprint.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&pin[index * 2..index * 2 + 2], 16).map_err(|e| e.to_string())?;
        }
        let address = (host, port).to_socket_addrs().map_err(|error| format!("Could not resolve {host}: {error}"))?
            .find(SocketAddr::is_ipv4).ok_or_else(|| format!("{host} has no IPv4 address."))?;
        // ring builds with the MSVC toolchain alone; Fortinet gateways do not offer post-quantum groups.
        #[allow(deprecated)]
        let provider = Arc::new(provider::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
            .dangerous().with_custom_certificate_verifier(Arc::new(Pinned { fingerprint, provider }))
            .with_no_client_auth();
        Ok(Self { host: host.to_owned(), port, address, config: Arc::new(config), cookies: BTreeMap::new() })
    }

    pub fn gateway_ip(&self) -> Ipv4Addr {
        match self.address {
            SocketAddr::V4(v4) => *v4.ip(),
            SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }
    }

    fn open(&self) -> Result<StreamOwned<ClientConnection, TcpStream>> {
        let socket = TcpStream::connect_timeout(&self.address, Duration::from_secs(10))
            .map_err(|error| format!("Could not reach {}:{}: {error}", self.host, self.port))?;
        socket.set_nodelay(true).ok();
        socket.set_read_timeout(Some(Duration::from_secs(30))).ok();
        let name = ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
        let connection = ClientConnection::new(self.config.clone(), name).map_err(|e| e.to_string())?;
        Ok(StreamOwned::new(connection, socket))
    }

    fn cookie_header(&self) -> String {
        self.cookies.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ")
    }

    fn head(&self, method: &str, path: &str, body: &str, close: bool) -> String {
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Mozilla/5.0 SV1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nPragma: no-cache\r\nCache-Control: no-store, no-cache, must-revalidate\r\n",
            self.host, self.port);
        if !self.cookies.is_empty() {
            request.push_str(&format!("Cookie: {}\r\n", self.cookie_header()));
        }
        if method == "POST" {
            request.push_str(&format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", body.len()));
        }
        if close {
            request.push_str("Connection: close\r\n");
        }
        request.push_str("\r\n");
        request.push_str(body);
        request
    }

    pub fn request(&mut self, method: &str, path: &str, body: &str) -> Result<Response> {
        let mut stream = self.open()?;
        stream.write_all(self.head(method, path, body, true).as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| tls_error("send to the gateway", &error))?;
        let response = read_response(&mut stream)?;
        for (name, value) in &response.headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                if let Some((cookie, rest)) = value.split_once('=') {
                    let cookie_value = rest.split(';').next().unwrap_or_default().trim().to_owned();
                    let cookie = cookie.trim().to_owned();
                    if cookie_value.is_empty() || cookie_value == "\"\"" {
                        self.cookies.remove(&cookie);
                    } else if cookie.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        && cookie_value.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b';')
                    {
                        self.cookies.insert(cookie, cookie_value);
                    }
                }
            }
        }
        Ok(response)
    }

    pub fn signed_in(&self) -> bool {
        self.cookies.contains_key("SVPNCOOKIE")
    }

    /// Username and password, then a one-time code when the gateway asks for one.
    pub fn password_login(&mut self, username: &str, ui: &mut dyn Ui) -> Result<()> {
        let username = if username.trim().is_empty() {
            ui.ask("Username for VPN:")?.trim().to_owned()
        } else {
            username.to_owned()
        };
        let password = ui.ask("Password for VPN:")?;
        ui.progress("Signing in to the VPN gateway.");
        let body = form(&[("username", &username), ("credential", &password), ("realm", ""),
            ("ajax", "1"), ("redir", "/remote/index"), ("just_logged_in", "1")]);
        drop(password);
        let mut response = self.request("POST", "/remote/logincheck", &body)?;
        for _ in 0..3 {
            if self.signed_in() {
                return Ok(());
            }
            let fields = login_fields(&response.text());
            let ret = fields.get("ret").map(String::as_str).unwrap_or_default();
            if response.status != 200 || ret == "0" || (ret != "2" && !fields.contains_key("tokeninfo")) {
                return Err(match ret {
                    "0" | "" => "The gateway refused the username or password.".into(),
                    other => format!("The gateway refused the sign-in (code {other})."),
                });
            }
            let question = fields.get("chal_msg").filter(|text| !text.is_empty())
                .map(|text| format!("{}:", text.trim().trim_end_matches(':')))
                .unwrap_or_else(|| "Two-factor authentication token:".into());
            let code = ui.ask(&question)?;
            ui.progress("Checking the one-time code.");
            let mut second = vec![("username", username.as_str()), ("realm", ""), ("code", code.trim()), ("code2", "")];
            for key in ["reqid", "polid", "grp", "portal", "magic", "peer"] {
                if let Some(value) = fields.get(key) {
                    second.push((key, value.as_str()));
                }
            }
            response = self.request("POST", "/remote/logincheck", &form(&second))?;
        }
        Err("The gateway did not accept the one-time code.".into())
    }

    /// Browser sign-in: the gateway redirects the browser to a local callback with an id, which
    /// is exchanged for the session cookie. The callback is checked like the WSL backend's.
    pub fn saml_login(&mut self, port: u16, ui: &mut dyn Ui) -> Result<()> {
        let callback = Callback::listen(port)?;
        ui.progress("Complete VPN sign-in in your browser.");
        ui.open_browser(&saml_url(&self.host, self.port));
        let (id, mut socket) = callback.wait(&|| ui.cancelled())?;
        respond(&mut socket, "200 OK", "VPNMosaic received the sign-in. You can close this tab.");
        ui.progress("Signed in. Opening the tunnel.");
        self.request("GET", &format!("/remote/saml/auth_id?id={id}"), "")?;
        if !self.signed_in() {
            return Err("The gateway did not accept the browser sign-in.".into());
        }
        Ok(())
    }

    pub fn configuration(&mut self) -> Result<TunnelConfig> {
        // Some gateways prepare the tunnel only after the portal page was requested.
        let _ = self.request("GET", "/remote/fortisslvpn", "");
        let response = self.request("GET", "/remote/fortisslvpn_xml", "")?;
        if response.status != 200 {
            return Err(format!("The gateway did not send the tunnel settings (HTTP {}).", response.status));
        }
        TunnelConfig::parse(&response.text())
    }

    /// Opens the PPP tunnel on a fresh connection.
    pub fn tunnel(&self) -> Result<Tunnel> {
        let mut stream = self.open()?;
        stream.write_all(self.head("GET", "/remote/sslvpn-tunnel", "", false).as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| tls_error("open the tunnel", &error))?;
        let StreamOwned { conn, sock } = stream;
        sock.set_read_timeout(Some(Duration::from_millis(500))).ok();
        let writer = sock.try_clone().map_err(|e| e.to_string())?;
        Ok(Tunnel { conn: Mutex::new(conn), reader: sock, writer })
    }

    pub fn logout(&mut self) {
        if self.signed_in() {
            let _ = self.request("GET", "/remote/logout", "");
        }
    }
}

fn tls_error(action: &str, error: &std::io::Error) -> String {
    format!("Could not {action}: {error}")
}

/// Where a FortiGate starts a browser sign-in.
pub fn saml_url(host: &str, port: u16) -> String {
    format!("https://{host}:{port}/remote/saml/start?redirect=1")
}

/// The loopback listener a browser sign-in returns to. The native engine uses it for its own
/// sign-in, and the app for WSL sessions.
pub struct Callback {
    listener: TcpListener,
    port: u16,
}

impl Callback {
    pub fn listen(port: u16) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .map_err(|_| format!("Could not listen on Windows loopback port {port}. Close the other app using that port and reconnect."))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Self { listener, port })
    }

    /// The sign-in id, and the browser's connection to `respond` to.
    pub fn wait(self, cancelled: &dyn Fn() -> bool) -> Result<(String, TcpStream)> {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            if cancelled() {
                return Err("Cancelled.".into());
            }
            if Instant::now() > deadline {
                return Err("Browser sign-in timed out. Connect again to retry.".into());
            }
            match self.listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).ok();
                    socket.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    match read_callback(&mut socket, self.port) {
                        Some(id) => return Ok((id, socket)),
                        None => respond(&mut socket, "400 Bad Request", "This is not a VPN sign-in callback."),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(200)),
                Err(error) => return Err(format!("The browser callback failed: {error}")),
            }
        }
    }
}

fn read_callback(socket: &mut TcpStream, port: u16) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let started = Instant::now();
    while buffer.len() < 16384 && started.elapsed() < Duration::from_secs(2) {
        let count = socket.read(&mut chunk).ok().filter(|count| *count > 0)?;
        buffer.extend_from_slice(&chunk[..count]);
        let text = String::from_utf8_lossy(&buffer).into_owned();
        let Some(end) = text.find("\r\n\r\n") else { continue };
        return callback_id(&text[..end], port);
    }
    None
}

/// The id of a valid callback request head: one GET of /?id=..., one Host header naming this port.
pub fn callback_id(head: &str, port: u16) -> Option<String> {
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let rest = first.strip_prefix("GET /?id=")?;
    let (target, version) = rest.rsplit_once(' ')?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let (id, extra) = target.split_once('&').unwrap_or((target, ""));
    if id.is_empty() || id.len() > 950 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !extra.bytes().all(|b| (b'!'..=b'~').contains(&b))
    {
        return None;
    }
    let hosts: Vec<&str> = lines.filter(|line| line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:")).collect();
    let [host] = hosts[..] else { return None };
    let value = host[5..].trim_matches([' ', '\t']);
    (value == format!("127.0.0.1:{port}") || value == format!("localhost:{port}")).then(|| id.to_owned())
}

pub fn respond(socket: &mut TcpStream, status: &str, message: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><title>VPNMosaic</title><p>{message}</p><script>history.replaceState(null, '', '/')</script>");
    let head = format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n", body.len());
    let _ = socket.write_all(format!("{head}{body}").as_bytes());
}

fn read_response(stream: &mut impl Read) -> Result<Response> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        if buffer.len() > 65536 {
            return Err("The gateway sent oversized headers.".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("The gateway closed the connection.".into()),
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error) => return Err(tls_error("read the gateway's answer", &error)),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|line| line.split_whitespace().nth(1)).and_then(|code| code.parse().ok())
        .ok_or("The gateway sent an invalid HTTP answer.")?;
    let headers: Vec<(String, String)> = lines.filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        Some((name.trim().to_owned(), value.trim().to_owned()))
    }).collect();
    let header = |name: &str| headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str());
    let mut body = buffer[head_end + 4..].to_vec();
    let chunked = header("transfer-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    let length = header("content-length").and_then(|value| value.parse::<usize>().ok());
    loop {
        let complete = if chunked {
            body.windows(5).any(|window| window == b"0\r\n\r\n")
        } else {
            length.is_some_and(|length| body.len() >= length)
        };
        if complete || body.len() > 4 * 1024 * 1024 {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => body.extend_from_slice(&chunk[..count]),
            // A server that closes without TLS close_notify ends the body too.
            Err(_) if length.is_none() && !chunked => break,
            Err(error) => return Err(tls_error("read the gateway's answer", &error)),
        }
    }
    if chunked {
        body = dechunk(&body);
    } else if let Some(length) = length {
        body.truncate(length);
    }
    Ok(Response { status, headers, body })
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let Ok(size) = usize::from_str_radix(size_text.split(';').next().unwrap_or_default().trim(), 16) else { break };
        rest = &rest[line_end + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
    out
}

/// What /remote/fortisslvpn_xml says about the tunnel.
#[derive(Debug, Default, PartialEq)]
pub struct TunnelConfig {
    pub address: Option<Ipv4Addr>,
    pub servers: Vec<Ipv4Addr>,
    pub suffixes: Vec<String>,
    /// Split routes as (network, prefix length); empty means everything goes through the VPN.
    pub routes: Vec<(Ipv4Addr, u8)>,
}

/// Every `<tag ...>` element with its attributes, in document order.
fn elements<'a>(xml: &'a str, tag: &str) -> Vec<(BTreeMap<String, String>, &'a str)> {
    let open = format!("<{tag}");
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        if !after.starts_with([' ', '>', '/', '\t', '\n', '\r']) {
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else { break };
        let attributes_text = &after[..end].trim_end_matches('/');
        let mut attributes = BTreeMap::new();
        let mut text = *attributes_text;
        while let Some(equals) = text.find('=') {
            let name = text[..equals].trim().to_owned();
            let value_text = text[equals + 1..].trim_start();
            let Some(quote) = value_text.chars().next().filter(|c| *c == '\'' || *c == '"') else { break };
            let Some(close) = value_text[1..].find(quote) else { break };
            attributes.insert(name, value_text[1..1 + close].to_owned());
            text = &value_text[close + 2..];
        }
        let body_start = &after[end + 1..];
        let body = if attributes_text.len() < after[..end].len() {
            ""
        } else {
            body_start.find(&format!("</{tag}>")).map(|close| &body_start[..close]).unwrap_or_default()
        };
        found.push((attributes, body));
        rest = body_start;
    }
    found
}

fn prefix_of(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32 || bits == 0).then_some(bits.leading_ones() as u8)
}

impl TunnelConfig {
    pub fn parse(xml: &str) -> Result<Self> {
        if !xml.contains("<sslvpn-tunnel") {
            return Err("The gateway's tunnel settings are not in the expected format.".into());
        }
        let mut config = Self::default();
        config.address = elements(xml, "assigned-addr").into_iter()
            .find_map(|(attributes, _)| attributes.get("ipv4").and_then(|value| value.parse().ok()));
        let push_server = |value: &str, servers: &mut Vec<Ipv4Addr>| {
            if let Ok(server) = value.trim().parse::<Ipv4Addr>() {
                if !server.is_unspecified() && !servers.contains(&server) {
                    servers.push(server);
                }
            }
        };
        let push_suffixes = |value: &str, suffixes: &mut Vec<String>| {
            for suffix in value.split([';', ',', ' ']) {
                let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
                if !suffix.is_empty() && !suffixes.contains(&suffix) {
                    suffixes.push(suffix);
                }
            }
        };
        for (attributes, _) in elements(xml, "dns") {
            if let Some(ip) = attributes.get("ip") {
                push_server(ip, &mut config.servers);
            }
        }
        for (_, body) in elements(xml, "dns-suffix") {
            push_suffixes(body, &mut config.suffixes);
        }
        for (attributes, _) in elements(xml, "split-dns") {
            for key in ["dnsserver1", "dnsserver2"] {
                if let Some(server) = attributes.get(key) {
                    push_server(server, &mut config.servers);
                }
            }
            if let Some(domains) = attributes.get("domains") {
                push_suffixes(domains, &mut config.suffixes);
            }
        }
        for (_, body) in elements(xml, "split-tunnel-info") {
            for (attributes, _) in elements(body, "addr") {
                let network = attributes.get("ip").and_then(|value| value.parse::<Ipv4Addr>().ok());
                let prefix = attributes.get("mask").and_then(|value| value.parse::<Ipv4Addr>().ok()).and_then(prefix_of);
                if let (Some(network), Some(prefix)) = (network, prefix) {
                    let network = Ipv4Addr::from(u32::from(network) & u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0));
                    if !config.routes.contains(&(network, prefix)) {
                        config.routes.push((network, prefix));
                    }
                }
            }
        }
        Ok(config)
    }

    pub fn full_tunnel(&self) -> bool {
        self.routes.is_empty() || self.routes.iter().any(|(_, prefix)| *prefix == 0)
    }
}

/// The TLS connection that carries PPP, shared by the receiving and sending threads.
pub struct Tunnel {
    conn: Mutex<ClientConnection>,
    reader: TcpStream,
    writer: TcpStream,
}

impl Tunnel {
    /// Sends one PPP packet.
    pub fn send(&self, protocol: u16, payload: &[u8]) -> Result<()> {
        let bytes = super::ppp::frame(protocol, payload);
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.writer().write_all(&bytes).map_err(|e| e.to_string())?;
        let mut writer = &self.writer;
        while conn.wants_write() {
            conn.write_tls(&mut writer).map_err(|error| format!("The tunnel connection failed: {error}"))?;
        }
        Ok(())
    }

    /// Reads what arrived (up to half a second of waiting). Ok(empty) on a timeout; Err when the
    /// connection closed or failed.
    pub fn receive(&self, plain: &mut Vec<u8>) -> Result<()> {
        let mut buffer = [0u8; 16384];
        let count = match (&self.reader).read(&mut buffer) {
            Ok(0) => return Err("The gateway closed the tunnel.".into()),
            Ok(count) => count,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Ok(()),
            Err(error) => return Err(format!("The tunnel connection failed: {error}")),
        };
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        let mut data = &buffer[..count];
        while !data.is_empty() {
            conn.read_tls(&mut data).map_err(|e| e.to_string())?;
            let state = conn.process_new_packets().map_err(|error| format!("The tunnel's TLS failed: {error}"))?;
            if state.plaintext_bytes_to_read() > 0 {
                let start = plain.len();
                plain.resize(start + state.plaintext_bytes_to_read(), 0);
                conn.reader().read_exact(&mut plain[start..]).map_err(|e| e.to_string())?;
            }
            if state.peer_has_closed() {
                return Err("The gateway closed the tunnel.".into());
            }
        }
        let mut writer = &self.writer;
        while conn.wants_write() {
            conn.write_tls(&mut writer).map_err(|error| format!("The tunnel connection failed: {error}"))?;
        }
        Ok(())
    }

    pub fn close(&self) {
        if let Ok(mut conn) = self.conn.lock() {
            conn.send_close_notify();
            let mut writer = &self.writer;
            let _ = conn.write_tls(&mut writer);
        }
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = "<?xml version='1.0' encoding='utf-8'?><sslvpn-tunnel ver='2' dtls='1'><tunnel-method value='ppp'/>\
        <ipv4><dns ip='10.0.0.53'/><dns ip=\"10.0.0.54\"/><dns-suffix>corp.example;Lab.Example.</dns-suffix>\
        <assigned-addr ipv4='10.212.134.200'/><split-dns domains='corp.example,int.example' dnsserver1='10.0.0.53' dnsserver2='10.1.1.1'/>\
        <split-tunnel-info><addr ip='10.0.0.0' mask='255.0.0.0'/><addr ip='192.168.56.7' mask='255.255.255.0'/><addr ip='1.2.3.4' mask='255.0.255.0'/></split-tunnel-info>\
        </ipv4><idle-timeout val='300'/></sslvpn-tunnel>";

    #[test]
    fn tunnel_settings_are_parsed() {
        let config = TunnelConfig::parse(XML).unwrap();
        assert_eq!(config.address, Some(Ipv4Addr::new(10, 212, 134, 200)));
        assert_eq!(config.servers, vec![Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(10, 0, 0, 54), Ipv4Addr::new(10, 1, 1, 1)]);
        assert_eq!(config.suffixes, vec!["corp.example", "lab.example", "int.example"]);
        // Non-contiguous masks are ignored; host bits are cleared.
        assert_eq!(config.routes, vec![(Ipv4Addr::new(10, 0, 0, 0), 8), (Ipv4Addr::new(192, 168, 56, 0), 24)]);
        assert!(!config.full_tunnel());
        let full = TunnelConfig::parse("<sslvpn-tunnel><ipv4><assigned-addr ipv4='10.0.0.9'/></ipv4></sslvpn-tunnel>").unwrap();
        assert!(full.full_tunnel());
        assert!(TunnelConfig::parse("<html>login</html>").is_err());
    }

    #[test]
    fn login_answers_and_forms_are_encoded() {
        let fields = login_fields("ret=2,reqid=12,polid=1-1-2,grp=VPN,portal=full,magic=1-99,tokeninfo=ftm_push,chal_msg=Enter code");
        assert_eq!(fields["ret"], "2");
        assert_eq!(fields["polid"], "1-1-2");
        assert_eq!(fields["chal_msg"], "Enter code");
        assert_eq!(form(&[("username", "a b&c"), ("credential", "p=ä")]), "username=a%20b%26c&credential=p%3D%C3%A4");
    }

    #[test]
    fn only_a_valid_local_callback_yields_the_sign_in_id() {
        let ok = "GET /?id=abc-123 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\nUser-Agent: x";
        assert_eq!(callback_id(ok, 8020).as_deref(), Some("abc-123"));
        assert_eq!(callback_id("GET /?id=abc&x=1 HTTP/1.1\r\nhost: localhost:8020", 8020).as_deref(), Some("abc"));
        assert_eq!(callback_id("GET /?id=abc HTTP/1.1\r\nHost: evil.example:8020", 8020), None);
        assert_eq!(callback_id("GET /?id=abc HTTP/1.1\r\nHost: 127.0.0.1:8020\r\nHost: 127.0.0.1:8020", 8020), None);
        assert_eq!(callback_id("POST /?id=abc HTTP/1.1\r\nHost: 127.0.0.1:8020", 8020), None);
        assert_eq!(callback_id("GET /?id=a%2Fb HTTP/1.1\r\nHost: 127.0.0.1:8020", 8020), None);
        assert_eq!(callback_id("GET /?id=abc HTTP/1.1\r\nHost: 127.0.0.1:9000", 8020), None);
    }

    #[test]
    fn the_callback_listener_ignores_other_requests_and_holds_its_port() {
        let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        let callback = Callback::listen(port).unwrap();
        assert!(Callback::listen(port).is_err());
        let browser = std::thread::spawn(move || {
            ["evil.example", "127.0.0.1"].map(|host| {
                let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
                socket.write_all(format!("GET /?id=Ab-1 HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes()).unwrap();
                let mut text = String::new();
                let _ = socket.read_to_string(&mut text);
                text.split("\r\n").next().unwrap_or_default().to_owned()
            })
        });
        let (id, mut socket) = callback.wait(&|| false).unwrap();
        assert_eq!(id, "Ab-1");
        respond(&mut socket, "200 OK", "done");
        drop(socket);
        assert_eq!(browser.join().unwrap(), ["HTTP/1.1 400 Bad Request", "HTTP/1.1 200 OK"]);
    }

    #[test]
    fn responses_with_length_or_chunks_are_read() {
        let mut plain = &b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=abc; path=/\r\nContent-Length: 5\r\n\r\nret=1extra"[..];
        let response = read_response(&mut plain).unwrap();
        assert_eq!((response.status, response.body.as_slice()), (200, &b"ret=1"[..]));
        let mut chunked = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..];
        assert_eq!(read_response(&mut chunked).unwrap().body, b"abcde");
    }

    use crate::native::ppp::{self, Deframer, Link, IPV4};
    use rustls::{pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer}, ServerConfig, ServerConnection};

    const CERT: &[u8] = include_bytes!("../../tests/fixtures/gateway-cert.der");
    const KEY: &[u8] = include_bytes!("../../tests/fixtures/gateway-key.der");

    /// A local stand-in for a FortiGate: password plus one-time code, the tunnel settings, and a
    /// PPP peer (this module's own Link) that echoes IPv4 packets back.
    fn fake_gateway() -> u16 {
        #[allow(deprecated)]
        let provider = Arc::new(provider::default_provider());
        let config = Arc::new(ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(CERT.to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())))
            .unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let config = config.clone();
                std::thread::spawn(move || serve_fake(config, socket));
            }
        });
        port
    }

    fn serve_fake(config: Arc<ServerConfig>, socket: TcpStream) {
        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        let end = loop {
            if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                break end;
            }
            match tls.read(&mut chunk) {
                Ok(count) if count > 0 => data.extend_from_slice(&chunk[..count]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&data[..end]).into_owned();
        let mut rest = data[end + 4..].to_vec();
        let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: ")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        while rest.len() < length {
            let count = tls.read(&mut chunk).unwrap();
            rest.extend_from_slice(&chunk[..count]);
        }
        let first = head.lines().next().unwrap_or_default().to_owned();
        let cookie = head.contains("Cookie: SVPNCOOKIE=granted");
        let body = String::from_utf8_lossy(&rest).into_owned();
        let mut reply = |extra: &str, text: &str| {
            let _ = write!(tls, "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n\r\n{text}", text.len());
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        };
        if first.starts_with("POST /remote/logincheck") {
            if body.contains("username=alice") && body.contains("credential=s3cret") {
                reply("", "ret=2,reqid=7,polid=1-1,grp=staff,magic=1-55,tokeninfo=,chal_msg=Enter the code from your app");
            } else if body.contains("code=123456") && body.contains("reqid=7") && body.contains("magic=1-55") {
                reply("Set-Cookie: SVPNCOOKIE=granted; path=/; secure\r\n", "ret=1,redir=/remote/fortisslvpn");
            } else {
                reply("", "ret=0");
            }
        } else if first.starts_with("GET /remote/fortisslvpn_xml") && cookie {
            reply("", XML);
        } else if first.starts_with("GET /remote/fortisslvpn ") {
            reply("", "");
        } else if first.starts_with("GET /remote/sslvpn-tunnel") && cookie {
            let mut peer = Link::new(0x0BAD_CAFE, 1354, Ipv4Addr::new(10, 212, 134, 1));
            let mut deframer = Deframer::default();
            deframer.push(&rest);
            for (protocol, data) in peer.requests() {
                tls.write_all(&ppp::frame(protocol, &data)).unwrap();
            }
            tls.flush().unwrap();
            loop {
                while let Ok(Some((protocol, payload))) = deframer.next() {
                    let outcome = peer.handle(protocol, &payload).unwrap();
                    for (protocol, data) in outcome.send {
                        tls.write_all(&ppp::frame(protocol, &data)).unwrap();
                    }
                    if let Some(mut packet) = outcome.packet {
                        packet[1] = 0xAA;
                        tls.write_all(&ppp::frame(IPV4, &packet)).unwrap();
                    }
                    if outcome.terminated {
                        return;
                    }
                }
                tls.flush().unwrap();
                match tls.read(&mut chunk) {
                    Ok(count) if count > 0 => deframer.push(&chunk[..count]),
                    _ => return,
                }
            }
        } else {
            let _ = write!(tls, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            let _ = tls.flush();
        }
    }

    struct Script {
        answers: Vec<&'static str>,
        asked: Vec<String>,
    }

    impl Ui for Script {
        fn ask(&mut self, question: &str) -> Result<String> {
            self.asked.push(question.to_owned());
            Ok(self.answers.remove(0).to_owned())
        }
        fn log(&mut self, _line: &str) {}
        fn progress(&mut self, _detail: &str) {}
        fn open_browser(&mut self, _url: &str) {}
        fn cancelled(&self) -> bool {
            false
        }
    }

    #[test]
    fn signs_in_with_a_code_reads_the_settings_and_carries_packets_over_ppp() {
        let port = fake_gateway();
        let pin = fingerprint(CERT);
        let mut gateway = Gateway::new("localhost", port, &pin).unwrap();
        let mut ui = Script { answers: vec!["s3cret", "123456"], asked: Vec::new() };
        gateway.password_login("alice", &mut ui).unwrap();
        assert_eq!(ui.asked, vec!["Password for VPN:", "Enter the code from your app:"]);
        let config = gateway.configuration().unwrap();
        assert_eq!(config.address, Some(Ipv4Addr::new(10, 212, 134, 200)));

        let tunnel = gateway.tunnel().unwrap();
        let mut link = Link::new(0x1234_5678, 1354, config.address.unwrap());
        let mut deframer = Deframer::default();
        for (protocol, data) in link.requests() {
            tunnel.send(protocol, &data).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut echoed, mut sent) = (None, false);
        while echoed.is_none() && Instant::now() < deadline {
            let mut plain = Vec::new();
            tunnel.receive(&mut plain).unwrap();
            deframer.push(&plain);
            while let Some((protocol, payload)) = deframer.next().unwrap() {
                let outcome = link.handle(protocol, &payload).unwrap();
                for (protocol, data) in outcome.send {
                    tunnel.send(protocol, &data).unwrap();
                }
                if let Some(packet) = outcome.packet.filter(|packet| packet[1] == 0xAA) {
                    echoed = Some(packet);
                }
            }
            if link.up() && !sent {
                sent = true;
                let mut packet = vec![0x45, 0x00, 0x00, 0x14];
                packet.extend([0u8; 16]);
                tunnel.send(IPV4, &packet).unwrap();
            }
        }
        assert!(link.up());
        assert_eq!(echoed.map(|packet| packet.len()), Some(20));
        let (protocol, data) = link.terminate_request();
        tunnel.send(protocol, &data).unwrap();
        tunnel.close();
    }

    #[test]
    fn a_wrong_pin_or_password_is_refused() {
        let port = fake_gateway();
        let mut other = Gateway::new("localhost", port, &"0".repeat(64)).unwrap();
        assert!(other.request("GET", "/remote/fortisslvpn", "").unwrap_err().contains("approved"));
        let mut gateway = Gateway::new("localhost", port, &fingerprint(CERT)).unwrap();
        let mut ui = Script { answers: vec!["wrong"], asked: Vec::new() };
        assert_eq!(gateway.password_login("alice", &mut ui).unwrap_err(), "The gateway refused the username or password.");
        assert!(!gateway.signed_in());
    }

    #[test]
    fn pins_are_validated_and_fingerprints_match_the_app_format() {
        assert_eq!(fingerprint(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(Gateway::new("vpn.example", 443, "zz").is_err());
        assert!(Gateway::new("bad host", 443, &"a".repeat(64)).is_err());
    }
}
