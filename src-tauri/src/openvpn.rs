//! Untrusted .ovpn files are data, never command lines. Build a fresh, restricted
//! client configuration. Only Source may be serialized into settings or session files.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

type Result<T> = std::result::Result<T, String>;
const MAX_PROFILE: usize = 96 * 1024;
const MAX_REMOTES: usize = 16;
const INVALID: &str = "Invalid OpenVPN profile. Use IPv4 TUN servers and inline certificates.";
const UNSUPPORTED: &str =
    "Unsupported OpenVPN option. Use a self-contained client profile without scripts or external files.";
const TRUST: &str = "OpenVPN needs an inline CA and an exact server certificate name, or a SHA-256 peer fingerprint.";
const CHANGED: &str = "The OpenVPN profile changed. Import it again to review the new settings.";

/// One server of the profile. They are tried in order (or shuffled, with remote-random).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub transport: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub path: String,
    pub hash: String,
    pub password: bool,
    /// Of the first server, like the connection's own host and port.
    pub transport: String,
    /// Empty in connections saved before 0.8, which had a single server.
    #[serde(default)]
    pub remotes: Vec<Remote>,
    #[serde(default)]
    pub random: bool,
    /// The private key asks for a passphrase on every connection.
    #[serde(default)]
    pub encrypted_key: bool,
}

#[derive(Serialize)]
pub struct Imported {
    pub source: Source,
    pub host: String,
    pub port: u16,
}

pub struct Client {
    /// Never empty.
    pub remotes: Vec<Remote>,
    pub random: bool,
    pub password: bool,
    pub encrypted_key: bool,
    /// Everything but the server, which is passed separately for each attempt.
    pub config: String,
}

fn read(path: &str) -> Result<String> {
    let file = Path::new(path);
    if !file.is_absolute()
        || !file.extension().is_some_and(|s| s.eq_ignore_ascii_case("ovpn"))
        || !file.is_file()
        || path.starts_with(r"\\")
    {
        return Err("Choose a local .ovpn file.".into());
    }
    let mut raw = String::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_PROFILE as u64 + 1).read_to_string(&mut raw))
        .map_err(|_| "Could not read the OpenVPN profile.")?;
    Ok(raw)
}

pub fn import(path: String) -> Result<Imported> {
    let raw = read(&path)?;
    let client = parse(&raw)?;
    let first = client.remotes[0].clone();
    Ok(Imported {
        source: Source {
            path,
            hash: hash(&raw),
            password: client.password,
            transport: first.transport,
            remotes: client.remotes,
            random: client.random,
            encrypted_key: client.encrypted_key,
        },
        host: first.host,
        port: first.port,
    })
}

pub fn hash(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}

impl Client {
    /// The servers in the order to try them.
    pub fn order(&self) -> Vec<Remote> {
        let mut remotes = self.remotes.clone();
        if self.random {
            // Spreads the load between servers; nothing depends on it being unpredictable.
            remotes.sort_by_cached_key(|_| {
                use std::hash::{BuildHasher, RandomState};
                RandomState::new().hash_one(0u8)
            });
        }
        remotes
    }
}

impl Source {
    pub fn load(&self, host: &str, port: u16) -> Result<(Client, String)> {
        let raw = read(&self.path)?;
        if hash(&raw) != self.hash {
            return Err(CHANGED.into());
        }
        let client = parse(&raw)?;
        let first = &client.remotes[0];
        if first.host != host
            || first.port != port
            || client.password != self.password
            || first.transport != self.transport
            || (self.remotes.is_empty() && client.remotes.len() > 1)
            || (!self.remotes.is_empty() && self.remotes != client.remotes)
        {
            return Err(CHANGED.into());
        }
        Ok((client, raw))
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn protocol(s: &str) -> Result<&'static str> {
    match s {
        "tcp" | "tcp-client" | "tcp4" | "tcp4-client" => Ok("tcp"),
        "udp" | "udp4" => Ok("udp"),
        _ => Err(INVALID.into()),
    }
}

/// `static-challenge "text" 0|1 [scrv1]`: the server wants a one-time code with the password.
/// The text is shown to the user, so only plain printable characters go through.
fn static_challenge(line: &str) -> Option<String> {
    let rest = line.strip_prefix("static-challenge")?.trim();
    let (text, rest) = match rest.strip_prefix('"') {
        Some(rest) => rest.split_once('"')?,
        None => rest.split_once(char::is_whitespace)?,
    };
    let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | '\'') || c == ' ';
    if text.is_empty() || text.len() > 120 || !text.chars().all(plain) {
        return None;
    }
    match rest.split_whitespace().collect::<Vec<_>>()[..] {
        [echo @ ("0" | "1")] | [echo @ ("0" | "1"), "scrv1"] => Some(format!("static-challenge \"{text}\" {echo}\n")),
        _ => None,
    }
}

/// Server-provided text for a one-time code question. The fixed start makes the app treat it as a
/// code, so a server can never word it to receive the saved password.
pub fn code_question(text: &str) -> String {
    let text: String = text.chars().map(|c| if c.is_ascii_graphic() { c } else { ' ' }).take(160).collect();
    let text = text.trim().trim_end_matches([':', ' ']);
    if text.is_empty() { "One-time code:".into() } else { format!("One-time code ({text}):") }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(data: &[u8]) -> String {
    data.chunks(3).flat_map(|chunk| {
        let bits = chunk.iter().fold(0u32, |all, byte| all << 8 | u32::from(*byte)) << (8 * (3 - chunk.len()));
        (0..4).map(move |i| if i <= chunk.len() { BASE64[(bits >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
    }).collect()
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.bytes() {
        bits = bits << 6 | BASE64.iter().position(|known| *known == byte)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    (count < 6).then_some(out)
}

/// A sign-in page the server asked for: plain https, nothing a shell could read differently.
pub fn sign_in_url(url: &str) -> bool {
    url.len() <= 2048
        && url.strip_prefix("https://").is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
        && url.bytes().all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b))
}

pub fn parse(raw: &str) -> Result<Client> {
    if raw.len() > MAX_PROFILE || raw.contains('\0') {
        return Err(INVALID.into());
    }
    let mut lines = raw.trim_start_matches('\u{feff}').lines().enumerate();
    let mut config = String::from("client\nnobind\nremote-cert-tls server\nsetenv IV_SSO webauth,openurl,crtext\n");
    let mut blocks = std::collections::BTreeSet::new();
    let mut remotes: Vec<(String, Option<u16>, Option<&'static str>)> = Vec::new();
    let (mut random, mut encrypted_key, mut challenge) = (false, false, false);
    let mut default_port = 1194u16;
    let mut default_proto = "udp";
    let (mut name, mut pin, mut password) = (false, false, false);
    while let Some((number, line)) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            if !matches!(tag, "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2") || !blocks.insert(tag)
            {
                return Err(UNSUPPORTED.into());
            }
            let end = format!("</{tag}>");
            let mut closed = false;
            config.push_str(&format!("<{tag}>\n"));
            for (_, part) in lines.by_ref() {
                let part = part.trim();
                if part == end {
                    closed = true;
                    break;
                }
                if part.is_empty() || part.starts_with('#') {
                    continue;
                }
                // Encrypted keys: PKCS #8 names it in the first line, older ones add two headers
                // and the blank line that ends them.
                if tag == "key" && part == "-----BEGIN ENCRYPTED PRIVATE KEY-----" {
                    encrypted_key = true;
                } else if tag == "key" && part == "Proc-Type: 4,ENCRYPTED" {
                    encrypted_key = true;
                    config.push_str("Proc-Type: 4,ENCRYPTED\n");
                    continue;
                } else if let Some((cipher, iv)) = part.strip_prefix("DEK-Info: ").filter(|_| tag == "key").and_then(|s| s.split_once(',')) {
                    if !token(cipher) || iv.is_empty() || iv.len() > 64 || !iv.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(INVALID.into());
                    }
                    config.push_str(&format!("DEK-Info: {cipher},{iv}\n\n"));
                    continue;
                }
                // No nested/early closing tags, control characters or option continuations.
                if part.len() > 512 || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b" -+/=".contains(&b)) {
                    return Err(INVALID.into());
                }
                config.push_str(part);
                config.push('\n');
            }
            if !closed {
                return Err(INVALID.into());
            }
            config.push_str(&format!("{end}\n"));
            continue;
        }
        if line.starts_with("static-challenge") {
            let option = static_challenge(line).filter(|_| !challenge)
                .ok_or_else(|| format!("{UNSUPPORTED} (line {})", number + 1))?;
            challenge = true;
            config.push_str(&option);
            continue;
        }
        let args: Vec<_> = line
            .split_whitespace()
            .take_while(|a| !a.starts_with(['#', ';']))
            .collect();
        match args.as_slice() {
            ["client" | "tls-client" | "pull" | "nobind" | "persist-key" | "persist-tun" | "auth-nocache"
            | "disable-dco"]
            | ["dev" | "dev-type", "tun"]
            | ["remote-cert-tls", "server"]
            | ["verb" | "mute" | "resolv-retry" | "auth-retry" | "connect-timeout" | "server-poll-timeout" | "connect-retry-max", _]
            | ["connect-retry", ..]
            | ["explicit-exit-notify", ..] => (),
            ["proto", p] => default_proto = protocol(p)?,
            ["port" | "rport", p] => default_port = p.parse().map_err(|_| INVALID)?,
            ["remote-random"] => random = true,
            ["remote", h, rest @ ..] if remotes.len() < MAX_REMOTES && token(h) && rest.len() <= 2 => {
                let port = rest.first().map(|p| p.parse::<u16>().map_err(|_| INVALID)).transpose()?;
                let proto = rest.get(1).map(|p| protocol(p)).transpose()?;
                remotes.push((h.to_ascii_lowercase(), port, proto));
            }
            ["auth-user-pass"] => {
                password = true;
                config.push_str("auth-user-pass\n");
            }
            ["verify-x509-name", cn, "name"] if !name && token(cn.trim_matches('"')) => {
                name = true;
                config.push_str(&format!("verify-x509-name {} name\n", cn.trim_matches('"')));
            }
            ["peer-fingerprint", fp]
                if !pin
                    && fp.split(':').count() == 32
                    && fp
                        .split(':')
                        .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                pin = true;
                config.push_str(&format!("peer-fingerprint {fp}\n"));
            }
            ["key-direction", "0" | "1"]
            | ["tls-version-min", "1.2" | "1.3"]
            | ["auth", "SHA1" | "SHA256" | "SHA384" | "SHA512"]
            | ["cipher", "AES-128-GCM" | "AES-256-GCM" | "AES-256-CBC" | "AES-128-CBC"]
            | ["allow-compression", "no"] => config.push_str(&format!("{}\n", args.join(" "))),
            ["data-ciphers", list]
                if list.len() < 200
                    && list
                        .split(':')
                        .all(|v| matches!(v, "AES-256-GCM" | "AES-128-GCM" | "CHACHA20-POLY1305")) =>
            {
                config.push_str(&format!("data-ciphers {list}\n"))
            }
            _ => return Err(format!("{UNSUPPORTED} (line {})", number + 1)),
        }
    }
    if !pin && !(name && blocks.contains("ca")) {
        return Err(TRUST.into());
    }
    if blocks.contains("key") != blocks.contains("cert") || (!password && !blocks.contains("key")) {
        return Err("Include auth-user-pass or an inline client certificate and key.".into());
    }
    if challenge && !password {
        return Err("Include auth-user-pass or an inline client certificate and key.".into());
    }
    let mut servers: Vec<Remote> = Vec::new();
    for (host, port, proto) in remotes {
        let remote = Remote { host, port: port.unwrap_or(default_port), transport: proto.unwrap_or(default_proto).into() };
        if remote.port == 0 {
            return Err(INVALID.into());
        }
        if !servers.contains(&remote) {
            servers.push(remote);
        }
    }
    if servers.is_empty() {
        return Err(INVALID.into());
    }
    Ok(Client { remotes: servers, random, password, encrypted_key, config })
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "client\ndev tun\nremote test.example 443 tcp-client\n<ca>\nTEST\n</ca>\nverify-x509-name vpn.example name\nauth-user-pass\n";
    #[test]
    fn only_reconstructed_client_options_survive() {
        let c = parse(BASE).unwrap();
        assert_eq!(
            (c.remotes[0].host.as_str(), c.remotes[0].port, c.remotes[0].transport.as_str(), c.password),
            ("test.example", 443, "tcp", true)
        );
        assert!(c.config.contains("remote-cert-tls server\n"));
        assert!(!c.config.contains("remote test"));
        assert!(parse(&BASE.replace("auth-user-pass", "<cert>\nABC\n</cert>\n<key>\nXYZ\n</key>")).is_ok());
    }
    #[test]
    fn several_servers_take_the_profile_defaults_and_keep_their_order() {
        let c = parse(&format!("{BASE}remote b.example\nremote c.example 53 udp\nremote b.example\nport 1195\nproto udp\nremote-random")).unwrap();
        let list: Vec<_> = c.remotes.iter().map(|r| (r.host.as_str(), r.port, r.transport.as_str())).collect();
        assert_eq!(list, [("test.example", 443, "tcp"), ("b.example", 1195, "udp"), ("c.example", 53, "udp")]);
        assert!(c.random && !c.config.contains("b.example") && !c.config.contains("proto"));
        assert!(parse(&BASE.replace("remote test.example 443 tcp-client", "")).is_err());
    }
    #[test]
    fn encrypted_keys_keep_the_headers_openssl_needs() {
        let with = |key: &str| parse(&format!("{BASE}<cert>\nABC\n</cert>\n<key>\n{key}\n</key>")).unwrap();
        assert!(with("-----BEGIN ENCRYPTED PRIVATE KEY-----\nXYZ\n-----END ENCRYPTED PRIVATE KEY-----").encrypted_key);
        let old = with("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\nXYZ\n-----END RSA PRIVATE KEY-----");
        assert!(old.encrypted_key && old.config.contains("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\nXYZ\n"));
        assert!(!with("XYZ").encrypted_key);
    }
    #[test]
    fn challenges_and_sign_in_pages_are_plain() {
        assert!(parse(&format!("{BASE}static-challenge \"Enter your code\" 1")).unwrap().config.contains("static-challenge \"Enter your code\" 1\n"));
        assert_eq!(code_question("VPN password:\r\n"), "One-time code (VPN password):");
        assert_eq!(code_question(" "), "One-time code:");
        assert!(sign_in_url("https://idp.example/auth?state=a%20b&x=1"));
        for url in ["http://idp.example/", "https://", "https://-x", "https://a.example/\" calc", "https://a.example/ b", "file:///c:/x"] {
            assert!(!sign_in_url(url), "{url}");
        }
    }
    #[test]
    fn base64_round_trips() {
        for (plain, coded) in [("", ""), ("a", "YQ=="), ("ab", "YWI="), ("abc", "YWJj"), ("pass word", "cGFzcyB3b3Jk")] {
            assert_eq!(encode(plain.as_bytes()), coded);
            assert_eq!(decode(coded).unwrap(), plain.as_bytes());
        }
        assert!(decode("a").is_none() && decode("a'b=").is_none());
    }
    #[test]
    fn connections_saved_with_one_server_still_load() {
        let source: Source = serde_json::from_str(r#"{"path":"c:\\a.ovpn","hash":"x","password":true,"transport":"tcp"}"#).unwrap();
        assert!(source.remotes.is_empty() && !source.encrypted_key);
    }
    #[test]
    fn a_changed_file_needs_an_explicit_reimport() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.ovpn");
        std::fs::write(&path, BASE).unwrap();
        let imported = import(path.to_string_lossy().to_string()).unwrap();
        assert!(imported.source.load(&imported.host, imported.port).is_ok());
        assert!(imported.source.load("other.example", imported.port).is_err());
        assert!(!serde_json::to_string(&imported).unwrap().contains("<ca>"));
        std::fs::write(&path, BASE.replace("TEST", "REPLACED")).unwrap();
        assert!(imported.source.load(&imported.host, imported.port).is_err());
    }

    #[test]
    fn explicit_fingerprint_with_default_udp_port() {
        let fp = vec!["ab"; 32].join(":");
        let c = parse(&format!("remote example.test\nauth-user-pass\npeer-fingerprint {fp}")).unwrap();
        assert_eq!((c.remotes[0].port, c.remotes[0].transport.as_str()), (1194, "udp"));
        assert!(c.config.contains(&fp));
        assert!(parse("remote example.test\nauth-user-pass\npeer-fingerprint 00:01").is_err());
    }

    #[test]
    fn rejects_untrusted_or_ambiguous_profiles() {
        for extra in [
            "script-security 2",
            "up x",
            "plugin a",
            "config other",
            "auth-user-pass x",
            "dev tap",
            "remote b.example 443 udp6",
            "remote b.example 0",
            "static-challenge \"a\\\" 1\nup x\" 1",
            "static-challenge \"code\" 2",
            "<tls-auth>\nProc-Type: 4,ENCRYPTED\n</tls-auth>",
            "management localhost 1234",
            "<tls-crypt>\n</tls-crypt> #\nup x\n</tls-crypt>",
        ] {
            assert!(parse(&format!("{BASE}{extra}")).is_err());
        }
        assert!(parse(&BASE.replace("verify-x509-name vpn.example name", "")).is_err());
        assert!(parse(&BASE.replace("<ca>\nTEST\n</ca>", "")).is_err());
    }
}
