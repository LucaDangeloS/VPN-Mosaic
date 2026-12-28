//! Untrusted .ovpn files are data, never command lines. Build a fresh, restricted
//! client configuration. Only Source may be serialized into settings or session files.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

type Result<T> = std::result::Result<T, String>;
const MAX_PROFILE: usize = 96 * 1024;
const INVALID: &str = "Invalid OpenVPN profile. Use one IPv4 TUN server and inline certificates.";
const UNSUPPORTED: &str =
    "Unsupported OpenVPN option. Use a self-contained client profile without scripts or external files.";
const TRUST: &str = "OpenVPN needs an inline CA and an exact server certificate name, or a SHA-256 peer fingerprint.";
const CHANGED: &str = "The OpenVPN profile changed. Import it again to review the new settings.";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Source {
    pub path: String,
    pub hash: String,
    pub password: bool,
    pub transport: String,
}

#[derive(Serialize)]
pub struct Imported {
    pub source: Source,
    pub host: String,
    pub port: u16,
}

pub struct Client {
    pub host: String,
    pub port: u16,
    pub transport: &'static str,
    pub password: bool,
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
    Ok(Imported {
        source: Source {
            path,
            hash: hash(&raw),
            password: client.password,
            transport: client.transport.into(),
        },
        host: client.host,
        port: client.port,
    })
}

pub fn hash(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}

impl Source {
    pub fn load(&self, host: &str, port: u16) -> Result<(Client, String)> {
        let raw = read(&self.path)?;
        if hash(&raw) != self.hash {
            return Err(CHANGED.into());
        }
        let client = parse(&raw)?;
        if client.host != host
            || client.port != port
            || client.password != self.password
            || client.transport != self.transport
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

pub fn parse(raw: &str) -> Result<Client> {
    if raw.len() > MAX_PROFILE || raw.contains('\0') {
        return Err(INVALID.into());
    }
    let mut lines = raw.trim_start_matches('\u{feff}').lines().enumerate();
    let mut config = String::from("client\nnobind\nremote-cert-tls server\n");
    let mut blocks = std::collections::BTreeSet::new();
    let (mut host, mut port, mut proto) = (None, None, None);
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
                if part.contains("ENCRYPTED") {
                    return Err("Encrypted OpenVPN private keys are not supported yet.".into());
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
        let args: Vec<_> = line
            .split_whitespace()
            .take_while(|a| !a.starts_with(['#', ';']))
            .collect();
        match args.as_slice() {
            ["client" | "tls-client" | "pull" | "nobind" | "persist-key" | "persist-tun" | "auth-nocache"
            | "disable-dco"]
            | ["dev" | "dev-type", "tun"]
            | ["remote-cert-tls", "server"]
            | ["verb" | "mute" | "resolv-retry", _]
            | ["explicit-exit-notify", ..] => (),
            ["proto", p] => default_proto = protocol(p)?,
            ["port" | "rport", p] => default_port = p.parse().map_err(|_| INVALID)?,
            ["remote", h, rest @ ..] if host.is_none() && token(h) && rest.len() <= 2 => {
                host = Some(h.to_ascii_lowercase());
                if let Some(p) = rest.first() {
                    port = Some(p.parse::<u16>().map_err(|_| INVALID)?);
                }
                if let Some(p) = rest.get(1) {
                    proto = Some(protocol(p)?);
                }
            }
            ["auth-user-pass"] => password = true,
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
    let port = port.unwrap_or(default_port);
    if port == 0 {
        return Err(INVALID.into());
    }
    let transport = proto.unwrap_or(default_proto);
    config.push_str(if transport == "tcp" {
        "proto tcp4-client\n"
    } else {
        "proto udp4\n"
    });
    Ok(Client {
        host: host.ok_or(INVALID)?,
        port,
        transport,
        password,
        config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "client\ndev tun\nremote test.example 443 tcp-client\n<ca>\nTEST\n</ca>\nverify-x509-name vpn.example name\nauth-user-pass\n";
    #[test]
    fn only_reconstructed_client_options_survive() {
        let c = parse(BASE).unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, c.transport, c.password),
            ("test.example", 443, "tcp", true)
        );
        assert!(c.config.contains("remote-cert-tls server\n"));
        assert!(!c.config.contains("remote test"));
        assert!(parse(&BASE.replace("auth-user-pass", "<cert>\nABC\n</cert>\n<key>\nXYZ\n</key>")).is_ok());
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
        assert_eq!((c.port, c.transport), (1194, "udp"));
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
            "remote b.example 443",
            "management localhost 1234",
            "<tls-crypt>\n</tls-crypt> #\nup x\n</tls-crypt>",
        ] {
            assert!(parse(&format!("{BASE}{extra}")).is_err());
        }
        assert!(parse(&BASE.replace("verify-x509-name vpn.example name", "")).is_err());
        assert!(parse(&BASE.replace("<ca>\nTEST\n</ca>", "")).is_err());
    }
}
