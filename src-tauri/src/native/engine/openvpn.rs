//! OpenVPN Community for Windows owns a dedicated DCO device and its IP.
//! VPNMosaic retains control of routes, DNS, authentication and the device lifetime.
use super::*;
use std::io::{BufRead, BufReader};
use std::net::ToSocketAddrs;
use std::os::windows::{fs::MetadataExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid, GetIfEntry2, MIB_IF_ROW2},
    NetworkManagement::Ndis::NET_LUID_LH,
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    System::{
        Com::CoTaskMemFree,
        Threading::{CreateEventW, SetEvent},
    },
    UI::Shell::{FOLDERID_ProgramFilesX64, SHGetKnownFolderPath},
};

const MISSING: &str = "Install OpenVPN Community 2.7 with the DCO driver and tapctl in Program Files.";
const ADAPTER: &str = "Could not create the OpenVPN adapter. Check the DCO driver and tapctl.";
const FAILED: &str = "OpenVPN stopped. Check the profile and client version.";

// Never look up an elevated executable via PATH, a profile or the working directory.
fn bin() -> Result<PathBuf> {
    let mut ptr = std::ptr::null_mut();
    // SAFETY: the shell returns a NUL-terminated UTF-16 string allocated with CoTaskMemAlloc.
    let mut path = unsafe {
        if SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, std::ptr::null_mut(), &mut ptr) < 0 {
            return Err(MISSING.into());
        }
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let root = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        CoTaskMemFree(ptr.cast());
        PathBuf::from(root)
    };
    for part in ["OpenVPN", "bin", "openvpn.exe", "tapctl.exe"] {
        path.push(part);
        let meta = path.symlink_metadata().map_err(|_| MISSING)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.is_file() != part.ends_with(".exe") {
            return Err(MISSING.into());
        }
        if meta.is_file() {
            path.pop();
        }
    }
    Ok(path)
}

pub fn openvpn_installed() -> Result<()> {
    bin().map(|_| ())
}

fn tool(bin: &std::path::Path, exe: &str) -> Command {
    let mut cmd = Command::new(bin.join(exe));
    cmd.current_dir(bin)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("OPENSSL_CONF")
        .env_remove("OPENSSL_MODULES")
        .env_remove("OPENSSL_ENGINES");
    cmd
}

struct Device {
    bin: PathBuf,
    guid: String,
}

impl Device {
    fn create(profile: &str) -> Result<Self> {
        let bin = bin()?;
        let name = format!("VPNMosaic {profile}");
        let result = tool(&bin, "tapctl.exe")
            .args(["create", "--hwid", "ovpn-dco", "--name", &name])
            .stdout(Stdio::piped())
            .output()
            .map_err(|_| ADAPTER)?;
        if !result.status.success() {
            return Err(ADAPTER.into());
        }
        let text = String::from_utf8_lossy(&result.stdout).replace('\0', "");
        let guid = text.split_whitespace().next().ok_or(ADAPTER)?;
        if guid.len() != 38
            || !guid.starts_with('{')
            || !guid.ends_with('}')
            || !guid[1..37].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err(ADAPTER.into());
        }
        Ok(Self {
            bin,
            guid: guid.to_owned(),
        })
    }

    fn luid(&self) -> Result<NET_LUID_LH> {
        let id = u128::from_str_radix(&self.guid[1..37].replace('-', ""), 16).map_err(|_| ADAPTER)?;
        let guid = windows_sys::core::GUID::from_u128(id);
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: the GUID was returned by tapctl and the LUID is an output parameter.
        if unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) } != 0 {
            return Err(ADAPTER.into());
        }
        Ok(luid)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = tool(&self.bin, "tapctl.exe").args(["delete", &self.guid]).status();
    }
}

struct Process {
    child: Child,
    stop: HANDLE,
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: this process owns the event, shared by name with OpenVPN's --service option.
        unsafe {
            SetEvent(self.stop);
            CloseHandle(self.stop);
        }
        for _ in 0..40 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct Push {
    networks: BTreeSet<String>,
    servers: BTreeSet<Ipv4Addr>,
    suffixes: BTreeSet<String>,
    full: bool,
}

impl Push {
    fn parse(&mut self, line: &str) {
        let Some(options) = line.strip_prefix("PUSH: Received control message: 'PUSH_REPLY,") else {
            return;
        };
        for option in options.trim_end_matches('\'').split(',') {
            let fields: Vec<_> = option.split_whitespace().collect();
            match fields.as_slice() {
                ["route", ip, rest @ ..] if self.networks.len() < 256 => {
                    let Ok(ip) = ip.parse::<Ipv4Addr>() else { continue };
                    let Ok(mask) = rest.first().copied().unwrap_or("255.255.255.255").parse::<Ipv4Addr>() else {
                        continue;
                    };
                    let bits = u32::from(mask).leading_ones();
                    if u32::from(mask) != u32::MAX.checked_shl(32 - bits).unwrap_or(0) {
                        continue;
                    }
                    if bits <= 1 {
                        self.full = true;
                    } else if bits >= 8 && (u32::from(ip) & u32::from(mask)) == u32::from(ip) {
                        self.networks.insert(format!("{ip}/{bits}"));
                    }
                }
                ["redirect-gateway", ..] => self.full = true,
                ["dhcp-option", "DNS", ip] if self.servers.len() < 4 => {
                    if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                        self.servers.insert(ip);
                    }
                }
                ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH", s] if valid_suffix(s) && self.suffixes.len() < 12 => {
                    self.suffixes.insert(s.to_lowercase());
                }
                _ => (),
            }
        }
    }
}

fn credentials(username: &str, password: &str) -> Result<String> {
    if [username, password]
        .iter()
        .any(|v| v.is_empty() || v.len() > 127 || v.contains('<') || v.chars().any(char::is_control))
    {
        return Err("Invalid OpenVPN credentials.".into());
    }
    Ok(format!("<auth-user-pass>\n{username}\n{password}\n</auth-user-pass>\n"))
}

fn report_traffic(luid: NET_LUID_LH, out: &Out) {
    // SAFETY: zeroed row with InterfaceLuid selects this device. Read only on success.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = luid;
    if unsafe { GetIfEntry2(&mut row) } == 0 {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        out.send(
            json!({"traffic":format!("{}.{:06} {} {}", now.as_secs(),now.subsec_micros(),row.InOctets,row.OutOctets)}),
        );
    }
}

pub(super) fn connect(start: &Start, raw: &str, ui: &mut EngineUi, control: &Receiver<Control>) -> Result<()> {
    let client = crate::openvpn::parse(raw)?;
    if Some(crate::openvpn::hash(raw)) != start.profile_hash
        || client.host != start.host
        || client.port != start.port
        || start.authentication != "password"
        || !valid_suffix(&start.host)
    {
        return Err("Invalid session request.".into());
    }
    let ip = (start.host.as_str(), start.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut list| {
            list.find_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(v) => Some(v),
                _ => None,
            })
        })
        .ok_or("Could not resolve the OpenVPN server.")?;
    let mut config = client.config;
    if client.password {
        let username = if start.username.is_empty() {
            ui.ask("VPN username:")?
        } else {
            start.username.clone()
        };
        config.push_str(&credentials(&username, &ui.ask("VPN password:")?)?);
    }
    if ui.cancelled() {
        return Ok(());
    }
    ui.progress("Starting OpenVPN.");
    let device = Device::create(&start.profile)?;
    let luid = device.luid()?;
    let event = pipe::random_name()?;
    let wide: Vec<u16> = event.encode_utf16().chain([0]).collect();
    // SAFETY: the name is NUL terminated. Process owns the returned event on success.
    let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, wide.as_ptr()) };
    if stop.is_null() {
        return Err(FAILED.into());
    }
    let child = tool(&device.bin, "openvpn.exe")
        .args([
            "--config",
            "stdin",
            "--remote",
            &ip.to_string(),
            &start.port.to_string(),
            "--dev",
            "tun",
            "--dev-node",
            &device.guid,
            "--service",
            &event,
            "0",
            "--route-nopull",
            "--route-noexec",
            "--script-security",
            "1",
            "--auth-retry",
            "none",
            "--connect-retry-max",
            "1",
            "--remap-usr1",
            "SIGTERM",
            "--suppress-timestamps",
            "--verb",
            "4",
            "--pull-filter",
            "ignore",
            "ifconfig-ipv6",
            "--pull-filter",
            "ignore",
            "route-ipv6",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut process = Process {
        child: child.map_err(|_| {
            unsafe {
                CloseHandle(stop);
            }
            FAILED
        })?,
        stop,
    };
    let stdout = process.child.stdout.take().ok_or(FAILED)?;
    let (tx, rx) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        // No raw client output goes to a log or to the UI (tokens and server-controlled text).
        let mut push = Push::default();
        for line in BufReader::new(stdout).split(b'\n').map_while(|line| line.ok()) {
            let text = String::from_utf8_lossy(&line);
            let line = text.trim();
            push.parse(line);
            let event = if line == "Initialization Sequence Completed" {
                Ok(std::mem::take(&mut push))
            } else if line.contains("VERIFY ERROR:") || line.contains("VERIFY X509NAME ERROR") {
                Err("OpenVPN certificate verification failed.")
            } else if line.starts_with("AUTH: Received control message: AUTH_FAILED") {
                Err("OpenVPN authentication failed.")
            } else {
                continue;
            };
            if tx.send(event).is_err() {
                break;
            }
        }
    });
    process
        .child
        .stdin
        .take()
        .ok_or(FAILED)?
        .write_all(config.as_bytes())
        .map_err(|_| FAILED)?;
    drop(config);
    let deadline = Instant::now() + Duration::from_secs(120);
    let push = loop {
        if ui.cancelled() {
            return Ok(());
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(event) => break event?,
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => (),
            _ => return Err(FAILED.into()),
        }
    };
    let out = ui.out.clone();
    out.send(json!({"detected":{"networks":push.networks,"servers":push.servers,"suffixes":push.suffixes,"fullTunnel":push.full}}));
    ui.progress("Signed in. Planning routes.");
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut routes, mut dns) = loop {
        match control.recv_timeout(Duration::from_millis(250)) {
            Ok(Control::Plan(Some(plan))) => break checked(&plan.routes, plan.dns)?,
            Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Control::Mode(_)) => (),
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => (),
            _ => return Err("Could not plan the OpenVPN routes. Check for overlaps.".into()),
        }
    };
    if process.child.try_wait().map_err(|_| FAILED)?.is_some() {
        return Err(FAILED.into());
    }
    for stale in netcfg::stale_dns_rules(&start.profile) {
        netcfg::remove_dns_rule(&stale);
    }
    let mut network = Network::new(&start.profile, luid, ip, out.clone());
    network.apply(&routes, dns.as_ref(), "split")?;
    out.send(json!({"ready":"native"}));
    out.status("connected", &network.summary());
    let mut tick = Instant::now() - Duration::from_secs(1);
    loop {
        if process.child.try_wait().map_err(|_| FAILED)?.is_some() {
            return Err(FAILED.into());
        }
        if tick.elapsed() >= Duration::from_secs(1) {
            report_traffic(luid, &out);
            tick = Instant::now();
        }
        match control.recv_timeout(Duration::from_millis(250)) {
            Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Control::Plan(Some(plan))) => {
                (routes, dns) = checked(&plan.routes, plan.dns)?;
                let mode = network.mode.clone();
                network.apply(&routes, dns.as_ref(), &mode)?;
                out.send(json!({"planApplied":plan.version}));
                out.status("connected", &network.summary());
            }
            Ok(Control::Mode(mode)) if matches!(mode.as_str(), "split" | "full") => {
                match network.apply(&routes, dns.as_ref(), &mode) {
                    Ok(()) => out.status("connected", &network.summary()),
                    Err(error) => out.status("connected", &format!("{} {error}", network.summary())),
                }
            }
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pushed_ipv4_only() {
        let mut p = Push::default();
        p.parse("PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,route 10.2.0.0 255.0.255.0,dhcp-option DNS 10.1.0.1,dhcp-option DOMAIN lab.example,redirect-gateway def1'");
        assert_eq!(p.networks, BTreeSet::from(["10.1.0.0/16".into()]));
        assert!(p.full && p.suffixes.contains("lab.example") && p.servers.len() == 1);
    }
    #[test]
    fn cannot_end_inline_credentials() {
        assert!(credentials("user", "\n</auth-user-pass>").is_err());
        assert!(credentials("user", "</auth-user-pass>").is_err());
    }
}
