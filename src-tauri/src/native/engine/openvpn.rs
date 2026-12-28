//! OpenVPN Community for Windows owns a dedicated DCO device and its IP.
//! VPNMosaic retains control of routes, DNS, authentication and the device lifetime.
//! Sign-in runs over the management interface, by the same rules as helpers/openvpn.py.
use super::*;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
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
const REFUSED: &str = "OpenVPN authentication failed.";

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

/// Why an attempt with one server ended.
#[derive(Debug, PartialEq)]
enum End {
    /// It did not answer: the next server may.
    Next,
    Failed(String),
}

impl From<&str> for End {
    fn from(reason: &str) -> Self {
        End::Failed(reason.into())
    }
}

/// Typed in this session. The next server gets them too; one-time codes are always asked again.
#[derive(Default)]
struct Secrets {
    username: String,
    password: String,
    passphrase: String,
}

fn asked(ui: &mut dyn Ui, question: &str) -> std::result::Result<String, End> {
    let value = ui.ask(question).map_err(End::Failed)?;
    if value.is_empty() || value.len() > 127 || value.chars().any(char::is_control) {
        return Err("Invalid OpenVPN credentials.".into());
    }
    Ok(value)
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The management side of one attempt: each notification gives the commands to answer with.
#[derive(Default)]
struct SignIn {
    /// (state, username, code) of a CRV1 challenge the client is reconnecting for.
    challenge: Option<(String, String, String)>,
    connected: bool,
}

impl SignIn {
    fn answer(&mut self, line: &str, secrets: &mut Secrets, ui: &mut dyn Ui) -> std::result::Result<Vec<String>, End> {
        if line.starts_with(">HOLD:") {
            return Ok(vec!["state on".into(), "hold release".into()]);
        }
        if line.starts_with(">PASSWORD:Need 'Private Key'") {
            if secrets.passphrase.is_empty() {
                secrets.passphrase = asked(ui, "OpenVPN key passphrase:")?;
            }
            return Ok(vec![format!("password \"Private Key\" {}", quote(&secrets.passphrase))]);
        }
        if let Some(details) = line.strip_prefix(">PASSWORD:Need 'Auth'") {
            return self.account(details, secrets, ui);
        }
        if let Some(details) = line.strip_prefix(">PASSWORD:Verification Failed: ") {
            self.refused(details, ui)?;
        } else if let Some(details) = line.strip_prefix(">INFOMSG:CR_TEXT:") {
            let text = details.split_once(':').map_or("", |(_, text)| text);
            let code = asked(ui, &crate::openvpn::code_question(text))?;
            return Ok(vec![format!("cr-response {}", crate::openvpn::encode(code.as_bytes()))]);
        } else if let Some(url) = line.strip_prefix(">INFOMSG:OPEN_URL:")
            .or_else(|| line.strip_prefix(">INFOMSG:WEB_AUTH:").and_then(|rest| rest.split_once(':')).map(|(_, url)| url))
        {
            if !crate::openvpn::sign_in_url(url) {
                return Err("The VPN server sent an invalid sign-in page.".into());
            }
            ui.progress("Complete VPN sign-in in your browser.");
            ui.open_browser(url);
        } else if line.starts_with(">STATE:") && line.split(',').nth(1) == Some("RECONNECTING") && self.challenge.is_none() {
            // Every attempt starts with fresh credentials, so a lost tunnel ends the session.
            return Err(if self.connected { "The VPN connection was lost.".into() } else { End::Next });
        }
        Ok(Vec::new())
    }

    fn account(&mut self, details: &str, secrets: &mut Secrets, ui: &mut dyn Ui) -> std::result::Result<Vec<String>, End> {
        if self.connected {
            return Err("The VPN asked to sign in again.".into());
        }
        let (username, password) = if let Some((state, username, code)) = self.challenge.take() {
            (username, format!("CRV1::{state}::{code}"))
        } else {
            if secrets.username.is_empty() {
                secrets.username = asked(ui, "VPN username:")?;
            }
            if secrets.password.is_empty() {
                secrets.password = asked(ui, "VPN password:")?;
            }
            let mut password = secrets.password.clone();
            if let Some((flags, text)) = details.split_once(" SC:").and_then(|(_, rest)| rest.split_once(',')) {
                let code = asked(ui, &crate::openvpn::code_question(text))?;
                // Bit 1 (OpenVPN 2.7): the code goes right after the password.
                password = if flags.parse::<u32>().unwrap_or(0) & 2 != 0 {
                    password + &code
                } else {
                    format!("SCRV1:{}:{}", crate::openvpn::encode(password.as_bytes()), crate::openvpn::encode(code.as_bytes()))
                };
            }
            (secrets.username.clone(), password)
        };
        Ok(vec![format!("username \"Auth\" {}", quote(&username)), format!("password \"Auth\" {}", quote(&password))])
    }

    /// A refusal is final unless it carries a challenge, CRV1:<flags>:<state>:<user, base64>:<text>:
    /// the client then reconnects and asks for the account again.
    fn refused(&mut self, details: &str, ui: &mut dyn Ui) -> std::result::Result<(), End> {
        if details.starts_with("'Private Key'") {
            return Err("The OpenVPN key passphrase is not correct.".into());
        }
        let fields: Vec<&str> = details.split_once("['CRV1:").and_then(|(_, rest)| rest.strip_suffix("']"))
            .map(|rest| rest.splitn(4, ':').collect()).unwrap_or_default();
        let [flags, state, user, text] = fields[..] else { return Err(REFUSED.into()) };
        let username = crate::openvpn::decode(user).and_then(|user| String::from_utf8(user).ok()).ok_or(REFUSED)?;
        if state.is_empty() || state.chars().chain(username.chars()).any(char::is_control) {
            return Err(REFUSED.into());
        }
        let code = if flags.split(',').any(|flag| flag == "R") { asked(ui, &crate::openvpn::code_question(text))? } else { String::new() };
        self.challenge = Some((state.to_owned(), username, code));
        Ok(())
    }
}

enum Event {
    Log(String),
    Control(String),
    Closed,
}

/// The client's management connection. It calls us, so there is no port for others to reach;
/// anything else that connects first is told apart by its process and dropped.
fn control_of(listener: &TcpListener, child: &mut Child, ui: &dyn Ui) -> std::result::Result<TcpStream, End> {
    let port = listener.local_addr().map_err(|_| FAILED)?.port();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && !ui.cancelled() {
        if let Ok((stream, peer)) = listener.accept() {
            let ours = crate::winnative::tcp_flows().unwrap_or_default().iter()
                .any(|flow| flow.pid == child.id() && flow.local_port == peer.port() && flow.port == port && flow.remote.is_loopback());
            if ours && stream.set_nonblocking(false).is_ok() {
                return Ok(stream);
            }
        } else if child.try_wait().map_err(|_| FAILED)?.is_some() {
            break;
        } else {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Err(FAILED.into())
}

/// A running client with its sign-in finished, or about to.
struct Tunnel {
    process: Process,
    control: TcpStream,
    events: Receiver<Event>,
    sign_in: SignIn,
}

impl Tunnel {
    fn start(device: &Device, address: Ipv4Addr, remote: &crate::openvpn::Remote, config: &str, ui: &dyn Ui) -> std::result::Result<Self, End> {
        let name = pipe::random_name().map_err(End::Failed)?;
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| FAILED)?;
        listener.set_nonblocking(true).map_err(|_| FAILED)?;
        let port = listener.local_addr().map_err(|_| FAILED)?.port().to_string();
        // SAFETY: the name is NUL terminated. Process owns the returned event on success.
        let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, wide.as_ptr()) };
        if stop.is_null() {
            return Err(FAILED.into());
        }
        let protocol = if remote.transport == "tcp" { "tcp4-client" } else { "udp4" };
        let child = tool(&device.bin, "openvpn.exe")
            .args(["--config", "stdin", "--remote", &address.to_string(), &remote.port.to_string(), protocol])
            .args(["--dev", "tun", "--dev-node", &device.guid, "--service", &name, "0"])
            .args(["--route-nopull", "--route-noexec", "--script-security", "1"])
            .args(["--management", "127.0.0.1", &port, "--management-client", "--management-hold", "--management-query-passwords"])
            .args(["--auth-retry", "interact", "--connect-timeout", "15", "--connect-retry", "1", "1"])
            .args(["--suppress-timestamps", "--verb", "4"])
            .args(["--pull-filter", "ignore", "ifconfig-ipv6", "--pull-filter", "ignore", "route-ipv6"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let child = match child {
            Ok(child) => child,
            Err(_) => {
                // SAFETY: created above and not shared yet.
                unsafe { CloseHandle(stop) };
                return Err(FAILED.into());
            }
        };
        let mut process = Process { child, stop };
        let stdout = process.child.stdout.take().ok_or(FAILED)?;
        let (sender, events) = mpsc::channel();
        let log = sender.clone();
        std::thread::spawn(move || {
            // No raw client output goes to a log or to the UI (tokens and server-controlled text).
            for line in BufReader::new(stdout).split(b'\n').map_while(|line| line.ok()) {
                let line = String::from_utf8_lossy(&line).trim().to_owned();
                let wanted = line.starts_with("PUSH: ") || line.contains("VERIFY ERROR:") || line.contains("VERIFY X509NAME ERROR")
                    || line == "Initialization Sequence Completed";
                if wanted && log.send(Event::Log(line)).is_err() {
                    break;
                }
            }
            let _ = log.send(Event::Closed);
        });
        process.child.stdin.take().ok_or(FAILED)?.write_all(config.as_bytes()).map_err(|_| FAILED)?;
        let control = control_of(&listener, &mut process.child, ui)?;
        let reader = control.try_clone().map_err(|_| FAILED)?;
        std::thread::spawn(move || {
            for line in BufReader::new(reader).split(b'\n').map_while(|line| line.ok()) {
                if sender.send(Event::Control(String::from_utf8_lossy(&line).trim_end().to_owned())).is_err() {
                    break;
                }
            }
        });
        Ok(Self { process, control, events, sign_in: SignIn::default() })
    }

    fn sign_in(&mut self, secrets: &mut Secrets, ui: &mut dyn Ui) -> std::result::Result<Push, End> {
        let mut push = Push::default();
        loop {
            if ui.cancelled() {
                return Err("Cancelled.".into());
            }
            match self.events.recv_timeout(Duration::from_millis(250)) {
                Ok(Event::Control(line)) => {
                    for command in self.sign_in.answer(&line, secrets, ui)? {
                        // A client that is gone closes its output, which ends the attempt.
                        let _ = self.control.write_all(format!("{command}\n").as_bytes());
                    }
                }
                Ok(Event::Log(line)) if line == "Initialization Sequence Completed" => {
                    self.sign_in.connected = true;
                    return Ok(push);
                }
                Ok(Event::Log(line)) if line.contains("VERIFY") => return Err("OpenVPN certificate verification failed.".into()),
                Ok(Event::Log(line)) => push.parse(&line),
                Err(RecvTimeoutError::Timeout) => (),
                Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => return Err(End::Next),
            }
        }
    }

    /// Fails once the connected client stopped, lost its server or wants a new sign-in.
    fn check(&mut self, ui: &mut dyn Ui) -> Result<()> {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Control(line) => match self.sign_in.answer(&line, &mut Secrets::default(), ui) {
                    Ok(_) => (),
                    Err(End::Failed(reason)) => return Err(reason),
                    Err(End::Next) => return Err(FAILED.into()),
                },
                Event::Closed => return Err(FAILED.into()),
                Event::Log(_) => (),
            }
        }
        if self.process.child.try_wait().map_err(|_| FAILED)?.is_some() { Err(FAILED.into()) } else { Ok(()) }
    }
}

fn address_of(host: &str, port: u16) -> Option<Ipv4Addr> {
    (host, port).to_socket_addrs().ok()?.find_map(|address| match address.ip() {
        std::net::IpAddr::V4(address) => Some(address),
        _ => None,
    })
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
    let first = &client.remotes[0];
    if Some(crate::openvpn::hash(raw)) != start.profile_hash
        || first.host != start.host
        || first.port != start.port
        || start.authentication != "password"
        || client.remotes.iter().any(|remote| !valid_suffix(&remote.host))
    {
        return Err("Invalid session request.".into());
    }
    ui.progress("Starting OpenVPN.");
    let device = Device::create(&start.profile)?;
    let luid = device.luid()?;
    let mut secrets = Secrets { username: start.username.clone(), ..Secrets::default() };
    let remotes = client.order();
    let mut found = None;
    for (index, remote) in remotes.iter().enumerate() {
        let Some(address) = address_of(&remote.host, remote.port) else {
            ui.log(&format!("Could not resolve {}.", remote.host));
            continue;
        };
        let attempt = Tunnel::start(&device, address, remote, &client.config, ui)
            .and_then(|mut tunnel| tunnel.sign_in(&mut secrets, ui).map(|push| (tunnel, push)));
        match attempt {
            Ok((tunnel, push)) => {
                found = Some((tunnel, push, address));
                break;
            }
            Err(_) if ui.cancelled() => return Ok(()),
            Err(End::Failed(reason)) => return Err(reason),
            Err(End::Next) if index + 1 < remotes.len() =>
                ui.log(&format!("Server {} of {} did not answer. Trying the next one.", index + 1, remotes.len())),
            Err(End::Next) => (),
        }
    }
    drop(secrets);
    let (mut tunnel, push, ip) = found.ok_or("No OpenVPN server accepted the connection. Check the network and the profile.")?;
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
    tunnel.check(ui)?;
    for stale in netcfg::stale_dns_rules(&start.profile) {
        netcfg::remove_dns_rule(&stale);
    }
    let mut network = Network::new(&start.profile, luid, ip, out.clone());
    network.apply(&routes, dns.as_ref(), "split")?;
    out.send(json!({"ready":"native"}));
    out.status("connected", &network.summary());
    let mut tick = Instant::now() - Duration::from_secs(1);
    loop {
        tunnel.check(ui)?;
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
            Ok(Control::Mode(mode)) if matches!(mode.as_str(), "off" | "split" | "full") => {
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
    struct Script(Vec<(&'static str, &'static str)>, Vec<String>);
    impl Ui for Script {
        fn ask(&mut self, question: &str) -> Result<String> {
            let (expected, answer) = self.0.remove(0);
            assert_eq!(question, expected);
            Ok(answer.into())
        }
        fn log(&mut self, _: &str) {}
        fn progress(&mut self, _: &str) {}
        fn open_browser(&mut self, url: &str) {
            self.1.push(url.into());
        }
        fn cancelled(&self) -> bool {
            false
        }
    }

    #[test]
    fn sign_in_answers_passphrases_accounts_and_every_kind_of_code() {
        let mut ui = Script(vec![
            ("OpenVPN key passphrase:", "a\"b\\"), ("VPN username:", "ana"), ("VPN password:", "pw"),
            ("One-time code (Token):", "12"), ("One-time code (VPN password):", "34"), ("One-time code (More):", "56"),
        ], Vec::new());
        let (mut secrets, mut sign_in) = (Secrets::default(), SignIn::default());
        let mut send = |line: &str| sign_in.answer(line, &mut secrets, &mut ui);
        assert_eq!(send(">PASSWORD:Need 'Private Key' password").unwrap(), [r#"password "Private Key" "a\"b\\""#]);
        assert_eq!(send(">PASSWORD:Need 'Auth' username/password SC:1,Token").unwrap(), [r#"username "Auth" "ana""#, r#"password "Auth" "SCRV1:cHc=:MTI=""#]);
        assert_eq!(send(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:st:YW5h:VPN password:']").unwrap(), [""; 0]);
        // Reconnecting for the challenge is expected, and the saved password is not sent again.
        assert_eq!(send(">STATE:1,RECONNECTING,auth-failure,,").unwrap(), [""; 0]);
        assert_eq!(send(">PASSWORD:Need 'Auth' username/password").unwrap(), [r#"username "Auth" "ana""#, r#"password "Auth" "CRV1::st::34""#]);
        assert_eq!(send(">INFOMSG:CR_TEXT:R,E:More").unwrap(), ["cr-response NTY="]);
        assert_eq!(send(">INFOMSG:WEB_AUTH::https://idp.example/a").unwrap(), [""; 0]);
        assert!(send(">INFOMSG:OPEN_URL:file:///c:/x").is_err());
        assert_eq!(send(">STATE:1,RECONNECTING,ping-restart,,"), Err(End::Next));
        assert_eq!(send(">PASSWORD:Verification Failed: 'Auth'"), Err(REFUSED.into()));
        assert_eq!(ui.1, ["https://idp.example/a"]);
    }

    #[test]
    fn a_connected_client_never_signs_in_again_by_itself() {
        let mut sign_in = SignIn { connected: true, ..SignIn::default() };
        let mut ui = Script(Vec::new(), Vec::new());
        for line in [">PASSWORD:Need 'Auth' username/password", ">STATE:1,RECONNECTING,ping-restart,,"] {
            assert!(matches!(sign_in.answer(line, &mut Secrets::default(), &mut ui), Err(End::Failed(_))));
        }
    }
}
