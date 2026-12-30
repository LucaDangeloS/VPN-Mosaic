//! The elevated half of a native Windows session (`vpnmosaic.exe --native-session <pipe>`).
//! Started by the broker service or through a UAC prompt, it connects back to the app's pipe,
//! signs in, opens the tunnel on a Wintun adapter and applies routes and DNS rules. It writes no
//! files: everything the app shows comes over the pipe, and secrets never touch the disk.
//!
//! App → engine, one JSON object per line: the start request first, then
//! {"answer": "..."}, {"plan": {...} | null}, {"mode": "split|full"} or {"stop": true}.
//! Engine → app: {"log"}, {"prompt"}, {"status", "detail"}, {"browser"}, {"detected"},
//! {"ready"}, {"routes"}, {"gateway"}, {"mode"}, {"planApplied"}, {"traffic"}.

use std::{
    collections::BTreeSet,
    io::Write,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};

use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    gateway::{Gateway, TunnelConfig, Ui},
    netcfg::{self, Route},
    pipe::{self, Pipe},
    ppp::{Deframer, Link, IPV4},
    wintun::Adapter,
};

type Result<T> = std::result::Result<T, String>;
mod openvpn;
pub use openvpn::openvpn_installed;

#[derive(Deserialize, Clone, Default)]
pub struct Dns {
    #[serde(default)]
    pub servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub suffixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Start {
    pub profile: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub authentication: String,
    #[serde(default)]
    pub saml_port: u16,
    pub pin: String,
    #[serde(default)]
    pub ovpn: Option<String>,
    #[serde(default)]
    pub profile_hash: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Option<Dns>,
}

#[derive(Deserialize)]
pub struct Plan {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Option<Dns>,
}

enum Control {
    Plan(Option<Plan>),
    Mode(String),
    Stop,
}

#[derive(Clone)]
struct Out(Arc<Mutex<Pipe>>);

impl Out {
    fn send(&self, value: Value) {
        if let Ok(mut pipe) = self.0.lock() {
            let _ = pipe.write_all(format!("{value}\n").as_bytes());
        }
    }
    fn log(&self, line: &str) {
        self.send(json!({ "log": line }));
    }
    fn status(&self, state: &str, detail: &str) {
        self.send(json!({ "status": state, "detail": detail }));
    }
}

struct EngineUi {
    out: Out,
    answers: Receiver<String>,
    cancelled: Arc<AtomicBool>,
}

impl Ui for EngineUi {
    fn ask(&mut self, question: &str) -> Result<String> {
        self.out.send(json!({ "prompt": question }));
        let started = Instant::now();
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err("Cancelled.".into());
            }
            match self.answers.recv_timeout(Duration::from_millis(300)) {
                Ok(answer) => return Ok(answer),
                Err(RecvTimeoutError::Timeout) if started.elapsed() < Duration::from_secs(600) => (),
                Err(_) => return Err("No answer was given within 10 minutes.".into()),
            }
        }
    }
    fn log(&mut self, line: &str) {
        self.out.log(line);
    }
    fn progress(&mut self, detail: &str) {
        self.out.status("starting", detail);
    }
    fn open_browser(&mut self, url: &str) {
        self.out.send(json!({ "browser": url }));
    }
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

pub fn slot_of(profile: &str) -> Option<u16> {
    let number: u16 = profile.strip_prefix("vpn")?.parse().ok()?;
    (1..=250).contains(&number).then_some(number).filter(|_| !profile[3..].starts_with('0'))
}

fn valid_suffix(suffix: &str) -> bool {
    !suffix.is_empty() && suffix.len() <= 253 && suffix.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Routes and DNS settings from the app, checked again here: this process runs elevated.
fn checked(routes: &[String], dns: Option<Dns>) -> Result<(BTreeSet<Route>, Option<Dns>)> {
    let mut parsed = BTreeSet::new();
    for route in routes.iter().take(1024) {
        let route: Route = route.parse()?;
        if route.prefix < 8 {
            return Err(format!("Refusing the overly broad range {route}."));
        }
        parsed.insert(route);
    }
    let dns = dns.map(|dns| Dns {
        servers: dns.servers.into_iter().filter(|server| !server.is_unspecified() && !server.is_loopback()
            && !server.is_multicast() && !server.is_broadcast()).take(4).collect(),
        suffixes: dns.suffixes.into_iter().map(|suffix| suffix.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|suffix| valid_suffix(suffix)).take(32).collect(),
    }).filter(|dns| !dns.servers.is_empty());
    Ok((parsed, dns))
}

pub fn run(name: &str, allow_openvpn: bool) -> i32 {
    if !pipe::valid_session_name(name) {
        return 2;
    }
    let Ok(mut pipe) = pipe::connect(name, true, Duration::from_secs(10)) else { return 3 };
    // Only the VPNMosaic app from this same installation may drive this process.
    let own = std::env::current_exe().unwrap_or_default();
    if !pipe.peer_image(false).is_ok_and(|image| pipe::same_file(&image, &own)) {
        return 4;
    }
    let mut pending = Vec::new();
    let Ok(Some(first)) = pipe.read_line(&mut pending, 256 * 1024) else { return 5 };
    let out = Out(Arc::new(Mutex::new(pipe.clone())));
    let start: Start = match serde_json::from_str(&first) {
        Ok(start) => start,
        Err(_) => {
            out.status("failed", "Invalid session request.");
            return 6;
        }
    };
    // The LocalSystem broker can start only --native-session. External clients
    // require a separate, explicitly elevated process under the user's account.
    if start.ovpn.is_some() != allow_openvpn {
        out.status("failed", "Invalid session request.");
        return 6;
    }
    let (answer_tx, answer_rx) = mpsc::channel::<String>();
    let (control_tx, control_rx) = mpsc::channel::<Control>();
    let cancelled = Arc::new(AtomicBool::new(false));
    {
        let cancelled = cancelled.clone();
        let mut reader = pipe;
        std::thread::spawn(move || read_inbound(&mut reader, pending, answer_tx, control_tx, cancelled));
    }
    let mut ui = EngineUi { out: out.clone(), answers: answer_rx, cancelled: cancelled.clone() };
    match session(start, &mut ui, &control_rx) {
        Ok(()) => {
            out.status("idle", "Disconnected.");
            0
        }
        Err(error) => {
            out.log(&format!("VPNMosaic: {error}"));
            out.status("failed", &error);
            1
        }
    }
}

fn read_inbound(pipe: &mut Pipe, mut pending: Vec<u8>, answers: Sender<String>, control: Sender<Control>, cancelled: Arc<AtomicBool>) {
    while let Ok(Some(line)) = pipe.read_line(&mut pending, 256 * 1024) {
        let Ok(value) = serde_json::from_str::<Value>(&line) else { continue };
        if let Some(answer) = value.get("answer").and_then(Value::as_str) {
            let _ = answers.send(answer.to_owned());
        } else if let Some(plan) = value.get("plan") {
            let _ = control.send(Control::Plan(serde_json::from_value(plan.clone()).ok()));
        } else if let Some(mode) = value.get("mode").and_then(Value::as_str) {
            let _ = control.send(Control::Mode(mode.to_owned()));
        } else if value.get("stop").is_some() {
            cancelled.store(true, Ordering::SeqCst);
            let _ = control.send(Control::Stop);
        }
    }
    // The app went away: end the session and clean up.
    cancelled.store(true, Ordering::SeqCst);
    let _ = control.send(Control::Stop);
}

fn session(start: Start, ui: &mut EngineUi, control: &Receiver<Control>) -> Result<()> {
    let slot = slot_of(&start.profile).ok_or("Invalid connection slot.")?;
    let (mut routes, mut dns) = checked(&start.routes, start.dns.clone())?;
    if let Some(raw) = &start.ovpn {
        return openvpn::connect(&start, raw, ui, control);
    }
    let mut gateway = Gateway::new(&start.host, start.port, &start.pin)?;
    ui.progress("Signing in to the VPN gateway.");
    ui.log(&format!("VPNMosaic native: connecting to {}:{} ({}).", start.host, start.port, gateway.gateway_ip()));
    if start.authentication == "saml" {
        let port = if start.saml_port == 0 { 8020 } else { start.saml_port };
        gateway.saml_login(port, ui)?;
    } else {
        gateway.password_login(&start.username, ui)?;
    }
    ui.log("VPNMosaic native: signed in.");
    let result = connected(&start, slot, &mut gateway, ui, control, &mut routes, &mut dns);
    gateway.logout();
    result
}

fn detected(config: &TunnelConfig) -> Value {
    json!({
        "networks": config.routes.iter().map(|(network, prefix)| format!("{network}/{prefix}")).collect::<Vec<_>>(),
        "servers": config.servers,
        "suffixes": config.suffixes,
        "fullTunnel": config.full_tunnel(),
    })
}

fn connected(
    start: &Start,
    slot: u16,
    gateway: &mut Gateway,
    ui: &mut EngineUi,
    control: &Receiver<Control>,
    routes: &mut BTreeSet<Route>,
    dns: &mut Option<Dns>,
) -> Result<()> {
    let out = ui.out.clone();
    let config = gateway.configuration()?;
    let address = config.address.ok_or("The gateway did not assign an address.")?;
    out.log(&format!("VPNMosaic native: assigned {address}; {} pushed ranges, {} DNS servers.", config.routes.len(), config.servers.len()));
    out.send(json!({ "detected": detected(&config) }));
    out.status("starting", "Signed in. Planning routes.");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match control.recv_timeout(Duration::from_millis(300)) {
            Ok(Control::Plan(Some(plan))) => {
                let (planned, planned_dns) = checked(&plan.routes, plan.dns)?;
                *routes = planned;
                *dns = planned_dns;
                break;
            }
            Ok(Control::Plan(None)) => break,
            Ok(Control::Stop) => return Ok(()),
            Ok(Control::Mode(_)) => (),
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => (),
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
    out.status("starting", "Waiting for the VPN tunnel.");
    let tunnel = Arc::new(gateway.tunnel()?);
    let magic = u32::from_be_bytes(netcfg::ring_random()?[..4].try_into().unwrap_or_default()) | 1;
    let link = Arc::new(Mutex::new(Link::new(magic, 1354, address)));
    let mut deframer = Deframer::default();
    negotiate(&tunnel, &link, &mut deframer, ui)?;
    let (address, peer_mru) = {
        let link = link.lock().map_err(|e| e.to_string())?;
        (link.address(), link.peer_mru)
    };
    out.log(&format!("VPNMosaic native: PPP is up with address {address}."));

    let adapter = Adapter::create(slot)?;
    let luid = adapter.luid();
    netcfg::set_address(luid, address)?;
    netcfg::set_interface(luid, u32::from(peer_mru.min(1354)).max(576))?;
    let wintun = Arc::new(adapter.start()?);
    for stale in netcfg::stale_dns_rules(&start.profile) {
        netcfg::remove_dns_rule(&stale);
    }
    let mut network = Network::new(&start.profile, luid, gateway.gateway_ip(), out.clone());
    let received = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let failed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_echo = Arc::new(Mutex::new(Instant::now()));
    let stopping = Arc::new(AtomicBool::new(false));

    let receiver = {
        let (tunnel, link, wintun, received, failed, last_echo, stopping) =
            (tunnel.clone(), link.clone(), wintun.clone(), received.clone(), failed.clone(), last_echo.clone(), stopping.clone());
        std::thread::spawn(move || {
            let mut plain = Vec::new();
            while !stopping.load(Ordering::SeqCst) {
                plain.clear();
                let step = tunnel.receive(&mut plain).and_then(|()| {
                    deframer.push(&plain);
                    while let Some((protocol, payload)) = deframer.next()? {
                        let outcome = link.lock().map_err(|e| e.to_string())?.handle(protocol, &payload)?;
                        for (protocol, data) in outcome.send {
                            tunnel.send(protocol, &data)?;
                        }
                        if let Some(packet) = outcome.packet {
                            received.fetch_add(packet.len() as u64, Ordering::Relaxed);
                            wintun.send(&packet);
                        }
                        if outcome.echo_reply {
                            if let Ok(mut last) = last_echo.lock() {
                                *last = Instant::now();
                            }
                        }
                        if outcome.terminated {
                            return Err("The gateway ended the session.".into());
                        }
                    }
                    Ok(())
                });
                if let Err(error) = step {
                    if !stopping.load(Ordering::SeqCst) {
                        if let Ok(mut failed) = failed.lock() {
                            failed.get_or_insert(error);
                        }
                    }
                    break;
                }
            }
        })
    };
    let sender = {
        let (tunnel, wintun, sent, failed) = (tunnel.clone(), wintun.clone(), sent.clone(), failed.clone());
        std::thread::spawn(move || {
            while let Some(packet) = wintun.receive() {
                // Only IPv4 goes into the tunnel; Windows' IPv6 chatter on the adapter is dropped.
                if packet.first().is_some_and(|byte| byte >> 4 == 4) {
                    sent.fetch_add(packet.len() as u64, Ordering::Relaxed);
                    if let Err(error) = tunnel.send(IPV4, &packet) {
                        if let Ok(mut failed) = failed.lock() {
                            failed.get_or_insert(error);
                        }
                        break;
                    }
                }
            }
        })
    };

    let outcome = (|| -> Result<()> {
        network.apply(routes, dns.as_ref(), "split")?;
        out.send(json!({ "ready": "native" }));
        out.status("connected", &network.summary());
        let mut last_traffic = Instant::now() - Duration::from_secs(1);
        let mut last_echo_sent = Instant::now();
        loop {
            if let Some(error) = failed.lock().ok().and_then(|failed| failed.clone()) {
                return Err(error);
            }
            if last_traffic.elapsed() >= Duration::from_secs(1) {
                last_traffic = Instant::now();
                let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
                out.send(json!({ "traffic": format!("{}.{:06} {} {}", now.as_secs(), now.subsec_micros(),
                    received.load(Ordering::Relaxed), sent.load(Ordering::Relaxed)) }));
            }
            if last_echo_sent.elapsed() >= Duration::from_secs(10) {
                last_echo_sent = Instant::now();
                let (protocol, data) = link.lock().map_err(|e| e.to_string())?.echo_request();
                tunnel.send(protocol, &data)?;
                if last_echo.lock().map(|last| last.elapsed() > Duration::from_secs(60)).unwrap_or(false) {
                    return Err("The gateway stopped answering.".into());
                }
            }
            match control.recv_timeout(Duration::from_millis(250)) {
                Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
                Ok(Control::Plan(Some(plan))) => {
                    match checked(&plan.routes, plan.dns) {
                        Ok((planned, planned_dns)) => {
                            *routes = planned;
                            *dns = planned_dns;
                            let mode = network.mode.clone();
                            if let Err(error) = network.apply(routes, dns.as_ref(), &mode) {
                                out.log(&format!("VPNMosaic native: {error}"));
                            }
                            out.status("connected", &network.summary());
                        }
                        Err(error) => out.log(&format!("VPNMosaic native: ignored a plan: {error}")),
                    }
                    out.send(json!({ "planApplied": plan.version }));
                }
                Ok(Control::Plan(None)) => (),
                Ok(Control::Mode(mode)) => {
                    let result = match mode.as_str() {
                        "off" | "split" | "full" => network.apply(routes, dns.as_ref(), &mode),
                        _ => Err("Learn mode needs the WSL 2 backend; staying in the current mode.".into()),
                    };
                    match result {
                        Ok(()) => out.status("connected", &network.summary()),
                        Err(error) => out.status("connected", &format!("{} {error}", network.summary())),
                    }
                }
                Err(RecvTimeoutError::Timeout) => (),
            }
        }
    })();

    out.status("stopping", "Disconnecting.");
    stopping.store(true, Ordering::SeqCst);
    network.clear();
    if let Ok(mut link) = link.lock() {
        let (protocol, data) = link.terminate_request();
        let _ = tunnel.send(protocol, &data);
    }
    tunnel.close();
    wintun.stop();
    let _ = sender.join();
    let _ = receiver.join();
    drop(wintun);
    drop(adapter);
    outcome
}

fn negotiate(tunnel: &Arc<super::gateway::Tunnel>, link: &Arc<Mutex<Link>>, deframer: &mut Deframer, ui: &EngineUi) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_request = Instant::now();
    for (protocol, data) in link.lock().map_err(|e| e.to_string())?.requests() {
        tunnel.send(protocol, &data)?;
    }
    let mut plain = Vec::new();
    loop {
        if ui.cancelled() {
            return Err("Cancelled.".into());
        }
        if Instant::now() > deadline {
            return Err("The gateway did not complete the PPP negotiation.".into());
        }
        plain.clear();
        tunnel.receive(&mut plain)?;
        deframer.push(&plain);
        let mut link = link.lock().map_err(|e| e.to_string())?;
        while let Some((protocol, payload)) = deframer.next()? {
            let outcome = link.handle(protocol, &payload)?;
            for (protocol, data) in outcome.send {
                tunnel.send(protocol, &data)?;
            }
            if outcome.terminated {
                return Err("The gateway ended the session during negotiation.".into());
            }
        }
        if link.up() {
            return Ok(());
        }
        if last_request.elapsed() > Duration::from_secs(3) {
            last_request = Instant::now();
            for (protocol, data) in link.requests() {
                tunnel.send(protocol, &data)?;
            }
        }
    }
}

/// Routes and DNS rules this session installed; removed on drop as well.
struct Network {
    profile: String,
    luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH,
    gateway: Ipv4Addr,
    installed: BTreeSet<Route>,
    pinned_gateway: Option<(windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH, Ipv4Addr)>,
    rules: Vec<String>,
    mode: String,
    out: Out,
}

const HALVES: [Route; 2] = [
    Route { network: Ipv4Addr::new(0, 0, 0, 0), prefix: 1 },
    Route { network: Ipv4Addr::new(128, 0, 0, 0), prefix: 1 },
];

fn contains(route: Route, address: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - route.prefix as u32).unwrap_or(0);
    u32::from(address) & mask == u32::from(route.network)
}

/// What the adapter should carry: nothing in off mode, else the planned ranges, the DNS servers
/// outside them, and in full mode everything.
fn wanted_routes(routes: &BTreeSet<Route>, dns: Option<&Dns>, mode: &str) -> BTreeSet<Route> {
    if mode == "off" {
        return BTreeSet::new();
    }
    let mut wanted = routes.clone();
    for server in dns.iter().flat_map(|dns| &dns.servers) {
        if !wanted.iter().any(|route| contains(*route, *server)) {
            wanted.insert(Route { network: *server, prefix: 32 });
        }
    }
    if mode == "full" {
        wanted.extend(HALVES);
    }
    wanted
}

impl Network {
    fn new(profile: &str, luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH, gateway: Ipv4Addr, out: Out) -> Self {
        Self { profile: profile.to_owned(), luid, gateway, installed: BTreeSet::new(), pinned_gateway: None, rules: Vec::new(), mode: "split".into(), out }
    }

    fn summary(&self) -> String {
        if self.mode == "off" {
            return "Traffic is off. The VPN stays connected.".into();
        }
        let ranges = self.installed.iter().filter(|route| !HALVES.contains(route)).count();
        let what = if self.mode == "full" { "Full tunnel".to_owned() } else { format!("{ranges} ranges") };
        format!("Native Windows: {what} through the VPN.")
    }

    /// Another adapter that already carries all traffic (FortiClient, WireGuard, another VPN).
    fn foreign_full_tunnel(&self) -> Option<String> {
        let own = format!("VPNMosaic {}", self.profile);
        crate::winroutes::routes().ok()?.into_iter()
            .find(|route| matches!(route.prefix.as_str(), "0.0.0.0/1" | "128.0.0.0/1") && !route.interface.starts_with(&own))
            .map(|route| route.interface)
    }

    fn apply(&mut self, routes: &BTreeSet<Route>, dns: Option<&Dns>, mode: &str) -> Result<()> {
        let mut mode = mode.to_owned();
        if mode == "full" && self.mode != "full" {
            if let Some(other) = self.foreign_full_tunnel() {
                return Err(format!("Another VPN already carries all traffic ({other})."));
            }
        }
        let mut wanted = wanted_routes(routes, dns, &mode);
        let dns = dns.filter(|_| mode != "off");
        // The gateway itself must keep using the uplink, or the tunnel would carry itself.
        let gateway_inside = wanted.iter().any(|route| contains(*route, self.gateway));
        if gateway_inside && self.pinned_gateway.is_none() {
            match netcfg::best_route(self.gateway) {
                // SAFETY: NET_LUID_LH is a plain 64-bit value.
                Ok((luid, hop)) if unsafe { luid.Value != self.luid.Value } => {
                    netcfg::add_route(luid, Route { network: self.gateway, prefix: 32 }, hop)?;
                    self.pinned_gateway = Some((luid, hop));
                    self.out.send(json!({ "gateway": format!("{}/32 {hop} {}", self.gateway, netcfg::index_of(luid)) }));
                }
                _ => {
                    if mode == "full" {
                        mode = "split".into();
                        wanted.retain(|route| !HALVES.contains(route));
                    }
                    wanted.retain(|route| !contains(*route, self.gateway));
                    self.out.log("VPNMosaic native: no uplink route to the gateway; ranges that contain it stay outside the VPN.");
                }
            }
        }
        for route in self.installed.difference(&wanted).copied().collect::<Vec<_>>() {
            netcfg::delete_route(self.luid, route, Ipv4Addr::UNSPECIFIED);
            self.installed.remove(&route);
        }
        let mut problems = Vec::new();
        for route in wanted.difference(&self.installed.clone()).copied().collect::<Vec<_>>() {
            match netcfg::add_route(self.luid, route, Ipv4Addr::UNSPECIFIED) {
                Ok(()) => {
                    self.installed.insert(route);
                }
                Err(error) => problems.push(error),
            }
        }
        if !gateway_inside {
            self.unpin_gateway();
        }
        for rule in self.rules.drain(..) {
            netcfg::remove_dns_rule(&rule);
        }
        if let Some(dns) = dns {
            if !dns.suffixes.is_empty() {
                let namespaces: Vec<String> = dns.suffixes.iter().map(|suffix| format!(".{suffix}")).collect();
                self.rules.push(netcfg::add_dns_rule(&format!("VPNMosaic {}", self.profile), &namespaces, &dns.servers)?);
            }
            if mode == "full" {
                self.rules.push(netcfg::add_dns_rule(&format!("VPNMosaic {} full tunnel", self.profile), &[".".into()], &dns.servers)?);
            }
        }
        self.mode = mode;
        self.out.send(json!({ "routes": self.installed.iter().map(Route::to_string).collect::<Vec<_>>() }));
        self.out.send(json!({ "mode": self.mode }));
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join(" "))
        }
    }

    fn unpin_gateway(&mut self) {
        if let Some((luid, hop)) = self.pinned_gateway.take() {
            netcfg::delete_route(luid, Route { network: self.gateway, prefix: 32 }, hop);
            self.out.send(json!({ "gateway": "" }));
        }
    }

    fn clear(&mut self) {
        for rule in self.rules.drain(..) {
            netcfg::remove_dns_rule(&rule);
        }
        for route in std::mem::take(&mut self.installed) {
            netcfg::delete_route(self.luid, route, Ipv4Addr::UNSPECIFIED);
        }
        self.unpin_gateway();
        self.out.send(json!({ "routes": [] }));
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_checked_again_in_the_elevated_process() {
        assert_eq!(slot_of("vpn1"), Some(1));
        assert_eq!(slot_of("vpn250"), Some(250));
        assert_eq!(slot_of("vpn0"), None);
        assert_eq!(slot_of("vpn01"), None);
        assert_eq!(slot_of("vpn251"), None);
        assert_eq!(slot_of("../vpn1"), None);
        let (routes, dns) = checked(&["10.0.0.0/8".into(), "192.168.56.0/24".into()],
            Some(Dns { servers: vec![Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::LOCALHOST], suffixes: vec!["Corp.Example.".into(), "bad name".into()] })).unwrap();
        assert_eq!(routes.len(), 2);
        let dns = dns.unwrap();
        assert_eq!(dns.servers, vec![Ipv4Addr::new(10, 0, 0, 53)]);
        assert_eq!(dns.suffixes, vec!["corp.example"]);
        assert!(checked(&["0.0.0.0/0".into()], None).is_err());
        assert!(checked(&["10.0.0.1/8".into()], None).is_err());
        assert!(contains("10.0.0.0/8".parse().unwrap(), Ipv4Addr::new(10, 9, 8, 7)));
        assert!(!contains(HALVES[1], Ipv4Addr::new(10, 9, 8, 7)));
    }

    #[test]
    fn traffic_off_routes_nothing_and_keeps_the_plan() {
        let (routes, dns) = checked(&["192.168.56.0/24".into()],
            Some(Dns { servers: vec![Ipv4Addr::new(10, 0, 0, 53)], suffixes: vec![] })).unwrap();
        assert!(wanted_routes(&routes, dns.as_ref(), "off").is_empty());
        assert_eq!(wanted_routes(&routes, dns.as_ref(), "split").len(), 2);
        assert_eq!(wanted_routes(&routes, dns.as_ref(), "full").len(), 4);
    }
}
