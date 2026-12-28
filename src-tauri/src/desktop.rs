use crate::planner::{self, Cidr, ExistingRoute, Lease, Mapping, Profile};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs,
    io::{Read, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime},
};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, State,
};

const LAUNCH: &str = include_str!("../helpers/launch.ps1");
const WINDOWS: &str = include_str!("../helpers/session.ps1");
const LINUX: &str = include_str!("../helpers/session.sh");
const OPENVPN: &str = include_str!("../helpers/openvpn.py");
const DNS: &str = include_str!("../helpers/dns.py");
const CHAIN: &str = include_str!("../helpers/chain.py");
const LEARN: &str = include_str!("../helpers/learn.py");
const SAML_WSL: &str = include_str!("../helpers/saml-callback.py");
const CERTIFICATE: &str = include_str!("../helpers/certificate.ps1");
const CLEANUP: &str = include_str!("../helpers/cleanup.sh");
const CLEANUP_WINDOWS: &str = include_str!("../helpers/cleanup.ps1");
/// Local DNS policy (NRPT) rules. They persist across reboots, so a crashed session's rule would
/// keep steering its suffixes to a relay that no longer exists.
const NRPT_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    leases: Vec<Lease>,
    connections: Vec<Connection>,
    preferences: Preferences,
    groups: Vec<Group>,
}

/// Connections started together from the Groups page, one after another.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
struct Group {
    name: String,
    members: Vec<Profile>,
}

/// Names are trimmed and distinct; members are saved connections, each listed once.
fn checked_groups(groups: Vec<Group>, connections: &[Connection]) -> Result<Vec<Group>> {
    let mut checked: Vec<Group> = Vec::new();
    for group in groups {
        let name = group.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control)
            || checked.iter().any(|known| known.name.to_lowercase() == name.to_lowercase())
        {
            return Err("Give each group its own name of up to 60 characters.".into());
        }
        let mut members: Vec<Profile> = Vec::new();
        for member in group.members {
            if !members.contains(&member) && connections.iter().any(|connection| connection.id == member) {
                members.push(member);
            }
        }
        checked.push(Group { name, members });
    }
    Ok(checked)
}

/// App-wide options (the Settings dialog).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
struct Preferences {
    /// Tunnel mode applied when a session comes up: split, full or learn.
    default_mode: String,
    /// Whether observed traffic and DNS answers turn into routes.
    learning: bool,
    /// UI language (en, es); empty follows the installer's choice, then the system.
    language: String,
    /// The VPNs asked, in this order, for names the system DNS cannot answer (chain.py).
    dns_order: Vec<DnsLevel>,
    /// Registered in the per-user Run key (winnative::startup).
    start_with_windows: bool,
    /// When started with Windows, stay in the notification area instead of opening the window.
    start_minimized: bool,
    /// Closing the main window hides it; sessions and prompts keep running. Quit from the tray.
    close_to_tray: bool,
    /// Keep an in-memory list of the destinations Windows connects to while a VPN is up.
    recent_destinations: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            default_mode: "split".into(), learning: true, language: String::new(), dns_order: Vec::new(),
            start_with_windows: false, start_minimized: false, close_to_tray: false, recent_destinations: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
struct DnsLevel {
    profile: Profile,
    enabled: bool,
}

impl Preferences {
    /// Every saved connection once, in the user's order; connections never ordered yet come
    /// last, enabled. Entries of removed connections are dropped.
    fn dns_levels(&self, connections: &[Connection]) -> Vec<DnsLevel> {
        let saved = |profile: Profile| connections.iter().any(|connection| connection.id == profile);
        let mut levels: Vec<DnsLevel> = Vec::new();
        for level in &self.dns_order {
            if saved(level.profile) && !levels.iter().any(|known| known.profile == level.profile) {
                levels.push(*level);
            }
        }
        let mut ids: Vec<Profile> = connections.iter().map(|connection| connection.id).collect();
        ids.sort();
        for profile in ids {
            if !levels.iter().any(|known| known.profile == profile) {
                levels.push(DnsLevel { profile, enabled: true });
            }
        }
        levels
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ConnectionForm {
    /// VPN type; changing it needs a disconnect.
    #[serde(default)]
    kind: VpnKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ovpn: Option<crate::openvpn::Source>,
    /// Where the tunnel runs: inside WSL 2 (namespaces, address aliases, learn mode) or natively
    /// on a Wintun adapter. Changing it needs a disconnect.
    #[serde(default)]
    backend: Backend,
    name: String,
    host: String,
    port: u16,
    username: String,
    networks: Vec<String>,
    #[serde(default)]
    authentication: Authentication,
    #[serde(default = "default_saml_port", rename = "samlPort")]
    saml_port: u16,
    /// Use the routes and DNS settings the gateway pushes, in addition to the manual ones.
    #[serde(default = "enabled", rename = "autoDetect")]
    auto_detect: bool,
    /// Never routed through this VPN, even when learned. A manual record: it stays (and wins over
    /// learning) until the user removes it.
    #[serde(default)]
    excluded: Vec<String>,
    /// Ping into the tunnel every 5 minutes, for gateways that drop idle sessions.
    #[serde(default, rename = "keepAlive")]
    keep_alive: bool,
    /// Password sign-in only: answer the account password prompt from Windows Credential Manager,
    /// and save a typed password once that attempt connects. One-time codes are never saved.
    #[serde(default, rename = "rememberPassword")]
    remember_password: bool,
    /// Connect again after an unexpected drop (see Reconnect).
    #[serde(default, rename = "autoReconnect")]
    auto_reconnect: bool,
}

impl ConnectionForm {
    fn openvpn_source(&self) -> Result<Option<&crate::openvpn::Source>> {
        match self.kind {
            VpnKind::Fortinet => Ok(None),
            VpnKind::OpenVpn if self.authentication == Authentication::Password =>
                self.ovpn.as_ref().map(Some).ok_or_else(|| "Choose a local .ovpn file.".into()),
            _ => Err("OpenVPN does not support Fortinet browser sign-in.".into()),
        }
    }
}

#[tauri::command]
async fn import_openvpn(state: AppState<'_>) -> Result<Option<crate::openvpn::Imported>> {
    blocking(state, |_| {
        // The picker returns just the path. Private material never enters the webview.
        let output = quiet("powershell.exe").args(["-NoProfile", "-STA", "-Command", r#"
            Add-Type -AssemblyName System.Windows.Forms
            $picker = New-Object System.Windows.Forms.OpenFileDialog
            $picker.Filter = 'OpenVPN (*.ovpn)|*.ovpn'
            [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
            if ($picker.ShowDialog() -eq 'OK') { [Console]::Write($picker.FileName) }
        "#]).output().map_err(|_| "Could not open the file picker.")?;
        if !output.status.success() { return Err("Could not open the file picker.".into()); }
        let path = String::from_utf8(output.stdout).map_err(|_| "Choose a local .ovpn file.")?;
        if path.is_empty() { Ok(None) } else { crate::openvpn::import(path).map(Some) }
    }).await
}

fn enabled() -> bool {
    true
}

/// What the gateway pushed on the last connection, as reported by session.sh.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
struct Detected {
    networks: Vec<String>,
    servers: Vec<Ipv4Addr>,
    suffixes: Vec<String>,
    full_tunnel: bool,
}

impl Detected {
    /// Values come from a root helper that parsed gateway data: keep only safe, routable entries.
    fn sanitized(self) -> Self {
        let mut networks: Vec<String> = Vec::new();
        for cidr in self.networks.iter().filter_map(|value| value.parse::<Cidr>().ok()) {
            let address = cidr.network();
            let unusable = cidr.prefix() < 8 || address.is_loopback() || address.is_multicast()
                || address.is_link_local() || address.is_broadcast() || address.octets()[0] == 0
                || address.octets()[0] >= 240;
            let text = cidr.to_string();
            if !unusable && !networks.contains(&text) && networks.len() < 256 {
                networks.push(text);
            }
        }
        let mut servers = Vec::new();
        for server in self.servers {
            if !(server.is_loopback() || server.is_unspecified() || server.is_broadcast() || server.is_multicast())
                && !servers.contains(&server) && servers.len() < 4
            {
                servers.push(server);
            }
        }
        let mut suffixes: Vec<String> = Vec::new();
        for suffix in self.suffixes {
            let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
            if domain_suffix(&suffix) && !suffixes.contains(&suffix) && suffixes.len() < 12 {
                suffixes.push(suffix);
            }
        }
        Self { networks, servers, suffixes, full_tunnel: self.full_tunnel }
    }
}

/// Saved connections without the key are Fortinet.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum VpnKind {
    #[default]
    Fortinet,
    OpenVpn,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Backend {
    #[default]
    Wsl,
    Native,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Authentication {
    #[default]
    Password,
    Saml,
}

fn default_saml_port() -> u16 {
    8020
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Connection {
    id: Profile,
    #[serde(flatten)]
    form: ConnectionForm,
    #[serde(default)]
    dns: DnsSettings,
    #[serde(default)]
    trusted_fingerprint: Option<String>,
    #[serde(default)]
    detected: Detected,
    /// Internal addresses this VPN carried (packets in learn mode, DNS answers in every mode),
    /// with how often. Automatic routes are derived from it; see planner::learned_networks.
    #[serde(default)]
    observed: BTreeMap<String, u64>,
    /// Stable identity of this connection, independent of its reusable slot. Part of the saved
    /// password's Credential Manager name, so a new connection in a freed slot never inherits it.
    #[serde(default)]
    key: String,
    /// Route via / Keep direct choices for the running session only. Never saved:
    /// Controller::settings adds them to every fresh read.
    #[serde(skip)]
    session_networks: Vec<String>,
    #[serde(skip)]
    session_excluded: Vec<String>,
}

/// Where a planned range comes from. Manual ranges and exclusions are the user's and take
/// priority; detected ones come from the gateway; learned ones are maintained automatically.
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Origin {
    Manual,
    Detected,
    Learned,
    /// A Route via choice that lasts until the session ends.
    Session,
}

const OBSERVED_LIMIT: usize = 2048;

fn collapse(mut all: Vec<Cidr>) -> Vec<Cidr> {
    all.sort_by_key(|cidr| cidr.prefix());
    let mut kept: Vec<Cidr> = Vec::new();
    for cidr in all {
        if !kept.iter().any(|existing| existing.overlaps(cidr)) {
            kept.push(cidr);
        }
    }
    kept
}

impl Connection {
    /// The user's always-route ranges, including this session's Route via choices.
    fn manual(&self) -> Vec<Cidr> {
        self.form.networks.iter().chain(&self.session_networks).filter_map(|network| network.parse().ok()).collect()
    }

    fn exclusions(&self) -> Vec<Cidr> {
        self.form.excluded.iter().chain(&self.session_excluded).filter_map(|network| network.parse().ok()).collect()
    }

    fn origin(&self, cidr: Cidr) -> Origin {
        let listed = |list: &[String]| list.iter().filter_map(|net| net.parse::<Cidr>().ok()).any(|net| net.overlaps(cidr));
        // A temporary host inside a wider saved or detected route does not
        // turn that whole range into a deletable session mapping.
        if self.session_networks.iter().any(|net| net.parse::<Cidr>().ok() == Some(cidr)) {
            Origin::Session
        } else if listed(&self.form.networks) {
            Origin::Manual
        } else if self.form.auto_detect && self.detected.networks.iter()
            .filter_map(|net| net.parse::<Cidr>().ok()).any(|net| net.overlaps(cidr)) {
            Origin::Detected
        } else {
            Origin::Learned
        }
    }

    /// Records what the session saw. Packet counts are per session and only grow, so the larger
    /// value wins; a DNS answer counts as deliberate use. The least used entries go first.
    fn absorb(&mut self, packets: &BTreeMap<String, u64>, names: &BTreeMap<String, Vec<String>>) -> bool {
        let before = self.observed.clone();
        let usable = |text: &str| text.parse::<Ipv4Addr>().ok().filter(|ip| ip.is_private()
            || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])));
        for (address, count) in packets {
            if let Some(ip) = usable(address) {
                let entry = self.observed.entry(ip.to_string()).or_default();
                *entry = (*entry).max(*count);
            }
        }
        for address in names.values().flatten() {
            if let Some(ip) = usable(address) {
                let entry = self.observed.entry(ip.to_string()).or_default();
                *entry = (*entry).max(3);
            }
        }
        if self.observed.len() > OBSERVED_LIMIT {
            let mut ranked: Vec<_> = self.observed.iter().map(|(ip, hits)| (*hits, ip.clone())).collect();
            ranked.sort();
            for (_, ip) in ranked.iter().take(self.observed.len() - OBSERVED_LIMIT) {
                self.observed.remove(ip);
            }
        }
        self.observed != before
    }

    /// The VPN no longer routes these ranges: forget what was learned inside them.
    fn forget(&mut self, unrouted: &[Cidr]) -> bool {
        let before = self.observed.len();
        self.observed.retain(|ip, _| ip.parse::<Ipv4Addr>().map(Cidr::host)
            .is_ok_and(|host| !unrouted.iter().any(|net| net.overlaps(host))));
        self.observed.len() != before
    }

    /// Manual CIDRs plus, when enabled, the detected ones. Nested ranges collapse into the
    /// broadest one, so each address is routed once.
    fn networks(&self) -> Vec<Cidr> {
        let mut all = self.manual();
        if self.form.auto_detect {
            all.extend(self.detected.networks.iter().filter_map(|network| network.parse::<Cidr>().ok()));
        }
        collapse(all)
    }

    /// Manual suffixes plus detected ones; manual servers win over detected servers.
    fn effective_dns(&self) -> DnsSettings {
        let mut dns = self.dns.clone();
        if self.form.auto_detect {
            for suffix in &self.detected.suffixes {
                if !dns.suffixes.contains(suffix) {
                    dns.suffixes.push(suffix.clone());
                }
            }
            if dns.servers.is_empty() {
                dns.servers = self.detected.servers.clone();
            }
        }
        if dns.servers.is_empty() {
            dns.suffixes.clear();
        }
        dns
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DnsSettings {
    suffixes: Vec<String>,
    servers: Vec<Ipv4Addr>,
}

impl Settings {
    /// Automatic ranges for one connection, from what it observed, given the current routes.
    fn learned_for(&self, id: Profile, routes: &[ExistingRoute]) -> Vec<Cidr> {
        let Some(connection) = self.connections.iter().find(|connection| connection.id == id)
            .filter(|_| self.preferences.learning) else {
            return Vec::new();
        };
        // Addresses inside this profile's own aliases are translations, not destinations.
        let aliases: Vec<Cidr> = self.leases.iter().filter(|lease| lease.profile == id)
            .filter_map(|lease| lease.alias.parse().ok()).collect();
        let observed: Vec<(Ipv4Addr, u64)> = connection.observed.iter()
            .filter_map(|(ip, hits)| Some((ip.parse::<Ipv4Addr>().ok()?, *hits)))
            .filter(|(ip, _)| !aliases.iter().any(|alias| alias.overlaps(Cidr::host(*ip)))).collect();
        let own = connection.networks();
        let mut reserved = connection.exclusions();
        for other in self.connections.iter().filter(|other| other.id != id) {
            reserved.extend(other.networks());
        }
        let foreign: Vec<Cidr> = routes.iter().filter(|route| route.owner != Some(id) && route.cidr.prefix() > 1)
            .map(|route| route.cidr).collect();
        planner::learned_networks(&observed, &planner::LearnLimits { own: &own, reserved: &reserved, foreign: &foreign })
    }

    /// Every range each connection routes: manual, detected and learned, nested ranges collapsed,
    /// minus the connection's exclusions.
    fn wanted(&self, routes: &[ExistingRoute]) -> Vec<(Profile, Cidr)> {
        // Lower slots plan first, so their ranges stay direct when two connections collide.
        let mut connections: Vec<&Connection> = self.connections.iter().collect();
        connections.sort_by_key(|connection| connection.id);
        let mut wanted = Vec::new();
        for connection in connections {
            let id = connection.id;
            let mut all = connection.networks();
            all.extend(self.learned_for(id, routes));
            let excluded = connection.exclusions();
            for cidr in collapse(all) {
                wanted.extend(cidr.subtract(&excluded).into_iter().map(|piece| (id, piece)));
            }
        }
        wanted
    }

    fn dns(&self, profile: Profile) -> DnsSettings {
        let Some(connection) = self.connections.iter().find(|connection| connection.id == profile) else {
            return DnsSettings::default();
        };
        let mut dns = connection.effective_dns();
        // A suffix configured by hand on another connection belongs to that connection.
        for other in self.connections.iter().filter(|other| other.id != profile) {
            dns.suffixes.retain(|suffix| !other.dns.suffixes.contains(suffix));
        }
        dns
    }

    fn dns_plan(&mut self, profile: Profile, inventory: &[ExistingRoute], wanted: &[(Profile, Cidr)]) -> DnsPlan {
        let config = self.dns(profile);
        let (address, blocked) = if config.servers.is_empty() || inventory.is_empty() {
            (None, None)
        } else {
            planner::resolver_address(profile, inventory, wanted, &mut self.leases)
        };
        DnsPlan { config, address, blocked }
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct DnsPlan {
    #[serde(flatten)]
    config: DnsSettings,
    address: Option<String>,
    blocked: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WindowsRoute {
    prefix: String,
    interface: String,
    next_hop: String,
}

#[derive(Deserialize)]
struct LinuxRoute {
    dst: String,
    dev: Option<String>,
}

/// A question the VPN asks while signing in (password, one-time code, username), shown in the app
/// instead of a terminal. The answer goes straight to the process: it is never stored.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Prompt {
    text: String,
    secret: bool,
    kind: PromptKind,
}

/// What a prompt asks for. Only `Password` (the account password) may be answered from
/// Credential Manager; `secret` alone also covers PINs and passphrases.
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum PromptKind {
    Username,
    Password,
    Code,
    Other,
}

fn prompt_of(line: &str) -> Option<Prompt> {
    let line = line.trim();
    if line.is_empty() || line.len() > 300 || !line.ends_with(':') {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    // Passwords are masked; one-time codes stay visible so typos can be spotted.
    let one_time = ["token", "code", "otp", "one-time", "two-factor", "2fa", "authenticator"].iter().any(|word| lower.contains(word));
    let username = lower.contains("username");
    let secret = !username && !one_time
        && ["password", "passphrase", "pin", "secret"].iter().any(|word| lower.contains(word));
    // A changed, new or confirmed password is never the saved one.
    let account_password = secret && lower.contains("password")
        && !["new", "confirm", "again", "old", "current", "expired", "change"].iter().any(|word| lower.contains(word));
    let kind = if username {
        PromptKind::Username
    } else if one_time {
        PromptKind::Code
    } else if account_password {
        PromptKind::Password
    } else {
        PromptKind::Other
    };
    Some(Prompt { text: line.trim_end_matches(':').trim().to_owned(), secret, kind })
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    profile: Profile,
    state: String,
    detail: String,
    /// The tunnel mode Windows has applied (split, full or learn), while connected.
    mode: Option<String>,
    prompt: Option<Prompt>,
    /// Something to tell the user that is not the VPN's own status, such as a password that
    /// could not be saved. Kept until the next connection attempt.
    notice: Option<String>,
    /// Waiting to connect again, or doing so, after an unexpected drop.
    reconnect: Option<ReconnectView>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReconnectView {
    /// The attempt running now, or the next one.
    attempt: u32,
    limit: usize,
    /// Until it starts; None while it runs.
    seconds: Option<u64>,
}

/// Seconds before each reconnection attempt.
const RECONNECT_DELAYS: [u64; 6] = [5, 15, 30, 60, 120, 300];
/// Checks that may find the gateway unreachable (a minute apart) before giving up. They start
/// nothing, so they do not count as attempts: a laptop may resume long before its network does.
const RECONNECT_CHECKS: u32 = 60;

/// Reconnection of one connection that dropped without the user asking. An attempt that needs the
/// user (a code, a password, browser sign-in, Windows approval) is made once: if nobody completes
/// it, reconnection pauses instead of asking again and again. A changed gateway certificate and a
/// refused saved password pause it too.
struct Reconnect {
    /// Attempts started.
    attempts: u32,
    checks: u32,
    due: Instant,
    running: bool,
    /// The attempt got as far as starting a session, whose end decides what comes next.
    started: bool,
    needs_user: bool,
    /// The tunnel mode to restore.
    mode: String,
}

impl Reconnect {
    fn new(mode: String, now: Instant) -> Self {
        Self { attempts: 0, checks: 0, due: now + Duration::from_secs(RECONNECT_DELAYS[0]), running: false, started: false, needs_user: false, mode }
    }

    /// The gateway could not be reached or checked. False: give up.
    fn unreachable(&mut self, now: Instant) -> bool {
        self.checks += 1;
        (self.running, self.started) = (false, false);
        self.due = now + Duration::from_secs(RECONNECT_DELAYS[(self.checks as usize).min(3)]);
        self.checks < RECONNECT_CHECKS
    }

    /// A started attempt failed: when to try again, or why not to.
    fn failed(&mut self, password_refused: bool, now: Instant) -> std::result::Result<(), &'static str> {
        (self.running, self.started) = (false, false);
        if password_refused {
            return Err("The saved password did not work. Reconnection is paused.");
        }
        if self.needs_user {
            return Err("Reconnecting needs you to sign in. Reconnection is paused.");
        }
        let delay = RECONNECT_DELAYS.get(self.attempts as usize).ok_or("Could not reconnect. Reconnection is paused.")?;
        self.due = now + Duration::from_secs(*delay);
        Ok(())
    }
}

/// off keeps the tunnel connected without sending anything through it.
const MODES: [&str; 4] = ["off", "split", "full", "learn"];

/// An automatically learned range, with the traffic and hosts behind it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct LearnedNetwork {
    cidr: String,
    hits: u64,
    hosts: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct LearnedSuffix {
    suffix: String,
    names: Vec<String>,
}

#[derive(Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Learned {
    networks: Vec<LearnedNetwork>,
    suffixes: Vec<LearnedSuffix>,
}

/// Two-label DNS suffixes of internal names this session resolved, minus the known ones. Suffixes
/// stay suggestions (a public parent such as a cloud domain must not be captured by accident).
fn suffix_suggestions(names: &BTreeMap<String, Vec<String>>, known_suffixes: &[String]) -> Vec<LearnedSuffix> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in names.keys() {
        let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
        if labels.len() < 3 || known_suffixes.iter().any(|suffix| name == suffix || name.ends_with(&format!(".{suffix}"))) {
            continue;
        }
        let suffix = labels[labels.len() - 2..].join(".");
        if domain_suffix(&suffix) {
            grouped.entry(suffix).or_default().push(name.clone());
        }
    }
    grouped.into_iter().map(|(suffix, mut names)| {
        names.sort();
        names.truncate(8);
        LearnedSuffix { suffix, names }
    }).collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileView {
    id: Profile,
    name: String,
    gateway: String,
    connection: Option<ConnectionForm>,
    managed: Session,
    external: bool,
    external_label: Option<&'static str>,
    blocked: Option<&'static str>,
    dns: DnsPlan,
    manual_dns: DnsSettings,
    detected: Option<Detected>,
    /// Planned ranges the VPN did not route, so they were not published this session.
    unrouted: Vec<String>,
    /// Whether Credential Manager holds a password for this connection's current account.
    saved_password: bool,
    /// Route via / Keep direct choices for this session (CIDRs), see Connection::session_networks.
    session_networks: Vec<String>,
    session_excluded: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MappingView {
    #[serde(flatten)]
    mapping: Mapping,
    origin: Origin,
}

/// A route already in the Windows or WSL table, for the address map.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RouteView {
    cidr: String,
    source: String,
    owner: Option<Profile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    profiles: Vec<ProfileView>,
    mappings: Vec<MappingView>,
    routes: Vec<RouteView>,
    can_add: bool,
    groups: Vec<Group>,
    inventory_error: Option<String>,
    /// Windows objects left by crashed sessions (DNS rules, routes), for the user to remove.
    leftovers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    profile: Profile,
    pin: Option<String>,
    #[serde(default)]
    connection: Option<ConnectionForm>,
    mappings: Vec<Mapping>,
    #[serde(default)]
    dns: Option<DnsPlan>,
}

/// The hidden side of a session that this app started: the WSL tunnel's standard input, or the
/// pipe to an elevated native session (which takes JSON answers).
struct Console {
    generation: u64,
    input: Box<dyn Write + Send>,
    native: bool,
    prompt: Option<Prompt>,
    /// The saved-password account of this attempt, when the connection remembers its password.
    account: Option<Account>,
    /// The saved password was sent once in this attempt; it is never sent twice.
    autofilled: bool,
    /// A password typed in this attempt, saved only if this same attempt connects. Dropped with
    /// the console when the attempt fails, is cancelled or is replaced.
    candidate: Option<String>,
}

impl Console {
    fn send_answer(&mut self, value: &str) -> std::io::Result<()> {
        let line = if self.native { format!("{}\n", serde_json::json!({ "answer": value })) } else { format!("{value}\n") };
        self.input.write_all(line.as_bytes())?;
        self.input.flush()
    }
}

/// Who a saved password belongs to: the installation, the connection's stable key, the gateway
/// and the username. The username can come from the sign-in prompt when the form leaves it blank,
/// so it is stored as the credential's user and checked on every read, not part of its name.
#[derive(Clone, Debug, PartialEq)]
struct Account {
    installation: String,
    key: String,
    host: String,
    port: u16,
    username: String,
}

impl Account {
    fn of(installation: &str, connection: &Connection) -> Option<Self> {
        (connection.form.authentication == Authentication::Password && !connection.key.is_empty()).then(|| Account {
            installation: installation.to_owned(),
            key: connection.key.clone(),
            host: connection.form.host.clone(),
            port: connection.form.port,
            username: connection.form.username.clone(),
        })
    }

    /// The Credential Manager name.
    fn target(&self) -> Option<String> {
        Some(format!("VPNMosaic/{}/{}/{}:{}", self.installation, self.key, self.host, self.port))
    }
}

/// Per-second traffic of one connected session, from session.sh's traffic.txt.
#[derive(Default)]
struct Traffic {
    /// The last counter sample: WSL timestamp (s), bytes received and sent.
    last: Option<(f64, u64, u64)>,
    /// When the last new sample arrived (app clock).
    fresh: Option<Instant>,
    /// Last computed rates (bytes/s down, up).
    rate: Option<(f64, f64)>,
    /// One entry per app tick (about 1 s): rates, None where no sample came in (a gap).
    history: VecDeque<Option<(f64, f64)>>,
    total_down: u64,
    total_up: u64,
}

const TRAFFIC_HISTORY: usize = 300;

impl Traffic {
    /// Takes the line session.sh wrote ("timestamp received sent") once per app tick.
    fn tick(&mut self, line: Option<&str>, now: Instant) {
        let sample = line.and_then(|line| {
            let mut fields = line.split_whitespace();
            let stamp: f64 = fields.next()?.replace(',', ".").parse().ok()?;
            Some((stamp, fields.next()?.parse::<u64>().ok()?, fields.next()?.parse::<u64>().ok()?))
        });
        if let Some((stamp, down, up)) = sample.filter(|sample| self.last.is_none_or(|last| last.0 != sample.0)) {
            match self.last {
                // Counters only grow while the veth exists: smaller values mean a new baseline.
                Some((before, last_down, last_up)) if stamp > before && down >= last_down && up >= last_up => {
                    let elapsed = stamp - before;
                    let (got, sent) = (down - last_down, up - last_up);
                    self.total_down += got;
                    self.total_up += sent;
                    self.rate = Some((got as f64 / elapsed, sent as f64 / elapsed));
                }
                _ => self.rate = None,
            }
            self.last = Some((stamp, down, up));
            self.fresh = Some(now);
        }
        // Measured idle time is zero; missing samples are gaps.
        let current = self.rate.filter(|_| self.healthy(now));
        self.history.push_back(current);
        while self.history.len() > TRAFFIC_HISTORY {
            self.history.pop_front();
        }
    }

    fn healthy(&self, now: Instant) -> bool {
        self.fresh.is_some_and(|fresh| now.duration_since(fresh) < Duration::from_secs(4))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TrafficView {
    profile: Profile,
    /// Oldest first, one per second: [down, up] bytes/s, or null for a gap.
    history: Vec<Option<[f64; 2]>>,
    down: Option<f64>,
    up: Option<f64>,
    total_down: u64,
    total_up: u64,
    /// Unix seconds when the tunnel became ready.
    connected_since: Option<u64>,
    /// A counter sample arrived in the last few seconds: the WSL side of the session is alive.
    healthy: bool,
}

/// One destination Windows connected to recently, with the path it takes now.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Recent {
    address: String,
    port: u16,
    application: String,
    name: Option<String>,
    /// The connection that carries it, None for direct.
    via: Option<Profile>,
    /// The address on that VPN's network, when the destination is a translated alias.
    original: Option<String>,
    /// Unix milliseconds.
    last_seen: u64,
}

struct Controller {
    root: PathBuf,
    transaction: Mutex<()>,
    pending: Mutex<Option<PendingCertificate>>,
    consoles: Mutex<HashMap<Profile, Console>>,
    /// The route table of the last inventory, for cheap reads between refreshes.
    last_routes: Mutex<Vec<ExistingRoute>>,
    /// Whether the default WSL distro was running, and when that was checked.
    wsl_state: Mutex<Option<(Instant, bool)>>,
    /// Attempts that sent a saved password (until they connect or end), and connections whose
    /// saved password failed: the next attempt asks instead.
    autofill: Mutex<(HashSet<Profile>, HashSet<Profile>)>,
    notices: Mutex<HashMap<Profile, String>>,
    traffic: Mutex<HashMap<Profile, Traffic>>,
    /// Route via / Keep direct for running sessions: (always, never) CIDRs per connection.
    session_rules: Mutex<HashMap<Profile, (Vec<String>, Vec<String>)>>,
    reconnects: Mutex<HashMap<Profile, Reconnect>>,
    recent: Mutex<Vec<Recent>>,
    hidden_recent: Mutex<HashSet<String>>,
    app: OnceLock<tauri::AppHandle>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Certificate {
    fingerprint: String,
    subject: String,
    issuer: String,
    expires: String,
    valid_now: bool,
    name_matches: bool,
    chain_trusted: bool,
}

struct PendingCertificate {
    profile: Profile,
    host: String,
    port: u16,
    fingerprint: String,
    issued: Instant,
}

impl PendingCertificate {
    fn accepts(&self, profile: Profile, gateway: &ConnectionForm, approval: &str, presented: &str) -> bool {
        self.profile == profile
            && self.host == gateway.host
            && self.port == gateway.port
            && self.fingerprint == approval
            && presented == approval
            && self.issued.elapsed() <= Duration::from_secs(300)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Review {
    certificate: Certificate,
    previous_fingerprint: Option<String>,
}

type AppState<'a> = State<'a, Arc<Controller>>;
type Result<T> = std::result::Result<T, String>;

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
            format!("Could not read {}: {error}", path.display())
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("Could not read {}: {error}", path.display())),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().ok_or("Missing destination directory.")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), value).map_err(|e| e.to_string())?;
    temporary.as_file_mut().flush().map_err(|e| e.to_string())?;
    temporary.persist(path).map_err(|e| e.error.to_string())?;
    Ok(())
}

fn quiet(executable: &str) -> Command {
    let mut cmd = Command::new(executable);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd
}

fn command_json<T: DeserializeOwned>(command: &mut Command, name: &str) -> Result<T> {
    let result = command.output().map_err(|e| format!("{name}: {e}"))?;
    if !result.status.success() {
        let detail = String::from_utf8_lossy(&result.stderr).replace('\0', "");
        return Err(format!("{name}: {}", detail.trim()));
    }
    serde_json::from_slice(&result.stdout)
        .map_err(|e| format!("{name} returned unreadable data: {e}"))
}

/// The session folders under an app data root, by numbered slot.
fn session_folders_in(root: &Path) -> Vec<(PathBuf, Profile)> {
    let Ok(entries) = fs::read_dir(root.join("sessions")) else { return Vec::new() };
    let mut found: Vec<(PathBuf, Profile)> = entries.flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| Some((entry.path(), entry.file_name().to_str()?.parse::<Profile>().ok()?)))
        .collect();
    found.sort_by_key(|(_, profile)| *profile);
    found
}

const ACTIVE: [&str; 3] = ["starting", "connected", "stopping"];

impl Controller {
    fn new(root: PathBuf) -> Self {
        Controller {
            root, transaction: Mutex::new(()), pending: Mutex::new(None), consoles: Mutex::new(HashMap::new()),
            last_routes: Mutex::new(Vec::new()), wsl_state: Mutex::new(None), autofill: Mutex::default(),
            notices: Mutex::default(), traffic: Mutex::default(), session_rules: Mutex::default(), reconnects: Mutex::default(), recent: Mutex::default(),
            hidden_recent: Mutex::default(), app: OnceLock::new(),
        }
    }

    /// The app data folder's name: local.vpnrelay.desktop, or .dev for the workspace build.
    fn installation(&self) -> String {
        self.root.file_name().and_then(|name| name.to_str()).unwrap_or("vpnrelay").to_owned()
    }

    fn notice(&self, profile: Profile, text: Option<&str>) {
        if let Ok(mut notices) = self.notices.lock() {
            match text {
                Some(text) => { notices.insert(profile, text.to_owned()); }
                None => { notices.remove(&profile); }
            }
        }
    }

    fn location(&self, profile: Profile) -> PathBuf {
        self.root.join("sessions").join(profile.id())
    }

    /// Slots that have a session folder in this app (any state).
    fn folder_profiles(&self) -> Vec<Profile> {
        session_folders_in(&self.root).into_iter().map(|(_, profile)| profile).collect()
    }

    /// Saved connections plus slots with a session folder, lowest first.
    fn known_profiles(&self, settings: &Settings) -> Vec<Profile> {
        let mut known = self.folder_profiles();
        known.extend(settings.connections.iter().map(|connection| connection.id));
        known.sort();
        known.dedup();
        known
    }

    /// Slots whose session is starting, connected or stopping in this app.
    fn active_profiles(&self) -> Vec<Profile> {
        self.folder_profiles().into_iter().filter(|profile| ACTIVE.contains(&self.session(*profile).state.as_str())).collect()
    }

    fn settings(&self) -> Result<Settings> {
        let mut settings: Settings = read_json(&self.root.join("settings.json"))?.unwrap_or_default();
        // Session-only Route via choices take part in every plan, but never reach the file.
        if let Ok(rules) = self.session_rules.lock() {
            for connection in &mut settings.connections {
                if let Some((always, never)) = rules.get(&connection.id) {
                    connection.session_networks = always.clone();
                    connection.session_excluded = never.clone();
                }
            }
        }
        Ok(settings)
    }

    fn save(&self, settings: &Settings) -> Result<()> {
        write_json(&self.root.join("settings.json"), settings)?;
        self.write_dns_chain(settings)
    }

    /// sessions/dns-chain.json: the enabled VPNs in order, for chain.py and session.ps1.
    fn write_dns_chain(&self, settings: &Settings) -> Result<()> {
        let order: Vec<String> = settings.preferences.dns_levels(&settings.connections).into_iter()
            .filter(|level| level.enabled).map(|level| level.profile.id()).collect();
        let folder = self.root.join("sessions");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        write_json(&folder.join("dns-chain.json"), &serde_json::json!({ "order": order }))
    }

    fn session(&self, profile: Profile) -> Session {
        let mut session = Self::session_at(&self.location(profile), profile);
        if session.state == "starting" {
            session.prompt = self.consoles.lock().ok()
                .and_then(|consoles| consoles.get(&profile).and_then(|console| console.prompt.clone()));
        }
        session.notice = self.notices.lock().ok().and_then(|notices| notices.get(&profile).cloned());
        session.reconnect = self.reconnects.lock().ok().and_then(|waiting| waiting.get(&profile).map(|entry| ReconnectView {
            attempt: if entry.running { entry.attempts.max(1) } else { entry.attempts + 1 },
            limit: RECONNECT_DELAYS.len(),
            seconds: (!entry.running).then(|| entry.due.saturating_duration_since(Instant::now()).as_secs()),
        }));
        session
    }

    fn session_at(folder: &Path, profile: Profile) -> Session {
        let path = folder.join("status.txt");
        let status = fs::read_to_string(path).unwrap_or_default();
        let mut lines = status.lines();
        let state = match lines.next().unwrap_or_default() {
            "starting" => "starting", "connected" => "connected", "stopping" => "stopping",
            "failed" => "failed", _ => "idle",
        };
        let mode = (state == "connected").then(|| fs::read_to_string(folder.join("windows-mode.txt")).ok())
            .flatten().map(|mode| mode.trim().to_owned()).filter(|mode| MODES.contains(&mode.as_str()));
        Session {
            profile,
            state: state.into(),
            detail: lines.collect::<Vec<_>>().join(" "),
            mode,
            prompt: None,
            notice: None,
            reconnect: None,
        }
    }

    /// Ends the session, or stops waiting to reconnect it.
    fn stop(&self, profile: Profile) -> Result<()> {
        self.cancel_reconnect(profile);
        if ACTIVE.contains(&self.session(profile).state.as_str()) {
            fs::write(self.location(profile).join("stop"), "").map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn cancel_reconnect(&self, profile: Profile) -> bool {
        self.reconnects.lock().is_ok_and(|mut waiting| waiting.remove(&profile).is_some())
    }

    fn pause_reconnect(&self, profile: Profile, reason: &str) {
        if self.cancel_reconnect(profile) {
            self.notice(profile, Some(reason));
        }
    }

    /// One due reconnection, off the watcher's thread: checks the gateway, then connects with the
    /// plan of the moment. The watcher follows the session from there.
    fn reconnect(&self, profile: Profile) {
        let Some(form) = self.settings().ok()
            .and_then(|settings| settings.connections.into_iter().find(|item| item.id == profile)).map(|item| item.form)
        else {
            self.cancel_reconnect(profile);
            return;
        };
        use std::net::ToSocketAddrs;
        let mut hosts = vec![(form.host.clone(), form.port)];
        hosts.extend(form.ovpn.iter().flat_map(|source| &source.remotes).map(|remote| (remote.host.clone(), remote.port)));
        let outcome = if hosts.iter().any(|host| host.to_socket_addrs().is_ok()) {
            self.connect(profile, None, None)
        } else {
            Err(format!("Could not resolve {}.", form.host))
        };
        let now = Instant::now();
        match outcome {
            Ok(None) => {
                let known = self.reconnects.lock().is_ok_and(|mut waiting| waiting.get_mut(&profile).map(|entry| {
                    entry.attempts += 1;
                    entry.started = true;
                    entry.needs_user = form.authentication == Authentication::Saml;
                }).is_some());
                if !known {
                    // Cancelled while it was starting.
                    let _ = fs::write(self.location(profile).join("stop"), "");
                }
            }
            Ok(Some(_)) => {
                // Never trusted unattended: the user reviews it on the next Connect.
                if let Ok(mut pending) = self.pending.lock() {
                    *pending = None;
                }
                self.pause_reconnect(profile, "The gateway certificate changed. Connect to review it. Reconnection is paused.");
            }
            Err(error) => {
                let again = self.reconnects.lock().is_ok_and(|mut waiting| waiting.get_mut(&profile).is_some_and(|entry| entry.unreachable(now)));
                if !again {
                    self.pause_reconnect(profile, &format!("{error} Reconnection is paused."));
                }
            }
        }
    }

    fn other_installation(&self) -> Option<(PathBuf, &'static str)> {
        let parent = self.root.parent()?;
        match self.root.file_name()?.to_str()? {
            "local.vpnrelay.desktop.dev" => Some((parent.join("local.vpnrelay.desktop"), "Installed app")),
            "local.vpnrelay.desktop" => Some((parent.join("local.vpnrelay.desktop.dev"), "Dev app")),
            _ => None,
        }
    }

    fn other_sessions(&self) -> Vec<(Session, &'static str)> {
        let Some((root, label)) = self.other_installation() else {
            return Vec::new();
        };
        session_folders_in(&root).into_iter().filter_map(|(folder, profile)| {
            let session = Self::session_at(&folder, profile);
            ACTIVE.contains(&session.state.as_str()).then_some((session, label))
        }).collect()
    }

    /// Whether the default WSL distro runs. Reading its routes would start it, and keep it from
    /// shutting down when idle: while no session needs WSL, VPNMosaic leaves it alone.
    fn wsl_running(&self) -> bool {
        if let Ok(state) = self.wsl_state.lock() {
            if let Some((checked, running)) = *state {
                if checked.elapsed() < Duration::from_secs(5) {
                    return running;
                }
            }
        }
        let running = wsl_default_running();
        if let Ok(mut state) = self.wsl_state.lock() {
            *state = Some((Instant::now(), running));
        }
        running
    }

    fn session_folders(&self) -> Vec<(PathBuf, Profile)> {
        let other = self.other_installation().map(|(root, _)| root);
        std::iter::once(self.root.clone()).chain(other).flat_map(|root| session_folders_in(&root)).collect()
    }

    /// Routes are owned by the session (of either app) that installed them: what session.ps1
    /// recorded in windows-routes.txt, plus its planned mappings and DNS relay address.
    fn owned_routes(&self) -> Result<Vec<(String, String, Profile)>> {
        let mut owned = Vec::new();
        for (path, profile) in self.session_folders() {
            if Self::session_at(&path, profile).state != "connected" {
                continue;
            }
            let mut next_hop = fs::read_to_string(path.join("linux-ready.txt")).unwrap_or_default().trim().to_owned();
            if next_hop == "native" {
                // Native routes are on-link through the session's Wintun adapter.
                next_hop = "0.0.0.0".into();
            }
            let installed = fs::read_to_string(path.join("windows-routes.txt")).unwrap_or_default();
            owned.extend(installed.lines().map(str::trim).filter(|line| !line.is_empty())
                .map(|prefix| (prefix.to_owned(), next_hop.clone(), profile)));
            if let Some(request) = read_json::<Request>(&path.join("request.json"))? {
                owned.extend(request.mappings.into_iter().map(|mapping|
                    (mapping.access_cidr().to_owned(), next_hop.clone(), profile)));
                if let Some(address) = request.dns.and_then(|dns| dns.address) {
                    owned.push((address, next_hop.clone(), profile));
                }
            }
        }
        Ok(owned)
    }

    fn inventory(&self) -> Result<(Vec<ExistingRoute>, bool)> {
        #[cfg(not(windows))]
        let windows: Vec<WindowsRoute> = return Err("Live route inspection is available on Windows with WSL 2.".into());
        // Native IP Helper read: milliseconds, where PowerShell's Get-NetRoute takes seconds cold.
        #[cfg(windows)]
        let windows: Vec<WindowsRoute> = crate::winroutes::routes()?.into_iter()
            .map(|route| WindowsRoute { prefix: route.prefix, interface: route.interface, next_hop: route.next_hop })
            .collect();
        let wsl_active = self.session_folders().into_iter().any(|(path, profile)| {
            let state = Self::session_at(&path, profile).state;
            state != "idle" && state != "failed" && !native_folder(&path)
        });
        // Native-only installations may have no WSL at all: its routes then simply do not exist.
        let linux: Vec<LinuxRoute> = if wsl_active || self.wsl_running() {
            match command_json(
                quiet("wsl.exe").args(["--exec", "ip", "-j", "-4", "route", "show", "table", "main"]),
                "WSL route inventory",
            ) {
                Ok(rows) => rows,
                Err(_) if !wsl_active => Vec::new(),
                Err(error) => return Err(error),
            }
        } else {
            Vec::new()
        };
        let legacy = linux.iter().any(|route| matches!(route.dev.as_deref(), Some("vpnrelay0" | "vra-host" | "vrp-host")));
        let owned_routes = self.owned_routes()?;
        let mut routes = windows.into_iter().filter_map(|row| {
            let cidr: Cidr = row.prefix.parse().ok()?;
            let owner = owned_routes.iter().find(|(prefix, hop, _)| *prefix == row.prefix && *hop == row.next_hop)
                .map(|(_, _, profile)| *profile);
            Some(ExistingRoute { cidr, owner, source: row.interface })
        }).collect::<Vec<_>>();
        routes.extend(linux.into_iter().filter_map(|row| {
            let cidr = row.dst.parse().ok()?;
            let device = row.dev.unwrap_or_default();
            let owner = Profile::from_link(&device);
            Some(ExistingRoute { cidr, owner, source: format!("WSL {device}") })
        }));
        if let Ok(mut last) = self.last_routes.lock() {
            *last = routes.clone();
        }
        Ok((routes, legacy))
    }

    /// Windows objects that crashed sessions left: VPNMosaic DNS rules without a live session, and
    /// routes a dead session recorded that are still installed. Read-only; see clean_leftovers.
    fn leftovers(&self) -> Vec<String> {
        let mut found = Vec::new();
        #[cfg(windows)]
        {
            use crate::winroutes::registry::{self, Root};
            // Rules are named after the session folder, for example "VPNMosaic vpn3".
            let live: Vec<String> = self.session_folders().into_iter()
                .filter(|(path, _)| lock_held(&path.join("session.lock")))
                .filter_map(|(path, _)| Some(path.file_name()?.to_str()?.to_owned())).collect();
            for key in registry::subkeys(Root::LocalMachine, NRPT_KEY) {
                let name = registry::string(Root::LocalMachine, &format!(r"{NRPT_KEY}\{key}"), "DisplayName").unwrap_or_default();
                let Some(owner) = name.strip_prefix("VPNMosaic ").or_else(|| name.strip_prefix("VPNRelay "))
                    .and_then(|rest| rest.split(' ').next()) else { continue };
                if !live.iter().any(|folder| folder == owner) {
                    found.push(format!("DNS rule “{name}”"));
                }
            }
            let Ok(table) = crate::winroutes::routes() else { return found };
            for (path, _) in self.session_folders().into_iter()
                .flat_map(|(path, profile)| [(path.clone(), profile), (path.join("previous"), profile)])
            {
                if !path.exists() || lock_held(&path.join("session.lock")) {
                    continue;
                }
                let hop = fs::read_to_string(path.join("linux-ready.txt")).unwrap_or_default().trim().to_owned();
                let installed = fs::read_to_string(path.join("windows-routes.txt")).unwrap_or_default();
                let mut prefixes: Vec<String> = installed.lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect();
                if fs::read_to_string(path.join("windows-mode.txt")).is_ok_and(|mode| matches!(mode.trim(), "full" | "learn")) {
                    prefixes.extend(["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]);
                }
                for route in table.iter().filter(|route| !hop.is_empty() && route.next_hop == hop && prefixes.contains(&route.prefix)) {
                    found.push(format!("Route {} via WSL", route.prefix));
                }
                if let Some(fields) = fs::read_to_string(path.join("gateway-route.txt")).ok()
                    .map(|text| text.split_whitespace().map(String::from).collect::<Vec<_>>()).filter(|fields| fields.len() == 3)
                {
                    if table.iter().any(|route| route.prefix == fields[0] && route.next_hop == fields[1]) {
                        found.push(format!("Gateway route {}", fields[0]));
                    }
                }
            }
            found.dedup();
        }
        found
    }

    fn snapshot(&self) -> Result<Snapshot> {
        let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
        let mut settings = self.settings()?;
        let before = settings.leases.len();
        let (planned, routes, legacy, inventory_error) = match self.inventory() {
            Ok((routes, legacy)) => {
                let wanted = settings.wanted(&routes);
                let mappings = planner::plan(&routes, &wanted, &mut settings.leases);
                (mappings, routes, legacy, None)
            }
            Err(error) => (Vec::new(), Vec::new(), false, Some(error)),
        };
        let wanted = settings.wanted(&routes);
        let mut mappings = planned;
        let other_sessions = self.other_sessions();
        let mut profiles = Vec::new();
        for id in self.known_profiles(&settings) {
            let managed = self.session(id);
            let saved = settings.connections.iter().find(|connection| connection.id == id);
            let manual_dns = saved.map(|connection| connection.dns.clone()).unwrap_or_default();
            let detected = saved.filter(|connection| connection.form.auto_detect).map(|connection| connection.detected.clone());
            let connection = saved.map(|connection| connection.form.clone());
            let saved_password = saved.and_then(|connection| Account::of(&self.installation(), connection))
                .and_then(|account| account.target()).is_some_and(|target| credential_exists(&target));
            let (session_networks, session_excluded) = saved
                .map(|connection| (connection.session_networks.clone(), connection.session_excluded.clone())).unwrap_or_default();
            let active = matches!(managed.state.as_str(), "starting" | "connected" | "stopping");
            if connection.is_none() && !active {
                continue;
            }
            let mut active_dns = None;
            let mut unrouted = Vec::new();
            if active {
                if let Some(request) = read_json::<Request>(&self.location(id).join("request.json"))? {
                    mappings.retain(|row| row.profile != id);
                    mappings.extend(request.mappings);
                    active_dns = request.dns;
                }
                unrouted = fs::read_to_string(self.location(id).join("unrouted.txt")).unwrap_or_default()
                    .lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect();
            }
            let dns = active_dns.unwrap_or_else(|| settings.dns_plan(id, &routes, &wanted));
            let external_label = other_sessions.iter().find(|(session, _)| session.profile == id && session.state == "connected")
                .map(|(_, label)| *label);
            let external = external_label.is_some();
            let blocked = if !other_sessions.is_empty() {
                Some("Disconnect sessions in the other VPNMosaic app before starting a live session here.")
            } else if legacy {
                Some("Stop older VPNMosaic sessions before starting managed sessions.")
            } else {
                None
            };
            let name = connection.as_ref().map(|form| form.name.clone()).unwrap_or_else(|| "Existing VPN session".into());
            let gateway = connection.as_ref().map(|form| format!("{}:{}", form.host, form.port)).unwrap_or_default();
            profiles.push(ProfileView { id, name, gateway, connection, managed, external, external_label, blocked, dns, manual_dns,
                detected, unrouted, saved_password, session_networks, session_excluded });
        }
        if before != settings.leases.len() {
            self.save(&settings)?;
        }
        let mappings = mappings.into_iter().map(|mapping| {
            let origin = settings.connections.iter().find(|connection| connection.id == mapping.profile)
                .zip(mapping.original.parse::<Cidr>().ok())
                .map(|(connection, cidr)| connection.origin(cidr)).unwrap_or(Origin::Manual);
            MappingView { mapping, origin }
        }).collect();
        // The map shows routable unicast space; multicast, broadcast and loopback are noise.
        let routes = routes.iter().filter(|route| {
            let first = route.cidr.network().octets()[0];
            route.cidr.prefix() >= 8 && first != 127 && first < 224 && !route.cidr.network().is_link_local()
                && !(route.cidr.prefix() == 32 && route.cidr.network().octets()[3] == 255)
        }).map(|route| RouteView { cidr: route.cidr.to_string(), source: route.source.clone(), owner: route.owner }).collect();
        let can_add = settings.connections.len() < usize::from(Profile::MAX);
        Ok(Snapshot { profiles, mappings, routes, can_add, groups: settings.groups, inventory_error, leftovers: self.leftovers() })
    }

    fn inspect_certificate(&self, form: &ConnectionForm) -> Result<Certificate> {
        let script = self.root.join("certificate.ps1");
        fs::write(&script, CERTIFICATE).map_err(|e| e.to_string())?;
        command_json(
            quiet("powershell.exe").args(["-NoProfile", "-NonInteractive", "-File"]).arg(&script)
                .args(["-GatewayName", &form.host, "-Port", &form.port.to_string()]),
            "VPN gateway certificate",
        )
    }

    /// `preview` is the plan the user saw; None (reconnecting) takes the current one.
    fn connect(&self, profile: Profile, preview: Option<Vec<Mapping>>, approval: Option<String>) -> Result<Option<Review>> {
        let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
        if !self.other_sessions().is_empty() {
            return Err("Disconnect sessions in the other VPNMosaic app before starting a live session here.".into());
        }
        if matches!(self.session(profile).state.as_str(), "starting" | "connected" | "stopping") {
            return Err("This profile is already active.".into());
        }
        if self.folder_profiles().into_iter().any(|id| self.session(id).state == "starting") {
            return Err("Wait for the current connection attempt to finish.".into());
        }
        let mut settings = self.settings()?;
        let index = settings.connections.iter().position(|connection| connection.id == profile)
            .ok_or("Save this connection before starting it.")?;
        let connection = settings.connections[index].clone();
        let native = connection.form.backend == Backend::Native;
        if native && !native_available() {
            return Err("The Native Windows backend is not installed. Reinstall VPNMosaic with it, or switch this connection to WSL 2.".into());
        }
        // OpenVPN verifies the server within its own handshake, including for UDP.
        let ovpn = connection.form.openvpn_source()?;
        if let Some(source) = ovpn {
            source.load(&connection.form.host, connection.form.port)?;
            #[cfg(windows)]
            if native { crate::native::engine::openvpn_installed()?; }
        }
        let (inventory, certificate) = std::thread::scope(|scope| {
            let probe = scope.spawn(|| if ovpn.is_some() { Ok(None) } else { self.inspect_certificate(&connection.form).map(Some) });
            let inventory = self.inventory();
            (inventory, probe.join().unwrap_or_else(|_| Err("The certificate check stopped unexpectedly.".into())))
        });
        let (routes, legacy) = inventory?;
        if legacy {
            return Err("Disconnect the external VPN session shown on the profile and refresh the plan.".into());
        }
        let wanted = settings.wanted(&routes);
        let plan = planner::plan(&routes, &wanted, &mut settings.leases).into_iter()
            .filter(|row| row.profile == profile).collect::<Vec<_>>();
        if preview.is_some_and(|preview| preview != plan) {
            return Err("The route inventory changed. Refresh and review the new plan before connecting.".into());
        }
        if plan.iter().any(|row| row.blocked.is_some()) {
            return Err("Resolve the blocked mappings before connecting.".into());
        }
        if native {
            if let Some(row) = plan.iter().find(|row| row.alias.is_some()) {
                return Err(format!("{} overlaps another route and needs an address alias, which only the WSL 2 backend provides. \
                    Switch this connection to WSL 2 or remove the overlap.", row.original));
            }
        }
        let dns_plan = settings.dns_plan(profile, &routes, &wanted);
        let dns = if dns_plan.config.servers.is_empty() {
            None
        } else if native {
            // Native sessions point DNS rules straight at the VPN's servers: no relay address.
            Some(dns_plan)
        } else if dns_plan.blocked.is_some() || dns_plan.address.is_none() {
            return Err("Resolve the blocked DNS relay address before connecting.".into());
        } else {
            Some(dns_plan)
        };
        let pin = if let Some(certificate) = certificate? {
            if !certificate.valid_now {
                return Err("The gateway certificate is expired or is not valid yet.".into());
            }
            let mut pending = self.pending.lock().map_err(|error| error.to_string())?;
            if let Some(approval) = approval {
                let review = pending.take().ok_or("Start a new connection attempt to review the certificate.")?;
                if !review.accepts(profile, &connection.form, &approval, &certificate.fingerprint) {
                    return Err("The certificate review expired or the gateway certificate changed. Connect again to review it.".into());
                }
                settings.connections[index].trusted_fingerprint = Some(certificate.fingerprint.clone());
            } else if connection.trusted_fingerprint.as_deref() != Some(&certificate.fingerprint) {
                *pending = Some(PendingCertificate {
                    profile,
                    host: connection.form.host.clone(),
                    port: connection.form.port,
                    fingerprint: certificate.fingerprint.clone(),
                    issued: Instant::now(),
                });
                return Ok(Some(Review { certificate, previous_fingerprint: connection.trusted_fingerprint }));
            }
            Some(certificate.fingerprint)
        } else {
            None
        };
        self.notice(profile, None);
        if let Ok(mut autofill) = self.autofill.lock() {
            autofill.0.remove(&profile);
        }
        let folder = self.location(profile);
        // What the previous session learned since the last check survives the cleanup below.
        let packets = read_json(&folder.join("learned-routes.json")).ok().flatten().unwrap_or_default();
        let names = read_json(&folder.join("learned-dns.json")).ok().flatten().unwrap_or_default();
        if settings.preferences.learning {
            settings.connections[index].absorb(&packets, &names);
        }
        self.save(&settings)?;
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        // A session that reached the ready state may have left Windows routes or DNS rules (after a
        // crash). Keep its records so the next elevated helper can remove exactly those.
        if folder.join("linux-ready.txt").exists() {
            let previous = folder.join("previous");
            let _ = fs::remove_dir_all(&previous);
            fs::create_dir_all(&previous).map_err(|e| e.to_string())?;
            for file in ["request.json", "linux-ready.txt", "gateway-route.txt", "windows-mode.txt", "windows-routes.txt"] {
                let _ = fs::rename(folder.join(file), previous.join(file));
            }
        }
        for file in ["stop", "linux-stop", "linux-ready.txt", "linux-ending", "linux-ended", "dns-ready",
            "saml-ready", "saml-start", "app-failed", "browser-url", "detected.json", "plan-ready", "plan-failed",
            "tunnel-mode.txt", "windows-mode.txt", "linux-mode.txt", "gateway-ip.txt", "learned-routes.json", "learned-dns.json", "learner-ready",
            "windows-started", "wsl-pid.txt", "session.log", "plan-update", "plan-sent.txt", "keep-alive.txt", "linux-plan.txt", "windows-plan.txt",
            "linux-routes.txt", "unrouted.txt", "chain-address.txt", "chain-names.txt", "chain.log", "traffic.txt", "native-start"] {
            match fs::remove_file(folder.join(file)) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.to_string()),
            }
        }
        let request = Request { profile, pin, connection: Some(connection.form), mappings: plan, dns };
        write_json(&folder.join("request.json"), &request)?;
        if native {
            // The watcher starts the native session (it needs the shared controller).
            fs::write(folder.join("status.txt"), "starting\nStarting the native session.").map_err(|e| e.to_string())?;
            return fs::write(folder.join("native-start"), "").map(|()| None).map_err(|e| e.to_string());
        }
        let rows = request.mappings.iter().map(|row| format!("{}\t{}\n", row.original, row.access_cidr())).collect::<String>();
        self.write_dns_chain(&self.settings()?)?;
        for (file, value) in [("launch.ps1", LAUNCH), ("session.ps1", WINDOWS), ("session.sh", LINUX), ("dns.py", DNS), ("chain.py", CHAIN),
            ("saml-callback.py", SAML_WSL), ("learn.py", LEARN), ("routes.tsv", &rows),
            ("cleanup.ps1", CLEANUP_WINDOWS), ("openvpn.py", OPENVPN)] {
            fs::write(folder.join(file), value).map_err(|e| e.to_string())?;
        }
        // The helper service starts the elevated half without a prompt when it is installed;
        // otherwise (or for standard users) launch.ps1 asks Windows for approval.
        let helper = helper_start_wsl(&folder);
        let starting = if helper { "starting\nStarting the session." } else { "starting\nWaiting for Windows approval." };
        fs::write(folder.join("status.txt"), starting).map_err(|e| e.to_string())?;
        if helper {
            return Ok(None);
        }
        if let Err(error) = quiet("powershell.exe").args(["-NoProfile", "-File"]).arg(folder.join("launch.ps1")).spawn() {
            let _ = fs::write(folder.join("status.txt"), format!("failed\n{error}"));
            return Err(format!("Could not start the VPN session: {error}"));
        }
        Ok(None)
    }

    /// Runtime half of auto-detection. session.sh writes detected.json once the tunnel is up and
    /// waits for plan-ready (or plan-failed). The final plan replaces the mappings and DNS in
    /// request.json and routes.tsv, which session.sh and session.ps1 then apply.
    fn apply_detection(&self, profile: Profile) -> Result<()> {
        let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
        let folder = self.location(profile);
        let detected = read_json::<Detected>(&folder.join("detected.json"))?
            .ok_or("The tunnel did not report its routes.")?.sanitized();
        let mut request = read_json::<Request>(&folder.join("request.json"))?
            .ok_or("The session request is missing.")?;
        let mut settings = self.settings()?;
        let index = settings.connections.iter().position(|connection| connection.id == profile)
            .ok_or("The connection was removed while connecting.")?;
        settings.connections[index].detected = detected;
        let (routes, _) = self.inventory()?;
        let wanted = settings.wanted(&routes);
        let mut plan = planner::plan(&routes, &wanted, &mut settings.leases).into_iter()
            .filter(|row| row.profile == profile).collect::<Vec<_>>();
        // A blocked mapping stays visible in the preview; the rest of the tunnel still works.
        plan.retain(|row| row.blocked.is_none());
        let form = &settings.connections[index].form;
        if form.kind == VpnKind::OpenVpn && form.backend == Backend::Native && plan.iter().any(|row| row.alias.is_some()) {
            return Err("The detected routes overlap. Use WSL 2 for address translation.".into());
        }
        let mut dns = settings.dns_plan(profile, &routes, &wanted);
        for other in self.active_profiles().into_iter().filter(|other| *other != profile) {
            if let Some(owned) = read_json::<Request>(&self.location(other).join("request.json"))?.and_then(|r| r.dns) {
                dns.config.suffixes.retain(|suffix| !owned.config.suffixes.contains(suffix));
            }
        }
        request.dns = (!dns.config.servers.is_empty() && dns.blocked.is_none() && dns.address.is_some()).then_some(dns);
        request.mappings = plan;
        let rows = request.mappings.iter().map(|row| format!("{}\t{}\n", row.original, row.access_cidr())).collect::<String>();
        fs::write(folder.join("routes.tsv"), rows).map_err(|e| e.to_string())?;
        write_json(&folder.join("request.json"), &request)?;
        self.save(&settings)?;
        fs::write(folder.join("plan-ready"), "").map_err(|e| e.to_string())
    }

    /// Asks the running session to switch between off, split, full and learn. The elevated Windows
    /// helper and the WSL helper both watch tunnel-mode.txt; windows-mode.txt confirms the switch.
    fn set_mode(&self, profile: Profile, mode: &str) -> Result<()> {
        if !MODES.contains(&mode) {
            return Err("Choose off, split, full or learn.".into());
        }
        if mode == "learn" && self.backend_of(profile) == Some(Backend::Native) {
            return Err("Learn mode needs the WSL 2 backend.".into());
        }
        if self.session(profile).state != "connected" {
            return Err("Connect this profile before changing its tunnel mode.".into());
        }
        if matches!(mode, "full" | "learn") {
            // A split-only gateway (it pushed routes, none of them a default) drops internet
            // traffic: full or learn would cut Windows off. session.sh enforces the same rule.
            let settings = self.settings()?;
            if let Some(connection) = settings.connections.iter().find(|connection| connection.id == profile) {
                let detected = &connection.detected;
                if connection.form.auto_detect && !detected.full_tunnel && !detected.networks.is_empty() {
                    return Err("This VPN has no internet route: it only carries its own ranges. Use Split.".into());
                }
            }
            let others = self.folder_profiles().into_iter().filter(|other| *other != profile).map(|other| self.session(other))
                .chain(self.other_sessions().into_iter().map(|(session, _)| session));
            if others.into_iter().any(|session| matches!(session.mode.as_deref(), Some("full" | "learn"))) {
                return Err("Another VPN already carries all traffic. Switch it back to split first.".into());
            }
        }
        fs::write(self.location(profile).join("tunnel-mode.txt"), mode).map_err(|e| e.to_string())
    }

    /// The connection's automatic ranges (with the traffic behind them) and suffix suggestions.
    fn learned(&self, profile: Profile) -> Result<Learned> {
        let folder = self.location(profile);
        let names: BTreeMap<String, Vec<String>> = read_json(&folder.join("learned-dns.json"))?.unwrap_or_default();
        let settings = self.settings()?;
        let connection = settings.connections.iter().find(|connection| connection.id == profile)
            .ok_or("This connection no longer exists.")?;
        let routes = self.last_routes.lock().map(|routes| routes.clone()).unwrap_or_default();
        let observed: Vec<(Ipv4Addr, u64)> = connection.observed.iter()
            .filter_map(|(ip, hits)| Some((ip.parse().ok()?, *hits))).collect();
        let mut networks: Vec<LearnedNetwork> = settings.learned_for(profile, &routes).into_iter().map(|cidr| {
            let inside: Vec<_> = observed.iter().filter(|(ip, _)| cidr.overlaps(Cidr::host(*ip))).collect();
            let mut hosts: Vec<_> = inside.clone();
            hosts.sort_by(|a, b| b.1.cmp(&a.1));
            LearnedNetwork {
                cidr: cidr.to_string(),
                hits: inside.iter().map(|(_, hits)| hits).sum(),
                hosts: hosts.iter().take(8).map(|(ip, _)| ip.to_string()).collect(),
            }
        }).collect();
        networks.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.cidr.cmp(&b.cidr)));
        let mut known = settings.dns(profile).suffixes;
        if let Some(dns) = read_json::<Request>(&folder.join("request.json"))?.and_then(|request| request.dns) {
            known.extend(dns.config.suffixes);
        }
        Ok(Learned { networks, suffixes: suffix_suggestions(&names, &known) })
    }

    /// Saves accepted DNS suffixes as the connection's own settings for the next connection.
    fn accept_suffixes(&self, profile: Profile, suffixes: Vec<String>) -> Result<()> {
        let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
        let mut settings = self.settings()?;
        let pushed_servers = read_json::<Request>(&self.location(profile).join("request.json"))?
            .and_then(|request| request.dns).map(|dns| dns.config.servers).unwrap_or_default();
        for other in settings.connections.iter().filter(|other| other.id != profile) {
            if let Some(shared) = suffixes.iter().find(|suffix| other.dns.suffixes.contains(&suffix.trim().to_ascii_lowercase())) {
                return Err(format!("The {shared} suffix already belongs to {}.", other.form.name));
            }
        }
        let connection = settings.connections.iter_mut().find(|connection| connection.id == profile)
            .ok_or("This connection no longer exists.")?;
        for suffix in suffixes {
            let suffix = suffix.trim().trim_matches('.').to_ascii_lowercase();
            if !domain_suffix(&suffix) {
                return Err(format!("{suffix} is not a DNS suffix."));
            }
            if !connection.dns.suffixes.contains(&suffix) && connection.dns.suffixes.len() < 12 {
                connection.dns.suffixes.push(suffix);
            }
        }
        // Without detection, the suffixes need this session's DNS servers saved alongside them.
        if !connection.form.auto_detect && connection.dns.servers.is_empty() && !connection.dns.suffixes.is_empty() {
            connection.dns.servers = pushed_servers;
            if connection.dns.servers.is_empty() {
                return Err("This VPN has no DNS servers. Add them under DNS before adding suffixes.".into());
            }
        }
        self.save(&settings)
    }

    /// Manual overrides of the route map, allowed while connected (the running session follows):
    /// pin keeps a range by hand, exclude keeps it out of this VPN, and unpin/unexclude remove
    /// the override so learning decides again.
    fn edit_range(&self, profile: Profile, action: &str, cidr: &str) -> Result<()> {
        let cidr: Cidr = cidr.trim().parse()?;
        if cidr.prefix() < 8 {
            return Err(format!("{cidr} is too broad for a split route."));
        }
        {
            let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
            let mut settings = self.settings()?;
            let connection = settings.connections.iter_mut().find(|connection| connection.id == profile)
                .ok_or("This connection no longer exists.")?;
            let text = cidr.to_string();
            match action {
                "pin" => {
                    let manual = connection.manual();
                    if manual.iter().any(|net| net.overlaps(cidr)) {
                        return Err(format!("{cidr} overlaps a range you already added."));
                    }
                    connection.form.excluded.retain(|net| net.parse::<Cidr>().map_or(true, |net| !net.overlaps(cidr)));
                    connection.form.networks.push(text);
                }
                "exclude" => {
                    if connection.exclusions().iter().any(|net| net.contains(cidr)) {
                        return Ok(());
                    }
                    connection.form.networks.retain(|net| net.parse::<Cidr>().map_or(true, |net| !cidr.contains(net)));
                    connection.form.excluded.push(text);
                }
                "unpin" => connection.form.networks.retain(|net| *net != text),
                "unexclude" => connection.form.excluded.retain(|net| *net != text),
                _ => return Err("Unknown change.".into()),
            }
            self.save(&settings)?;
        }
        if self.session(profile).state == "connected" {
            self.adapt(profile, true)?;
        }
        Ok(())
    }

    /// Re-plans a connected session: absorbs what it learned, derives its automatic ranges again
    /// (merging, or splitting around routes that appeared), re-plans conflicts with other VPNs,
    /// and hands a changed plan to the running helpers. Returns whether the plan changed.
    fn adapt(&self, profile: Profile, force: bool) -> Result<bool> {
        let _lock = self.transaction.lock().map_err(|e| e.to_string())?;
        let folder = self.location(profile);
        if self.session(profile).state != "connected" || !folder.join("linux-ready.txt").exists() {
            return Ok(false);
        }
        // One change at a time: wait until both helpers applied the previous plan (or gave up).
        let sent = fs::read_to_string(folder.join("plan-sent.txt")).unwrap_or_default();
        let applied = fs::read_to_string(folder.join("windows-plan.txt")).unwrap_or_default();
        let sent_age = fs::metadata(folder.join("plan-sent.txt")).and_then(|meta| meta.modified()).ok()
            .and_then(|modified| modified.elapsed().ok()).unwrap_or_default();
        if !force && !sent.trim().is_empty() && sent.trim() != applied.trim() && sent_age < Duration::from_secs(30) {
            return Ok(false);
        }
        let mut settings = self.settings()?;
        let Some(index) = settings.connections.iter().position(|connection| connection.id == profile) else {
            return Ok(false);
        };
        let packets: BTreeMap<String, u64> = read_json(&folder.join("learned-routes.json"))?.unwrap_or_default();
        let names: BTreeMap<String, Vec<String>> = read_json(&folder.join("learned-dns.json"))?.unwrap_or_default();
        let mut changed = settings.preferences.learning && settings.connections[index].absorb(&packets, &names);
        // Learned ranges this VPN stopped routing are forgotten; manual ones stay (and show a warning).
        let unrouted: Vec<Cidr> = fs::read_to_string(folder.join("unrouted.txt")).unwrap_or_default().lines()
            .filter_map(|line| line.trim().parse().ok())
            .filter(|cidr| settings.connections[index].origin(*cidr) == Origin::Learned).collect();
        changed |= settings.connections[index].forget(&unrouted);
        let (routes, _) = self.inventory()?;
        let wanted = settings.wanted(&routes);
        let leases = settings.leases.len();
        let mut plan = planner::plan(&routes, &wanted, &mut settings.leases).into_iter()
            .filter(|row| row.profile == profile).collect::<Vec<_>>();
        plan.retain(|row| row.blocked.is_none());
        if changed || leases != settings.leases.len() {
            self.save(&settings)?;
        }
        let Some(mut request) = read_json::<Request>(&folder.join("request.json"))? else {
            return Ok(false);
        };
        if plan == request.mappings {
            return Ok(false);
        }
        request.mappings = plan;
        let rows = request.mappings.iter().map(|row| format!("{}\t{}\n", row.original, row.access_cidr())).collect::<String>();
        fs::write(folder.join("routes.tsv"), rows).map_err(|e| e.to_string())?;
        write_json(&folder.join("request.json"), &request)?;
        let version = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|time| time.as_millis()).unwrap_or_default();
        fs::write(folder.join("plan-sent.txt"), version.to_string()).map_err(|e| e.to_string())?;
        fs::write(folder.join("plan-update"), version.to_string()).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Starts the WSL side of a session once the elevated helper is running: as WSL root (no sudo
    /// prompt), without a window. Its output goes to session.log; questions become prompts.
    fn start_tunnel(self: &Arc<Self>, profile: Profile) -> Result<()> {
        let folder = self.location(profile);
        let form = read_json::<Request>(&folder.join("request.json"))?.and_then(|r| r.connection)
            .ok_or("The session request is missing.")?;
        let ovpn = form.openvpn_source()?.map(|s| s.load(&form.host, form.port)).transpose()?;
        // The browser returns to this (unelevated) app. Taken before the tunnel, which waits for it.
        #[cfg(windows)]
        let callback = (form.authentication == Authentication::Saml)
            .then(|| crate::native::gateway::Callback::listen(form.saml_port)).transpose()?;
        let mut child = quiet("wsl.exe").args(["--user", "root", "--cd"]).arg(&folder)
            .args(["--exec", "bash", "./session.sh", &profile.id()])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|error| format!("Could not start WSL: {error}"))?;
        let generation = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|time| time.as_nanos() as u64).unwrap_or_default();
        let log = folder.join("session.log");
        fs::write(&log, "").map_err(|e| e.to_string())?;
        let mut stdin = child.stdin.take().ok_or("WSL did not accept input.")?;
        let outputs: Vec<Box<dyn Read + Send>> = [
            child.stdout.take().map(|out| Box::new(out) as Box<dyn Read + Send>),
            child.stderr.take().map(|err| Box::new(err) as Box<dyn Read + Send>),
        ].into_iter().flatten().collect();
        // The account of this attempt, from the request it started with.
        let account = self.attempt_account(profile, &folder);
        fs::write(folder.join("wsl-pid.txt"), child.id().to_string()).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        if let Some(callback) = callback {
            let controller = Arc::clone(self);
            std::thread::spawn(move || {
                if let Err(reason) = controller.browser_sign_in(profile, &form, callback) {
                    // session.ps1 ends the session with this reason.
                    let _ = fs::write(controller.location(profile).join("app-failed"), reason);
                }
            });
        }
        let controller = Arc::clone(self);
        std::thread::spawn(move || {
            // A large profile can fill the pipe while WSL sets up the namespace.
            if let Some((client, _)) = ovpn {
                let payload = serde_json::json!({"config":client.config});
                if writeln!(stdin, "{payload}").is_err() {
                    let _ = child.kill();
                }
            }
            if let Ok(mut consoles) = controller.consoles.lock() {
                consoles.insert(profile, Console { generation, input: Box::new(stdin), native: false,
                    prompt: None, account, autofilled: false, candidate: None });
            }
            for output in outputs {
                let controller = Arc::clone(&controller);
                let log = log.clone();
                std::thread::spawn(move || controller.relay(profile, generation, output, &log));
            }
            let _ = child.wait();
            if let Ok(mut consoles) = controller.consoles.lock() {
                if consoles.get(&profile).is_some_and(|console| console.generation == generation) {
                    consoles.remove(&profile);
                }
            }
        });
        Ok(())
    }

    /// Updates what a starting session is doing; the helpers own the status once it is over.
    fn progress(&self, profile: Profile, detail: &str) {
        if Self::session_at(&self.location(profile), profile).state == "starting" {
            let _ = fs::write(self.location(profile).join("status.txt"), format!("starting\n{detail}"));
        }
    }

    /// Browser sign-in of a WSL session: opens the gateway's page and hands the id the browser
    /// brings back to OpenFortiVPN, inside the session's namespace.
    #[cfg(windows)]
    fn browser_sign_in(&self, profile: Profile, form: &ConnectionForm, callback: crate::native::gateway::Callback) -> Result<()> {
        use crate::native::gateway;
        let folder = self.location(profile);
        let gone = || folder.join("stop").exists() || folder.join("linux-ending").exists();
        while !folder.join("saml-ready").exists() {
            if gone() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.progress(profile, "Complete VPN sign-in in your browser.");
        open_browser(&gateway::saml_url(&form.host, form.port))?;
        let (id, mut browser) = match callback.wait(&gone) {
            Err(_) if gone() => return Ok(()),
            result => result?,
        };
        fs::write(folder.join("saml-start"), "").map_err(|e| e.to_string())?;
        let delivered = || -> std::io::Result<bool> {
            let mut child = quiet("wsl.exe").args(["--user", "root", "--cd"]).arg(&folder)
                .args(["--exec", "ip", "netns", "exec", &format!("vpnrelay-{}", profile.id()), "python3", "./saml-callback.py",
                    &form.saml_port.to_string()])
                .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
            if let Some(mut input) = child.stdin.take() {
                writeln!(input, "{id}")?;
            }
            for _ in 0..150 {
                if let Some(status) = child.try_wait()? {
                    return Ok(status.success());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            child.kill()?;
            Ok(false)
        };
        if !delivered().unwrap_or(false) {
            gateway::respond(&mut browser, "502 Bad Gateway", "VPNMosaic could not deliver sign-in to the tunnel. Reconnect in the app.");
            return Err("Could not deliver browser sign-in to OpenFortiVPN. Check the session log in VPNMosaic.".into());
        }
        gateway::respond(&mut browser, "200 OK", "Sign-in returned to VPNMosaic. Check the app for tunnel status. You can close this tab.");
        self.progress(profile, "Waiting for the VPN tunnel.");
        Ok(())
    }

    /// Copies one output stream to the log and recognizes questions: a partial line (no newline
    /// yet) that ends in a colon, the way OpenFortiVPN asks for a password or one-time code.
    fn relay(&self, profile: Profile, generation: u64, mut output: Box<dyn Read + Send>, log: &Path) {
        let mut buffer = [0u8; 4096];
        let mut tail = String::new();
        loop {
            let count = match output.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            let text = String::from_utf8_lossy(&buffer[..count]).replace('\r', "");
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(log) {
                if file.metadata().map(|meta| meta.len()).unwrap_or_default() < 2 * 1024 * 1024 {
                    let _ = file.write_all(text.as_bytes());
                }
            }
            match text.rfind('\n') {
                Some(end) => tail = text[end + 1..].to_owned(),
                None => tail.push_str(&text),
            }
            if tail.chars().count() > 400 {
                tail = tail.chars().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect();
            }
            if let Ok(mut consoles) = self.consoles.lock() {
                if let Some(console) = consoles.get_mut(&profile).filter(|console| console.generation == generation) {
                    if let Some(prompt) = prompt_of(&tail) {
                        let autofilled = prompt.kind == PromptKind::Password && self.autofill_password(profile, console, log);
                        if autofilled {
                            // The answer ends the prompt line: the next output starts a new one.
                            tail.clear();
                        } else {
                            console.prompt = Some(prompt);
                        }
                    } else if text.contains('\n') {
                        console.prompt = None;
                    }
                }
            }
        }
    }

    /// Answers the account password prompt once per attempt from Credential Manager. False when
    /// the user must type it: saving is off, nothing is saved, it was already tried, or the
    /// saved password failed last time.
    fn autofill_password(&self, profile: Profile, console: &mut Console, log: &Path) -> bool {
        if console.autofilled {
            // Asked again in the same attempt: the saved password was not accepted.
            self.forget_autofill_attempt(profile, true);
            return false;
        }
        let Some(account) = console.account.as_ref().filter(|account| !account.username.is_empty()) else { return false };
        let Some(target) = account.target() else { return false };
        let blocked = self.autofill.lock().map(|autofill| autofill.1.contains(&profile)).unwrap_or(true);
        if blocked {
            return false;
        }
        let password = match credential_read(&target) {
            // Saved for another username: never sent.
            Ok(Some((username, password))) if username == account.username => password,
            Ok(_) => return false,
            Err(_) => {
                self.notice(profile, Some("Windows Credential Manager is unavailable. Enter the password."));
                return false;
            }
        };
        if password.contains(['\r', '\n']) || console.send_answer(&password).is_err() {
            return false;
        }
        console.autofilled = true;
        console.prompt = None;
        if let Ok(mut autofill) = self.autofill.lock() {
            autofill.0.insert(profile);
        }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(log) {
            let _ = file.write_all(b"\nVPNMosaic: sent the password saved in Windows Credential Manager.\n");
        }
        true
    }

    /// An attempt that used the saved password ended: on failure, the next attempt asks instead.
    fn forget_autofill_attempt(&self, profile: Profile, failed: bool) {
        if let Ok(mut autofill) = self.autofill.lock() {
            if autofill.0.remove(&profile) && failed {
                autofill.1.insert(profile);
                drop(autofill);
                self.notice(profile, Some("The saved password did not work. Enter it to sign in."));
            } else if !failed {
                autofill.1.remove(&profile);
            }
        }
    }

    /// The attempt connected: save the password typed in it, if the connection remembers it.
    /// A failure to save is reported on its own; the connection is unaffected.
    fn commit_password(&self, profile: Profile) {
        let pending = self.consoles.lock().ok().and_then(|mut consoles| {
            let console = consoles.get_mut(&profile)?;
            let candidate = console.candidate.take()?;
            Some((console.account.clone()?, candidate))
        });
        self.forget_autofill_attempt(profile, false);
        let Some((account, password)) = pending else { return };
        let Some(target) = account.target().filter(|_| !account.username.is_empty()) else { return };
        match credential_write(&target, &account.username, &password) {
            Ok(()) => self.notice(profile, None),
            Err(_) => self.notice(profile, Some("Connected, but the password could not be saved in Windows Credential Manager.")),
        }
    }

    fn answer(&self, profile: Profile, value: &str) -> Result<()> {
        let mut consoles = self.consoles.lock().map_err(|e| e.to_string())?;
        let console = consoles.get_mut(&profile).ok_or("The VPN is not waiting for input.")?;
        let value = value.trim_end_matches(['\r', '\n']);
        if value.contains(['\r', '\n']) {
            return Err("Enter the answer on one line.".into());
        }
        console.send_answer(value).map_err(|error| format!("Could not send the answer: {error}"))?;
        match console.prompt.as_ref().map(|prompt| prompt.kind) {
            // A blank username in the form is resolved here, before the password is looked up.
            Some(PromptKind::Username) => {
                if let Some(account) = console.account.as_mut().filter(|account| account.username.is_empty()) {
                    account.username = value.trim().to_owned();
                }
            }
            Some(PromptKind::Password) if console.account.is_some() => console.candidate = Some(value.to_owned()),
            _ => (),
        }
        console.prompt = None;
        Ok(())
    }

    fn session_log(&self, profile: Profile) -> String {
        let text = fs::read(self.location(profile).join("session.log")).unwrap_or_default();
        let start = text.len().saturating_sub(48 * 1024);
        String::from_utf8_lossy(&text[start..]).into_owned()
    }

    /// Removes the leftovers the snapshot reports. Needs elevation: one Windows prompt.
    fn clean_leftovers(&self) -> Result<()> {
        let _ = fs::remove_file(self.root.join("cleanup-failed.txt"));
        #[cfg(windows)]
        if crate::native::broker::available() {
            match crate::native::broker::call(serde_json::json!({ "action": "cleanup" })) {
                Ok(()) => return Ok(()),
                Err(error) if error != "standard-user" => {
                    if let Ok(reason) = fs::read_to_string(self.root.join("cleanup-failed.txt")) {
                        return Err(format!("Cleanup failed: {}", reason.trim()));
                    }
                    return Err(error);
                }
                Err(_) => (),
            }
        }
        let script = self.root.join("cleanup.ps1");
        fs::write(&script, CLEANUP_WINDOWS).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(self.root.join("cleanup-failed.txt"));
        let base = self.root.parent().ok_or("Missing application data folder.")?;
        let quote = |path: &Path| path.display().to_string().replace('\'', "''");
        let command = format!(
            "try {{ $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru \
             -ArgumentList '-NoProfile -File \"{}\" -Run -Base \"{}\"'; exit $p.ExitCode }} catch {{ exit 1223 }}",
            quote(&script), quote(base));
        let status = quiet("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &command])
            .status().map_err(|e| e.to_string())?;
        if let Ok(reason) = fs::read_to_string(self.root.join("cleanup-failed.txt")) {
            return Err(format!("Cleanup failed: {}", reason.trim()));
        }
        match status.code() {
            Some(0) => Ok(()),
            Some(1223) => Err("Windows elevation was cancelled.".into()),
            _ => Err("Cleanup did not finish. Try again.".into()),
        }
    }

    /// A session is alive while its elevated helper holds session.lock exclusively. A status that
    /// still says active without that lock belongs to a helper that crashed or was killed.
    fn abandoned(&self, profile: Profile) -> bool {
        let folder = self.location(profile);
        let state = self.session(profile).state;
        let age = fs::metadata(folder.join("status.txt")).and_then(|meta| meta.modified()).ok()
            .and_then(|modified| modified.elapsed().ok()).unwrap_or_default();
        // A new attempt waits on the UAC prompt before it can take the lock.
        let expected_locked = matches!(state.as_str(), "connected" | "stopping")
            || (state == "starting" && age > Duration::from_secs(600));
        expected_locked && !lock_held(&folder.join("session.lock"))
    }

    /// Marks abandoned sessions as ended and removes what they left in WSL. A stopped WSL has
    /// nothing left (and is not started for this). Windows routes and DNS rules need elevation:
    /// the next connection removes them, or the user does from the leftovers notice.
    fn housekeeping(&self) -> Vec<String> {
        let mut report = Vec::new();
        for profile in self.folder_profiles() {
            if self.abandoned(profile) {
                let _ = fs::write(self.location(profile).join("status.txt"),
                    "failed\nThe VPN helper stopped unexpectedly. VPNMosaic cleaned up its WSL objects.");
                report.push(format!("{}: marked the abandoned session as ended", profile.id()));
            }
        }
        if !cfg!(windows) || !self.wsl_running() {
            return report;
        }
        let script = self.root.join("cleanup.sh");
        if fs::write(&script, CLEANUP).is_ok() {
            if let Ok(output) = quiet("wsl.exe").args(["--user", "root", "--cd"]).arg(&self.root)
                .args(["--exec", "bash", "./cleanup.sh"]).output()
            {
                report.extend(String::from_utf8_lossy(&output.stdout).lines().map(|line| format!("WSL {line}")));
            }
        }
        // Files from earlier versions that nothing reads anymore.
        let _ = fs::remove_file(self.root.join("inventory.ps1"));
        report
    }

    /// Background work, all of it cheap while nothing is connected:
    /// - starts the WSL side when an elevated helper is ready, and answers detection reports;
    /// - every 2 s, looks for abandoned sessions; every 5 min (if WSL runs), cleans WSL leftovers;
    /// - while connected: every 10 s compares a fingerprint of the Windows route table (other VPNs
    ///   coming and going), every 60 s checks whether the session learned something new, and
    ///   re-plans only when one of those changed.
    fn watch_detection(self: Arc<Self>) {
        let mut last_housekeeping: Option<Instant> = None;
        let mut last_check = Instant::now();
        let mut last_routes = Instant::now();
        let mut last_learning = Instant::now();
        let mut fingerprint = 0u64;
        let mut stamps: HashMap<Profile, Vec<Option<SystemTime>>> = HashMap::new();
        let mut states: HashMap<Profile, String> = HashMap::new();
        // The tunnel mode of sessions that are (or, until they end, were) connected.
        let mut online: HashMap<Profile, String> = HashMap::new();
        let mut last_traffic = Instant::now();
        let mut last_recent = Instant::now();
        let mut tray_key = String::new();
        let mut names: HashMap<u32, String> = HashMap::new();
        loop {
            std::thread::sleep(Duration::from_millis(150));
            // A second launch asks this instance to show itself (see run()).
            if fs::remove_file(self.root.join("show-request")).is_ok() {
                if let Some(app) = self.app.get() {
                    let app = app.clone();
                    let _ = app.clone().run_on_main_thread(move || show_main(&app));
                }
            }
            let due = last_housekeeping.is_none_or(|last| last.elapsed() >= Duration::from_secs(300));
            let check = last_check.elapsed() >= Duration::from_secs(2);
            if check {
                last_check = Instant::now();
            }
            // One directory listing per pass: a slot without a session folder has nothing to watch.
            let profiles = self.folder_profiles();
            if due || (check && profiles.iter().any(|profile| self.abandoned(*profile))) {
                for line in self.housekeeping() {
                    eprintln!("VPNMosaic housekeeping: {line}");
                }
                last_housekeeping = Some(Instant::now());
            }
            states.retain(|profile, _| profiles.contains(profile));
            online.retain(|profile, _| profiles.contains(profile));
            stamps.retain(|profile, _| profiles.contains(profile));
            let mut connected = Vec::new();
            for profile in profiles {
                let folder = self.location(profile);
                let session = self.session(profile);
                let state = session.state;
                let previous = states.insert(profile, state.clone()).unwrap_or_default();
                let came_up = state == "connected" && previous == "starting";
                let ended = matches!(state.as_str(), "failed" | "idle");
                if state == "starting" && (session.prompt.is_some() || session.detail == "Waiting for Windows approval.") {
                    if let Some(entry) = self.reconnects.lock().ok().as_mut().and_then(|waiting| waiting.get_mut(&profile)) {
                        entry.needs_user = true;
                    }
                }
                if previous == "starting" && ended {
                    self.forget_autofill_attempt(profile, true);
                }
                // Read again: the attempt may have started after the state above was read.
                let over = ended && self.reconnects.lock().is_ok_and(|waiting| waiting.get(&profile).is_some_and(|entry| entry.started))
                    && !ACTIVE.contains(&self.session(profile).state.as_str());
                if over {
                    let refused = self.autofill.lock().is_ok_and(|autofill| autofill.1.contains(&profile));
                    let paused = self.reconnects.lock().ok()
                        .and_then(|mut waiting| waiting.get_mut(&profile)?.failed(refused, Instant::now()).err());
                    if let Some(reason) = paused {
                        self.pause_reconnect(profile, reason);
                    }
                }
                if state == "connected" {
                    if let Some(mode) = session.mode {
                        online.insert(profile, mode);
                    }
                } else if let Some(mode) = online.remove(&profile).filter(|_| ended) {
                    let wanted = self.settings().is_ok_and(|settings| settings.connections.iter()
                        .any(|item| item.id == profile && item.form.auto_reconnect));
                    if state == "failed" && wanted && !folder.join("stop").exists() {
                        if let Ok(mut waiting) = self.reconnects.lock() {
                            waiting.insert(profile, Reconnect::new(mode, Instant::now()));
                        }
                    }
                }
                if previous == "connected" && state != "connected" {
                    // Route via choices last for one session.
                    if let Ok(mut rules) = self.session_rules.lock() {
                        rules.remove(&profile);
                    }
                }
                if came_up {
                    self.commit_password(profile);
                    let restored = self.reconnects.lock().ok().and_then(|mut waiting| waiting.remove(&profile)).map(|entry| entry.mode);
                    let mode = restored.unwrap_or_else(||
                        self.settings().map(|settings| settings.preferences.default_mode).unwrap_or_default());
                    if mode != "split" && MODES.contains(&mode.as_str()) {
                        if let Err(error) = self.set_mode(profile, &mode) {
                            eprintln!("VPNMosaic could not apply the default {mode} mode: {error}");
                        }
                    }
                }
                if state == "connected" {
                    connected.push(profile);
                }
                if state != "starting" {
                    continue;
                }
                if fs::remove_file(folder.join("native-start")).is_ok() {
                    let controller = Arc::clone(&self);
                    std::thread::spawn(move || controller.run_native(profile));
                }
                // A sign-in page an OpenVPN server asked for (openvpn.py).
                if let Ok(url) = fs::read_to_string(folder.join("browser-url")) {
                    let _ = fs::remove_file(folder.join("browser-url"));
                    if crate::openvpn::sign_in_url(&url) {
                        self.progress(profile, "Complete VPN sign-in in your browser.");
                        let _ = open_browser(&url);
                    }
                }
                if folder.join("windows-started").exists() && !folder.join("wsl-pid.txt").exists() {
                    if let Err(error) = self.start_tunnel(profile) {
                        let _ = fs::write(folder.join("stop"), "");
                        let _ = fs::write(folder.join("status.txt"), format!("failed\n{error}"));
                    }
                }
                if folder.join("detected.json").exists() && !folder.join("plan-ready").exists()
                    && !folder.join("plan-failed").exists()
                {
                    if let Err(error) = self.apply_detection(profile) {
                        let _ = fs::write(folder.join("plan-failed"), error);
                    }
                }
            }
            if last_traffic.elapsed() >= Duration::from_secs(1) {
                last_traffic = Instant::now();
                let now = Instant::now();
                // One at a time, like any other connection.
                let due = self.reconnects.lock().ok().filter(|waiting| !waiting.values().any(|entry| entry.running))
                    .and_then(|mut waiting| {
                        let (profile, entry) = waiting.iter_mut().find(|(_, entry)| entry.due <= now)?;
                        entry.running = true;
                        Some(*profile)
                    });
                if let Some(profile) = due {
                    let controller = Arc::clone(&self);
                    std::thread::spawn(move || controller.reconnect(profile));
                }
                if let Some(key) = self.tray_key().filter(|key| *key != tray_key) {
                    tray_key = key;
                    if let Some(app) = self.app.get() {
                        let controller = Arc::clone(&self);
                        let _ = app.run_on_main_thread(move || controller.update_tray());
                    }
                }
                if let Ok(mut traffic) = self.traffic.lock() {
                    traffic.retain(|profile, _| connected.contains(profile));
                    for profile in &connected {
                        let line = fs::read_to_string(self.location(*profile).join("traffic.txt")).ok();
                        traffic.entry(*profile).or_default().tick(line.as_deref(), now);
                    }
                }
            }
            if connected.is_empty() {
                if let Ok(mut recent) = self.recent.lock() {
                    recent.clear();
                }
                continue;
            }
            if last_recent.elapsed() >= Duration::from_secs(2) {
                last_recent = Instant::now();
                self.observe_destinations(&connected, &mut names);
            }
            let mut dirty: Vec<Profile> = Vec::new();
            #[cfg(windows)]
            if last_routes.elapsed() >= Duration::from_secs(10) {
                last_routes = Instant::now();
                if let Ok(table) = crate::winroutes::routes() {
                    use std::hash::{Hash, Hasher};
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    let mut rows: Vec<_> = table.iter().map(|route| (&route.prefix, &route.next_hop, &route.interface)).collect();
                    rows.sort();
                    rows.hash(&mut hasher);
                    let current = hasher.finish();
                    if current != fingerprint {
                        fingerprint = current;
                        dirty.extend(&connected);
                    }
                }
            }
            if last_learning.elapsed() >= Duration::from_secs(60) {
                last_learning = Instant::now();
                for profile in &connected {
                    let folder = self.location(*profile);
                    let current: Vec<Option<SystemTime>> = ["learned-routes.json", "learned-dns.json", "unrouted.txt"].iter()
                        .map(|file| fs::metadata(folder.join(file)).and_then(|meta| meta.modified()).ok()).collect();
                    if stamps.get(profile) != Some(&current) {
                        stamps.insert(*profile, current);
                        if !dirty.contains(profile) {
                            dirty.push(*profile);
                        }
                    }
                }
            }
            for profile in dirty {
                if let Err(error) = self.adapt(profile, false) {
                    eprintln!("VPNMosaic could not re-plan {}: {error}", profile.id());
                }
            }
        }
    }
}

/// Where traffic for an address goes right now: the planned translations of connected sessions,
/// the VPN in full or learn mode, the names their DNS relays resolved, and Windows' route table.
struct Paths {
    /// WSL next hops of connected sessions (linux-ready.txt).
    hops: Vec<String>,
    native: HashSet<Profile>,
    /// (profile, Windows-side range, range on the VPN's network).
    mappings: Vec<(Profile, Cidr, Cidr)>,
    full: Option<Profile>,
    /// Connected, with their traffic switched off.
    off: HashSet<Profile>,
    /// Address on a VPN's network → the name its DNS relay answered with it.
    names: HashMap<(Profile, Ipv4Addr), String>,
    table: Vec<(Cidr, String, String)>,
}

/// The same host in another range of equal size: host bits are preserved.
fn translate(address: Ipv4Addr, from: Cidr, to: Cidr) -> Ipv4Addr {
    let mask = if from.prefix() == 0 { 0 } else { u32::MAX << (32 - u32::from(from.prefix())) };
    Ipv4Addr::from((u32::from(to.network()) & mask) | (u32::from(address) & !mask))
}

impl Paths {
    /// The connection that carries the address (None: direct), and the address on that VPN's
    /// network when the destination is a translated alias.
    fn path_of(&self, address: Ipv4Addr) -> (Option<Profile>, Option<Ipv4Addr>) {
        let host = Cidr::host(address);
        let mapping = self.mappings.iter().filter(|(_, access, _)| access.contains(host)).max_by_key(|(_, access, _)| access.prefix());
        let installed = self.table.iter().filter(|(cidr, _, _)| cidr.contains(host)).max_by_key(|(cidr, _, _)| cidr.prefix());
        let via_wsl = match installed {
            Some((_, hop, interface)) if hop == "0.0.0.0" => {
                // Native routes are on-link. Other on-link interfaces, including LANs, are direct.
                let alias = interface.split(" (").next().unwrap_or_default();
                let owner = alias.strip_prefix("VPNMosaic ").or_else(|| alias.strip_prefix("VPNRelay "))
                    .and_then(|slot| slot.parse::<Profile>().ok())
                    .filter(|profile| self.native.contains(profile));
                return (owner, None);
            }
            Some((_, hop, _)) => self.hops.contains(hop),
            // No route table (tests, other platforms): trust the plan.
            None => self.table.is_empty() && mapping.is_some(),
        };
        if !via_wsl {
            return (None, None);
        }
        match mapping {
            Some((profile, access, original)) => (Some(*profile), (access != original).then(|| translate(address, *access, *original))),
            None => (self.full, None),
        }
    }

    fn name_of(&self, via: Option<Profile>, address: Ipv4Addr, original: Option<Ipv4Addr>) -> Option<String> {
        self.names.get(&(via?, original.unwrap_or(address))).cloned()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Equivalent {
    profile: Profile,
    /// Where Windows reaches this host through that VPN.
    address: String,
    original: String,
    connected: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Candidate {
    profile: Profile,
    /// The VPN routes this address: it carries everything, or a range it routes contains it.
    eligible: bool,
}

/// "Where does this destination go?"
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Inspection {
    query: String,
    address: String,
    name: Option<String>,
    /// The connection that carries it now; None for direct.
    via: Option<Profile>,
    /// The address on that VPN's network when the destination is an alias.
    original: Option<String>,
    /// The planned range that matches, with its origin.
    rule: Option<MappingView>,
    /// The Windows route that applies: prefix and interface.
    windows_route: Option<(String, String)>,
    /// The VPN whose split DNS answers the name.
    dns: Option<Profile>,
    /// The same host as other connections reach it (overlapping networks).
    equivalents: Vec<Equivalent>,
    /// Connected VPNs this destination could be routed through for the session.
    candidates: Vec<Candidate>,
    /// Route via / Keep direct choices of this session for this address: (profile, "via" | "direct").
    session_rules: Vec<(Profile, String)>,
    /// A changed plan was sent and Windows has not confirmed it yet.
    pending: bool,
    public: bool,
}

impl Controller {
    fn paths(&self) -> Paths {
        let mut paths = Paths { hops: Vec::new(), native: HashSet::new(), mappings: Vec::new(), full: None, off: HashSet::new(), names: HashMap::new(), table: Vec::new() };
        for profile in self.folder_profiles() {
            let session = self.session(profile);
            if session.state != "connected" {
                continue;
            }
            let folder = self.location(profile);
            let hop = fs::read_to_string(folder.join("linux-ready.txt")).unwrap_or_default().trim().to_owned();
            if hop == "native" {
                paths.native.insert(profile);
            } else if !hop.is_empty() {
                paths.hops.push(hop);
            }
            if matches!(session.mode.as_deref(), Some("full" | "learn")) {
                paths.full = Some(profile);
            }
            if session.mode.as_deref() == Some("off") {
                // Its plan is kept but carries nothing.
                paths.off.insert(profile);
            } else if let Ok(Some(request)) = read_json::<Request>(&folder.join("request.json")) {
                paths.mappings.extend(request.mappings.iter().filter_map(|mapping| {
                    Some((profile, mapping.access_cidr().parse().ok()?, mapping.original.parse().ok()?))
                }));
            }
            let names: BTreeMap<String, Vec<String>> = read_json(&folder.join("learned-dns.json")).ok().flatten().unwrap_or_default();
            for (name, addresses) in names {
                for address in addresses.iter().filter_map(|address| address.parse().ok()) {
                    paths.names.entry((profile, address)).or_insert_with(|| name.trim_end_matches('.').to_owned());
                }
            }
        }
        #[cfg(windows)]
        if let Ok(table) = crate::winroutes::routes() {
            paths.table = table.into_iter().filter_map(|route| Some((route.prefix.parse().ok()?, route.next_hop, route.interface))).collect();
        }
        paths
    }

    /// Samples the Windows TCP table (established IPv4 connections): what each application talks
    /// to and the path it takes. In memory only, for five minutes.
    fn observe_destinations(&self, connected: &[Profile], names: &mut HashMap<u32, String>) {
        let _ = connected;
        let enabled = self.settings().map(|settings| settings.preferences.recent_destinations).unwrap_or(false);
        if !enabled {
            if let Ok(mut recent) = self.recent.lock() {
                recent.clear();
            }
            return;
        }
        #[cfg(windows)]
        {
            let Ok(flows) = crate::winnative::tcp_flows() else { return };
            let paths = self.paths();
            let now = unix_millis();
            if names.len() > 1024 {
                names.clear();
            }
            let Ok(mut recent) = self.recent.lock() else { return };
            for flow in flows {
                let address = flow.remote;
                if address.is_loopback() || address.is_unspecified() || address.is_link_local() || address.is_multicast()
                    || paths.hops.iter().any(|hop| *hop == address.to_string())
                {
                    continue;
                }
                let application = names.entry(flow.pid).or_insert_with(|| crate::winnative::process_name(flow.pid)
                    .unwrap_or_else(|| format!("PID {}", flow.pid))).clone();
                let (via, original) = paths.path_of(address);
                let entry = Recent {
                    address: address.to_string(), port: flow.port, application, name: paths.name_of(via, address, original),
                    via, original: original.map(|ip| ip.to_string()), last_seen: now,
                };
                match recent.iter_mut().find(|known| known.address == entry.address) {
                    Some(known) => *known = entry,
                    None => recent.push(entry),
                }
            }
            recent.retain(|entry| now.saturating_sub(entry.last_seen) <= 5 * 60 * 1000);
            recent.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
            recent.truncate(300);
        }
        #[cfg(not(windows))]
        let _ = names;
    }

    fn recent_destinations(&self) -> Vec<Recent> {
        let hidden = self.hidden_recent.lock().map(|hidden| hidden.clone()).unwrap_or_default();
        self.recent.lock().map(|recent| recent.iter().filter(|entry| !hidden.contains(&entry.address)).cloned().collect())
            .unwrap_or_default()
    }

    fn traffic_views(&self) -> Vec<TrafficView> {
        let now = Instant::now();
        let Ok(traffic) = self.traffic.lock() else { return Vec::new() };
        let mut views: Vec<TrafficView> = traffic.iter().map(|(profile, traffic)| {
            let connected_since = fs::metadata(self.location(*profile).join("linux-ready.txt")).and_then(|meta| meta.modified()).ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok()).map(|age| age.as_secs());
            let rate = traffic.rate.filter(|_| traffic.healthy(now));
            TrafficView {
                profile: *profile,
                history: traffic.history.iter().map(|sample| sample.map(|(down, up)| [down, up])).collect(),
                down: rate.map(|rate| rate.0),
                up: rate.map(|rate| rate.1),
                total_down: traffic.total_down,
                total_up: traffic.total_up,
                connected_since,
                healthy: traffic.healthy(now),
            }
        }).collect();
        views.sort_by_key(|view| view.profile);
        views
    }

    /// Every planned range: running sessions' own plans, the preview for the others. Read-only:
    /// leases a preview would take are not saved.
    fn current_mappings(&self, settings: &Settings) -> Vec<Mapping> {
        let routes = self.last_routes.lock().map(|routes| routes.clone()).unwrap_or_default();
        let mut leases = settings.leases.clone();
        let mut mappings = planner::plan(&routes, &settings.wanted(&routes), &mut leases);
        for profile in self.active_profiles() {
            if let Ok(Some(request)) = read_json::<Request>(&self.location(profile).join("request.json")) {
                mappings.retain(|row| row.profile != profile);
                mappings.extend(request.mappings);
            }
        }
        mappings
    }

    fn resolve_destination(query: &str) -> Result<(String, Ipv4Addr, Option<String>)> {
        let query = query.trim().trim_end_matches('.').to_owned();
        if query.is_empty() || query.len() > 253 || query.contains(char::is_whitespace) {
            return Err("Enter an IPv4 address or a host name.".into());
        }
        let (address, asked_name) = match query.parse::<Ipv4Addr>() {
            Ok(address) => (address, None),
            Err(_) => {
                if !domain_suffix(&query) && !query.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                    return Err("Enter an IPv4 address or a host name.".into());
                }
                // Windows' own resolver, NRPT rules included: the answer is the address Windows uses.
                use std::net::ToSocketAddrs;
                let address = (query.as_str(), 0).to_socket_addrs().map_err(|_| format!("Could not resolve {query}."))?
                    .find_map(|socket| match socket.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None })
                    .ok_or_else(|| format!("{query} has no IPv4 address."))?;
                (address, Some(query.to_ascii_lowercase()))
            }
        };
        Ok((query, address, asked_name))
    }

    fn inspect(&self, query: &str) -> Result<Inspection> {
        let (query, address, asked_name) = Self::resolve_destination(query)?;
        let settings = self.settings()?;
        let paths = self.paths();
        let (via, original) = paths.path_of(address);
        let host = Cidr::host(address);
        let mappings = self.current_mappings(&settings);
        let origin_of = |mapping: &Mapping| settings.connections.iter().find(|connection| connection.id == mapping.profile)
            .zip(mapping.original.parse::<Cidr>().ok()).map(|(connection, cidr)| connection.origin(cidr)).unwrap_or(Origin::Manual);
        let rule = mappings.iter().filter(|mapping| mapping.access_cidr().parse::<Cidr>().is_ok_and(|access| access.contains(host)))
            .filter(|mapping| via.is_none_or(|profile| mapping.profile == profile))
            .max_by_key(|mapping| mapping.access_cidr().parse::<Cidr>().map(|cidr| cidr.prefix()).unwrap_or_default())
            .map(|mapping| MappingView { mapping: mapping.clone(), origin: origin_of(mapping) });
        // The host on the VPN's own network, then every connection whose ranges contain it.
        let target = original.unwrap_or_else(|| rule.as_ref().and_then(|rule| {
            Some(translate(address, rule.mapping.access_cidr().parse().ok()?, rule.mapping.original.parse().ok()?))
        }).unwrap_or(address));
        let connected: Vec<Profile> = self.folder_profiles().into_iter().filter(|profile| self.session(*profile).state == "connected").collect();
        let mut equivalents: Vec<Equivalent> = mappings.iter().filter_map(|mapping| {
            let original: Cidr = mapping.original.parse().ok()?;
            let access: Cidr = mapping.access_cidr().parse().ok()?;
            original.contains(Cidr::host(target)).then(|| Equivalent {
                profile: mapping.profile, address: translate(target, original, access).to_string(), original: target.to_string(),
                connected: connected.contains(&mapping.profile),
            })
        }).collect();
        equivalents.sort_by_key(|equivalent| equivalent.profile);
        equivalents.dedup_by_key(|equivalent| equivalent.profile);
        let windows_route = paths.table.iter().filter(|(cidr, _, _)| cidr.contains(host)).max_by_key(|(cidr, _, _)| cidr.prefix())
            .map(|(cidr, hop, interface)| (cidr.to_string(), if paths.hops.contains(hop) { "WSL".to_owned() } else { interface.clone() }));
        let name = asked_name.clone().or_else(|| paths.name_of(via, address, original));
        let dns = name.as_ref().and_then(|name| settings.connections.iter().find(|connection| {
            settings.dns(connection.id).suffixes.iter().any(|suffix| name == suffix || name.ends_with(&format!(".{suffix}")))
        }).map(|connection| connection.id));
        let candidates = connected.iter().map(|profile| {
            let connection = settings.connections.iter().find(|connection| connection.id == *profile);
            let carries_all = connection.is_some_and(|connection| connection.detected.full_tunnel)
                || paths.full == Some(*profile);
            let routes_it = connection.is_some_and(|connection| connection.networks().iter()
                .chain(connection.detected.networks.iter().filter_map(|net| net.parse::<Cidr>().ok()).collect::<Vec<_>>().iter())
                .any(|net| net.contains(Cidr::host(target))));
            Candidate { profile: *profile, eligible: !paths.off.contains(profile) && (carries_all || routes_it) }
        }).collect();
        let rule_cidr = Cidr::host(address).to_string();
        let session_rules = self.session_rules.lock().map(|rules| rules.iter().flat_map(|(profile, (always, never))| {
            always.iter().filter(|cidr| **cidr == rule_cidr).map(|_| (*profile, "via".to_owned()))
                .chain(never.iter().filter(|cidr| **cidr == rule_cidr).map(|_| (*profile, "direct".to_owned())))
                .collect::<Vec<_>>()
        }).collect()).unwrap_or_default();
        let pending = connected.iter().any(|profile| {
            let folder = self.location(*profile);
            let sent = fs::read_to_string(folder.join("plan-sent.txt")).unwrap_or_default();
            let applied = fs::read_to_string(folder.join("windows-plan.txt")).unwrap_or_default();
            let age = fs::metadata(folder.join("plan-sent.txt")).and_then(|meta| meta.modified()).ok()
                .and_then(|modified| modified.elapsed().ok()).unwrap_or_default();
            !sent.trim().is_empty() && sent.trim() != applied.trim() && age < Duration::from_secs(30)
        });
        let private = address.is_private() || (address.octets()[0] == 100 && (64..128).contains(&address.octets()[1]));
        Ok(Inspection {
            query, address: address.to_string(), name, via, original: original.map(|ip| ip.to_string()), rule, windows_route, dns,
            equivalents, candidates, session_rules, pending, public: !private,
        })
    }

    /// Session-only routing for one IPv4 address. via: route it through `profile`; direct: keep it
    /// out of the VPN that carries it now; undo: drop this session's choices for it; save: turn
    /// them into the user's permanent always/never ranges.
    fn route_via(&self, profile: Profile, address: &str, action: &str) -> Result<()> {
        let address: Ipv4Addr = address.trim().parse().map_err(|_| "Enter an IPv4 address.".to_string())?;
        if address.is_loopback() || address.is_unspecified() || address.is_multicast() || address.is_broadcast() || address.is_link_local() {
            return Err(format!("{address} cannot be routed through a VPN."));
        }
        let cidr = Cidr::host(address).to_string();
        let mut affected: Vec<Profile> = Vec::new();
        let remove = |affected: &mut Vec<Profile>, only: Option<Profile>| -> Result<()> {
            let mut rules = self.session_rules.lock().map_err(|e| e.to_string())?;
            for (owner, (always, never)) in rules.iter_mut() {
                if only.is_some_and(|id| id != *owner) { continue; }
                let before = always.len() + never.len();
                always.retain(|known| *known != cidr);
                never.retain(|known| *known != cidr);
                if always.len() + never.len() != before {
                    affected.push(*owner);
                }
            }
            rules.retain(|_, (always, never)| !always.is_empty() || !never.is_empty());
            Ok(())
        };
        match action {
            "via" => {
                let session = self.session(profile);
                if session.state != "connected" {
                    return Err("Connect this VPN before routing through it.".into());
                }
                if session.mode.as_deref() == Some("off") {
                    return Err("This VPN's traffic is off. Switch it to Split first.".into());
                }
                remove(&mut affected, None)?;
                self.session_rules.lock().map_err(|e| e.to_string())?.entry(profile).or_default().0.push(cidr.clone());
                affected.push(profile);
            }
            "direct" => {
                let session = self.session(profile);
                if session.state != "connected" {
                    return Err("This VPN is not connected.".into());
                }
                if matches!(session.mode.as_deref(), Some("full" | "learn")) {
                    return Err("This VPN carries all traffic. Switch it to Split to keep a destination direct.".into());
                }
                remove(&mut affected, None)?;
                self.session_rules.lock().map_err(|e| e.to_string())?.entry(profile).or_default().1.push(cidr.clone());
                affected.push(profile);
            }
            // A stale window must never delete a rule moved to another VPN.
            "undo" => remove(&mut affected, Some(profile))?,
            "save" => {
                let rules = self.session_rules.lock().map_err(|e| e.to_string())?.clone();
                remove(&mut affected, Some(profile))?;
                for (owner, (always, never)) in rules {
                    if owner != profile { continue; }
                    if always.contains(&cidr) {
                        self.edit_range(owner, "pin", &cidr)?;
                    }
                    if never.contains(&cidr) {
                        self.edit_range(owner, "exclude", &cidr)?;
                    }
                }
                return Ok(());
            }
            _ => return Err("Unknown change.".into()),
        }
        affected.sort();
        affected.dedup();
        for owner in affected {
            if self.session(owner).state == "connected" {
                self.adapt(owner, true)?;
            }
        }
        Ok(())
    }

    /// Removes the saved password of a connection's current account.
    fn forget_password(&self, profile: Profile) -> Result<()> {
        let settings = self.settings()?;
        let connection = settings.connections.iter().find(|connection| connection.id == profile)
            .ok_or("This connection no longer exists.")?;
        if let Some(target) = Account::of(&self.installation(), connection).and_then(|account| account.target()) {
            credential_delete(&target)?;
        }
        if let Ok(mut autofill) = self.autofill.lock() {
            autofill.1.remove(&profile);
        }
        Ok(())
    }

    /// Everything the tray menu and tooltip show; the tray is rebuilt only when it changes.
    fn tray_key(&self) -> Option<String> {
        self.app.get()?;
        let settings = self.settings().ok()?;
        let mut key = settings.preferences.language.clone();
        for connection in &settings.connections {
            let session = self.session(connection.id);
            key.push_str(&format!("|{}:{}:{}:{}:{}", connection.id, connection.form.name, session.state,
                session.mode.unwrap_or_default(), session.prompt.is_some()));
            if session.reconnect.is_some() {
                key.push('r');
            }
        }
        Some(key)
    }

    fn update_tray(&self) {
        let Some(app) = self.app.get() else { return };
        let Some(tray) = app.tray_by_id("main") else { return };
        let settings = self.settings().unwrap_or_default();
        let spanish = ui_language(&settings.preferences.language) == "es";
        let text = |en: &'static str, es: &'static str| if spanish { es } else { en };
        let mut counts = [0usize; 4]; // online, connecting, needs input, failed
        let mut items: Vec<(String, String, bool)> = Vec::new();
        for connection in &settings.connections {
            let session = self.session(connection.id);
            let name = &connection.form.name;
            let (id, label) = if session.prompt.is_some() {
                counts[2] += 1;
                (format!("tray-open:{}", connection.id), format!("{} {name}…", text("Answer", "Responder a")))
            } else {
                match session.state.as_str() {
                    state if session.reconnect.is_some() && !ACTIVE.contains(&state) => {
                        counts[1] += 1;
                        (format!("tray-disconnect:{}", connection.id), format!("{} {name}", text("Stop reconnecting", "Dejar de reconectar")))
                    }
                    "connected" | "starting" | "stopping" => {
                        counts[if session.state == "connected" { 0 } else { 1 }] += 1;
                        (format!("tray-disconnect:{}", connection.id), format!("{} {name}", text("Disconnect", "Desconectar")))
                    }
                    state => {
                        if state == "failed" {
                            counts[3] += 1;
                        }
                        (format!("tray-connect:{}", connection.id), format!("{} {name}", text("Connect", "Conectar")))
                    }
                }
            };
            items.push((id, label, session.state != "stopping"));
        }
        let mut parts = vec![app.package_info().name.clone()];
        for (count, en, es) in [(counts[0], "online", "conectadas"), (counts[1], "connecting", "conectando"),
            (counts[2], "needs input", "requieren respuesta"), (counts[3], "failed", "con error")] {
            if count > 0 {
                parts.push(format!("{count} {}", text(en, es)));
            }
        }
        if parts.len() == 1 {
            parts.push(text("offline", "desconectada").to_owned());
        }
        let _ = tray.set_tooltip(Some(parts.join(" · ")));
        let build = || -> tauri::Result<Menu<tauri::Wry>> {
            let menu = Menu::new(app)?;
            menu.append(&MenuItem::with_id(app, "tray-show", text("Open VPNMosaic", "Abrir VPNMosaic"), true, None::<&str>)?)?;
            if !items.is_empty() {
                menu.append(&PredefinedMenuItem::separator(app)?)?;
                for (id, label, enabled) in &items {
                    menu.append(&MenuItem::with_id(app, id, label, *enabled, None::<&str>)?)?;
                }
            }
            menu.append(&PredefinedMenuItem::separator(app)?)?;
            menu.append(&MenuItem::with_id(app, "tray-disconnect-all", text("Disconnect all", "Desconectar todas"),
                counts[0] + counts[1] + counts[2] > 0, None::<&str>)?)?;
            menu.append(&MenuItem::with_id(app, "settings", text("Settings", "Configuración"), true, None::<&str>)?)?;
            menu.append(&MenuItem::with_id(app, "tray-quit", text("Quit VPNMosaic", "Salir de VPNMosaic"), true, None::<&str>)?)?;
            Ok(menu)
        };
        if let Ok(menu) = build() {
            let _ = tray.set_menu(Some(menu));
        }
    }

    fn disconnect_all(&self) {
        if let Ok(mut waiting) = self.reconnects.lock() {
            waiting.clear();
        }
        for profile in self.active_profiles() {
            let _ = self.stop(profile);
        }
    }
}

/// The UI language: the saved choice, else the installer's, else English (as the menu bar).
/// The Native Windows backend is installed: wintun.dll ships next to VPNMosaic.
fn native_available() -> bool {
    #[cfg(windows)]
    {
        crate::native::wintun::available()
    }
    #[cfg(not(windows))]
    false
}

/// A session folder whose request runs on the native backend.
fn native_folder(folder: &Path) -> bool {
    read_json::<Request>(&folder.join("request.json")).ok().flatten()
        .and_then(|request| request.connection).is_some_and(|form| form.backend == Backend::Native)
}

/// Opens an https page in the user's default browser, from this unelevated app.
#[cfg(windows)]
fn open_browser(url: &str) -> Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let wide = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (verb, target) = (wide("open"), wide(if url.starts_with("https://") { url } else { "" }));
    // SAFETY: valid strings; values above 32 mean success.
    let result = unsafe {
        ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), target.as_ptr(), std::ptr::null(), std::ptr::null(), 1)
    };
    if !url.starts_with("https://") || result as usize <= 32 {
        return Err("Could not open the Windows default browser. Check the default HTTPS app and reconnect.".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn open_browser(_url: &str) -> Result<()> {
    Err("Browser sign-in needs Windows.".into())
}

/// Asks the helper service to start the elevated WSL helper for this session folder. False when
/// the service is not installed or cannot (standard users): launch.ps1 then asks Windows.
fn helper_start_wsl(folder: &Path) -> bool {
    #[cfg(windows)]
    {
        if !crate::native::broker::available() {
            return false;
        }
        match crate::native::broker::call(serde_json::json!({ "action": "wsl", "folder": folder.display().to_string() })) {
            Ok(()) => true,
            Err(error) => {
                if error != "standard-user" {
                    eprintln!("VPNMosaic helper service: {error}");
                }
                false
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = folder;
        false
    }
}

/// Starts this executable elevated (UAC prompt); returns once Windows approved or refused.
#[cfg(windows)]
fn run_elevated(arguments: &str) -> Result<()> {
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let wide = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (verb, file, parameters) = (wide("runas"), wide(&exe.to_string_lossy()), wide(arguments));
    // SAFETY: the strings outlive the call; SEE_MASK_NOASYNC makes it return after the prompt.
    let ok = unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = 0;
        ShellExecuteExW(&mut info)
    };
    if ok == 0 {
        return Err("Windows elevation was cancelled or failed.".into());
    }
    Ok(())
}

impl Controller {
    fn backend_of(&self, profile: Profile) -> Option<Backend> {
        self.settings().ok()?.connections.into_iter().find(|item| item.id == profile).map(|item| item.form.backend)
    }

    /// The saved-password account of the attempt in this session folder, when it remembers it.
    fn attempt_account(&self, profile: Profile, folder: &Path) -> Option<Account> {
        read_json::<Request>(&folder.join("request.json")).ok().flatten()
            .and_then(|request| request.connection)
            .zip(self.settings().ok().and_then(|settings| settings.connections.into_iter().find(|item| item.id == profile)))
            .filter(|(form, _)| form.remember_password)
            .and_then(|(form, saved)| Account::of(&self.installation(), &Connection { form, ..saved }))
    }

    /// A native session: starts the elevated engine (helper service, or a UAC prompt), hands it
    /// the request over a private pipe and turns its events into the same session files the WSL
    /// backend writes, so the rest of the app needs no special cases. Holds session.lock while
    /// the session lives, which is how cleanup tells live sessions from crashed ones.
    #[cfg(windows)]
    fn run_native(self: Arc<Self>, profile: Profile) {
        use crate::native::{broker, pipe};
        use std::os::windows::fs::OpenOptionsExt;
        let folder = self.location(profile);
        let status = |state: &str, detail: &str| {
            let _ = fs::write(folder.join("status.txt"), format!("{state}\n{detail}"));
        };
        let log = folder.join("session.log");
        let _ = fs::write(&log, "");
        let append = |text: &str| {
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&log) {
                if file.metadata().map(|meta| meta.len()).unwrap_or_default() < 2 * 1024 * 1024 {
                    let _ = file.write_all(format!("{text}\n").as_bytes());
                }
            }
        };
        let Ok(lock) = fs::OpenOptions::new().create(true).write(true).share_mode(0).open(folder.join("session.lock")) else {
            return status("failed", "Another helper still holds this session.");
        };
        let Some(request) = read_json::<Request>(&folder.join("request.json")).ok().flatten() else {
            return status("failed", "The session request is missing.");
        };
        let Some(form) = request.connection.clone() else { return status("failed", "The session request is missing.") };
        let (name, server, exe) = match (pipe::random_name(), std::env::current_exe()) {
            (Ok(name), Ok(exe)) => match pipe::Server::create(&name, None, true) {
                Ok(server) => (name, server, exe),
                Err(error) => return status("failed", &error),
            },
            _ => return status("failed", "Could not prepare the native session."),
        };
        let ovpn = match form.openvpn_source().and_then(|s| s.map(|s| s.load(&form.host, form.port)).transpose()) {
            Ok(value) => value.map(|(_, raw)| raw),
            Err(error) => return status("failed", &error),
        };
        let mut started = false;
        if ovpn.is_none() && broker::available() {
            match broker::call(serde_json::json!({ "action": "native", "pipe": name })) {
                Ok(()) => started = true,
                Err(error) => append(&format!("VPNMosaic: the helper service could not start the session ({error}); asking Windows instead.")),
            }
        }
        if !started {
            status("starting", "Waiting for Windows approval.");
            let flag = if ovpn.is_some() { "--openvpn-session" } else { "--native-session" };
            if let Err(error) = run_elevated(&format!("{flag} {name}")) {
                return status("failed", &error);
            }
        }
        status("starting", "Starting the native session.");
        let stop = folder.join("stop");
        let connection = match server.accept(Some(Duration::from_secs(60)), &|| !stop.exists()) {
            Ok(connection) => connection,
            Err(_) if stop.exists() => return status("idle", "Cancelled."),
            Err(_) => return status("failed", "The native session did not start."),
        };
        if !connection.peer_image(true).is_ok_and(|image| pipe::same_file(&image, &exe)) {
            return status("failed", "An unexpected process answered the native session.");
        }
        let routes = |request: &Request| request.mappings.iter().filter(|row| row.alias.is_none() && row.blocked.is_none())
            .map(|row| row.original.clone()).collect::<Vec<_>>();
        let dns = |request: &Request| request.dns.as_ref()
            .map(|dns| serde_json::json!({ "servers": dns.config.servers, "suffixes": dns.config.suffixes }));
        let start = serde_json::json!({
            "ovpn": ovpn,
            "profile": profile.id(), "host": form.host, "port": form.port, "username": form.username,
            "authentication": if form.authentication == Authentication::Saml { "saml" } else { "password" },
            "samlPort": form.saml_port, "pin": request.pin.as_deref().unwrap_or_default(),
            "profileHash": form.ovpn.as_ref().map(|s| &s.hash), "routes": routes(&request), "dns": dns(&request),
        });
        let mut writer = connection.clone();
        if writer.write_all(format!("{start}\n").as_bytes()).is_err() {
            return status("failed", "The native session stopped before it started.");
        }
        let generation = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|time| time.as_nanos() as u64).unwrap_or_default();
        let account = self.attempt_account(profile, &folder);
        if let Ok(mut consoles) = self.consoles.lock() {
            consoles.insert(profile, Console { generation, input: Box::new(connection.clone()), native: true, prompt: None,
                account, autofilled: false, candidate: None });
        }
        // Forwards what the app asks through files (plans, modes, stop) to the engine.
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let (folder, done) = (folder.clone(), done.clone());
            std::thread::spawn(move || {
                let send = |writer: &mut pipe::Pipe, value: serde_json::Value| {
                    let _ = writer.write_all(format!("{value}\n").as_bytes());
                };
                let plan = |version: &str| {
                    let request = read_json::<Request>(&folder.join("request.json")).ok().flatten();
                    request.map(|request| serde_json::json!({ "version": version, "routes": routes(&request), "dns": dns(&request) }))
                        .unwrap_or(serde_json::Value::Null)
                };
                let (mut stopped, mut planned, mut update, mut mode) = (false, false, String::new(), String::new());
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(300));
                    if !stopped && folder.join("stop").exists() {
                        stopped = true;
                        send(&mut writer, serde_json::json!({ "stop": true }));
                    }
                    if !planned && folder.join("plan-ready").exists() {
                        planned = true;
                        send(&mut writer, serde_json::json!({ "plan": plan("") }));
                    } else if !planned && folder.join("plan-failed").exists() {
                        planned = true;
                        send(&mut writer, serde_json::json!({ "plan": null }));
                    }
                    let current = fs::read_to_string(folder.join("plan-update")).unwrap_or_default().trim().to_owned();
                    if !current.is_empty() && current != update {
                        update = current;
                        send(&mut writer, serde_json::json!({ "plan": plan(&update) }));
                    }
                    let wanted = fs::read_to_string(folder.join("tunnel-mode.txt")).unwrap_or_default().trim().to_owned();
                    if !wanted.is_empty() && wanted != mode {
                        mode = wanted;
                        send(&mut writer, serde_json::json!({ "mode": mode }));
                    }
                }
            });
        }
        let expected_browser = crate::native::gateway::saml_url(&form.host, form.port);
        let mut reader = connection;
        let mut pending = Vec::new();
        let mut finished = false;
        while let Ok(Some(line)) = reader.read_line(&mut pending, 1 << 20) {
            let Ok(event) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            let text = |key: &str| event.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
            if let Some(line) = text("log") {
                append(&line);
            } else if let Some(question) = text("prompt") {
                append(&question);
                if let Ok(mut consoles) = self.consoles.lock() {
                    if let Some(console) = consoles.get_mut(&profile).filter(|console| console.generation == generation) {
                        if let Some(prompt) = prompt_of(&question) {
                            let autofilled = prompt.kind == PromptKind::Password && self.autofill_password(profile, console, &log);
                            if !autofilled {
                                console.prompt = Some(prompt);
                            }
                        }
                    }
                }
            } else if let Some(state) = text("status") {
                let state = if ["starting", "connected", "stopping", "idle", "failed"].contains(&state.as_str()) { state } else { "failed".into() };
                finished = matches!(state.as_str(), "idle" | "failed");
                status(&state, &text("detail").unwrap_or_default().replace(['\r', '\n'], " "));
            } else if let Some(url) = text("browser") {
                // Opened by the (unelevated) app, so the person's normal browser profile signs in.
                if if ovpn.is_some() { crate::openvpn::sign_in_url(&url) } else { url == expected_browser } {
                    if let Err(error) = open_browser(&url) {
                        append(&error);
                    }
                }
            } else if let Some(detected) = event.get("detected") {
                let _ = write_json(&folder.join("detected.json"), detected);
            } else if event.get("ready").is_some() {
                let _ = fs::write(folder.join("linux-ready.txt"), "native");
            } else if let Some(installed) = event.get("routes").and_then(serde_json::Value::as_array) {
                let lines = installed.iter().filter_map(serde_json::Value::as_str)
                    .filter(|route| route.parse::<Cidr>().is_ok()).map(|route| format!("{route}\n")).collect::<String>();
                let _ = fs::write(folder.join("windows-routes.txt"), lines);
            } else if let Some(gateway) = text("gateway") {
                if gateway.is_empty() {
                    let _ = fs::remove_file(folder.join("gateway-route.txt"));
                } else {
                    let _ = fs::write(folder.join("gateway-route.txt"), gateway);
                }
            } else if let Some(mode) = text("mode").filter(|mode| MODES.contains(&mode.as_str())) {
                let _ = fs::write(folder.join("windows-mode.txt"), &mode);
                let _ = fs::write(folder.join("linux-mode.txt"), &mode);
            } else if let Some(version) = text("planApplied") {
                let _ = fs::write(folder.join("windows-plan.txt"), &version);
                let _ = fs::write(folder.join("linux-plan.txt"), &version);
            } else if let Some(sample) = text("traffic") {
                let _ = fs::write(folder.join("traffic.txt"), format!("{sample}\n"));
            }
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut consoles) = self.consoles.lock() {
            if consoles.get(&profile).is_some_and(|console| console.generation == generation) {
                consoles.remove(&profile);
            }
        }
        if !finished {
            status("failed", "The native session ended unexpectedly.");
        }
        // The session removed its routes and DNS rules: release its records.
        for file in ["linux-ready.txt", "windows-routes.txt", "gateway-route.txt", "windows-mode.txt", "traffic.txt"] {
            let _ = fs::remove_file(folder.join(file));
        }
        drop(lock);
    }

    #[cfg(not(windows))]
    fn run_native(self: Arc<Self>, profile: Profile) {
        let _ = fs::write(self.location(profile).join("status.txt"), "failed\nThe native backend needs Windows.");
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Backends {
    /// Chosen in the installer (WSL 2 components set up).
    wsl: bool,
    /// wintun.dll is installed next to VPNMosaic.
    native: bool,
    /// The helper service is running: no UAC prompt per connection.
    helper: bool,
    /// The backend new connections start with.
    preferred: Backend,
}

#[tauri::command]
fn backends() -> Backends {
    #[cfg(windows)]
    let chosen = installation_value("Backends");
    #[cfg(not(windows))]
    let chosen: Option<String> = None;
    let native = native_available();
    let wsl = chosen.as_deref().map(|value| value.split(',').any(|item| item.trim() == "wsl")).unwrap_or(true);
    #[cfg(windows)]
    let helper = crate::native::broker::available();
    #[cfg(not(windows))]
    let helper = false;
    let preferred = if native && !wsl { Backend::Native } else { Backend::Wsl };
    Backends { wsl, native, helper, preferred }
}

fn ui_language(saved: &str) -> String {
    if saved.is_empty() { installer_language().unwrap_or_default() } else { saved.to_owned() }
}

/// Brings the main window back from the tray.
fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// The tray dashboard: a small borderless window above the notification area, hidden when it
/// loses focus. Created on the first click.
fn toggle_dashboard(app: &tauri::AppHandle, anchor: tauri::PhysicalPosition<f64>) {
    const WIDTH: f64 = 408.0;
    const HEIGHT: f64 = 560.0;
    static HIDDEN_AT: Mutex<Option<Instant>> = Mutex::new(None);
    let window = match app.get_webview_window("tray") {
        Some(window) => {
            if window.is_visible().unwrap_or(false) {
                let _ = window.hide();
                return;
            }
            // The click that took focus away already hid it: this click must not reopen it.
            if HIDDEN_AT.lock().ok().and_then(|at| *at).is_some_and(|at| at.elapsed() < Duration::from_millis(300)) {
                return;
            }
            window
        }
        None => {
            let Ok(window) = tauri::WebviewWindowBuilder::new(app, "tray", tauri::WebviewUrl::App("index.html#tray".into()))
                .title(app.package_info().name.clone())
                .inner_size(WIDTH, HEIGHT)
                .resizable(false)
                .decorations(false)
                .skip_taskbar(true)
                .always_on_top(true)
                .visible(false)
                .build() else { return };
            let hidden = window.clone();
            window.on_window_event(move |event| {
                if let tauri::WindowEvent::Focused(false) = event {
                    let _ = hidden.hide();
                    if let Ok(mut at) = HIDDEN_AT.lock() {
                        *at = Some(Instant::now());
                    }
                }
            });
            window
        }
    };
    // Above the click, inside the work area of the monitor it happened on.
    let scale = window.scale_factor().unwrap_or(1.0);
    let (width, height) = (WIDTH * scale, HEIGHT * scale);
    let mut x = anchor.x - width / 2.0;
    let mut y = anchor.y - height - 12.0 * scale;
    if let Ok(Some(monitor)) = app.monitor_from_point(anchor.x, anchor.y) {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let width = (WIDTH * scale).min(f64::from(area.size.width) - 16.0);
        let height = (HEIGHT * scale).min(f64::from(area.size.height) - 16.0);
        let _ = window.set_size(tauri::PhysicalSize::new(width as u32, height as u32));
        let (left, top) = (f64::from(area.position.x), f64::from(area.position.y));
        let (right, bottom) = (left + f64::from(area.size.width), top + f64::from(area.size.height));
        x = (anchor.x - width / 2.0).clamp(left + 8.0, (right - width - 8.0).max(left));
        y = anchor.y - height - 12.0 * scale;
        if y < top {
            y = anchor.y + 12.0 * scale; // taskbar at the top
        }
        y = y.clamp(top + 8.0, (bottom - height - 8.0).max(top + 8.0));
    }
    let _ = window.set_position(tauri::PhysicalPosition::new(x, y));
    let _ = window.show();
    let _ = window.set_focus();
}

/// The Run key value: the app's product name, so the dev build has its own entry.
fn apply_startup(app: &tauri::AppHandle, enabled: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let name = app.package_info().name.clone();
        use crate::winnative::startup;
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let command = format!("\"{}\" --autostart", exe.display());
            if startup::get(&name).as_deref() != Some(command.as_str()) {
                startup::set(&name, &command)?;
            }
        } else {
            startup::clear(&name)?;
        }
        // Retire only a Run value written by the old build of this same edition.
        let legacy = name.replacen("VPNMosaic", "VPNRelay", 1);
        if name != legacy && startup::get(&legacy).is_some_and(|s| s.to_ascii_lowercase().ends_with("\\vpnrelay.exe\" --autostart")) {
            startup::clear(&legacy)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, enabled);
        Err("Starting with the system is available on Windows.".into())
    }
}

/// Whether WSL's default distro is running, without starting it.
fn wsl_default_running() -> bool {
    #[cfg(windows)]
    {
        use crate::winroutes::registry::{self, Root};
        let lxss = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
        let Some(default) = registry::string(Root::CurrentUser, lxss, "DefaultDistribution") else { return false };
        let Some(name) = registry::string(Root::CurrentUser, &format!(r"{lxss}\{default}"), "DistributionName") else { return false };
        let Ok(output) = quiet("wsl.exe").args(["--list", "--running", "--quiet"]).output() else { return false };
        // wsl.exe writes UTF-16LE.
        let words: Vec<u16> = output.stdout.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        String::from_utf16_lossy(&words).lines().any(|line| line.trim().eq_ignore_ascii_case(&name))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True while another process holds the file open without sharing (session.ps1's guard).
fn lock_held(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        match fs::OpenOptions::new().read(true).share_mode(0).open(path) {
            Ok(_) => false,
            Err(error) => error.raw_os_error() == Some(ERROR_SHARING_VIOLATION),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

// Preserve old accounts without enumerating the vault or copying passwords on startup.
#[cfg(any(windows, test))]
fn legacy_target(target: &str) -> Option<String> {
    target.strip_prefix("VPNMosaic/").map(|id| format!("VPNRelay/{id}"))
}

fn credential_exists(target: &str) -> bool {
    #[cfg(windows)]
    return crate::winnative::credentials::exists(target)
        || legacy_target(target).is_some_and(|old| crate::winnative::credentials::exists(&old));
    #[cfg(not(windows))]
    { let _ = target; false }
}

/// The saved (username, password).
fn credential_read(target: &str) -> Result<Option<(String, String)>> {
    #[cfg(windows)]
    {
        let saved = crate::winnative::credentials::read(target)?;
        if saved.is_none() {
            if let Some(old) = legacy_target(target) {
                return crate::winnative::credentials::read(&old);
            }
        }
        Ok(saved)
    }
    #[cfg(not(windows))]
    { let _ = target; Ok(None) }
}

fn credential_write(target: &str, username: &str, secret: &str) -> Result<()> {
    #[cfg(windows)]
    {
        crate::winnative::credentials::write(target, username, secret)?;
        if let Some(old) = legacy_target(target) { crate::winnative::credentials::delete(&old)?; }
        Ok(())
    }
    #[cfg(not(windows))]
    { let _ = (target, username, secret); Err("Saved passwords need Windows Credential Manager.".into()) }
}

fn credential_delete(target: &str) -> Result<()> {
    #[cfg(windows)]
    {
        if let Some(old) = legacy_target(target) { crate::winnative::credentials::delete(&old)?; }
        crate::winnative::credentials::delete(target)
    }
    #[cfg(not(windows))]
    { let _ = target; Ok(()) }
}

fn unix_millis() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|time| time.as_millis() as u64).unwrap_or_default()
}

fn domain_suffix(value: &str) -> bool {
    value.len() <= 253 && value.contains('.') && value.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

async fn blocking<T: Send + 'static>(
    state: AppState<'_>,
    operation: impl FnOnce(Arc<Controller>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let controller = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || operation(controller))
        .await.map_err(|error| error.to_string())?
}

#[tauri::command]
async fn refresh(state: AppState<'_>) -> Result<Snapshot> {
    blocking(state, |controller| controller.snapshot()).await
}

#[tauri::command]
fn sessions(state: AppState<'_>) -> Vec<Session> {
    let settings = state.settings().unwrap_or_default();
    state.known_profiles(&settings).into_iter().map(|profile| state.session(profile)).collect()
}

#[tauri::command]
async fn connect(state: AppState<'_>, profile: Profile, preview: Vec<Mapping>, approval: Option<String>) -> Result<Option<Review>> {
    blocking(state, move |controller| {
        controller.cancel_reconnect(profile);
        controller.connect(profile, Some(preview), approval)
    }).await
}

#[tauri::command]
async fn save_groups(state: AppState<'_>, groups: Vec<Group>) -> Result<()> {
    blocking(state, move |controller| {
        let _lock = controller.transaction.lock().map_err(|e| e.to_string())?;
        let mut settings = controller.settings()?;
        settings.groups = checked_groups(groups, &settings.connections)?;
        controller.save(&settings)
    }).await
}

#[tauri::command]
async fn set_tunnel_mode(state: AppState<'_>, profile: Profile, mode: String) -> Result<()> {
    blocking(state, move |controller| controller.set_mode(profile, &mode)).await
}

#[tauri::command]
async fn learned(state: AppState<'_>, profile: Profile) -> Result<Learned> {
    blocking(state, move |controller| controller.learned(profile)).await
}

#[tauri::command]
async fn accept_suffixes(state: AppState<'_>, profile: Profile, suffixes: Vec<String>) -> Result<()> {
    blocking(state, move |controller| controller.accept_suffixes(profile, suffixes)).await
}

#[tauri::command]
async fn edit_range(state: AppState<'_>, profile: Profile, action: String, cidr: String) -> Result<()> {
    blocking(state, move |controller| controller.edit_range(profile, &action, &cidr)).await
}

#[tauri::command]
fn preferences(state: AppState<'_>) -> Result<Preferences> {
    let settings = state.settings()?;
    let mut preferences = settings.preferences;
    preferences.dns_order = preferences.dns_levels(&settings.connections);
    Ok(preferences)
}

#[tauri::command]
async fn save_preferences(app: tauri::AppHandle, state: AppState<'_>, preferences: Preferences) -> Result<()> {
    if !matches!(preferences.default_mode.as_str(), "split" | "full" | "learn") {
        return Err("Choose split, full or learn.".into());
    }
    if !matches!(preferences.language.as_str(), "" | "en" | "es") {
        return Err("Unknown language.".into());
    }
    let previous = state.settings()?.preferences;
    if previous.start_with_windows != preferences.start_with_windows || preferences.start_with_windows {
        apply_startup(&app, preferences.start_with_windows)?;
    }
    if !preferences.recent_destinations {
        if let Ok(mut recent) = state.recent.lock() {
            recent.clear();
        }
    }
    let language = {
        let _lock = state.transaction.lock().map_err(|e| e.to_string())?;
        let mut settings = state.settings()?;
        let changed = settings.preferences.language != preferences.language;
        // The DNS order is edited on the main window's DNS page (save_dns_order), not here.
        let dns_order = std::mem::take(&mut settings.preferences.dns_order);
        settings.preferences = Preferences { dns_order, ..preferences };
        state.save(&settings)?;
        changed.then(|| settings.preferences.language.clone())
    };
    if let Some(language) = language {
        app.set_menu(menu_bar(&app, &language).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        if let Some(window) = app.get_webview_window("settings") {
            let _ = window.remove_menu();
        }
    }
    app.emit("preferences", ()).map_err(|e| e.to_string())
}

/// The DNS chain order, edited from the main window's DNS page: saved alone, without reloading the UI.
#[tauri::command]
async fn save_dns_order(state: AppState<'_>, order: Vec<DnsLevel>) -> Result<()> {
    let _lock = state.transaction.lock().map_err(|e| e.to_string())?;
    let mut settings = state.settings()?;
    settings.preferences.dns_order = order;
    settings.preferences.dns_order = settings.preferences.dns_levels(&settings.connections);
    state.save(&settings)
}

#[cfg(windows)]
fn installation_value(name: &str) -> Option<String> {
    use crate::winroutes::registry::{self, Root};
    registry::string(Root::CurrentUser, r"Software\VPNMosaic", name)
        .or_else(|| registry::string(Root::CurrentUser, r"Software\VPNRelay", name))
}

/// The language picked in the installer (HKCU\Software\VPNMosaic, written by the NSIS hook).
#[tauri::command]
fn installer_language() -> Option<String> {
    #[cfg(windows)]
    {
        installation_value("Language")
    }
    #[cfg(not(windows))]
    None
}

fn menu_bar(app: &tauri::AppHandle, language: &str) -> tauri::Result<Menu<tauri::Wry>> {
    let language = if language.is_empty() { installer_language().unwrap_or_default() } else { language.to_owned() };
    let (settings, about) = if language == "es" { ("&Configuración", "&Acerca de") } else { ("&Settings", "&About") };
    Menu::with_items(app, &[
        &MenuItem::with_id(app, "settings", settings, true, None::<&str>)?,
        &MenuItem::with_id(app, "about", about, true, None::<&str>)?,
    ])
}

/// Settings open in their own small window, owned by the main one, painted in the UI's theme
/// colour so it never flashes white. Async: creating a window from a sync command deadlocks on Windows.
#[tauri::command]
async fn open_settings(app: tauri::AppHandle, dark: bool, title: String) -> Result<()> {
    if let Some(window) = app.get_webview_window("settings") {
        let _ = window.unminimize();
        return window.set_focus().map_err(|e| e.to_string());
    }
    let main = app.get_webview_window("main").ok_or("The main window is missing.")?;
    let color = if dark { tauri::window::Color(0x1a, 0x1b, 0x1e, 255) } else { tauri::window::Color(0xf7, 0xf6, 0xf1, 255) };
    let window = tauri::WebviewWindowBuilder::new(&app, "settings", tauri::WebviewUrl::App("index.html#settings".into()))
        .title(title)
        .inner_size(440.0, 660.0)
        .resizable(false)
        .minimizable(false)
        .maximizable(false)
        .background_color(color)
        .parent(&main).map_err(|e| e.to_string())?
        .center()
        .build().map_err(|e| e.to_string())?;
    let _ = window.remove_menu();
    Ok(())
}

/// The gateway's own web login, where FortiGate renews expired passwords. OpenFortiVPN cannot.
/// It is a remote page in its own window: no app capabilities apply to it.
#[tauri::command]
async fn open_portal(app: tauri::AppHandle, state: AppState<'_>, profile: Profile, title: String) -> Result<()> {
    let form = blocking(state, move |controller| {
        controller.settings()?.connections.into_iter().find(|connection| connection.id == profile)
            .map(|connection| connection.form).ok_or_else(|| "This connection is not saved.".to_string())
    }).await?;
    let url: tauri::Url = format!("https://{}:{}/remote/login", form.host, form.port).parse().map_err(|_| "The gateway address is not valid.".to_string())?;
    let label = format!("portal-{}", profile.id());
    if let Some(window) = app.get_webview_window(&label) {
        let _ = window.close();
    }
    let window = tauri::WebviewWindowBuilder::new(&app, label, tauri::WebviewUrl::External(url))
        .title(format!("{title} · {}", form.name))
        .inner_size(520.0, 640.0)
        .incognito(true)
        .center()
        .build().map_err(|e| e.to_string())?;
    let _ = window.remove_menu();
    Ok(())
}

#[tauri::command]
async fn close_settings(app: tauri::AppHandle) -> Result<()> {
    match app.get_webview_window("settings") {
        Some(window) => window.close().map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

#[derive(Serialize)]
struct About {
    version: &'static str,
}

#[tauri::command]
fn about() -> About {
    About { version: env!("CARGO_PKG_VERSION") }
}

#[tauri::command]
fn traffic(state: AppState<'_>) -> Vec<TrafficView> {
    state.traffic_views()
}

#[tauri::command]
fn recent_destinations(state: AppState<'_>) -> Vec<Recent> {
    state.recent_destinations()
}

/// Hides one recent destination (address), or clears the list (None).
#[tauri::command]
fn hide_destination(state: AppState<'_>, address: Option<String>) -> Result<()> {
    match address {
        Some(address) => { state.hidden_recent.lock().map_err(|e| e.to_string())?.insert(address); }
        None => {
            state.recent.lock().map_err(|e| e.to_string())?.clear();
            state.hidden_recent.lock().map_err(|e| e.to_string())?.clear();
        }
    }
    Ok(())
}

#[tauri::command]
async fn bookmark_address(state: AppState<'_>, query: String) -> Result<Ipv4Addr> {
    blocking(state, move |_| Controller::resolve_destination(&query).map(|(_, address, _)| address)).await
}

/// One Windows route snapshot for the whole list, without planning each bookmark.
#[tauri::command]
async fn bookmark_paths(state: AppState<'_>, addresses: Vec<Ipv4Addr>) -> Result<HashMap<Ipv4Addr, Option<Profile>>> {
    blocking(state, move |controller| {
        let paths = controller.paths();
        Ok(addresses.into_iter().map(|ip| (ip, paths.path_of(ip).0)).collect())
    }).await
}

#[tauri::command]
async fn inspect_destination(state: AppState<'_>, query: String) -> Result<Inspection> {
    blocking(state, move |controller| controller.inspect(&query)).await
}

#[tauri::command]
async fn route_via(app: tauri::AppHandle, state: AppState<'_>, profile: Profile, address: String, action: String) -> Result<()> {
    blocking(state, move |controller| controller.route_via(profile, &address, &action)).await?;
    let _ = app.emit("route-changed", ());
    Ok(())
}

#[tauri::command]
async fn forget_password(state: AppState<'_>, profile: Profile) -> Result<()> {
    blocking(state, move |controller| controller.forget_password(profile)).await
}

/// The tray dashboard's list: names and session states, without a route inventory.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OverviewRow {
    profile: Profile,
    name: String,
    kind: VpnKind,
    session: Session,
}

#[tauri::command]
fn overview(state: AppState<'_>) -> Result<Vec<OverviewRow>> {
    let settings = state.settings()?;
    Ok(settings.connections.iter().map(|connection| OverviewRow {
        profile: connection.id, name: connection.form.name.clone(), kind: connection.form.kind, session: state.session(connection.id),
    }).collect())
}

/// From the tray: open the main window on a connection, and start connecting it there (the
/// main window runs the plan check and the certificate review).
#[tauri::command]
async fn show_profile(app: tauri::AppHandle, profile: Option<Profile>, connect: bool) -> Result<()> {
    if let Some(window) = app.get_webview_window("tray") {
        let _ = window.hide();
    }
    show_main(&app);
    if let Some(profile) = profile {
        app.emit_to("main", "open-profile", serde_json::json!({ "profile": profile, "connect": connect })).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Quits the app; with disconnect, ends every session first (up to 20 s).
#[tauri::command]
async fn quit(app: tauri::AppHandle, state: AppState<'_>, disconnect: bool) -> Result<()> {
    if disconnect {
        blocking(state, |controller| {
            controller.disconnect_all();
            let started = Instant::now();
            while !controller.active_profiles().is_empty() && started.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(())
        }).await?;
    }
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn hide_dashboard(app: tauri::AppHandle) -> Result<()> {
    match app.get_webview_window("tray") {
        Some(window) => window.hide().map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

#[tauri::command]
fn disconnect_all(state: AppState<'_>) {
    state.disconnect_all();
}

#[tauri::command]
fn answer_prompt(state: AppState<'_>, profile: Profile, value: String) -> Result<()> {
    state.answer(profile, &value)
}

#[tauri::command]
fn session_log(state: AppState<'_>, profile: Profile) -> String {
    state.session_log(profile)
}

#[tauri::command]
async fn clean_leftovers(state: AppState<'_>) -> Result<()> {
    blocking(state, |controller| controller.clean_leftovers()).await
}

#[tauri::command]
fn disconnect(state: AppState<'_>, profile: Profile) -> Result<()> {
    let session = state.session(profile);
    if session.reconnect.is_none() && !ACTIVE.contains(&session.state.as_str()) {
        return Err("This profile has no managed session to disconnect.".into());
    }
    state.stop(profile)
}

#[tauri::command]
async fn save_connection(state: AppState<'_>, profile: Option<Profile>, mut connection: ConnectionForm) -> Result<()> {
    connection.name = connection.name.trim().to_owned();
    connection.host = connection.host.trim().to_ascii_lowercase();
    connection.host = connection.host.strip_prefix("https://").unwrap_or(&connection.host)
        .trim_end_matches('/').trim_end_matches('.').into();
    connection.username = connection.username.trim().to_owned();
    if connection.kind == VpnKind::Fortinet {
        connection.ovpn = None;
    } else {
        let source = connection.openvpn_source()?.ok_or("Choose a local .ovpn file.")?;
        source.load(&connection.host, connection.port)?;
        if !source.password {
            connection.remember_password = false;
            connection.username.clear();
        }
    }
    if connection.name.is_empty() || connection.port == 0
        || (!domain_suffix(&connection.host) && connection.host.parse::<Ipv4Addr>().is_err())
    {
        return Err("Enter a connection name, an HTTPS gateway hostname or IPv4 address, and a valid port.".into());
    }
    if connection.username.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("Enter the username on one line.".into());
    }
    if connection.saml_port == 0 {
        return Err("Enter a valid browser callback port.".into());
    }
    let mut networks: Vec<Cidr> = Vec::new();
    for network in &connection.networks {
        let cidr: Cidr = network.parse()?;
        if cidr.to_string() == "0.0.0.0/0" || networks.iter().any(|existing| existing.overlaps(cidr)) {
            return Err("Enter distinct destination CIDRs for the Windows routes.".into());
        }
        networks.push(cidr);
    }
    connection.networks = networks.iter().map(ToString::to_string).collect();
    let mut excluded: Vec<Cidr> = Vec::new();
    for network in &connection.excluded {
        let cidr: Cidr = network.parse()?;
        if cidr.prefix() < 8 || excluded.iter().any(|existing| existing.overlaps(cidr)) {
            return Err("Enter distinct excluded CIDRs of /8 or narrower.".into());
        }
        excluded.push(cidr);
    }
    connection.excluded = excluded.iter().map(ToString::to_string).collect();
    blocking(state, move |controller| {
        if let Some(id) = profile {
            // The settings it was reconnecting with are changing.
            if !ACTIVE.contains(&controller.session(id).state.as_str()) {
                controller.cancel_reconnect(id);
            }
        }
        let live = {
            let _lock = controller.transaction.lock().map_err(|e| e.to_string())?;
            let mut settings = controller.settings()?;
            let id = match profile {
                Some(id) => id,
                // The lowest free slot: no saved connection and no session still running in it.
                None => Profile::all().find(|id| !settings.connections.iter().any(|item| item.id == *id)
                    && !ACTIVE.contains(&controller.session(*id).state.as_str()))
                    .ok_or("No connection slot is free. Remove a connection to add another.")?,
            };
            let state = controller.session(id).state;
            if matches!(state.as_str(), "starting" | "connected" | "stopping") {
                // While connected, only the live-editable fields may change; the session follows them.
                let saved = settings.connections.iter_mut().find(|item| item.id == id)
                    .ok_or("This connection no longer exists.")?;
                if state != "connected" || !only_live_fields_differ(&saved.form, &connection) {
                    return Err("Disconnect to change the gateway, sign-in or detection.".into());
                }
                let keep_alive = connection.keep_alive;
                let routes_changed = saved.form.networks != connection.networks || saved.form.excluded != connection.excluded;
                let stop_saving = saved.form.remember_password && !connection.remember_password;
                let old = Account::of(&controller.installation(), saved).and_then(|account| account.target());
                saved.form = connection;
                controller.save(&settings)?;
                if let Some(target) = old.filter(|_| stop_saving) {
                    credential_delete(&target)?;
                }
                fs::write(controller.location(id).join("keep-alive.txt"), if keep_alive { "1" } else { "0" })
                    .map_err(|e| e.to_string())?;
                routes_changed.then_some(id)
            } else {
                let mut forget = None;
                if let Some(saved) = settings.connections.iter_mut().find(|item| item.id == id) {
                    if saved.form.host != connection.host || saved.form.port != connection.port
                        || saved.form.kind != connection.kind || saved.form.ovpn != connection.ovpn {
                        saved.trusted_fingerprint = None;
                        saved.detected = Detected::default();
                        saved.observed.clear();
                        settings.leases.retain(|lease| lease.profile != id);
                    }
                    // A saved password belongs to one account: a changed gateway, username or
                    // sign-in method, or saving turned off, removes it.
                    let installation = controller.installation();
                    let old = Account::of(&installation, saved);
                    if saved.form.kind != connection.kind || saved.form.ovpn != connection.ovpn {
                        saved.key = new_key(id);
                    }
                    saved.form = connection;
                    let new = Account::of(&installation, saved).filter(|_| saved.form.remember_password);
                    if old.is_some() && old != new {
                        forget = old.and_then(|account| account.target());
                    }
                } else {
                    settings.leases.retain(|lease| lease.profile != id);
                    settings.connections.push(Connection {
                        id, form: connection, dns: DnsSettings::default(), trusted_fingerprint: None, detected: Detected::default(),
                        observed: BTreeMap::new(), key: new_key(id), session_networks: Vec::new(), session_excluded: Vec::new(),
                    });
                }
                controller.save(&settings)?;
                if let Some(target) = forget {
                    credential_delete(&target)?;
                }
                None
            }
        };
        // Outside the transaction lock: adapt takes it.
        if let Some(id) = live {
            controller.adapt(id, true)?;
        }
        Ok(())
    }).await
}

/// Keep alive and the always/never route overrides can change while connected; nothing else can.
fn only_live_fields_differ(saved: &ConnectionForm, wanted: &ConnectionForm) -> bool {
    let fixed = |form: &ConnectionForm| {
        let mut form = form.clone();
        form.networks.clear();
        form.excluded.clear();
        form.keep_alive = false;
        form.remember_password = false;
        form.auto_reconnect = false;
        serde_json::to_value(form).unwrap_or_default()
    };
    fixed(saved) == fixed(wanted)
}

#[tauri::command]
async fn delete_connection(state: AppState<'_>, profile: Profile) -> Result<()> {
    blocking(state, move |controller| {
        let _lock = controller.transaction.lock().map_err(|e| e.to_string())?;
        if matches!(controller.session(profile).state.as_str(), "starting" | "connected" | "stopping") {
            return Err("Disconnect this profile before removing it.".into());
        }
        let mut settings = controller.settings()?;
        let saved_password = settings.connections.iter().find(|connection| connection.id == profile)
            .and_then(|connection| Account::of(&controller.installation(), connection)).and_then(|account| account.target());
        settings.connections.retain(|connection| connection.id != profile);
        settings.leases.retain(|lease| lease.profile != profile);
        settings.preferences.dns_order.retain(|level| level.profile != profile);
        for group in &mut settings.groups {
            group.members.retain(|member| *member != profile);
        }
        controller.cancel_reconnect(profile);
        controller.save(&settings)?;
        if let Some(target) = saved_password {
            credential_delete(&target)?;
        }
        if let Ok(mut autofill) = controller.autofill.lock() {
            autofill.1.remove(&profile);
        }
        // The slot is reused by the next new connection: it must not inherit what this one
        // learned, its last status or its log. Crash records (previous/, routes) stay for cleanup.
        let folder = controller.location(profile);
        for file in ["learned-routes.json", "learned-dns.json", "chain-names.txt", "detected.json", "unrouted.txt", "status.txt", "session.log", "traffic.txt"] {
            match fs::remove_file(folder.join(file)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.to_string()),
                _ => (),
            }
        }
        Ok(())
    }).await
}

#[tauri::command]
async fn save_dns(state: AppState<'_>, profile: Profile, suffixes: Vec<String>, servers: Vec<String>) -> Result<()> {
    let mut suffixes: Vec<_> = suffixes.into_iter().map(|value| value.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|value| !value.is_empty()).collect();
    suffixes.sort();
    suffixes.dedup();
    let mut dns_servers = Vec::new();
    for server in servers.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let ip: Ipv4Addr = server.parse().map_err(|_| format!("Invalid DNS server IPv4 address: {server}"))?;
        if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return Err(format!("Use a unicast DNS server reachable through this VPN: {server}"));
        }
        if !dns_servers.contains(&ip) {
            dns_servers.push(ip);
        }
    }
    if suffixes.len() > 12 || dns_servers.len() > 4 || suffixes.iter().any(|suffix| !domain_suffix(suffix)) {
        return Err("Use up to 12 full DNS suffixes and 4 IPv4 DNS servers.".into());
    }
    blocking(state, move |controller| {
        let _lock = controller.transaction.lock().map_err(|e| e.to_string())?;
        if matches!(controller.session(profile).state.as_str(), "starting" | "connected" | "stopping") {
            return Err("Disconnect this profile before changing DNS.".into());
        }
        let mut settings = controller.settings()?;
        for connection in settings.connections.iter().filter(|connection| connection.id != profile) {
            if let Some(shared) = suffixes.iter().find(|suffix| connection.dns.suffixes.contains(suffix)) {
                return Err(format!("The {shared} suffix already belongs to {}.", connection.form.name));
            }
        }
        let connection = settings.connections.iter_mut().find(|connection| connection.id == profile)
            .ok_or("Save this connection before configuring DNS.")?;
        // With detection, either half can complement what the gateway pushes.
        if !connection.form.auto_detect && suffixes.is_empty() != dns_servers.is_empty() {
            return Err("Specify both DNS suffixes and servers, or clear both to disable split DNS.".into());
        }
        connection.dns = DnsSettings { suffixes, servers: dns_servers };
        controller.save(&settings)
    }).await
}

#[tauri::command]
async fn release_alias(state: AppState<'_>, profile: Profile, original: String) -> Result<()> {
    blocking(state, move |controller| {
        let _lock = controller.transaction.lock().map_err(|e| e.to_string())?;
        if matches!(controller.session(profile).state.as_str(), "starting" | "connected" | "stopping") {
            return Err("Disconnect this profile before reassigning an alias.".into());
        }
        let mut settings = controller.settings()?;
        settings.leases.retain(|lease| lease.profile != profile || lease.original != original);
        controller.save(&settings)
    }).await
}

/// A stable key for a new connection (see Connection::key). Not a secret: it only has to differ
/// from every key used before on this PC.
fn new_key(profile: Profile) -> String {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|time| time.as_nanos()).unwrap_or_default();
    format!("{:x}-{:x}-{}", nanos, std::process::id(), profile.id())
}

/// Tray menu items (the menu bar's settings and about are handled by the main window).
fn tray_menu_event(app: &tauri::AppHandle, id: &str) {
    let Some(controller) = app.try_state::<Arc<Controller>>().map(|state| Arc::clone(state.inner())) else { return };
    let profile = |prefix: &str| id.strip_prefix(prefix).and_then(|slot| slot.parse::<Profile>().ok());
    if id == "tray-show" {
        show_main(app);
    } else if id == "tray-disconnect-all" {
        controller.disconnect_all();
    } else if id == "tray-quit" {
        let active = controller.active_profiles().len();
        if active == 0 {
            app.exit(0);
        } else {
            // The main window asks whether to disconnect first.
            show_main(app);
            let _ = app.emit_to("main", "confirm-quit", active);
        }
    } else if let Some(slot) = profile("tray-disconnect:") {
        let _ = controller.stop(slot);
    } else if let Some(slot) = profile("tray-connect:") {
        show_main(app);
        let _ = app.emit_to("main", "open-profile", serde_json::json!({ "profile": slot, "connect": true }));
    } else if let Some(slot) = profile("tray-open:") {
        show_main(app);
        let _ = app.emit_to("main", "open-profile", serde_json::json!({ "profile": slot, "connect": false }));
    }
}

pub fn run() {
    let context = tauri::generate_context!();
    let identifier = context.config().identifier.clone();
    // One app per installation: a second launch (Start menu, autostart) shows the running one,
    // which may be hidden in the notification area, and exits.
    #[cfg(windows)]
    if !crate::winnative::first_instance(&format!("vpnrelay-{identifier}")) {
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            let _ = fs::write(PathBuf::from(base).join(&identifier).join("show-request"), "");
        }
        return;
    }
    let _ = &identifier;
    tauri::Builder::default()
        .setup(|app| {
            let root = app.path().app_local_data_dir()?;
            fs::create_dir_all(&root)?;
            let _ = fs::remove_file(root.join("show-request"));
            let controller = Arc::new(Controller::new(root));
            let _ = controller.app.set(app.handle().clone());
            // Connections saved before 0.4 get their stable key (the saved-password identity).
            if let Ok(mut settings) = controller.settings() {
                let mut changed = false;
                for connection in settings.connections.iter_mut().filter(|connection| connection.key.is_empty()) {
                    connection.key = new_key(connection.id);
                    changed = true;
                }
                if changed {
                    let _ = controller.save(&settings);
                }
            }
            let preferences = controller.settings().map(|settings| settings.preferences).unwrap_or_default();
            if preferences.start_with_windows {
                // The executable may have moved (reinstall to another folder).
                let _ = apply_startup(app.handle(), true);
            }
            let watcher = Arc::clone(&controller);
            std::thread::spawn(move || watcher.watch_detection());
            app.manage(Arc::clone(&controller));
            // A plain native menu bar, drawn by Windows. Its items open the UI's own dialogs.
            app.set_menu(menu_bar(app.handle(), &preferences.language)?)?;
            app.on_menu_event(|app, event| {
                let id = event.id().0.as_str();
                if id.starts_with("tray-") {
                    tray_menu_event(app, id);
                } else {
                    if id == "settings" {
                        show_main(app);
                    }
                    let _ = app.emit_to("main", "menu", id.to_owned());
                }
            });
            // The notification area icon: left click opens the dashboard, right click the menu.
            let mut tray = TrayIconBuilder::with_id("main").tooltip(app.package_info().name.clone()).show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, position, .. } = event {
                        toggle_dashboard(tray.app_handle(), position);
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            controller.update_tray();
            // Started with Windows and set to start minimized: stay in the notification area.
            let autostart = std::env::args().any(|argument| argument == "--autostart");
            if !(autostart && preferences.start_minimized) {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                // Closing the window keeps VPNMosaic running in the notification area.
                {
                    // Sessions, prompts and the tray keep running; Quit is in the tray menu.
                    api.prevent_close();
                    let _ = window.hide();
                    if let Some(settings) = app.get_webview_window("settings") {
                        let _ = settings.close();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![refresh, sessions, connect, disconnect, save_connection, delete_connection, save_dns, release_alias,
            set_tunnel_mode, learned, accept_suffixes, edit_range, answer_prompt, session_log, clean_leftovers, preferences,
            save_preferences, about, open_settings, close_settings, installer_language, open_portal, save_dns_order, traffic,
            recent_destinations, hide_destination, inspect_destination, bookmark_address, bookmark_paths,
            route_via, forget_password, overview, show_profile, quit,
            disconnect_all, hide_dashboard, backends, import_openvpn, save_groups])
        .run(context)
        .expect("VPNMosaic desktop could not start");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_settings_get_default_preferences() {
        let settings: Settings = serde_json::from_str(r#"{"leases":[],"connections":[]}"#).unwrap();
        assert_eq!(settings.preferences, Preferences::default());
        let partial: Settings = serde_json::from_str(r#"{"preferences":{"learning":false}}"#).unwrap();
        assert_eq!(partial.preferences.default_mode, "split");
        assert!(!partial.preferences.learning);
    }

    fn vpn(number: u16) -> Profile {
        Profile::new(number).unwrap()
    }

    #[test]
    fn dns_order_lists_every_saved_connection_once_new_ones_enabled_last() {
        // vpn9 was removed, vpn3 was never ordered, and only the first entry for vpn2 applies.
        let preferences: Preferences = serde_json::from_str(
            r#"{"dnsOrder":[{"profile":"vpn2","enabled":false},{"profile":"vpn9","enabled":true},{"profile":"vpn2","enabled":true}]}"#).unwrap();
        let saved: Vec<Connection> = [3, 1, 2].into_iter().map(|n| connection(vpn(n), &[], Detected::default(), true)).collect();
        assert_eq!(preferences.dns_levels(&saved), vec![
            DnsLevel { profile: vpn(2), enabled: false },
            DnsLevel { profile: vpn(1), enabled: true },
            DnsLevel { profile: vpn(3), enabled: true },
        ]);
        assert!(Preferences::default().dns_levels(&[]).is_empty());
    }

    #[test]
    fn saved_connections_and_leases_round_trip_as_numbered_slots() {
        let settings: Settings = serde_json::from_str(r#"{
            "leases":[{"profile":"vpn2","original":"192.168.56.0/24","alias":"10.250.0.0/24"}],
            "connections":[{"id":"vpn1","name":"A","host":"a.example","port":443,"username":"","networks":[]},
                           {"id":"vpn2","name":"B","host":"b.example","port":8443,"username":"","networks":[]}]}"#).unwrap();
        assert_eq!(settings.connections.iter().map(|c| c.id).collect::<Vec<_>>(), [vpn(1), vpn(2)]);
        assert_eq!(settings.leases[0].profile, vpn(2));
        let saved = serde_json::to_value(&settings).unwrap();
        assert_eq!(saved["connections"][1]["id"], "vpn2");
    }

    #[test]
    fn only_numbered_session_folders_are_listed() {
        let root = tempfile::tempdir().unwrap();
        let sessions = root.path().join("sessions");
        for folder in ["vpn1", "vpn7", "vpn12", "notes", "vpn0"] {
            fs::create_dir_all(sessions.join(folder)).unwrap();
        }
        fs::write(sessions.join("vpn3"), "a file, not a session").unwrap();
        let listed: Vec<Profile> = session_folders_in(root.path()).into_iter().map(|(_, profile)| profile).collect();
        assert_eq!(listed, [vpn(1), vpn(7), vpn(12)]);
    }

    #[test]
    fn fresh_settings_have_no_connections_or_routes() {
        let settings = Settings::default();
        assert!(settings.connections.is_empty());
        assert!(settings.wanted(&[]).is_empty());
        assert!(settings.dns(vpn(1)).suffixes.is_empty());
        assert!(settings.dns(vpn(2)).servers.is_empty());
    }

    #[test]
    fn approval_applies_only_to_the_still_presented_leaf_and_gateway() {
        let mut gateway = ConnectionForm {
            ovpn: None,
            kind: VpnKind::Fortinet,
            backend: Backend::Wsl,
            name: "Test VPN".into(),
            host: "vpn.example.test".into(),
            port: 443,
            username: "test".into(),
            networks: Vec::new(),
            authentication: Authentication::Password,
            saml_port: default_saml_port(),
            auto_detect: true,
            excluded: Vec::new(),
            keep_alive: false,
            remember_password: false, auto_reconnect: false,
        };
        let mut review = PendingCertificate {
            profile: vpn(1),
            host: gateway.host.clone(),
            port: gateway.port,
            fingerprint: "expected".into(),
            issued: Instant::now(),
        };
        assert!(review.accepts(vpn(1), &gateway, "expected", "expected"));
        assert!(!review.accepts(vpn(1), &gateway, "expected", "rotated"));
        gateway.port = 8443;
        assert!(!review.accepts(vpn(1), &gateway, "expected", "expected"));
        gateway.port = 443;
        review.issued -= Duration::from_secs(301);
        assert!(!review.accepts(vpn(1), &gateway, "expected", "expected"));
    }

    #[test]
    fn connections_saved_before_vpn_types_are_fortinet() {
        let form: ConnectionForm = serde_json::from_str(
            r#"{"name":"Old","host":"vpn.example.test","port":443,"username":"","networks":[]}"#).unwrap();
        assert_eq!(form.kind, VpnKind::Fortinet);
        assert_eq!(serde_json::to_value(form).unwrap()["kind"], "fortinet");
    }

    #[test]
    fn only_keep_alive_and_route_overrides_change_while_connected() {
        let saved = connection(vpn(1), &["10.77.0.0/16"], Detected::default(), true).form;
        let mut wanted = saved.clone();
        wanted.keep_alive = true;
        wanted.networks = vec!["10.42.1.0/24".into()];
        wanted.excluded = vec!["10.77.99.0/24".into()];
        assert!(only_live_fields_differ(&saved, &wanted));
        for change in [
            |form: &mut ConnectionForm| form.host = "other.example.test".into(),
            |form: &mut ConnectionForm| form.port = 8443,
            |form: &mut ConnectionForm| form.username = "someone".into(),
            |form: &mut ConnectionForm| form.auto_detect = false,
            |form: &mut ConnectionForm| form.authentication = Authentication::Saml,
        ] {
            let mut other = wanted.clone();
            change(&mut other);
            assert!(!only_live_fields_differ(&saved, &other));
        }
    }

    fn connection(id: Profile, networks: &[&str], detected: Detected, auto_detect: bool) -> Connection {
        Connection {
            id,
            form: ConnectionForm {
                ovpn: None,
                kind: VpnKind::Fortinet,
                backend: Backend::Wsl,
                name: "VPN".into(), host: "vpn.example.test".into(), port: 443, username: String::new(),
                networks: networks.iter().map(|n| n.to_string()).collect(),
                authentication: Authentication::Password, saml_port: 8020, auto_detect, excluded: Vec::new(), keep_alive: false,
                remember_password: false, auto_reconnect: false,
            },
            dns: DnsSettings::default(),
            trusted_fingerprint: None,
            detected,
            observed: BTreeMap::new(),
            key: format!("key-{}", id.id()),
            session_networks: Vec::new(),
            session_excluded: Vec::new(),
        }
    }

    #[test]
    fn saved_connections_without_the_flag_default_to_auto_detection() {
        let form: ConnectionForm = serde_json::from_str(
            r#"{"name":"A","host":"a.example","port":443,"username":"","networks":[]}"#).unwrap();
        assert!(form.auto_detect);
    }

    #[test]
    fn detected_networks_merge_with_manual_ones_and_collapse_nested_ranges() {
        let detected = Detected {
            networks: vec!["10.77.0.0/16".into(), "10.77.88.0/24".into(), "192.168.110.2/32".into()],
            ..Detected::default()
        };
        let routes = |auto| connection(vpn(1), &["10.42.1.0/24", "10.77.1.0/24"], detected.clone(), auto)
            .networks().iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(routes(true), ["10.77.0.0/16", "10.42.1.0/24", "192.168.110.2/32"]);
        assert_eq!(routes(false), ["10.42.1.0/24", "10.77.1.0/24"]);
    }

    #[test]
    fn detected_dns_needs_servers_and_yields_to_manual_settings() {
        let detected = Detected {
            servers: vec!["10.0.0.53".parse().unwrap()],
            suffixes: vec!["corp.example".into(), "shared.example".into()],
            ..Detected::default()
        };
        let mut first = connection(vpn(1), &[], detected.clone(), true);
        first.dns = DnsSettings { suffixes: vec!["extra.example".into()], servers: vec!["10.9.9.9".parse().unwrap()] };
        let effective = first.effective_dns();
        assert_eq!(effective.suffixes, ["extra.example", "corp.example", "shared.example"]);
        assert_eq!(effective.servers, ["10.9.9.9".parse::<Ipv4Addr>().unwrap()]);

        let mut other = connection(vpn(2), &[], detected.clone(), true);
        other.dns = DnsSettings { suffixes: vec!["shared.example".into()], servers: vec!["10.1.1.1".parse().unwrap()] };
        let settings = Settings { leases: Vec::new(), preferences: Preferences::default(), groups: Vec::new(), connections: vec![connection(vpn(1), &[], detected, true), other] };
        assert_eq!(settings.dns(vpn(1)).suffixes, ["corp.example"]);

        let no_servers = Detected { suffixes: vec!["corp.example".into()], ..Detected::default() };
        assert!(connection(vpn(1), &[], no_servers, true).effective_dns().suffixes.is_empty());
    }

    /// Reads (never changes) the live Windows and WSL route tables. Run with `--ignored`.
    #[test]
    #[cfg(windows)]
    #[ignore]
    fn detection_reports_become_a_session_plan() {
        let root = tempfile::tempdir().unwrap();
        let controller = Controller::new(root.path().into());
        let saved = connection(vpn(2), &[], Detected::default(), true);
        controller.save(&Settings { leases: Vec::new(), connections: vec![saved.clone()], preferences: Preferences::default(), groups: Vec::new() }).unwrap();
        let folder = controller.location(vpn(2));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("status.txt"), "starting\n").unwrap();
        write_json(&folder.join("request.json"), &Request {
            profile: vpn(2), pin: None, connection: Some(saved.form), mappings: Vec::new(), dns: None,
        }).unwrap();
        fs::write(folder.join("detected.json"), r#"{"networks":["10.254.77.0/24","10.254.77.9/32","0.0.0.0/1"],
            "servers":["10.254.77.53"],"suffixes":["detect.example"],"fullTunnel":true}"#).unwrap();

        controller.apply_detection(vpn(2)).unwrap();

        assert!(folder.join("plan-ready").exists());
        let request = read_json::<Request>(&folder.join("request.json")).unwrap().unwrap();
        assert_eq!(request.mappings.iter().map(|row| row.original.as_str()).collect::<Vec<_>>(), ["10.254.77.0/24"]);
        let dns = request.dns.expect("detected DNS is planned");
        assert_eq!(dns.config.suffixes, ["detect.example"]);
        assert!(dns.address.is_some());
        let routes = fs::read_to_string(folder.join("routes.tsv")).unwrap();
        assert!(routes.starts_with("10.254.77.0/24\t"), "{routes}");
        let settings = controller.settings().unwrap();
        assert_eq!(settings.connections[0].detected.networks, ["10.254.77.0/24", "10.254.77.9/32"]);
        assert!(settings.connections[0].detected.full_tunnel);
    }

    #[test]
    fn observed_traffic_becomes_routes_with_manual_records_taking_priority() {
        let packets: BTreeMap<String, u64> = [
            ("10.77.1.5", 4), ("10.77.2.5", 3), ("10.77.3.1", 5), ("10.77.9.9", 10), ("10.250.0.2", 9), ("8.8.8.8", 50),
        ].into_iter().map(|(ip, count)| (ip.to_owned(), count)).collect();
        let names: BTreeMap<String, Vec<String>> = [("dc01.corp.test", vec!["172.16.4.4".to_owned()])].into_iter()
            .map(|(name, ips)| (name.to_owned(), ips)).collect();
        let mut primary = connection(vpn(1), &["10.42.1.0/24"], Detected::default(), true);
        primary.form.excluded = vec!["10.77.9.0/24".into()];
        assert!(primary.absorb(&packets, &names));
        assert!(!primary.observed.contains_key("8.8.8.8"), "public addresses are never learned");
        assert_eq!(primary.observed["172.16.4.4"], 3, "a DNS answer counts as deliberate use");
        let secondary = connection(vpn(2), &["172.16.4.0/24"], Detected::default(), true);
        let settings = Settings {
            // 10.250.0.0/24 is this profile's alias: traffic to it is a translation, not a destination.
            leases: vec![Lease { profile: vpn(1), original: "192.168.56.0/24".into(), alias: "10.250.0.0/24".into() }],
            connections: vec![primary.clone(), secondary],
            preferences: Preferences::default(),
            groups: Vec::new(),
        };
        let routes = |id| settings.wanted(&[]).into_iter().filter(|(owner, _)| *owner == id)
            .map(|(_, cidr)| cidr.to_string()).collect::<Vec<_>>();
        // The exclusion keeps 10.77.9.0/24 out and stops the /16 merge; secondary's manual range wins
        // over primary's learned 172.16.4.4.
        assert_eq!(routes(vpn(1)), ["10.42.1.0/24", "10.77.1.0/24", "10.77.2.0/24", "10.77.3.0/24"]);
        assert_eq!(primary.origin("10.77.1.0/24".parse().unwrap()), Origin::Learned);
        assert_eq!(primary.origin("10.42.1.0/24".parse().unwrap()), Origin::Manual);

        // Removing the exclusion (undoing the override) lets learning merge the /16 again.
        let mut undone = settings;
        undone.connections[0].form.excluded.clear();
        let merged: Vec<_> = undone.wanted(&[]).into_iter().filter(|(owner, _)| *owner == vpn(1))
            .map(|(_, cidr)| cidr.to_string()).collect();
        assert_eq!(merged, ["10.77.0.0/16", "10.42.1.0/24"]);

        // A range the VPN stopped routing is forgotten.
        assert!(undone.connections[0].forget(&["10.77.0.0/16".parse().unwrap()]));
        assert!(!undone.connections[0].observed.keys().any(|ip| ip.starts_with("10.77.")));
    }

    #[test]
    fn prompts_are_recognized_and_secret_ones_masked() {
        let password = prompt_of("VPN account password: ").unwrap();
        assert_eq!((password.text.as_str(), password.secret), ("VPN account password", true));
        assert!(!prompt_of("Two-factor authentication token:").unwrap().secret);
        assert!(!prompt_of("Please enter one-time password: ").unwrap().secret);
        assert!(!prompt_of("VPN username for vpn.example: ").unwrap().secret);
        assert!(prompt_of("INFO:   Connected to gateway.").is_none());
        assert!(prompt_of("").is_none());
    }

    #[test]
    fn only_the_account_password_prompt_can_be_answered_from_credential_manager() {
        let kind = |line: &str| prompt_of(line).unwrap().kind;
        assert_eq!(kind("VPN account password: "), PromptKind::Password);
        assert_eq!(kind("Password:"), PromptKind::Password);
        assert_eq!(kind("VPN username for vpn.example: "), PromptKind::Username);
        assert_eq!(kind("Two-factor authentication token:"), PromptKind::Code);
        assert_eq!(kind("Please enter one-time password: "), PromptKind::Code);
        assert_eq!(kind("New password:"), PromptKind::Other);
        assert_eq!(kind("Confirm password:"), PromptKind::Other);
        assert_eq!(kind("Enter PIN:"), PromptKind::Other);
        assert!(prompt_of("Enter PIN:").unwrap().secret);
    }

    #[test]
    fn reconnection_backs_off_and_pauses_when_the_user_is_needed() {
        let now = Instant::now();
        let mut entry = Reconnect::new("full".into(), now);
        assert_eq!(entry.due - now, Duration::from_secs(5));
        for delay in [15, 30, 60, 120, 300] {
            entry.attempts += 1;
            assert_eq!(entry.failed(false, now), Ok(()));
            assert_eq!(entry.due - now, Duration::from_secs(delay));
        }
        entry.attempts += 1;
        assert!(entry.failed(false, now).is_err());
        // One attempt that needs a code, a browser or Windows approval; never a second dialog.
        let mut entry = Reconnect { attempts: 1, needs_user: true, ..Reconnect::new(String::new(), now) };
        assert!(entry.failed(false, now).unwrap_err().contains("needs you"));
        let mut entry = Reconnect { attempts: 1, ..Reconnect::new(String::new(), now) };
        assert!(entry.failed(true, now).unwrap_err().contains("saved password"));
        // An unreachable gateway uses up checks, not attempts.
        let mut entry = Reconnect::new(String::new(), now);
        assert_eq!((1..RECONNECT_CHECKS).filter(|_| entry.unreachable(now)).count(), RECONNECT_CHECKS as usize - 1);
        assert_eq!((entry.attempts, entry.due - now), (0, Duration::from_secs(60)));
        assert!(!entry.unreachable(now));
    }

    #[test]
    fn stopping_cancels_a_waiting_reconnection() {
        let dir = tempfile::tempdir().unwrap();
        let controller = Controller::new(dir.path().to_path_buf());
        controller.reconnects.lock().unwrap().insert(vpn(1), Reconnect::new("split".into(), Instant::now()));
        let view = controller.session(vpn(1)).reconnect.unwrap();
        assert_eq!((view.attempt, view.limit), (1, 6));
        controller.stop(vpn(1)).unwrap();
        assert!(controller.session(vpn(1)).reconnect.is_none() && !controller.location(vpn(1)).join("stop").exists());
        controller.pause_reconnect(vpn(1), "late");
        assert!(controller.session(vpn(1)).notice.is_none());
        // Its connection is gone: nothing to reconnect.
        controller.reconnects.lock().unwrap().insert(vpn(2), Reconnect::new("split".into(), Instant::now()));
        controller.reconnect(vpn(2));
        assert!(controller.reconnects.lock().unwrap().is_empty());
    }

    #[test]
    fn traffic_can_be_switched_off_while_connected() {
        let dir = tempfile::tempdir().unwrap();
        let controller = Controller::new(dir.path().to_path_buf());
        // A split-only gateway: off is allowed, full is not.
        let detected = Detected { networks: vec!["10.42.0.0/16".into()], ..Default::default() };
        controller.save(&Settings { connections: vec![connection(vpn(1), &[], detected, true)], ..Default::default() }).unwrap();
        let folder = controller.location(vpn(1));
        fs::create_dir_all(&folder).unwrap();
        assert!(controller.set_mode(vpn(1), "off").is_err());
        fs::write(folder.join("status.txt"), "connected\nRoutes active.").unwrap();
        controller.set_mode(vpn(1), "off").unwrap();
        assert_eq!(fs::read_to_string(folder.join("tunnel-mode.txt")).unwrap(), "off");
        assert!(controller.set_mode(vpn(1), "full").is_err());
        fs::write(folder.join("windows-mode.txt"), "off").unwrap();
        assert_eq!(controller.session(vpn(1)).mode.as_deref(), Some("off"));
        assert!(controller.paths().off.contains(&vpn(1)));
        assert!(controller.route_via(vpn(1), "10.42.0.9", "via").unwrap_err().contains("traffic is off"));
        controller.set_mode(vpn(1), "split").unwrap();
    }

    #[test]
    fn groups_keep_distinct_names_and_saved_members() {
        let saved = [connection(vpn(1), &[], Detected::default(), true), connection(vpn(3), &[], Detected::default(), true)];
        let group = |name: &str, members: &[u16]| Group { name: name.into(), members: members.iter().map(|id| vpn(*id)).collect() };
        assert_eq!(checked_groups(vec![group(" Work ", &[3, 2, 1, 3])], &saved).unwrap(), [group("Work", &[3, 1])]);
        assert!(checked_groups(vec![group("Work", &[]), group("work", &[])], &saved).is_err());
        assert!(checked_groups(vec![group(" ", &[1])], &saved).is_err());
        assert!(serde_json::from_str::<Settings>("{}").unwrap().groups.is_empty());
    }

    #[test]
    fn saved_passwords_belong_to_one_account_and_never_to_browser_sign_in() {
        let mut saved = connection(vpn(1), &[], Detected::default(), true);
        saved.form.username = "alice".into();
        let account = Account::of("local.vpnrelay.desktop", &saved).unwrap();
        // The username is checked on read, not part of the name: a blank form username works too.
        assert_eq!(account.target().unwrap(), "VPNMosaic/local.vpnrelay.desktop/key-vpn1/vpn.example.test:443");
        assert_eq!(legacy_target(&account.target().unwrap()).unwrap(), "VPNRelay/local.vpnrelay.desktop/key-vpn1/vpn.example.test:443");
        assert!(legacy_target("Other/example").is_none());
        assert_ne!(Account::of("local.vpnrelay.desktop.dev", &saved).unwrap().target(), account.target());
        let mut renamed = saved.clone();
        renamed.form.username = "bob".into();
        assert_ne!(Account::of("local.vpnrelay.desktop", &renamed), Some(account.clone()));
        saved.form.authentication = Authentication::Saml;
        assert!(Account::of("local.vpnrelay.desktop", &saved).is_none());
        saved.form.authentication = Authentication::Password;
        saved.key.clear();
        assert!(Account::of("local.vpnrelay.desktop", &saved).is_none(), "no stable key, no saved password");
    }

    #[test]
    fn connections_saved_before_backends_run_in_wsl_and_the_backend_is_not_live() {
        let saved: ConnectionForm = serde_json::from_value(serde_json::json!({
            "name": "Old", "host": "vpn.example.test", "port": 443, "username": "", "networks": [] })).unwrap();
        assert_eq!(saved.backend, Backend::Wsl);
        let native: ConnectionForm = serde_json::from_value(serde_json::json!({
            "name": "New", "host": "vpn.example.test", "port": 443, "username": "", "networks": [], "backend": "native" })).unwrap();
        assert_eq!(native.backend, Backend::Native);
        let mut moved = saved.clone();
        moved.backend = Backend::Native;
        assert!(!only_live_fields_differ(&saved, &moved));
    }

    #[test]
    fn remembering_the_password_can_change_while_connected() {
        let saved = connection(vpn(1), &[], Detected::default(), true).form;
        let mut wanted = saved.clone();
        wanted.remember_password = true;
        assert!(only_live_fields_differ(&saved, &wanted));
        let old: ConnectionForm = serde_json::from_str(r#"{"name":"A","host":"a.example","port":443,"username":"","networks":[]}"#).unwrap();
        assert!(!old.remember_password, "off unless the user turns it on");
    }

    #[test]
    fn traffic_rates_come_from_counter_deltas_with_gaps_and_new_baselines() {
        let start = Instant::now();
        let mut traffic = Traffic::default();
        traffic.tick(Some("100.0 1000 500"), start);
        assert_eq!(traffic.history.back(), Some(&None), "the first sample is only a baseline");
        traffic.tick(Some("102,0 5000 1500"), start + Duration::from_secs(1));
        assert_eq!(traffic.rate, Some((2000.0, 500.0)), "bytes over the WSL clock's elapsed time");
        assert_eq!((traffic.total_down, traffic.total_up), (4000, 1000));
        // The same sample again: the rate holds while samples are fresh.
        traffic.tick(Some("102,0 5000 1500"), start + Duration::from_secs(2));
        assert_eq!(traffic.history.back(), Some(&Some((2000.0, 500.0))));
        // No new sample for a while: a gap, not zero.
        traffic.tick(None, start + Duration::from_secs(6));
        assert_eq!(traffic.history.back(), Some(&None));
        // Counters went down (the veth was recreated): a new baseline, totals kept.
        traffic.tick(Some("110.0 10 10"), start + Duration::from_secs(7));
        assert_eq!(traffic.rate, None);
        traffic.tick(Some("111.0 1010 10"), start + Duration::from_secs(8));
        assert_eq!(traffic.rate, Some((1000.0, 0.0)), "measured idle is zero");
        assert_eq!(traffic.total_down, 5000);
        for second in 0..400 {
            traffic.tick(None, start + Duration::from_secs(9 + second));
        }
        assert_eq!(traffic.history.len(), TRAFFIC_HISTORY);
    }

    #[test]
    fn bookmark_and_inspector_queries_share_ipv4_validation() {
        let (query, address, name) = Controller::resolve_destination(" 10.42.0.18. ").unwrap();
        assert_eq!(query, "10.42.0.18");
        assert_eq!(address, Ipv4Addr::new(10, 42, 0, 18));
        assert_eq!(name, None);
        assert!(Controller::resolve_destination("invalid host").is_err());
        assert!(Controller::resolve_destination("https://example.test/").is_err());
    }

    #[test]
    fn native_paths_follow_only_the_connected_adapter() {
        let network: Cidr = "10.42.0.0/16".parse().unwrap();
        let address = "10.42.0.18".parse().unwrap();
        let mut paths = Paths {
            off: HashSet::new(),
            hops: Vec::new(),
            native: HashSet::from([vpn(1)]),
            mappings: vec![(vpn(1), network, network)],
            full: None,
            names: HashMap::new(),
            table: vec![(network, "0.0.0.0".into(), "VPNMosaic vpn1 (Wintun)".into())],
        };
        assert_eq!(paths.path_of(address), (Some(vpn(1)), None));
        paths.table[0].2 = "VPNMosaic vpn10 (Wintun)".into();
        assert_eq!(paths.path_of(address), (None, None));
        paths.table[0].2 = "Wi-Fi".into();
        assert_eq!(paths.path_of(address), (None, None));
    }

    #[test]
    fn aliases_preserve_host_bits_and_paths_follow_the_plan() {
        let office: Cidr = "10.42.0.0/16".parse().unwrap();
        let lab_alias: Cidr = "172.30.0.0/16".parse().unwrap();
        assert_eq!(translate("10.42.0.18".parse().unwrap(), office, lab_alias), "172.30.0.18".parse::<Ipv4Addr>().unwrap());
        let paths = Paths {
            off: HashSet::new(),
            hops: Vec::new(),
            native: HashSet::new(),
            mappings: vec![(vpn(1), office, office), (vpn(2), lab_alias, office)],
            full: None,
            names: [((vpn(2), "10.42.0.18".parse().unwrap()), "rdp.lab.test".to_owned())].into_iter().collect(),
            table: Vec::new(),
        };
        assert_eq!(paths.path_of("10.42.0.18".parse().unwrap()), (Some(vpn(1)), None));
        let (via, original) = paths.path_of("172.30.0.18".parse().unwrap());
        assert_eq!((via, original), (Some(vpn(2)), Some("10.42.0.18".parse().unwrap())));
        assert_eq!(paths.name_of(via, "172.30.0.18".parse().unwrap(), original).as_deref(), Some("rdp.lab.test"));
        assert_eq!(paths.name_of(Some(vpn(1)), "10.42.0.18".parse().unwrap(), None), None);
        assert_eq!(paths.path_of("8.8.8.8".parse().unwrap()), (None, None));
        // With a route table, the installed route decides: not via WSL means direct.
        let installed = Paths { table: vec![("10.42.0.0/16".parse().unwrap(), "192.168.1.1".into(), "Wi-Fi".into())], ..paths };
        assert_eq!(installed.path_of("10.42.0.18".parse().unwrap()), (None, None));
    }

    #[test]
    fn route_via_choices_take_part_in_plans_but_are_never_saved() {
        let root = tempfile::tempdir().unwrap();
        let controller = Controller::new(root.path().into());
        let saved = connection(vpn(2), &["10.9.0.0/16"], Detected::default(), true);
        controller.save(&Settings { leases: Vec::new(), connections: vec![saved], preferences: Preferences::default(), groups: Vec::new() }).unwrap();
        controller.session_rules.lock().unwrap().insert(vpn(2), (vec!["10.42.0.18/32".into()], vec!["10.9.9.9/32".into()]));
        let settings = controller.settings().unwrap();
        let routes: Vec<String> = settings.wanted(&[]).into_iter().map(|(_, cidr)| cidr.to_string()).collect();
        assert!(routes.contains(&"10.42.0.18/32".to_owned()), "{routes:?}");
        assert!(!routes.contains(&"10.9.0.0/16".to_owned()), "the session exclusion splits the range: {routes:?}");
        assert_eq!(settings.connections[0].origin("10.42.0.18/32".parse().unwrap()), Origin::Session);
        controller.save(&settings).unwrap();
        let file = fs::read_to_string(root.path().join("settings.json")).unwrap();
        assert!(!file.contains("10.42.0.18") && !file.contains("10.9.9.9"), "{file}");
    }

    #[test]
    fn deleting_a_session_mapping_is_scoped_and_restores_the_underlying_plan() {
        let root = tempfile::tempdir().unwrap();
        let controller = Controller::new(root.path().into());
        let saved = connection(vpn(1), &["10.9.0.0/16"], Detected::default(), true);
        controller.save(&Settings { leases: vec![], connections: vec![saved], preferences: Preferences::default(), groups: Vec::new() }).unwrap();
        let file = root.path().join("settings.json");
        let before = fs::read(&file).unwrap();
        let via = "10.42.0.18/32".to_string();
        let direct = "10.9.9.9/32".to_string();
        controller.session_rules.lock().unwrap().insert(vpn(1), (vec![via.clone(), "10.9.1.1/32".into()], vec![direct.clone()]));
        controller.route_via(vpn(2), "10.42.0.18", "undo").unwrap();
        let settings = controller.settings().unwrap();
        assert!(settings.connections[0].session_networks.contains(&via));
        assert_eq!(settings.connections[0].origin("10.9.0.0/16".parse().unwrap()), Origin::Manual);
        controller.route_via(vpn(1), "10.42.0.18", "undo").unwrap();
        let settings = controller.settings().unwrap();
        assert_eq!(settings.connections[0].session_networks, ["10.9.1.1/32"]);
        assert_eq!(settings.connections[0].session_excluded, [direct]);
        controller.route_via(vpn(1), "10.9.9.9", "undo").unwrap();
        controller.route_via(vpn(1), "10.9.1.1", "undo").unwrap();
        assert!(controller.session_rules.lock().unwrap().is_empty());
        assert_eq!(controller.settings().unwrap().wanted(&[]), vec![(vpn(1), "10.9.0.0/16".parse().unwrap())]);
        assert_eq!(fs::read(file).unwrap(), before);
    }

    #[test]
    fn internal_names_suggest_two_label_suffixes() {
        let names: BTreeMap<String, Vec<String>> = [
            ("intranet.services.test", vec!["10.77.88.30"]), ("dc01.corp.test", vec!["172.16.4.4"]),
            ("console.secondary.test", vec!["192.168.110.2"]),
        ].into_iter().map(|(name, ips)| (name.to_owned(), ips.into_iter().map(String::from).collect())).collect();
        let suffixes: Vec<_> = suffix_suggestions(&names, &["secondary.test".to_owned()]).into_iter().map(|row| row.suffix).collect();
        assert_eq!(suffixes, ["corp.test", "services.test"]);
    }

    #[test]
    fn gateway_reports_are_sanitized() {
        let report = Detected {
            networks: vec!["10.77.0.0/16".into(), "10.77.0.1/16".into(), "0.0.0.0/1".into(), "127.0.0.0/8".into(),
                "224.0.0.0/4".into(), "169.254.0.0/16".into(), "nonsense".into(), "172.16.5.4/32".into()],
            servers: vec!["127.0.0.53".parse().unwrap(), "10.0.0.53".parse().unwrap(), "10.0.0.53".parse().unwrap()],
            suffixes: vec!["Corp.Example.".into(), "bad suffix".into(), "single".into()],
            full_tunnel: true,
        }.sanitized();
        assert_eq!(report.networks, ["10.77.0.0/16", "172.16.5.4/32"]);
        assert_eq!(report.servers, ["10.0.0.53".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(report.suffixes, ["corp.example"]);
        assert!(report.full_tunnel);
    }
}
