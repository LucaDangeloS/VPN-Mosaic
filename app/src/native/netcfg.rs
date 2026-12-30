//! Windows network settings for a native session: the adapter's address and MTU, routes through
//! it (or, for the gateway itself in full mode, through the uplink), and NRPT DNS rules named like
//! the WSL backend's ("VPNMosaic vpnN ..."), so the same leftover cleanup recognizes them.

use std::net::Ipv4Addr;
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, GetBestRoute2, GetIpInterfaceEntry,
            InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
            MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{IpDadStatePreferred, AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_INET},
    System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
    },
};

type Result<T> = std::result::Result<T, String>;

const NRPT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

fn inet(address: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: zeroed SOCKADDR_INET is valid; the IPv4 member is set completely.
    let mut value: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    value.Ipv4.sin_family = AF_INET;
    value.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    value
}

fn ipv4(address: &SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: only called on AF_INET rows.
    Ipv4Addr::from(unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
}

pub fn set_address(luid: NET_LUID_LH, address: Ipv4Addr) -> Result<()> {
    // SAFETY: the row is initialized by the API and filled before use.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = inet(address);
    row.OnLinkPrefixLength = 32;
    row.DadState = IpDadStatePreferred;
    let status = unsafe { CreateUnicastIpAddressEntry(&row) };
    if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(format!("Could not set the VPN adapter's address (error {status})."));
    }
    Ok(())
}

/// MTU and a low interface metric, so the VPN's routes win over equal ones elsewhere.
pub fn set_interface(luid: NET_LUID_LH, mtu: u32) -> Result<()> {
    // SAFETY: as above.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    let status = unsafe { GetIpInterfaceEntry(&mut row) };
    if status != NO_ERROR {
        return Err(format!("Could not read the VPN adapter's settings (error {status})."));
    }
    row.NlMtu = mtu;
    row.UseAutomaticMetric = false;
    row.Metric = 5;
    row.SitePrefixLength = 0;
    let status = unsafe { SetIpInterfaceEntry(&mut row) };
    if status != NO_ERROR {
        return Err(format!("Could not configure the VPN adapter (error {status})."));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl std::str::FromStr for Route {
    type Err = String;
    fn from_str(text: &str) -> Result<Self> {
        let (network, prefix) = text.split_once('/').ok_or_else(|| format!("Invalid range {text}."))?;
        let network: Ipv4Addr = network.parse().map_err(|_| format!("Invalid range {text}."))?;
        let prefix: u8 = prefix.parse().ok().filter(|prefix| *prefix <= 32).ok_or_else(|| format!("Invalid range {text}."))?;
        let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
        if u32::from(network) & !mask != 0 {
            return Err(format!("Invalid range {text}."));
        }
        Ok(Self { network, prefix })
    }
}

fn forward_row(luid: NET_LUID_LH, route: Route, next_hop: Ipv4Addr, metric: u32) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: initialized by the API, then filled.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = inet(route.network);
    row.DestinationPrefix.PrefixLength = route.prefix;
    row.NextHop = inet(next_hop);
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

pub fn add_route(luid: NET_LUID_LH, route: Route, next_hop: Ipv4Addr) -> Result<()> {
    let row = forward_row(luid, route, next_hop, 0);
    // SAFETY: a complete row.
    let status = unsafe { CreateIpForwardEntry2(&row) };
    if status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(format!("Could not add the route to {route} (error {status})."));
    }
    Ok(())
}

pub fn delete_route(luid: NET_LUID_LH, route: Route, next_hop: Ipv4Addr) {
    let row = forward_row(luid, route, next_hop, 0);
    // SAFETY: a complete row; a missing route is fine.
    let status = unsafe { DeleteIpForwardEntry2(&row) };
    if status != NO_ERROR && status != ERROR_NOT_FOUND {
        eprintln!("VPNMosaic could not remove the route to {route} (error {status}).");
    }
}

pub fn index_of(luid: NET_LUID_LH) -> u32 {
    let mut index = 0u32;
    // SAFETY: plain output value.
    unsafe { windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex(&luid, &mut index) };
    index
}

/// The interface and next hop Windows uses for an address right now.
pub fn best_route(destination: Ipv4Addr) -> Result<(NET_LUID_LH, Ipv4Addr)> {
    let target = inet(destination);
    // SAFETY: output structures are plain data written by the API.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut source: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let status = unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &target, 0, &mut row, &mut source) };
    if status != NO_ERROR {
        return Err(format!("Windows has no route to {destination} (error {status})."));
    }
    Ok((row.InterfaceLuid, ipv4(&row.NextHop)))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn set_value(key: HKEY, name: &str, kind: u32, data: &[u8]) -> Result<()> {
    let name = wide(name);
    // SAFETY: valid key and buffers.
    let status = unsafe { RegSetValueExW(key, name.as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
    if status != NO_ERROR {
        return Err(format!("Could not write a DNS rule (error {status})."));
    }
    Ok(())
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect()
}

/// A DNS rule: names under these namespaces (".example" or "." for all) go to these servers.
/// Returns the rule's key name for removal.
pub fn add_dns_rule(display: &str, namespaces: &[String], servers: &[Ipv4Addr]) -> Result<String> {
    if namespaces.is_empty() || servers.is_empty() {
        return Err("A DNS rule needs namespaces and servers.".into());
    }
    let id = {
        let bytes = ring_random()?;
        format!("{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), u16::from_be_bytes([bytes[4], bytes[5]]),
            (u16::from_be_bytes([bytes[6], bytes[7]]) & 0x0fff) | 0x4000, (u16::from_be_bytes([bytes[8], bytes[9]]) & 0x3fff) | 0x8000,
            u64::from_be_bytes([0, 0, bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]]))
    };
    let path = wide(&format!(r"{NRPT}\{id}"));
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: valid strings; the key is closed below.
    let status = unsafe {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_WRITE,
            std::ptr::null(), &mut key, std::ptr::null_mut())
    };
    if status != NO_ERROR {
        return Err(format!("Could not add a DNS rule (error {status})."));
    }
    let mut multi: Vec<u8> = Vec::new();
    for namespace in namespaces {
        multi.extend(namespace.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes));
    }
    multi.extend([0, 0]);
    let servers = servers.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(";");
    let result = (|| {
        set_value(key, "Version", REG_DWORD, &2u32.to_le_bytes())?;
        set_value(key, "ConfigOptions", REG_DWORD, &8u32.to_le_bytes())?;
        set_value(key, "Name", REG_MULTI_SZ, &multi)?;
        set_value(key, "GenericDNSServers", REG_SZ, &utf16_bytes(&servers))?;
        set_value(key, "IPSECCARestriction", REG_SZ, &utf16_bytes(""))?;
        set_value(key, "DisplayName", REG_SZ, &utf16_bytes(display))?;
        set_value(key, "Comment", REG_SZ, &utf16_bytes("VPNMosaic native session"))
    })();
    // SAFETY: opened above.
    unsafe { RegCloseKey(key) };
    if let Err(error) = result {
        remove_dns_rule(&id);
        return Err(error);
    }
    flush_dns();
    Ok(id)
}

pub fn remove_dns_rule(id: &str) {
    if !id.starts_with('{') || !id.ends_with('}') || id.len() != 38 {
        return;
    }
    let path = wide(&format!(r"{NRPT}\{id}"));
    // SAFETY: valid string.
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
    flush_dns();
}

/// Rules of this profile left by an earlier native session of it (after a crash).
pub fn stale_dns_rules(profile: &str) -> Vec<String> {
    let mut found = Vec::new();
    let root = wide(NRPT);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: read-only enumeration; keys are closed.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, root.as_ptr(), 0, KEY_READ, &mut key) } != NO_ERROR {
        return found;
    }
    let mut index = 0;
    loop {
        let mut name = [0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(key, index, name.as_mut_ptr(), &mut length, std::ptr::null(), std::ptr::null_mut(),
                std::ptr::null_mut(), std::ptr::null_mut())
        };
        if status != NO_ERROR {
            break;
        }
        index += 1;
        let id = String::from_utf16_lossy(&name[..length as usize]);
        let display = wide("DisplayName");
        let comment = wide("Comment");
        let sub = wide(&id);
        let read = |value: &[u16]| -> String {
            let mut buffer = [0u16; 256];
            let mut size = (buffer.len() * 2) as u32;
            let status = unsafe {
                windows_sys::Win32::System::Registry::RegGetValueW(key, sub.as_ptr(), value.as_ptr(),
                    windows_sys::Win32::System::Registry::RRF_RT_REG_SZ, std::ptr::null_mut(), buffer.as_mut_ptr().cast(), &mut size)
            };
            if status != NO_ERROR {
                return String::new();
            }
            let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
            String::from_utf16_lossy(&buffer[..end])
        };
        let name = read(&display);
        let marker = read(&comment);
        if ["VPNMosaic", "VPNRelay"].iter().any(|product| {
            marker == format!("{product} native session")
                && (name == format!("{product} {profile}") || name.starts_with(&format!("{product} {profile} ")))
        }) {
            found.push(id);
        }
    }
    // SAFETY: opened above.
    unsafe { RegCloseKey(key) };
    found
}

fn flush_dns() {
    use std::os::windows::process::CommandExt;
    let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let _ = std::process::Command::new(system.join(r"System32\ipconfig.exe")).arg("/flushdns")
        .creation_flags(0x0800_0000).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

#[allow(deprecated)]
pub fn ring_random() -> Result<[u8; 16]> {
    use rustls::crypto::ring::default_provider;
    let mut bytes = [0u8; 16];
    default_provider().secure_random.fill(&mut bytes).map_err(|_| "No secure random numbers available.".to_owned())?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_only_when_aligned() {
        assert_eq!("10.0.0.0/8".parse::<Route>().unwrap(), Route { network: Ipv4Addr::new(10, 0, 0, 0), prefix: 8 });
        assert_eq!("0.0.0.0/1".parse::<Route>().unwrap().to_string(), "0.0.0.0/1");
        assert!("10.0.0.1/8".parse::<Route>().is_err());
        assert!("10.0.0.0/33".parse::<Route>().is_err());
        assert!("10.0.0.0".parse::<Route>().is_err());
    }
}
