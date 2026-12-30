//! Reads the active Windows IPv4 routing table through the IP Helper API.
//! Equivalent to `Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore`, without the
//! seconds of PowerShell and CIM start-up on every refresh.

use std::{collections::HashMap, net::Ipv4Addr};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2},
    Networking::WinSock::{AF_INET, SOCKADDR_INET},
};

pub struct Route {
    pub prefix: String,
    pub interface: String,
    pub next_hop: String,
}

fn text(value: &[u16]) -> String {
    let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

fn ipv4(address: &SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: the tables are requested for AF_INET, so every address is the IPv4 member.
    Ipv4Addr::from(unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
}

pub fn routes() -> Result<Vec<Route>, String> {
    let mut names = HashMap::new();
    let mut interfaces: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: on success the API allocates the table, which is freed with FreeMibTable below.
    let status = unsafe { GetIfTable2(&mut interfaces) };
    if status != NO_ERROR {
        return Err(format!("Could not read Windows interfaces (error {status})."));
    }
    // SAFETY: NumEntries rows follow the header in the same allocation.
    unsafe {
        let rows = std::slice::from_raw_parts((*interfaces).Table.as_ptr(), (*interfaces).NumEntries as usize);
        for row in rows {
            let alias = text(&row.Alias);
            let description = text(&row.Description);
            let label = if description.is_empty() { alias } else { format!("{alias} ({description})") };
            names.insert(row.InterfaceIndex, label);
        }
        FreeMibTable(interfaces.cast());
    }

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: as above.
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != NO_ERROR {
        return Err(format!("Could not read the Windows routing table (error {status})."));
    }
    let mut routes = Vec::new();
    // SAFETY: as above.
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            routes.push(Route {
                prefix: format!("{}/{}", ipv4(&row.DestinationPrefix.Prefix), row.DestinationPrefix.PrefixLength),
                interface: names.get(&row.InterfaceIndex).cloned().unwrap_or_else(|| format!("Interface {}", row.InterfaceIndex)),
                next_hop: ipv4(&row.NextHop).to_string(),
            });
        }
        FreeMibTable(table.cast());
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_the_live_table_quickly() {
        let started = std::time::Instant::now();
        let routes = super::routes().unwrap();
        assert!(routes.iter().any(|route| route.prefix == "127.0.0.0/8"));
        assert!(started.elapsed().as_millis() < 500, "{:?}", started.elapsed());
    }

    /// Compares against the former PowerShell inventory (helpers/inventory.ps1). Run with `--ignored`.
    #[test]
    #[ignore]
    fn matches_get_net_route() {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/helpers/inventory.ps1");
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-File", script]).output().unwrap();
        let expected: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
        let field = |row: &serde_json::Value, name: &str| row[name].as_str().unwrap_or_default().to_owned();
        let mut expected: Vec<(String, String, String)> = expected.iter()
            .map(|row| (field(row, "prefix"), field(row, "nextHop"), field(row, "interface"))).collect();
        let mut actual: Vec<(String, String, String)> = super::routes().unwrap().into_iter()
            .map(|route| (route.prefix, route.next_hop, route.interface)).collect();
        expected.sort();
        actual.sort();
        assert_eq!(actual.len(), expected.len());
        for (native, old) in actual.iter().zip(&expected) {
            // Get-NetAdapter omits the loopback description, so the native label may be longer.
            assert!(native.0 == old.0 && native.1 == old.1 && native.2.starts_with(&old.2), "{native:?} != {old:?}");
        }
    }
}

/// Reads registry values without starting PowerShell or reg.exe.
pub mod registry {
    use windows_sys::Win32::{
        Foundation::{ERROR_SUCCESS, ERROR_MORE_DATA},
        System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            KEY_READ, RRF_RT_REG_SZ,
        },
    };

    #[derive(Clone, Copy)]
    pub enum Root {
        CurrentUser,
        LocalMachine,
    }

    fn root(root: Root) -> HKEY {
        match root {
            Root::CurrentUser => HKEY_CURRENT_USER,
            Root::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    pub fn string(base: Root, key: &str, value: &str) -> Option<String> {
        let (key, value) = (wide(key), wide(value));
        let mut size = 0u32;
        // SAFETY: valid NUL-terminated names; the first call only measures, the second fills a
        // buffer of the measured size.
        unsafe {
            if RegGetValueW(root(base), key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(),
                std::ptr::null_mut(), &mut size) != ERROR_SUCCESS {
                return None;
            }
            let mut buffer = vec![0u16; size as usize / 2 + 1];
            if RegGetValueW(root(base), key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(), &mut size) != ERROR_SUCCESS {
                return None;
            }
            Some(super::text(&buffer))
        }
    }

    pub fn subkeys(base: Root, key: &str) -> Vec<String> {
        let key = wide(key);
        let mut handle: HKEY = std::ptr::null_mut();
        let mut names = Vec::new();
        // SAFETY: the handle is opened read-only, enumerated with a fixed buffer and closed.
        unsafe {
            if RegOpenKeyExW(root(base), key.as_ptr(), 0, KEY_READ, &mut handle) != ERROR_SUCCESS {
                return names;
            }
            for index in 0.. {
                let mut name = [0u16; 256];
                let mut length = name.len() as u32;
                let status = RegEnumKeyExW(handle, index, name.as_mut_ptr(), &mut length, std::ptr::null(),
                    std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
                if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
                    break;
                }
                names.push(super::text(&name[..length as usize]));
            }
            RegCloseKey(handle);
        }
        names
    }
}
