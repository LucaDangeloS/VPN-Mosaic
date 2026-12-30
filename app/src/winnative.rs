//! Small Windows APIs the desktop app calls directly: Credential Manager (saved VPN passwords),
//! the per-user Run key (start with Windows), the light or dark mode of Windows, the TCP connection table (recent destinations) and
//! a per-installation mutex (one running app). No PowerShell, no elevation.

use std::net::Ipv4Addr;
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, NO_ERROR},
    NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS},
    Networking::WinSock::AF_INET,
    Security::Credentials::{CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC},
    System::Threading::{CreateMutexW, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION},
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

/// Generic credentials of the signed-in Windows user, persisted on this PC only.
pub mod credentials {
    use super::*;

    /// The saved username and secret, None when there is none. The copy is the caller's to drop.
    pub fn read(target: &str) -> Result<Option<(String, String)>, String> {
        let name = wide(target);
        let mut credential: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated name; on success the API allocates the record, freed below.
        unsafe {
            if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
                let error = GetLastError();
                return if error == ERROR_NOT_FOUND { Ok(None) } else { Err(format!("Credential Manager error {error}.")) };
            }
            let size = (*credential).CredentialBlobSize as usize;
            let blob = std::slice::from_raw_parts_mut((*credential).CredentialBlob, size);
            let words: Vec<u16> = blob.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let secret = String::from_utf16(&words).map_err(|_| "The saved password is unreadable.".to_string());
            blob.fill(0);
            let user = (*credential).UserName;
            let username = if user.is_null() {
                String::new()
            } else {
                let length = (0..).take_while(|&index| *user.add(index) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(user, length))
            };
            CredFree(credential.cast());
            secret.map(|secret| Some((username, secret)))
        }
    }

    pub fn write(target: &str, username: &str, secret: &str) -> Result<(), String> {
        let mut name = wide(target);
        let mut user = wide(username);
        let mut blob: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: name.as_mut_ptr(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: every pointer refers to a live, NUL-terminated (or sized) buffer for the call.
        let written = unsafe { CredWriteW(&credential, 0) } != 0;
        let error = if written { 0 } else { unsafe { GetLastError() } };
        blob.fill(0);
        if written { Ok(()) } else { Err(format!("Credential Manager error {error}.")) }
    }

    /// Removes the credential; a missing one is not an error.
    pub fn delete(target: &str) -> Result<(), String> {
        let name = wide(target);
        // SAFETY: valid NUL-terminated name.
        unsafe {
            if CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) == 0 {
                let error = GetLastError();
                if error != ERROR_NOT_FOUND {
                    return Err(format!("Credential Manager error {error}."));
                }
            }
        }
        Ok(())
    }

    pub fn exists(target: &str) -> bool {
        matches!(read(target), Ok(Some(_)))
    }
}

/// HKCU\Software\Microsoft\Windows\CurrentVersion\Run: starts the app at sign-in.
pub mod startup {
    use super::wide;
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ},
    };

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    pub fn get(name: &str) -> Option<String> {
        crate::winroutes::registry::string(crate::winroutes::registry::Root::CurrentUser, RUN, name)
    }

    pub fn set(name: &str, command: &str) -> Result<(), String> {
        let (key, value, data) = (wide(RUN), wide(name), wide(command));
        // SAFETY: NUL-terminated strings; the size includes the terminator, in bytes.
        let status = unsafe {
            RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
        };
        if status == ERROR_SUCCESS { Ok(()) } else { Err(format!("Could not register the app to start with Windows (error {status}).")) }
    }

    pub fn clear(name: &str) -> Result<(), String> {
        let (key, value) = (wide(RUN), wide(name));
        // SAFETY: NUL-terminated strings.
        let status = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("Could not stop the app from starting with Windows (error {status})."))
        }
    }
}

/// The light or dark mode chosen in Windows Settings for apps.
pub mod appearance {
    use super::wide;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, WAIT_OBJECT_0},
        System::{
            Registry::{
                RegCloseKey, RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, RRF_RT_REG_DWORD,
            },
            Threading::{CreateEventW, WaitForSingleObject, INFINITE},
        },
    };

    pub const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    /// Windows without the value is light.
    pub fn dark(key: &str) -> bool {
        let (key, value) = (wide(key), wide("AppsUseLightTheme"));
        let (mut light, mut size) = (1u32, size_of::<u32>() as u32);
        // SAFETY: NUL-terminated names; the buffer and its size match.
        let status = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&raw mut light).cast(), &mut size)
        };
        status == ERROR_SUCCESS && light == 0
    }

    /// Reports the mode now and at every change, sleeping in between, until `changed` returns false.
    pub fn watch(key: &str, mut changed: impl FnMut(bool) -> bool) {
        let name = wide(key);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: the key and the event are used by this thread only and closed at the end; the
        // notification is asked for before each read, so no change falls in between.
        unsafe {
            if RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, KEY_NOTIFY, &mut handle) != ERROR_SUCCESS {
                changed(dark(key));
                return;
            }
            let event = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
            let mut last = None;
            while !event.is_null() && RegNotifyChangeKeyValue(handle, 0, REG_NOTIFY_CHANGE_LAST_SET, event, 1) == ERROR_SUCCESS {
                let now = dark(key);
                if last.replace(now) != Some(now) && !changed(now) {
                    break;
                }
                if WaitForSingleObject(event, INFINITE) != WAIT_OBJECT_0 {
                    break;
                }
            }
            if !event.is_null() {
                CloseHandle(event);
            }
            RegCloseKey(handle);
        }
    }
}

/// An established IPv4 TCP connection of any local process.
pub struct Flow {
    pub remote: Ipv4Addr,
    pub port: u16,
    pub pid: u32,
    pub local_port: u16,
}

pub fn tcp_flows() -> Result<Vec<Flow>, String> {
    let mut size = 0u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        // SAFETY: the buffer (u64 for alignment) holds `size` bytes; the API reports the size it needs.
        let status = unsafe {
            GetExtendedTcpTable(if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() },
                &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        };
        if status == ERROR_INSUFFICIENT_BUFFER {
            buffer = vec![0u64; (size as usize).div_ceil(8) + 64];
            size = (buffer.len() * 8) as u32;
            continue;
        }
        if status != NO_ERROR {
            return Err(format!("Could not read the Windows connection table (error {status})."));
        }
        if buffer.is_empty() {
            return Ok(Vec::new());
        }
        // SAFETY: MIB_TCPTABLE_OWNER_PID: a u32 count, then that many rows (4-byte aligned).
        let flows = unsafe {
            let base = buffer.as_ptr().cast::<u8>();
            let count = *base.cast::<u32>() as usize;
            let rows = std::slice::from_raw_parts(base.add(4).cast::<MIB_TCPROW_OWNER_PID>(), count);
            rows.iter().filter(|row| row.dwState == MIB_TCP_STATE_ESTAB as u32).map(|row| Flow {
                remote: Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                port: u16::from_be(row.dwRemotePort as u16),
                local_port: u16::from_be(row.dwLocalPort as u16),
                pid: row.dwOwningPid,
            }).collect()
        };
        return Ok(flows);
    }
    Err("The Windows connection table kept growing.".into())
}

/// The executable name of a process (msedge.exe), when this user may query it.
pub fn process_name(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return Some("System".into());
    }
    // SAFETY: limited query rights; the handle is closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut path = [0u16; 1024];
        let mut length = path.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length) != 0;
        CloseHandle(handle);
        if !ok {
            return None;
        }
        let full = String::from_utf16_lossy(&path[..length as usize]);
        full.rsplit('\\').next().map(str::to_owned)
    }
}

/// Holds a named mutex for the life of the process. False when another process already holds it.
pub fn first_instance(name: &str) -> bool {
    let name = wide(&format!("Local\\{name}"));
    // SAFETY: the handle is intentionally leaked: the mutex lives as long as the process.
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        !handle.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn credentials_round_trip_and_delete() {
        let target = format!("VPNMosaic/test/{}", std::process::id());
        super::credentials::write(&target, "tester", "pässword 1").unwrap();
        assert_eq!(super::credentials::read(&target).unwrap(), Some(("tester".to_owned(), "pässword 1".to_owned())));
        super::credentials::delete(&target).unwrap();
        assert_eq!(super::credentials::read(&target).unwrap(), None);
        super::credentials::delete(&target).unwrap();
    }

    #[test]
    fn follows_the_windows_light_or_dark_mode() {
        use windows_sys::Win32::System::Registry::{RegDeleteKeyW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_DWORD};
        // A key of its own: the real one would change the user's desktop.
        let key = format!(r"Software\VPNMosaicTest{}", std::process::id());
        let set = |light: u32| unsafe {
            let (key, value) = (super::wide(&key), super::wide("AppsUseLightTheme"));
            assert_eq!(RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), REG_DWORD, (&raw const light).cast(), 4), 0);
        };
        assert!(!super::appearance::dark(&key));
        set(1);
        let (sender, seen) = std::sync::mpsc::channel();
        let watched = key.clone();
        let watcher = std::thread::spawn(move || {
            let mut left = 3;
            super::appearance::watch(&watched, |dark| { sender.send(dark).unwrap(); left -= 1; left > 0 });
        });
        let next = || seen.recv_timeout(std::time::Duration::from_secs(10));
        let mut modes = vec![next()];
        for light in [0, 1] {
            set(light);
            modes.push(next());
        }
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, super::wide(&key).as_ptr()) };
        assert_eq!(modes, [Ok(false), Ok(true), Ok(false)]);
        watcher.join().unwrap();
    }

    #[test]
    fn reads_the_connection_table() {
        assert!(super::tcp_flows().is_ok());
        assert!(super::process_name(std::process::id()).is_some_and(|name| name.to_ascii_lowercase().ends_with(".exe")));
    }
}
