//! Local named pipes with overlapped I/O, so one thread can read while another writes.
//! Used between the app and its elevated native session, and between the app and the broker.

use std::{
    io::{Read, Write},
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT, LocalFree,
    },
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{CreateEventW, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION},
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};

type Result<T> = std::result::Result<T, String>;

/// FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE (0x4): what a client
/// needs. The broker's access rules grant interactive users exactly this.
const CLIENT_ACCESS: u32 = 0x12019b;

struct Handle(HANDLE);

// SAFETY: kernel handles may be used from any thread; overlapped I/O keeps operations independent.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: owned handle.
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn event() -> Result<Handle> {
    // SAFETY: manual-reset, unnamed event.
    let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if handle.is_null() {
        return Err("Could not create an event.".into());
    }
    Ok(Handle(handle))
}

/// One end of a connected pipe. Clones share the handle; each operation has its own event.
#[derive(Clone)]
pub struct Pipe {
    handle: Arc<Handle>,
}

impl Pipe {
    fn overlapped_io(&self, write: bool, buffer: *mut u8, length: usize, timeout: Option<Duration>) -> std::io::Result<usize> {
        let event = event().map_err(std::io::Error::other)?;
        // SAFETY: the OVERLAPPED and buffer live until the operation completed or was cancelled.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        let length = length.min(u32::MAX as usize) as u32;
        let started = unsafe {
            if write {
                WriteFile(self.handle.0, buffer, length, std::ptr::null_mut(), &mut overlapped)
            } else {
                ReadFile(self.handle.0, buffer, length, std::ptr::null_mut(), &mut overlapped)
            }
        };
        if started == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            if error != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(error as i32));
            }
        }
        let wait = timeout.map(|timeout| timeout.as_millis().min(u32::MAX as u128 - 1) as u32).unwrap_or(u32::MAX);
        if unsafe { WaitForSingleObject(event.0, wait) } == WAIT_TIMEOUT {
            unsafe { CancelIoEx(self.handle.0, &overlapped) };
            let mut done = 0u32;
            unsafe { GetOverlappedResult(self.handle.0, &overlapped, &mut done, 1) };
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let mut done = 0u32;
        if unsafe { GetOverlappedResult(self.handle.0, &overlapped, &mut done, 1) } == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            return Err(std::io::Error::from_raw_os_error(error as i32));
        }
        Ok(done as usize)
    }

    /// The executable of the process at the other end.
    pub fn peer_image(&self, server_side: bool) -> Result<String> {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle.
        let ok = unsafe {
            if server_side {
                GetNamedPipeClientProcessId(self.handle.0, &mut pid)
            } else {
                GetNamedPipeServerProcessId(self.handle.0, &mut pid)
            }
        };
        if ok == 0 {
            return Err("Could not identify the other end of the pipe.".into());
        }
        process_image(pid)
    }

    pub fn raw(&self) -> HANDLE {
        self.handle.0
    }

    /// Reads one line (without the newline), up to `limit` bytes; None at the end of the stream.
    pub fn read_line(&mut self, pending: &mut Vec<u8>, limit: usize) -> std::io::Result<Option<String>> {
        loop {
            if let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = pending.drain(..=end).collect();
                return Ok(Some(String::from_utf8_lossy(&line[..line.len() - 1]).trim_end_matches('\r').to_owned()));
            }
            if pending.len() > limit {
                return Err(std::io::Error::other("A pipe message is too long."));
            }
            let mut chunk = [0u8; 4096];
            let count = self.read(&mut chunk)?;
            if count == 0 {
                return Ok(None);
            }
            pending.extend_from_slice(&chunk[..count]);
        }
    }
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.overlapped_io(false, buffer.as_mut_ptr(), buffer.len(), None)
    }
}

impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.overlapped_io(true, buffer.as_ptr() as *mut u8, buffer.len(), Some(Duration::from_secs(30)))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn process_image(pid: u32) -> Result<String> {
    // SAFETY: limited query rights; the handle is closed by Handle.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err("Could not open the process at the other end of the pipe.".into());
    }
    let process = Handle(process);
    let mut buffer = [0u16; 1024];
    let mut length = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err("Could not read the path of the process at the other end of the pipe.".into());
    }
    Ok(String::from_utf16_lossy(&buffer[..length as usize]))
}

pub fn same_file(a: &str, b: &std::path::Path) -> bool {
    let normalize = |text: &str| text.trim_start_matches(r"\\?\").replace('/', "\\").to_lowercase();
    normalize(a) == normalize(&b.to_string_lossy())
}

/// A pipe server waiting for exactly one client.
pub struct Server {
    pipe: Pipe,
}

impl Server {
    /// `sddl` restricts who may connect; None keeps the default (creator, SYSTEM, Administrators).
    pub fn create(name: &str, sddl: Option<&str>, first: bool) -> Result<Self> {
        let path = wide(&format!(r"\\.\pipe\{name}"));
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut attributes: SECURITY_ATTRIBUTES = unsafe { std::mem::zeroed() };
        attributes.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
        if let Some(sddl) = sddl {
            let text = wide(sddl);
            // SAFETY: valid SDDL string; the descriptor is freed with LocalFree below.
            if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut()) } == 0 {
                return Err("Could not build the pipe's access rules.".into());
            }
            attributes.lpSecurityDescriptor = descriptor;
        }
        let flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: valid arguments; the handle is owned by Handle.
        let handle = unsafe {
            CreateNamedPipeW(path.as_ptr(), flags, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                if first { 1 } else { 255 }, 65536, 65536, 0, if sddl.is_some() { &attributes } else { std::ptr::null() })
        };
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as _) };
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!("Could not create the pipe {name} (error {}).", unsafe { GetLastError() }));
        }
        Ok(Self { pipe: Pipe { handle: Arc::new(Handle(handle)) } })
    }

    /// Waits for the client; `keep_waiting` is asked every half second and can give up.
    pub fn accept(self, timeout: Option<Duration>, keep_waiting: &dyn Fn() -> bool) -> Result<Pipe> {
        let event = event()?;
        // SAFETY: as in overlapped_io.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        let handle = self.pipe.handle.0;
        if unsafe { ConnectNamedPipe(handle, &mut overlapped) } == 0 {
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => return Ok(self.pipe),
                ERROR_IO_PENDING => (),
                error => return Err(format!("The pipe could not accept a connection (error {error}).")),
            }
        }
        let started = Instant::now();
        loop {
            if unsafe { WaitForSingleObject(event.0, 500) } == WAIT_OBJECT_0 {
                let mut done = 0u32;
                if unsafe { GetOverlappedResult(handle, &overlapped, &mut done, 0) } == 0 {
                    return Err("The pipe connection failed.".into());
                }
                return Ok(self.pipe);
            }
            if !keep_waiting() || timeout.is_some_and(|timeout| started.elapsed() > timeout) {
                unsafe { CancelIoEx(handle, &overlapped) };
                let mut done = 0u32;
                unsafe { GetOverlappedResult(handle, &overlapped, &mut done, 1) };
                return Err("timeout".into());
            }
        }
    }
}

/// Connects to a pipe. `identify_only` keeps the server from acting with this process's
/// rights (it can identify, not impersonate): used by elevated processes towards user pipes.
pub fn connect(name: &str, identify_only: bool, timeout: Duration) -> Result<Pipe> {
    let path = wide(&format!(r"\\.\pipe\{name}"));
    let started = Instant::now();
    loop {
        let flags = FILE_FLAG_OVERLAPPED | if identify_only { SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION } else { 0 };
        // SAFETY: valid path; the handle is owned by Handle.
        let handle = unsafe {
            CreateFileW(path.as_ptr(), CLIENT_ACCESS, 0, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut())
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(Pipe { handle: Arc::new(Handle(handle)) });
        }
        let error = unsafe { GetLastError() };
        if started.elapsed() > timeout {
            return Err(format!("Could not connect to {name} (error {error})."));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// True when a pipe server with this name exists right now.
pub fn exists(name: &str) -> bool {
    let path = wide(&format!(r"\\.\pipe\{name}"));
    // SAFETY: valid path; only attributes are queried.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(path.as_ptr()) != u32::MAX }
}

/// A random pipe name for one session: vpnrelay-<32 hex digits>.
pub fn random_name() -> Result<String> {
    Ok(format!("vpnrelay-{}", super::netcfg::ring_random()?.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

pub fn valid_session_name(name: &str) -> bool {
    name.len() == 41 && name.starts_with("vpnrelay-") && name[9..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_of_a_restricted_pipe_can_talk_but_not_serve_it() {
        let name = random_name().unwrap();
        // The broker's rules, for this user only (no administrator or SYSTEM entry to fall back on).
        let sddl = "D:P(A;;0x12019b;;;IU)";
        let server = Server::create(&name, Some(sddl), false).unwrap();
        let client = std::thread::spawn({
            let name = name.clone();
            move || connect(&name, false, Duration::from_secs(5)).map(|mut pipe| pipe.write_all(b"hi\n").is_ok())
        });
        let mut pipe = server.accept(Some(Duration::from_secs(5)), &|| true).unwrap();
        assert_eq!(pipe.read_line(&mut Vec::new(), 64).unwrap().as_deref(), Some("hi"));
        assert!(client.join().unwrap().unwrap());
        assert!(Server::create(&name, Some(sddl), false).is_err());
    }

    #[test]
    fn session_pipes_round_trip_lines_in_both_directions() {
        let name = random_name().unwrap();
        assert!(valid_session_name(&name));
        assert!(!valid_session_name("vpnrelay-../../x"));
        let server = Server::create(&name, None, true).unwrap();
        // A second server with the same name is refused while the first exists.
        assert!(Server::create(&name, None, true).is_err());
        let client_name = name.clone();
        let client = std::thread::spawn(move || {
            let mut pipe = connect(&client_name, true, Duration::from_secs(5)).unwrap();
            let mut pending = Vec::new();
            let line = pipe.read_line(&mut pending, 1024).unwrap();
            pipe.write_all(b"pong\n").unwrap();
            line
        });
        let mut pipe = server.accept(Some(Duration::from_secs(5)), &|| true).unwrap();
        let image = pipe.peer_image(true).unwrap();
        assert!(same_file(&image, &std::env::current_exe().unwrap()));
        pipe.write_all(b"ping\n").unwrap();
        let mut pending = Vec::new();
        assert_eq!(pipe.read_line(&mut pending, 1024).unwrap().as_deref(), Some("pong"));
        assert_eq!(client.join().unwrap().as_deref(), Some("ping"));
        assert_eq!(pipe.read_line(&mut pending, 1024).unwrap(), None);
    }
}
