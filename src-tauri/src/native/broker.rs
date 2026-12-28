//! The VPNMosaic helper service (`vpnmosaic.exe --broker`), installed only with a per-machine
//! installation under Program Files. It starts the elevated half of a session without a UAC
//! prompt, and only ever runs files from its own (administrator-only) folder:
//!   - native: `vpnmosaic.exe --native-session <pipe>` as LocalSystem;
//!   - wsl: `helpers\session.ps1 -Session <folder>` with the caller's own administrator token
//!     (the session talks to the caller's WSL, which LocalSystem cannot reach);
//!   - cleanup: `helpers\cleanup.ps1 -Run` with that same token.
//! Callers must be the VPNMosaic executable of this installation, and session folders must be the
//! caller's own, without junctions or links on the way.
//!
//! Anything the user's other programs can write must not steer the elevated scripts:
//!   - they get a rebuilt environment, because HKCU\Environment can hold COR_PROFILER or
//!     PSModulePath, which load the user's code into PowerShell (`clean_environment`);
//!   - they get a handle to the caller's own unelevated token and use session folders only while
//!     impersonating it, so swapping a folder for a link gains nothing (`Invoke-AsUser`).

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde::Deserialize;
use serde_json::{json, Value};
use windows_sys::{
    core::PWSTR,
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, SetHandleInformation, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
            ERROR_SERVICE_EXISTS, HANDLE, HANDLE_FLAG_INHERIT,
        },
        Security::{
            CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, GetTokenInformation, RevertToSelf, SecurityImpersonation,
            TokenElevationType, TokenElevationTypeDefault, TokenElevationTypeFull, TokenElevationTypeLimited, TokenLinkedToken,
            TokenPrimary, WinBuiltinAdministratorsSid, TOKEN_ALL_ACCESS, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, SECURITY_MAX_SID_SIZE,
        },
        Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{
            Com::CoTaskMemFree,
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            Pipes::ImpersonateNamedPipeClient,
            Services::{
                ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
                OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
                SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
                SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
                SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
                SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
            },
            Threading::{
                CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentThread, GetExitCodeProcess,
                InitializeProcThreadAttributeList, OpenThreadToken, UpdateProcThreadAttribute, WaitForSingleObject,
                CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTUPINFOEXW, STARTUPINFOW,
            },
        },
        UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY},
    },
};

use super::pipe::{self, Pipe};

type Result<T> = std::result::Result<T, String>;

pub const PIPE: &str = "VPNMosaic.Broker";
const SERVICE: &str = "VPNMosaicBroker";
const IDENTIFIER: &str = "local.vpnrelay.desktop";
/// SYSTEM and Administrators: full access; interactive users: pipe::CLIENT_ACCESS, that is read
/// and write without FILE_CREATE_PIPE_INSTANCE, so they cannot serve this name themselves.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

static STOPPING: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owned handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// ---------------------------------------------------------------- client side (the app)

/// True when the helper service is installed and listening.
pub fn available() -> bool {
    pipe::exists(PIPE)
}

/// Sends one request to the helper and waits for its answer.
pub fn call(request: Value) -> Result<()> {
    let mut pipe = pipe::connect(PIPE, false, Duration::from_secs(3))?;
    pipe.write_all(format!("{request}\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    let answer = pipe.read_line(&mut pending, 8192).map_err(|e| e.to_string())?
        .ok_or("The VPNMosaic helper service closed the connection.")?;
    let answer: Value = serde_json::from_str(&answer).map_err(|e| e.to_string())?;
    match answer.get("error").and_then(Value::as_str) {
        Some(error) => Err(error.to_owned()),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------- service side

fn own_exe() -> Result<PathBuf> {
    std::env::current_exe().map_err(|e| e.to_string())
}

fn program_files() -> Vec<PathBuf> {
    ["ProgramW6432", "ProgramFiles"].iter().filter_map(|name| std::env::var_os(name)).map(PathBuf::from).collect()
}

/// The helper only runs from an administrator-only folder.
fn installed_safely(exe: &Path) -> bool {
    let text = exe.to_string_lossy().to_lowercase();
    program_files().iter().any(|root| {
        let root = root.to_string_lossy().to_lowercase();
        text.starts_with(&format!("{}\\", root.trim_end_matches('\\')))
    })
}

pub fn dispatch() -> i32 {
    let mut name = wide(SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: the table outlives the dispatcher, which returns when the service stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return 1;
    }
    0
}

fn report(state: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 5000 },
    };
    // SAFETY: the handle is set once in service_main before any report.
    unsafe { SetServiceStatus(STATUS_HANDLE, &status) };
}

unsafe extern "system" fn control(code: u32, _kind: u32, _data: *mut std::ffi::c_void, _context: *mut std::ffi::c_void) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOPPING.store(true, Ordering::SeqCst);
        report(SERVICE_STOP_PENDING);
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = wide(SERVICE);
    STATUS_HANDLE = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null());
    if STATUS_HANDLE.is_null() {
        return;
    }
    report(SERVICE_START_PENDING);
    let exe = own_exe().unwrap_or_default();
    if !installed_safely(&exe) {
        report(SERVICE_STOPPED);
        return;
    }
    report(SERVICE_RUNNING);
    while !STOPPING.load(Ordering::SeqCst) {
        let Ok(server) = pipe::Server::create(PIPE, Some(SDDL), false) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        if let Ok(connection) = server.accept(None, &|| !STOPPING.load(Ordering::SeqCst)) {
            let exe = exe.clone();
            std::thread::spawn(move || serve(connection, &exe));
        }
    }
    report(SERVICE_STOPPED);
}

#[derive(Deserialize)]
struct Request {
    action: String,
    #[serde(default)]
    pipe: String,
    #[serde(default)]
    folder: String,
}

fn serve(mut connection: Pipe, exe: &Path) {
    let mut pending = Vec::new();
    let answer = match connection.read_line(&mut pending, 8192) {
        Ok(Some(line)) => match handle(&connection, &line, exe) {
            Ok(()) => json!({ "ok": true }),
            Err(error) => json!({ "error": error }),
        },
        _ => return,
    };
    let _ = connection.write_all(format!("{answer}\n").as_bytes());
}

fn handle(connection: &Pipe, line: &str, exe: &Path) -> Result<()> {
    let request: Request = serde_json::from_str(line).map_err(|_| "Invalid request.".to_owned())?;
    let client = connection.peer_image(true)?;
    if !pipe::same_file(&client, exe) {
        return Err("Only the VPNMosaic app of this installation may use the helper.".into());
    }
    match request.action.as_str() {
        "native" => {
            if !pipe::valid_session_name(&request.pipe) {
                return Err("Invalid session pipe.".into());
            }
            let command = format!("\"{}\" --native-session {}", exe.display(), request.pipe);
            spawn(None, exe, &command, false).map(|_| ())
        }
        "wsl" | "cleanup" => {
            let token = client_token(connection)?;
            let local = local_app_data(token.0)?;
            let root = local.join(IDENTIFIER);
            let helpers = exe.parent().ok_or("Missing installation folder.")?.join("helpers");
            let shell = system_powershell();
            if request.action == "wsl" {
                let folder = PathBuf::from(&request.folder);
                let slot = folder.file_name().and_then(|name| name.to_str())
                    .and_then(super::engine::slot_of).ok_or("Invalid session folder.")?;
                let expected = root.join("sessions").join(format!("vpn{slot}"));
                if !pipe::same_file(&request.folder, &expected) {
                    return Err("The session folder is not the caller's own.".into());
                }
                plain_directories(&local, &expected)?;
                let script = helpers.join("session.ps1");
                let command = format!("\"{}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\" -Session \"{}\" -UserToken {}",
                    shell.display(), script.display(), expected.display(), token.0 as usize);
                let primary = administrator_token(token.0)?;
                spawn(Some((primary.0, token.0)), &shell, &command, false).map(|_| ())
            } else {
                plain_directories(&local, &root)?;
                let script = helpers.join("cleanup.ps1");
                let command = format!("\"{}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\" -Run -Base \"{}\" -Report \"{}\" -UserToken {}",
                    shell.display(), script.display(), local.display(), root.join("cleanup-failed.txt").display(), token.0 as usize);
                let primary = administrator_token(token.0)?;
                match spawn(Some((primary.0, token.0)), &shell, &command, true)? {
                    0 => Ok(()),
                    code => Err(format!("Cleanup did not finish (exit code {code}).")),
                }
            }
        }
        _ => Err("Unknown request.".into()),
    }
}

fn system_powershell() -> PathBuf {
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    system.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Every folder from `base` (exclusive) down to `target` exists, is a real directory and is not
/// a junction or link, so the elevated helper cannot be redirected elsewhere.
fn plain_directories(base: &Path, target: &Path) -> Result<()> {
    let relative = target.strip_prefix(base).map_err(|_| "Invalid session folder.".to_owned())?;
    let mut current = base.to_path_buf();
    let check = |path: &Path| -> Result<()> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: valid path string.
        let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
        if attributes == u32::MAX || attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("The session folder is missing or redirected.".into());
        }
        Ok(())
    };
    check(&current)?;
    for part in relative.components() {
        current.push(part);
        check(&current)?;
    }
    Ok(())
}

fn client_token(connection: &Pipe) -> Result<Owned> {
    // SAFETY: impersonation is reverted before returning; the token handle is owned.
    unsafe {
        if ImpersonateNamedPipeClient(connection.raw()) == 0 {
            return Err("Could not identify the caller.".into());
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, 1, &mut token);
        RevertToSelf();
        if opened == 0 {
            return Err("Could not read the caller's identity.".into());
        }
        Ok(Owned(token))
    }
}

fn local_app_data(token: HANDLE) -> Result<PathBuf> {
    let mut path: PWSTR = std::ptr::null_mut();
    // SAFETY: the returned string is freed with CoTaskMemFree.
    unsafe {
        if SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY as u32, token, &mut path) != 0 || path.is_null() {
            return Err("Could not locate the caller's application data.".into());
        }
        let length = (0..).take_while(|&index| *path.add(index) != 0).count();
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(path, length));
        CoTaskMemFree(path as _);
        Ok(PathBuf::from(text))
    }
}

/// The caller's own full administrator token, without asking: the linked token of a UAC-filtered
/// administrator, or the caller's token when it already is elevated. Standard users have none.
fn administrator_token(token: HANDLE) -> Result<Owned> {
    // SAFETY: plain information queries; returned handles are owned.
    unsafe {
        let mut kind: TOKEN_ELEVATION_TYPE = TokenElevationTypeDefault;
        let mut size = 0u32;
        if GetTokenInformation(token, TokenElevationType, (&mut kind as *mut TOKEN_ELEVATION_TYPE).cast(),
            std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32, &mut size) == 0
        {
            return Err("Could not read the caller's elevation.".into());
        }
        let source = if kind == TokenElevationTypeLimited {
            let mut linked: TOKEN_LINKED_TOKEN = std::mem::zeroed();
            if GetTokenInformation(token, TokenLinkedToken, (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
                std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32, &mut size) == 0
            {
                return Err("standard-user".into());
            }
            Owned(linked.LinkedToken)
        } else {
            let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut sid_size = sid.len() as u32;
            let mut member = 0;
            if kind != TokenElevationTypeFull
                && (CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut sid_size) == 0
                    || CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut member) == 0 || member == 0)
            {
                return Err("standard-user".into());
            }
            Owned(std::ptr::null_mut())
        };
        let from = if source.0.is_null() { token } else { source.0 };
        let mut primary: HANDLE = std::ptr::null_mut();
        if DuplicateTokenEx(from, TOKEN_ALL_ACCESS, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary) == 0 {
            return Err(format!("Could not prepare the caller's administrator token (error {}).", GetLastError()));
        }
        Ok(Owned(primary))
    }
}

/// Variables taken from the user's block: where the profile is, and nothing that loads code.
const USER_VARIABLES: [&str; 7] = ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH"];

/// The environment of an elevated script: the machine's variables (only administrators set those),
/// the few user ones above, and Windows' own PowerShell modules. A CreateProcess block.
fn clean_environment(machine: Vec<(String, String)>, user: Vec<(String, String)>, modules: &Path) -> Vec<u16> {
    let named = |name: &str, list: &[&str]| list.iter().any(|item| item.eq_ignore_ascii_case(name));
    let mut variables: Vec<(String, String)> = machine.into_iter()
        .filter(|(name, _)| !named(name, &USER_VARIABLES) && !name.eq_ignore_ascii_case("PSModulePath"))
        .chain(user.into_iter().filter(|(name, _)| named(name, &USER_VARIABLES)))
        .chain([
            ("PSModulePath".to_owned(), modules.display().to_string()),
            // The cache of module commands otherwise lives in the user's profile.
            ("PSModuleAnalysisCachePath".to_owned(), "NUL".to_owned()),
        ]).collect();
    // CreateProcess expects the block sorted by name, ignoring case.
    variables.sort_by_key(|(name, _)| name.to_uppercase());
    let mut block: Vec<u16> = variables.iter().flat_map(|(name, value)| wide(&format!("{name}={value}"))).collect();
    block.push(0);
    block
}

/// The machine's variables (no token) or a user's complete ones.
fn environment_of(token: HANDLE) -> Result<Vec<(String, String)>> {
    let mut block: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: the block is a list of NUL-terminated strings ending in an empty one, freed below.
    unsafe {
        if CreateEnvironmentBlock(&mut block, token, 0) == 0 || block.is_null() {
            return Err("Could not prepare the elevated helper's environment.".into());
        }
        let mut variables = Vec::new();
        let mut entry = block.cast::<u16>();
        while *entry != 0 {
            let length = (0..).take_while(|&index| *entry.add(index) != 0).count();
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(entry, length));
            // Names like "=C:" are the shell's current folders.
            if let Some((name, value)) = text.split_once('=').filter(|(name, _)| !name.is_empty()) {
                variables.push((name.to_owned(), value.to_owned()));
            }
            entry = entry.add(length + 1);
        }
        DestroyEnvironmentBlock(block);
        Ok(variables)
    }
}

/// Starts a hidden process, as LocalSystem (no tokens) or with the (administrator, caller) tokens:
/// it runs as the first and inherits a handle to the second, and to nothing else. With `wait`,
/// returns its exit code after at most two minutes.
fn spawn(tokens: Option<(HANDLE, HANDLE)>, application: &Path, command: &str, wait: bool) -> Result<u32> {
    let failed = || format!("Could not start the elevated helper (error {}).", unsafe { GetLastError() });
    let folder = application.parent().ok_or("Missing installation folder.")?.to_path_buf();
    let application = wide(&application.to_string_lossy());
    let mut command = wide(command);
    let mut desktop = wide("winsta0\\default");
    // SAFETY: valid buffers for the duration of the calls; returned handles are closed.
    unsafe {
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let created = match tokens {
            None => {
                let mut startup: STARTUPINFOW = std::mem::zeroed();
                startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                CreateProcessW(application.as_ptr(), command.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0,
                    CREATE_NO_WINDOW, std::ptr::null(), std::ptr::null(), &startup, &mut info)
            }
            Some((administrator, caller)) => {
                let environment = clean_environment(environment_of(std::ptr::null_mut())?, environment_of(caller)?, &folder.join("Modules"));
                let folder = wide(&folder.to_string_lossy());
                let mut size = 0usize;
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
                let mut attributes = vec![0u64; size.div_ceil(8)];
                let list = attributes.as_mut_ptr().cast();
                if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
                    return Err(failed());
                }
                let inherited = [caller];
                let mut startup: STARTUPINFOEXW = std::mem::zeroed();
                startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
                startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
                startup.lpAttributeList = list;
                let created = if SetHandleInformation(caller, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) != 0
                    && UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, inherited.as_ptr().cast(),
                        std::mem::size_of_val(&inherited), std::ptr::null_mut(), std::ptr::null()) != 0
                {
                    CreateProcessAsUserW(administrator, application.as_ptr(), command.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 1,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, environment.as_ptr().cast(),
                        folder.as_ptr(), (&startup as *const STARTUPINFOEXW).cast(), &mut info)
                } else {
                    0
                };
                let error = failed();
                DeleteProcThreadAttributeList(list);
                if created == 0 {
                    return Err(error);
                }
                created
            }
        };
        if created == 0 {
            return Err(failed());
        }
        let process = Owned(info.hProcess);
        drop(Owned(info.hThread));
        if !wait {
            return Ok(0);
        }
        WaitForSingleObject(process.0, 120_000);
        let mut code = 1u32;
        GetExitCodeProcess(process.0, &mut code);
        Ok(code)
    }
}

// ---------------------------------------------------------------- install and removal

pub fn install() -> i32 {
    match install_service() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn install_service() -> Result<()> {
    let exe = own_exe()?;
    if !installed_safely(&exe) {
        return Err("The helper service needs VPNMosaic installed for all users (under Program Files).".into());
    }
    let name = wide(SERVICE);
    let display = wide("VPNMosaic helper");
    let path = wide(&format!("\"{}\" --broker", exe.display()));
    // SAFETY: valid strings; handles are closed.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if manager.is_null() {
            return Err("Could not open the service manager (run as administrator).".into());
        }
        let mut service = CreateServiceW(manager, name.as_ptr(), display.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, path.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(),
            std::ptr::null(), std::ptr::null());
        if service.is_null() && GetLastError() == ERROR_SERVICE_EXISTS {
            service = OpenServiceW(manager, name.as_ptr(), SERVICE_ALL_ACCESS);
            if !service.is_null() {
                ChangeServiceConfigW(service, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, path.as_ptr(),
                    std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), display.as_ptr());
            }
        }
        if service.is_null() {
            let error = GetLastError();
            CloseServiceHandle(manager);
            return Err(format!("Could not install the helper service (error {error})."));
        }
        let mut text = wide("Starts VPNMosaic sessions without a Windows approval prompt. Runs only VPNMosaic's own installed files.");
        let description = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
        ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, (&description as *const SERVICE_DESCRIPTIONW).cast());
        let started = StartServiceW(service, 0, std::ptr::null());
        let error = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if started == 0 && error != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("The helper service was installed but did not start (error {error})."));
        }
        let _ = SERVICE_NO_CHANGE;
    }
    Ok(())
}

pub fn remove() -> i32 {
    let name = wide(SERVICE);
    // SAFETY: valid strings; handles are closed.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if manager.is_null() {
            return 1;
        }
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_ALL_ACCESS);
        if service.is_null() {
            let missing = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
            CloseServiceHandle(manager);
            return if missing { 0 } else { 1 };
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(service, SERVICE_CONTROL_STOP, &mut status);
        for _ in 0..50 {
            if windows_sys::Win32::System::Services::QueryServiceStatus(service, &mut status) == 0 || status.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let deleted = DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if deleted == 0 { 1 } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_scripts_never_see_variables_that_load_the_users_code() {
        let list = |items: &[(&str, &str)]| items.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        let block = clean_environment(
            list(&[("SystemRoot", r"C:\Windows"), ("Path", r"C:\Windows\System32"), ("PSModulePath", "machine"), ("USERNAME", "SYSTEM")]),
            list(&[("COR_ENABLE_PROFILING", "1"), ("COR_PROFILER_PATH", r"C:\evil.dll"), ("PSModulePath", "evil"), ("Path", "evil"),
                ("windir", "evil"), ("TEMP", "evil"), ("USERNAME", "ana"), ("LocalAppData", r"C:\Users\ana\AppData\Local")]),
            Path::new(r"C:\ps\Modules"));
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        let text = String::from_utf16(&block).unwrap();
        let entries: Vec<&str> = text.trim_end_matches('\0').split('\0').collect();
        assert_eq!(entries, [r"LocalAppData=C:\Users\ana\AppData\Local", r"Path=C:\Windows\System32", "PSModuleAnalysisCachePath=NUL",
            r"PSModulePath=C:\ps\Modules", r"SystemRoot=C:\Windows", "USERNAME=ana"]);
        assert!(environment_of(std::ptr::null_mut()).unwrap().iter().any(|(name, _)| name.eq_ignore_ascii_case("SystemRoot")));
    }

    #[test]
    fn the_helper_runs_only_from_program_files_and_checks_folders() {
        let root = program_files().into_iter().next().unwrap();
        assert!(installed_safely(&root.join(r"VPNMosaic\vpnmosaic.exe")));
        assert!(!installed_safely(Path::new(r"C:\Users\someone\AppData\Local\VPNMosaic\vpnmosaic.exe")));
        let base = std::env::temp_dir().join(format!("vpnrelay-broker-test-{}", std::process::id()));
        let target = base.join("local.vpnrelay.desktop").join("sessions").join("vpn1");
        std::fs::create_dir_all(&target).unwrap();
        assert!(plain_directories(&base, &target).is_ok());
        assert!(plain_directories(&base, &base.join("missing")).is_err());
        assert!(plain_directories(&base, Path::new(r"C:\Windows")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
