//! Wintun layer-3 adapter, through the signed wintun.dll that the installer places next to
//! VPNMosaic (only its published API is used). Adapters are created per session and disappear
//! with their handle, also when the process dies.

use std::{ffi::c_void, path::Path, sync::Arc};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, GetLastError, FreeLibrary, HANDLE, HMODULE, WAIT_OBJECT_0},
        NetworkManagement::Ndis::NET_LUID_LH,
        System::{
            LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
            Threading::{CreateEventW, SetEvent, WaitForMultipleObjects},
        },
    },
};

type Result<T> = std::result::Result<T, String>;

type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
type CloseAdapter = unsafe extern "system" fn(*mut c_void);
type GetLuid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type StartSession = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type EndSession = unsafe extern "system" fn(*mut c_void);
type ReadEvent = unsafe extern "system" fn(*mut c_void) -> HANDLE;
type Receive = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type Release = unsafe extern "system" fn(*mut c_void, *const u8);
type Allocate = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type Send = unsafe extern "system" fn(*mut c_void, *const u8);

struct Library {
    module: HMODULE,
    create: CreateAdapter,
    close: CloseAdapter,
    luid: GetLuid,
    start: StartSession,
    end: EndSession,
    event: ReadEvent,
    receive: Receive,
    release: Release,
    allocate: Allocate,
    send: Send,
}

// SAFETY: the module handle and function pointers are immutable and Wintun is thread-safe.
unsafe impl std::marker::Send for Library {}
unsafe impl Sync for Library {}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: loaded in load(); nothing uses the functions after the last Arc is gone.
        unsafe { FreeLibrary(self.module) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// wintun.dll next to the running executable.
pub fn library_path() -> Option<std::path::PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.join("wintun.dll"))
}

pub fn available() -> bool {
    library_path().is_some_and(|path| path.is_file())
}

fn load(path: &Path) -> Result<Arc<Library>> {
    let name = wide(&path.to_string_lossy());
    // SAFETY: a full path, so only that file is loaded; its dependencies come from System32.
    let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(format!("Could not load {} (error {}). Reinstall VPNMosaic with the Native Windows backend.", path.display(), unsafe { GetLastError() }));
    }
    macro_rules! function {
        ($name:literal) => {{
            // SAFETY: the name is NUL-terminated; the signature matches wintun.h.
            match unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) } {
                Some(pointer) => unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(pointer) },
                None => {
                    unsafe { FreeLibrary(module) };
                    return Err(format!("wintun.dll has no {}.", $name));
                }
            }
        }};
    }
    Ok(Arc::new(Library {
        module,
        create: function!("WintunCreateAdapter"),
        close: function!("WintunCloseAdapter"),
        luid: function!("WintunGetAdapterLUID"),
        start: function!("WintunStartSession"),
        end: function!("WintunEndSession"),
        event: function!("WintunGetReadWaitEvent"),
        receive: function!("WintunReceivePacket"),
        release: function!("WintunReleaseReceivePacket"),
        allocate: function!("WintunAllocateSendPacket"),
        send: function!("WintunSendPacket"),
    }))
}

pub struct Adapter {
    library: Arc<Library>,
    handle: *mut c_void,
}

// SAFETY: Wintun adapter handles may be used from any thread.
unsafe impl std::marker::Send for Adapter {}
unsafe impl Sync for Adapter {}

/// A stable GUID per connection slot, so Windows keeps one network profile per slot.
fn slot_guid(slot: u16) -> GUID {
    GUID { data1: 0x5650_4e52, data2: 0x656c, data3: 0x6179, data4: [0x80, 0, 0, 0, 0, 0, (slot >> 8) as u8, slot as u8] }
}

impl Adapter {
    pub fn create(slot: u16) -> Result<Self> {
        let library = load(&library_path().ok_or("Could not locate VPNMosaic's folder.")?)?;
        let name = wide(&format!("VPNMosaic vpn{slot}"));
        let kind = wide("VPNMosaic");
        let guid = slot_guid(slot);
        // SAFETY: valid NUL-terminated strings and GUID for the duration of the call.
        let handle = unsafe { (library.create)(name.as_ptr(), kind.as_ptr(), &guid) };
        if handle.is_null() {
            return Err(format!("Could not create the VPN adapter (error {}).", unsafe { GetLastError() }));
        }
        Ok(Self { library, handle })
    }

    pub fn luid(&self) -> NET_LUID_LH {
        // SAFETY: NET_LUID_LH is plain data; the handle is valid.
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        unsafe { (self.library.luid)(self.handle, &mut luid) };
        luid
    }

    pub fn start(&self) -> Result<Session> {
        // SAFETY: valid adapter handle; 4 MiB ring capacity is within Wintun's limits.
        let session = unsafe { (self.library.start)(self.handle, 0x40_0000) };
        if session.is_null() {
            return Err(format!("Could not start the VPN adapter (error {}).", unsafe { GetLastError() }));
        }
        // SAFETY: manual-reset event, unnamed.
        let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        Ok(Session { library: self.library.clone(), session, stop })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: created in create(); closing it removes the adapter with its routes and address.
        unsafe { (self.library.close)(self.handle) };
    }
}

pub struct Session {
    library: Arc<Library>,
    session: *mut c_void,
    stop: HANDLE,
}

// SAFETY: Wintun sessions support one receiving and any number of sending threads.
unsafe impl std::marker::Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    /// The next packet from Windows; None once stop() was called.
    pub fn receive(&self) -> Option<Vec<u8>> {
        loop {
            let mut size = 0u32;
            // SAFETY: valid session; the packet is copied and released at once.
            let packet = unsafe { (self.library.receive)(self.session, &mut size) };
            if !packet.is_null() {
                let data = unsafe { std::slice::from_raw_parts(packet, size as usize) }.to_vec();
                unsafe { (self.library.release)(self.session, packet) };
                return Some(data);
            }
            // ERROR_NO_MORE_ITEMS: wait for the read event (or stop).
            let events = [unsafe { (self.library.event)(self.session) }, self.stop];
            let result = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, u32::MAX) };
            if result != WAIT_OBJECT_0 {
                return None;
            }
        }
    }

    pub fn send(&self, packet: &[u8]) {
        if packet.is_empty() || packet.len() > 0xFFFF {
            return;
        }
        // SAFETY: Wintun allocates exactly packet.len() bytes in its ring, or returns null when
        // the ring is full (the packet is then dropped, like a full NIC queue).
        let slot = unsafe { (self.library.allocate)(self.session, packet.len() as u32) };
        if !slot.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(packet.as_ptr(), slot, packet.len());
                (self.library.send)(self.session, slot);
            }
        }
    }

    pub fn stop(&self) {
        // SAFETY: valid event handle.
        unsafe { SetEvent(self.stop) };
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: started in Adapter::start; no thread receives any more.
        unsafe {
            (self.library.end)(self.session);
            CloseHandle(self.stop);
        }
    }
}
