//! An adapter of Wintun, the interface for tunnels on Windows, by its name.
//!
//! Whoever has the right to makes the adapter ([`Adapter::create`]), which is
//! there for as long as it is kept. A process with the same right takes it by
//! its name ([`Wintun::attach`]) and gives it back; what it is sent meanwhile
//! is lost.

use std::ffi::{c_void, CStr};
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::ops::Range;
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NO_MORE_ITEMS, HANDLE,
    HMODULE, INVALID_HANDLE_VALUE, NO_ERROR, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, ADDRESS_FAMILY, AF_INET, AF_INET6,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    RegisterWaitForSingleObject, UnregisterWaitEx, INFINITE, WT_EXECUTEINWAITTHREAD,
};

use super::{Device, Offload};

/// How much of the packets may wait, either way: a power of two, and the
/// system keeps all of it in memory.
const RING: u32 = 2 << 20;

type Handle = *mut c_void;

/// Wintun's library.
struct Library {
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle,
    open: unsafe extern "system" fn(PCWSTR) -> Handle,
    close: unsafe extern "system" fn(Handle),
    luid: unsafe extern "system" fn(Handle, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(Handle, u32) -> Handle,
    end: unsafe extern "system" fn(Handle),
    arrived: unsafe extern "system" fn(Handle) -> HANDLE,
    receive: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Handle, *const u8),
    allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    send: unsafe extern "system" fn(Handle, *const u8),
}

impl Library {
    /// The library, loaded once and for good.
    fn get() -> io::Result<&'static Self> {
        static LIBRARY: OnceLock<Library> = OnceLock::new();
        if let Some(library) = LIBRARY.get() {
            return Ok(library);
        }
        let library = Self::load()?;
        Ok(LIBRARY.get_or_init(|| library))
    }

    fn load() -> io::Result<Self> {
        let name = wide("wintun.dll");
        // From the program's own folder and nowhere else: who can put a file
        // elsewhere may have less rights than the program.
        let from = LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
        // SAFETY: a string that ends, and lives until the call returns.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), from) };
        if module.is_null() {
            let error = io::Error::last_os_error();
            return Err(io::Error::other(format!(
                "wintun.dll cannot be loaded: {error}"
            )));
        }
        // SAFETY: the module is never let go of, and each field has the type
        // that Wintun's header gives the function of this name.
        unsafe {
            Ok(Self {
                create: function(module, c"WintunCreateAdapter")?,
                open: function(module, c"WintunOpenAdapter")?,
                close: function(module, c"WintunCloseAdapter")?,
                luid: function(module, c"WintunGetAdapterLUID")?,
                start: function(module, c"WintunStartSession")?,
                end: function(module, c"WintunEndSession")?,
                arrived: function(module, c"WintunGetReadWaitEvent")?,
                receive: function(module, c"WintunReceivePacket")?,
                release: function(module, c"WintunReleaseReceivePacket")?,
                allocate: function(module, c"WintunAllocateSendPacket")?,
                send: function(module, c"WintunSendPacket")?,
            })
        }
    }
}

/// The function `name` of the module.
///
/// # Safety
/// `F` is the function's type, and not used once the module is let go of.
unsafe fn function<F: Copy>(module: HMODULE, name: &CStr) -> io::Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    // SAFETY: the module is loaded and the name ends. What is found is as
    // large as `F`, a pointer to a function too.
    unsafe {
        let found = GetProcAddress(module, name.as_ptr().cast());
        let found = found.ok_or_else(io::Error::last_os_error)?;
        Ok(std::mem::transmute_copy(&found))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn done(status: WIN32_ERROR) -> io::Result<()> {
    if status == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn is(error: &io::Error, code: WIN32_ERROR) -> bool {
    error.raw_os_error() == Some(code as i32)
}

/// A number that is always the same for a name: Windows tells the networks it
/// knows by the number of their adapter, and has a new one each time without.
fn number(name: &str) -> GUID {
    let hash = |start: u64| {
        name.bytes().fold(start, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
    };
    let (one, two) = (hash(0xcbf2_9ce4_8422_2325), hash(0x6c62_272e_07bb_0142));
    GUID::from_u128((u128::from(one) << 64) | u128::from(two))
}

/// An adapter. One that was made here is gone when this is dropped.
pub struct Adapter {
    library: &'static Library,
    handle: Handle,
}

// SAFETY: a handle is a number, and Wintun lets any thread use it.
unsafe impl Send for Adapter {}
// SAFETY: the same, several threads at once.
unsafe impl Sync for Adapter {}

impl Adapter {
    /// Makes the adapter `name`, shown as a tunnel of `kind`.
    ///
    /// # Errors
    /// What the system says, without the rights of an administrator for one.
    pub fn create(name: &str, kind: &str) -> io::Result<Self> {
        let library = Library::get()?;
        let (wide_name, kind, number) = (wide(name), wide(kind), number(name));
        // SAFETY: strings that end, and a number, which live until the call
        // returns.
        Self::new(library, unsafe {
            (library.create)(wide_name.as_ptr(), kind.as_ptr(), &raw const number)
        })
    }

    /// The adapter `name`, which somebody made.
    ///
    /// # Errors
    /// `NotFound` when there is no such adapter, and what else the system
    /// says.
    pub fn open(name: &str) -> io::Result<Self> {
        let library = Library::get()?;
        let name = wide(name);
        // SAFETY: a string that ends, and lives until the call returns.
        Self::new(library, unsafe { (library.open)(name.as_ptr()) })
    }

    fn new(library: &'static Library, handle: Handle) -> io::Result<Self> {
        if handle.is_null() {
            let error = io::Error::last_os_error();
            if is(&error, ERROR_NOT_FOUND) || is(&error, ERROR_FILE_NOT_FOUND) {
                return Err(io::ErrorKind::NotFound.into());
            }
            return Err(error);
        }
        Ok(Self { library, handle })
    }

    /// Gives the adapter an address of its own, at once.
    ///
    /// # Errors
    /// What the system says.
    pub fn add_address(&self, address: IpAddr) -> io::Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: the calls fill and read the row, whose address is of the
        // family it says.
        unsafe {
            InitializeUnicastIpAddressEntry(&raw mut row);
            (self.library.luid)(self.handle, &raw mut row.InterfaceLuid);
            match address {
                IpAddr::V4(address) => {
                    row.Address.Ipv4.sin_family = AF_INET;
                    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
                    row.OnLinkPrefixLength = 32;
                }
                IpAddr::V6(address) => {
                    row.Address.Ipv6.sin6_family = AF_INET6;
                    row.Address.Ipv6.sin6_addr.u.Byte = address.octets();
                    row.OnLinkPrefixLength = 128;
                }
            }
            row.DadState = IpDadStatePreferred;
            done(CreateUnicastIpAddressEntry(&raw const row))
        }
    }

    /// Sets the largest packet of the adapter, for both families.
    ///
    /// # Errors
    /// What the system says. A family it does not have is none.
    pub fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        for family in [AF_INET, AF_INET6] {
            let mut row = match self.interface(family) {
                Err(error) if is(&error, ERROR_NOT_FOUND) => continue,
                row => row?,
            };
            row.NlMtu = mtu;
            // The system refuses the row it gave with anything else here.
            row.SitePrefixLength = 0;
            // SAFETY: the call reads the row.
            done(unsafe { SetIpInterfaceEntry(&raw mut row) })?;
        }
        Ok(())
    }

    fn interface(&self, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: the calls fill the row.
        unsafe {
            InitializeIpInterfaceEntry(&raw mut row);
            (self.library.luid)(self.handle, &raw mut row.InterfaceLuid);
            row.Family = family;
            done(GetIpInterfaceEntry(&raw mut row))?;
        }
        Ok(row)
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and this is its last use.
        unsafe { (self.library.close)(self.handle) };
    }
}

/// Who waits for a packet.
type Waiting = Mutex<Option<Waker>>;

fn lock(waiting: &Waiting) -> MutexGuard<'_, Option<Waker>> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An adapter whose packets are taken here.
pub struct Wintun {
    adapter: Adapter,
    session: Handle,
    wait: HANDLE,
    waiting: Box<Waiting>,
    mtu: usize,
}

// SAFETY: Wintun lets any thread use a session.
unsafe impl Send for Wintun {}
// SAFETY: the same, several threads at once.
unsafe impl Sync for Wintun {}

impl Wintun {
    /// Takes the packets of the adapter `name`, which is there already.
    ///
    /// # Errors
    /// `NotFound` when there is no such adapter, and what else the system
    /// says: while somebody has it, for one.
    pub fn attach(name: &str) -> io::Result<Self> {
        let adapter = Adapter::open(name)?;
        let mtu = adapter.interface(AF_INET)?.NlMtu as usize;
        let library = adapter.library;
        // SAFETY: the adapter is open, and the size is one that Wintun takes.
        let session = unsafe { (library.start)(adapter.handle, RING) };
        if session.is_null() {
            return Err(io::Error::last_os_error());
        }
        let waiting = Box::new(Waiting::default());
        let mut wait = null_mut();
        // SAFETY: the event is the session's, and what `arrived` is given
        // stays where it is until the wait is over.
        let registered = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait,
                (library.arrived)(session),
                Some(arrived),
                (&raw const *waiting).cast(),
                INFINITE,
                WT_EXECUTEINWAITTHREAD,
            )
        };
        if registered == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: the session is open, and this is its last use.
            unsafe { (library.end)(session) };
            return Err(error);
        }
        Ok(Self {
            adapter,
            session,
            wait,
            waiting,
            mtu,
        })
    }

    /// The largest packet of the interface.
    #[must_use]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Puts the next packet behind what is in `buffer`, and says whether
    /// there was one.
    fn receive(&self, buffer: &mut BytesMut) -> io::Result<bool> {
        let library = self.adapter.library;
        loop {
            let mut size = 0;
            // SAFETY: the session is open. The packet is as long as the call
            // says, and stays until it is let go of.
            unsafe {
                let packet = (library.receive)(self.session, &raw mut size);
                if packet.is_null() {
                    let error = io::Error::last_os_error();
                    return if is(&error, ERROR_NO_MORE_ITEMS) {
                        Ok(false)
                    } else {
                        Err(error)
                    };
                }
                let fits = size as usize <= self.mtu;
                if fits {
                    buffer.extend_from_slice(std::slice::from_raw_parts(packet, size as usize));
                }
                (library.release)(self.session, packet);
                // One that is larger than the interface had it is lost.
                if fits {
                    return Ok(true);
                }
            }
        }
    }
}

/// Wakes who waits. The system calls it when packets have come.
unsafe extern "system" fn arrived(waiting: *mut c_void, _timed_out: bool) {
    // SAFETY: it is what `attach` gave with the wait, which is not over.
    let waiting = unsafe { &*waiting.cast::<Waiting>() };
    let waker = lock(waiting).take();
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl Device for Wintun {
    fn room(&self) -> usize {
        self.mtu
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<Range<usize>>> {
        let start = buffer.len();
        if !self.receive(buffer)? {
            *lock(&self.waiting) = Some(cx.waker().clone());
            // What came just before that woke nobody.
            if !self.receive(buffer)? {
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(start..buffer.len()))
    }

    fn read_now(&self, buffer: &mut BytesMut) -> Option<Range<usize>> {
        let start = buffer.len();
        let came = self.receive(buffer).unwrap_or(false);
        came.then(|| start..buffer.len())
    }

    fn write(
        &self,
        headers: &[u8],
        payload: &[IoSlice<'_>],
        _offload: Option<Offload>,
    ) -> io::Result<()> {
        let library = self.adapter.library;
        let size = payload
            .iter()
            .fold(headers.len(), |size, part| size + part.len());
        let size = u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: the session is open, and the parts are together as long as
        // the packet that is asked for.
        unsafe {
            let packet = (library.allocate)(self.session, size);
            if packet.is_null() {
                let error = io::Error::last_os_error();
                return Err(if is(&error, ERROR_BUFFER_OVERFLOW) {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    error
                });
            }
            let mut to = packet;
            for part in std::iter::once(headers).chain(payload.iter().map(|part| &**part)) {
                std::ptr::copy_nonoverlapping(part.as_ptr(), to, part.len());
                to = to.add(part.len());
            }
            (library.send)(self.session, packet);
        }
        Ok(())
    }
}

impl Drop for Wintun {
    fn drop(&mut self) {
        // SAFETY: both are open, and this is their last use. The first call
        // returns once `arrived` has, and it is not called again.
        unsafe {
            UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE);
            (self.adapter.library.end)(self.session);
        }
    }
}
