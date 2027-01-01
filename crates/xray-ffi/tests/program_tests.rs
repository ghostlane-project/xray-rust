//! `xray_core_set_program_callback`: a rule's `process` asks the host which
//! program a flow comes from.

use std::ffi::{c_char, c_void, CStr, CString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use xray_ffi::{
    xray_core_connection_snapshot_json, xray_core_free, xray_core_load_config_json, xray_core_new,
    xray_core_set_program_callback, xray_core_start, xray_core_stop, xray_error_free,
    xray_error_message, XrayCoreHandle, XrayError, XrayProgramFlow, XrayStatus,
};

const LIMIT: Duration = Duration::from_secs(20);

/// The host's workers are one process's: the tests that hold them take turns.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|lock| lock.into_inner())
}

/// What the callback answers, and what it saw.
#[derive(Default)]
struct Host {
    names: &'static str,
    /// While true the callback does not return.
    held: Mutex<bool>,
    let_go: Condvar,
    /// Protocol, family, source port, destination port.
    asked: Mutex<Vec<(u8, u8, u16, u16)>>,
    released: AtomicUsize,
}

impl Host {
    /// A host that lives as long as the test process, as a release may come
    /// late.
    fn new(names: &'static str, held: bool) -> &'static Self {
        Box::leak(Box::new(Self {
            names,
            held: Mutex::new(held),
            ..Self::default()
        }))
    }

    fn data(&'static self) -> *mut c_void {
        std::ptr::from_ref(self).cast_mut().cast()
    }

    fn open(&self) {
        *self.held.lock().unwrap() = false;
        self.let_go.notify_all();
    }

    fn released_once(&self) {
        let by = Instant::now() + LIMIT;
        while self.released.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < by, "the context was never released");
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(20));
        assert_eq!(self.released.load(Ordering::SeqCst), 1);
    }
}

unsafe extern "C" fn answer(
    flow: *const XrayProgramFlow,
    names: *mut c_char,
    names_len: usize,
    data: *mut c_void,
) -> usize {
    let (host, flow) = unsafe { (&*data.cast::<Host>(), &*flow) };
    host.asked.lock().unwrap().push((
        flow.protocol,
        flow.address_family,
        flow.source_port,
        flow.destination_port,
    ));
    let held = host.held.lock().unwrap();
    drop(host.let_go.wait_while(held, |held| *held).unwrap());
    let said = host.names.as_bytes();
    assert!(said.len() <= names_len);
    unsafe { std::ptr::copy_nonoverlapping(said.as_ptr(), names.cast(), said.len()) };
    said.len()
}

unsafe extern "C" fn release(data: *mut c_void) {
    unsafe { &*data.cast::<Host>() }
        .released
        .fetch_add(1, Ordering::SeqCst);
}

fn words(error: *mut XrayError) -> String {
    if error.is_null() {
        return String::new();
    }
    unsafe {
        let words = CStr::from_ptr(xray_error_message(error))
            .to_string_lossy()
            .into_owned();
        xray_error_free(error);
        words
    }
}

/// A server that says `letter` to whoever comes and stays.
fn server(letter: u8) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut kept = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.write_all(&[letter]);
            kept.push(stream);
        }
    });
    address
}

/// A core whose SOCKS inbound reads the program's side, and whose rule sends
/// the listed programs to the server that says `A`; all else hears `B`.
struct Core {
    handle: *mut XrayCoreHandle,
    inbound: u16,
}

impl Core {
    fn new(host: Option<&'static Host>) -> Self {
        let mut error = std::ptr::null_mut();
        let (listed, other) = (server(b'A'), server(b'B'));
        let inbound = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            r#"{{"inbounds":[{{"tag":"in","protocol":"socks","listen":"127.0.0.1","port":{inbound},
                    "settings":{{"auth":"password","accounts":[{{"user":"u","pass":"p"}}],"userCarriesSource":true}}}}],
                "outbounds":[{{"tag":"other","protocol":"freedom","settings":{{"redirect":"{other}"}}}},
                    {{"tag":"listed","protocol":"freedom","settings":{{"redirect":"{listed}"}}}}],
                "routing":{{"rules":[{{"process":["name:com.example.app","com.second"],"outboundTag":"listed"}}]}}}}"#
        );
        let config = CString::new(config).unwrap();
        unsafe {
            let handle = xray_core_new(&mut error);
            if let Some(host) = host {
                let set = xray_core_set_program_callback(
                    handle,
                    Some(answer),
                    Some(release),
                    host.data(),
                    &mut error,
                );
                assert_eq!(set, XrayStatus::Ok, "{}", words(error));
            }
            let loaded = xray_core_load_config_json(handle, config.as_ptr(), &mut error);
            assert_eq!(loaded, XrayStatus::Ok, "{}", words(error));
            let started = xray_core_start(handle, &mut error);
            assert_eq!(started, XrayStatus::Ok, "{}", words(error));
            Self { handle, inbound }
        }
    }

    /// Opens a connection as the program at `10.0.0.2:5000` would, and gives
    /// it with the SOCKS reply read.
    fn connect(inbound: u16) -> TcpStream {
        let mut stream = TcpStream::connect(("127.0.0.1", inbound)).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        stream.write_all(&[5, 1, 2]).unwrap();
        let mut chosen = [0; 2];
        stream.read_exact(&mut chosen).unwrap();
        let user = b"u~t~5000~10.0.0.2";
        let mut login = vec![1, user.len() as u8];
        login.extend_from_slice(user);
        login.extend_from_slice(&[1, b'p']);
        stream.write_all(&login).unwrap();
        stream.read_exact(&mut chosen).unwrap();
        assert_eq!(chosen, [1, 0]);
        stream
            .write_all(&[5, 1, 0, 1, 203, 0, 113, 7, 1, 187])
            .unwrap();
        stream
    }

    /// Which server a new connection reaches, and that connection.
    fn reaches(&self) -> (u8, TcpStream) {
        let mut stream = Self::connect(self.inbound);
        let mut said = [0; 11];
        stream.read_exact(&mut said).unwrap();
        (said[10], stream)
    }

    fn connections(&self) -> String {
        let mut buffer = vec![0_u8; 64 * 1024];
        let (mut written, mut error) = (0, std::ptr::null_mut());
        let status = unsafe {
            xray_core_connection_snapshot_json(
                self.handle,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut written,
                &mut error,
            )
        };
        assert_eq!(status, XrayStatus::Ok, "{}", words(error));
        CStr::from_bytes_until_nul(&buffer)
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn stop(&self) {
        let mut error = std::ptr::null_mut();
        let stopped = unsafe { xray_core_stop(self.handle, &mut error) };
        assert_eq!(stopped, XrayStatus::Ok, "{}", words(error));
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        unsafe { xray_core_free(self.handle) };
    }
}

#[test]
fn the_rule_goes_by_what_the_host_answers() {
    let _turn = turn();
    let host = Host::new("com.example.app", false);
    let core = Core::new(Some(host));
    let (said, _open) = core.reaches();
    assert_eq!(said, b'A');
    assert!(core
        .connections()
        .contains(r#""program":"com.example.app""#));
    // A SOCKS login says no far end.
    assert_eq!(host.asked.lock().unwrap()[0], (6, 4, 5000, 0));
    drop(core);
    host.released_once();
}

#[test]
fn any_of_several_packages_matches_and_the_first_is_shown() {
    let _turn = turn();
    let core = Core::new(Some(Host::new("first.package\ncom.second\n", false)));
    let (said, _open) = core.reaches();
    assert_eq!(said, b'A');
    assert!(core.connections().contains(r#""program":"first.package""#));
}

#[test]
fn an_empty_answer_and_no_callback_match_nothing() {
    let _turn = turn();
    assert_eq!(Core::new(Some(Host::new("", false))).reaches().0, b'B');
    // The system is asked then, and nobody has that socket.
    assert_eq!(Core::new(None).reaches().0, b'B');
}

#[test]
fn a_host_that_says_nothing_in_time_is_not_waited_for() {
    let _turn = turn();
    let host = Host::new("com.example.app", true);
    let core = Core::new(Some(host));
    let before = Instant::now();
    assert_eq!(core.reaches().0, b'B');
    let waited = before.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    assert!(waited < LIMIT, "{waited:?}");
    drop(core);
    // The callback still runs, and the context is its own until it returns.
    assert_eq!(host.released.load(Ordering::SeqCst), 0);
    host.open();
    host.released_once();
}

#[test]
fn a_core_that_stops_meanwhile_does_not_wait_for_the_host() {
    let _turn = turn();
    let host = Host::new("com.example.app", true);
    let core = Core::new(Some(host));
    let _waiting = Core::connect(core.inbound);
    let by = Instant::now() + LIMIT;
    while host.asked.lock().unwrap().is_empty() {
        assert!(Instant::now() < by, "the host was never asked");
        thread::sleep(Duration::from_millis(5));
    }
    let before = Instant::now();
    core.stop();
    drop(core);
    assert!(before.elapsed() < Duration::from_secs(5));
    assert_eq!(host.released.load(Ordering::SeqCst), 0);
    host.open();
    host.released_once();
}

#[test]
fn registration_transfers_ownership_only_on_success() {
    let host = Host::new("", false);
    let mut error = std::ptr::null_mut();
    unsafe {
        let core = xray_core_new(&mut error);
        let without_release =
            xray_core_set_program_callback(core, Some(answer), None, host.data(), &mut error);
        assert_eq!(without_release, XrayStatus::InvalidArgument);
        assert!(words(error).contains("release"));
        error = std::ptr::null_mut();
        let half_cleared =
            xray_core_set_program_callback(core, None, None, host.data(), &mut error);
        assert_eq!(half_cleared, XrayStatus::InvalidArgument);
        xray_error_free(error);
        error = std::ptr::null_mut();
        assert_eq!(host.released.load(Ordering::SeqCst), 0);

        let set = xray_core_set_program_callback(
            core,
            Some(answer),
            Some(release),
            host.data(),
            &mut error,
        );
        assert_eq!(set, XrayStatus::Ok);
        let cleared =
            xray_core_set_program_callback(core, None, None, std::ptr::null_mut(), &mut error);
        assert_eq!(cleared, XrayStatus::Ok);
        assert_eq!(host.released.load(Ordering::SeqCst), 1);

        let config = CString::new(r#"{"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        let loaded = xray_core_load_config_json(core, config.as_ptr(), &mut error);
        assert_eq!(loaded, XrayStatus::Ok);
        let late = xray_core_set_program_callback(
            core,
            Some(answer),
            Some(release),
            host.data(),
            &mut error,
        );
        assert_eq!(late, XrayStatus::RuntimeError);
        xray_error_free(error);
        xray_core_free(core);
    }
    assert_eq!(host.released.load(Ordering::SeqCst), 1);
}
