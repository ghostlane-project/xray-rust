use super::*;
use std::net::{IpAddr, SocketAddr};
use xray_core_rs::{ProgramFinder, ProgramFinderPolicy, ProgramFlow};

/// The flow whose owner the host is asked for.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XrayProgramFlow {
    pub protocol: u8,
    pub address_family: u8,
    pub source_port: u16,
    /// 0, with a zero address, where the far end is not known.
    pub destination_port: u16,
    pub reserved: u16,
    pub source_address: [u8; 16],
    pub destination_address: [u8; 16],
}

pub type XrayProgramCallback =
    Option<unsafe extern "C" fn(*const XrayProgramFlow, *mut c_char, usize, *mut c_void) -> usize>;
pub type XrayProgramRelease = Option<unsafe extern "C" fn(*mut c_void)>;

/// The bytes the host has for the names of one flow.
const NAMES_BYTES: usize = 4096;
/// Names of one owner that are read.
const MAX_NAMES: usize = 64;

struct FfiProgramFinder {
    callback:
        unsafe extern "C" fn(*const XrayProgramFlow, *mut c_char, usize, *mut c_void) -> usize,
    release: unsafe extern "C" fn(*mut c_void),
    user_data: usize,
}

impl Drop for FfiProgramFinder {
    fn drop(&mut self) {
        // The host transfers ownership only after successful registration. An
        // in-flight callback owns an Arc and can outlive xray_core_free safely.
        unsafe {
            (self.release)(self.user_data as *mut c_void);
        }
    }
}

fn wire(flow: ProgramFlow) -> XrayProgramFlow {
    let destination = flow.destination;
    let mut raw = XrayProgramFlow {
        protocol: flow.protocol,
        address_family: if flow.source.is_ipv4() { 4 } else { 6 },
        source_port: flow.source.port(),
        destination_port: destination.map_or(0, |destination| destination.port()),
        reserved: 0,
        source_address: [0; 16],
        destination_address: [0; 16],
    };
    for (address, bytes) in [
        (Some(flow.source), &mut raw.source_address),
        (destination, &mut raw.destination_address),
    ] {
        match address.as_ref().map(SocketAddr::ip) {
            Some(IpAddr::V4(ip)) => bytes[..4].copy_from_slice(&ip.octets()),
            Some(IpAddr::V6(ip)) => bytes.copy_from_slice(&ip.octets()),
            None => {}
        }
    }
    raw
}

/// The names of an answer, one a line. A length past the buffer is no answer.
fn names(buffer: &[u8], length: usize) -> Vec<String> {
    buffer
        .get(..length)
        .unwrap_or_default()
        .split(|&byte| byte == b'\n' || byte == 0)
        .map(|line| String::from_utf8_lossy(line).trim().to_owned())
        .filter(|name| !name.is_empty())
        .take(MAX_NAMES)
        .collect()
}

impl ProgramFinder for FfiProgramFinder {
    fn find(&self, flow: ProgramFlow) -> Vec<String> {
        let raw = wire(flow);
        let mut buffer = vec![0_u8; NAMES_BYTES];
        let length = unsafe {
            (self.callback)(
                &raw,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                self.user_data as *mut c_void,
            )
        };
        names(&buffer, length)
    }
}

/// Registers an owned host callback that says which program a flow comes from,
/// before configuration load (ABI 1.23). It is asked instead of the system. A
/// null callback clears it and requires null release/user_data. On success,
/// release is called once after the last callback has returned, possibly after
/// core_free, on an arbitrary thread. Failure retains ownership with the
/// caller. The flow and buffer pointers are valid only within the callback.
///
/// # Safety
/// Handle/error must be valid, lifecycle calls externally serialized. Both
/// callbacks must be thread-safe, return promptly, never unwind across FFI,
/// and must not invoke core lifecycle operations. Code and user_data must
/// remain valid until release. A timeout does not interrupt host execution.
#[no_mangle]
pub unsafe extern "C" fn xray_core_set_program_callback(
    handle: *mut XrayCoreHandle,
    callback: XrayProgramCallback,
    release: XrayProgramRelease,
    user_data: *mut c_void,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            clear_error(error);
            let Some(handle) = handle.as_mut() else {
                set_error(error, XrayStatus::NullArgument, "core handle is null");
                return XrayStatus::NullArgument;
            };
            if handle.core.is_some() {
                set_error(
                    error,
                    XrayStatus::RuntimeError,
                    "the program callback must be set before config load",
                );
                return XrayStatus::RuntimeError;
            }
            let Some(callback) = callback else {
                if release.is_some() || !user_data.is_null() {
                    set_error(
                        error,
                        XrayStatus::InvalidArgument,
                        "clearing the program callback requires null context and release",
                    );
                    return XrayStatus::InvalidArgument;
                }
                handle.program_finder = None;
                return XrayStatus::Ok;
            };
            let Some(release) = release else {
                set_error(
                    error,
                    XrayStatus::InvalidArgument,
                    "the program callback requires a context release callback",
                );
                return XrayStatus::InvalidArgument;
            };
            // All fallible validation precedes the ownership transfer.
            handle.program_finder = Some(ProgramFinderPolicy::new(Arc::new(FfiProgramFinder {
                callback,
                release,
                user_data: user_data as usize,
            })));
            XrayStatus::Ok
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(source: &str, destination: Option<&str>) -> ProgramFlow {
        ProgramFlow {
            protocol: 17,
            source: source.parse().unwrap(),
            destination: destination.map(|destination| destination.parse().unwrap()),
        }
    }

    #[test]
    fn the_wire_flow_says_both_ends_or_zeroes_for_an_unknown_one() {
        let both = wire(flow("[2001:db8::1]:54321", Some("[2001:db8::2]:443")));
        assert_eq!((both.protocol, both.address_family), (17, 6));
        assert_eq!((both.source_port, both.destination_port), (54321, 443));
        assert_eq!(both.source_address[15], 1);
        assert_eq!(both.destination_address[15], 2);
        let one = wire(flow("10.0.0.2:5000", None));
        assert_eq!((one.address_family, one.destination_port), (4, 0));
        assert_eq!(one.source_address[..4], [10, 0, 0, 2]);
        assert_eq!(one.destination_address, [0; 16]);
        assert_eq!(std::mem::size_of::<XrayProgramFlow>(), 40);
    }

    #[test]
    fn names_are_read_one_a_line_within_the_buffer() {
        let buffer = b"a.b\r\n\nc.d\0\0";
        assert_eq!(names(buffer, buffer.len()), ["a.b", "c.d"]);
        assert_eq!(names(buffer, 3), ["a.b"]);
        assert!(names(buffer, 0).is_empty());
        assert!(names(buffer, buffer.len() + 1).is_empty());
        let many = "x\n".repeat(200);
        assert_eq!(names(many.as_bytes(), many.len()).len(), MAX_NAMES);
    }
}
