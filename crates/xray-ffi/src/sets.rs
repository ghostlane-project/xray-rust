use super::*;
use ghostlane_sets::files::{convert, ConvertError, MAX_REQUEST_BYTES};

/// Turns Clash rule sets into one geodata file the core reads, all named in a
/// request by their paths. See the C header. Needs no core and no runtime, and
/// blocks its thread until it is done.
///
/// # Safety
/// `request_json` points to `request_len` readable bytes. `error`, when
/// nonnull, points to an initialized error slot following the usual FFI
/// ownership contract.
#[no_mangle]
pub unsafe extern "C" fn xray_sets_convert(
    request_json: *const u8,
    request_len: usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            clear_error(error);
            let (status, message) = match convert_inner(request_json, request_len) {
                Ok(()) => return XrayStatus::Ok,
                Err(refused) => refused,
            };
            set_error(error, status, message);
            status
        })
    }
}

unsafe fn convert_inner(
    request_json: *const u8,
    request_len: usize,
) -> Result<(), (XrayStatus, String)> {
    if request_json.is_null() {
        return Err((XrayStatus::NullArgument, "the request is null".to_owned()));
    }
    // The declared length is checked before a byte is read.
    if request_len > MAX_REQUEST_BYTES {
        return Err((
            XrayStatus::InvalidArgument,
            "the request is too long".to_owned(),
        ));
    }
    let request = unsafe { slice::from_raw_parts(request_json, request_len) };
    let request = std::str::from_utf8(request).map_err(|_| {
        (
            XrayStatus::InvalidUtf8,
            "the request must be UTF-8".to_owned(),
        )
    })?;
    convert(request).map_err(|error| {
        let status = match error {
            ConvertError::Request(_) => XrayStatus::InvalidArgument,
            ConvertError::Write(_) => XrayStatus::RuntimeError,
        };
        (status, error.to_string())
    })
}
