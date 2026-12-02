// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! DION's body format (`internal/engine/dion/zip.go`): JSON, gzip, standard
//! base64 with padding. The gzip header is Go's: no name, no time, no
//! flags, "unknown" operating system.

use std::io::{Read, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};

use crate::ZIP_LIMIT;

/// Why a zip body did not decode. The texts name the kind of fault only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZipError {
    /// The text is not standard base64 (`dion: zip base64`).
    #[error("dion: zip base64")]
    Base64,
    /// The bytes are not a gzip stream (`dion: zip gzip`, `dion: zip read`).
    #[error("dion: zip gzip")]
    Gzip,
    /// The body inflates past [`ZIP_LIMIT`]. Go cuts it there and fails on
    /// the JSON; this refuses at once.
    #[error("dion: zip body too large")]
    TooLarge,
}

/// `zipEncode` of a JSON text already made: gzip, then base64. Gzip header
/// `1f 8b 08 00 00 00 00 00 00 ff`.
#[must_use]
pub fn encode(json: &[u8]) -> String {
    let mut packed = Vec::with_capacity(json.len() / 2 + 32);
    let mut gz = GzBuilder::new()
        .operating_system(0xff)
        .write(&mut packed, Compression::default());
    // Writing to a Vec cannot fail.
    let _ = gz.write_all(json);
    let _ = gz.finish();
    STANDARD.encode(packed)
}

/// `zipDecode` up to the JSON: the inflated bytes, at most [`ZIP_LIMIT`]
/// of them (the bound of the output; the input is the frame's, which the
/// socket's read limit already bounds).
///
/// # Errors
/// [`ZipError`].
pub fn decode(text: &str) -> Result<Vec<u8>, ZipError> {
    let raw = STANDARD.decode(text).map_err(|_| ZipError::Base64)?;
    if raw.is_empty() {
        return Err(ZipError::Gzip);
    }
    let gz = GzDecoder::new(raw.as_slice());
    let mut out = Vec::new();
    // One byte more than the limit says whether the body is over it.
    gz.take(ZIP_LIMIT as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| ZipError::Gzip)?;
    if out.len() > ZIP_LIMIT {
        return Err(ZipError::TooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DION's own sample (`theirSample` in the engine's tests).
    const THEIR_SAMPLE: &str =
        "H4sIAAAAAAAA/4quVspLzE1VslLKU9JRKk4tLs7Mz4vPTFGyUio2VKqNBQQAAP//GqHfAyAAAAA=";

    #[test]
    fn decodes_their_sample() {
        assert_eq!(
            decode(THEIR_SAMPLE).unwrap(),
            br#"[{"name":"n","session_id":"s1"}]"#
        );
    }

    #[test]
    fn round_trips() {
        for json in [
            &b"{}"[..],
            br#"{"a":["x","y"],"n":3}"#,
            "{\"sdp\":\"v=0 \u{e9}\"}".as_bytes(),
            &[b'a'; 100_000],
        ] {
            assert_eq!(decode(&encode(json)).unwrap(), json);
        }
    }

    #[test]
    fn header_is_gos() {
        let packed = STANDARD.decode(encode(b"{}")).unwrap();
        assert_eq!(
            packed[..10],
            [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]
        );
    }

    #[test]
    fn refuses_past_the_limit() {
        let zeros = vec![0u8; ZIP_LIMIT + 1];
        assert_eq!(decode(&encode(&zeros)), Err(ZipError::TooLarge));
        // Exactly the limit is still a body.
        let at_limit = vec![0u8; ZIP_LIMIT];
        assert_eq!(decode(&encode(&at_limit)).unwrap().len(), ZIP_LIMIT);
    }

    #[test]
    fn refuses_what_is_not_base64() {
        assert_eq!(decode("not base64!"), Err(ZipError::Base64));
        assert_eq!(decode(&STANDARD.encode(b"plain text")), Err(ZipError::Gzip));
        assert_eq!(decode(""), Err(ZipError::Gzip));
    }
}
