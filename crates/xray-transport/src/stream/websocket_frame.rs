//! RFC 6455 client framing: a write is one message in one frame.
//!
//! A server reads frame by frame, and hands on what it read the same way: with
//! small frames an upload is made of small writes on the server's side, and
//! goes at the speed of those. Xray's own client cuts at 4096 bytes, the buffer
//! it gives gorilla/websocket; that boundary is not kept here. Inside TLS
//! nobody on the way sees a frame, and browsers put a message into one as well.
//!
//! On the read side message boundaries carry no meaning: the layer above is
//! VLESS, which wants a byte stream, so text, binary and continuation payloads
//! are concatenated and empty messages disappear.

use rand::RngCore;

use crate::TransportError;

/// The longest head of a client's frame: the opcode, the length in nine bytes
/// and the mask's key.
const MAX_HEAD: usize = 1 + 9 + 4;

pub(crate) const OPCODE_CONTINUATION: u8 = 0x0;
pub(crate) const OPCODE_TEXT: u8 = 0x1;
pub(crate) const OPCODE_BINARY: u8 = 0x2;
pub(crate) const OPCODE_CLOSE: u8 = 0x8;
pub(crate) const OPCODE_PING: u8 = 0x9;
pub(crate) const OPCODE_PONG: u8 = 0xa;

const FIN: u8 = 0x80;
const RSV_MASK: u8 = 0x70;
const OPCODE_MASK: u8 = 0x0f;
const MASKED: u8 = 0x80;
const LENGTH_MASK: u8 = 0x7f;

/// A control frame's payload may not exceed 125 bytes (RFC 6455 §5.5), and a
/// data frame longer than this is a peer we do not want to allocate for.
const MAX_CONTROL_PAYLOAD: usize = 125;
const MAX_INBOUND_PAYLOAD: u64 = 64 * 1024 * 1024;

/// Encodes one write as a masked binary message in a frame of its own.
///
/// An empty payload still produces one empty frame, matching gorilla's
/// `WriteMessage`.
pub fn encode_client_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_HEAD + payload.len());
    encode_frame(&mut out, OPCODE_BINARY, payload);
    out
}

/// Appends a whole message, whatever its length: no write is split.
pub(crate) fn encode_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    out.push(FIN | opcode);

    let length = payload.len();
    if length < 126 {
        out.push(MASKED | length as u8);
    } else if let Ok(length) = u16::try_from(length) {
        out.push(MASKED | 126);
        out.extend_from_slice(&length.to_be_bytes());
    } else {
        out.push(MASKED | 127);
        out.extend_from_slice(&(length as u64).to_be_bytes());
    }

    // A fresh key per frame. Reusing one would be a distinguishing signal.
    // RFC 6455 asks for an unpredictable key from a strong entropy source:
    // the thread-local ChaCha CSPRNG is seeded and reseeded from the OS, and
    // avoids a getentropy system call for every frame.
    let mut key = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut key);
    out.extend_from_slice(&key);

    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask(&mut out[start..], key);
}

/// XORs `payload` with the repeating 4-byte `key`, starting at key offset 0.
///
/// Eight bytes at a time: a word of the key repeated twice keeps the key
/// phase, since eight is a multiple of four, and the compiler vectorizes it.
fn apply_mask(payload: &mut [u8], key: [u8; 4]) {
    let word = u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    let mut words = payload.chunks_exact_mut(8);
    for chunk in &mut words {
        let value = u64::from_ne_bytes((&*chunk).try_into().expect("eight-byte chunk")) ^ word;
        chunk.copy_from_slice(&value.to_ne_bytes());
    }
    for (index, byte) in words.into_remainder().iter_mut().enumerate() {
        *byte ^= key[index % 4];
    }
}

/// What one decoded frame asks the connection to do.
#[derive(Debug)]
pub enum FrameEvent {
    /// Data for the layer above.
    Payload(Vec<u8>),
    /// A ping arrived; echo this payload back in a pong.
    Pong(Vec<u8>),
    /// A graceful close: status 1000, or a body with no status. Any other
    /// close fails [`FrameDecoder::next_event`] instead of appearing here.
    Close,
}

#[derive(Debug)]
enum CloseEnd {
    Graceful,
    Rejected(String),
}

/// Accumulates bytes from the socket and yields one event per complete frame.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    consumed: usize,
    /// Set by the first close frame. Later bytes are not events.
    close_end: Option<CloseEnd>,
}

/// `Ok` only for the closes Xray's reader reports as EOF.
fn permitted_close(payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() {
        return Ok(());
    }
    if payload.len() < 2 {
        return Err("close frame body is shorter than a status code".to_owned());
    }
    let status = u16::from_be_bytes([payload[0], payload[1]]);
    if std::str::from_utf8(&payload[2..]).is_err() {
        return Err("close frame reason is not UTF-8".to_owned());
    }
    if status == 1000 {
        return Ok(());
    }
    Err(format!("close status {status}"))
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn extend(&mut self, bytes: &[u8]) {
        if self.close_end.is_none() {
            self.buffer.extend_from_slice(bytes);
        }
    }

    /// Decodes the next complete frame, or `None` when more bytes are needed.
    ///
    /// Empty data messages are skipped rather than surfaced: an empty
    /// `Payload` would read as end-of-stream to a caller filling a `ReadBuf`.
    pub fn next_event(&mut self) -> Result<Option<FrameEvent>, TransportError> {
        if let Some(end) = &self.close_end {
            return match end {
                CloseEnd::Graceful => Ok(None),
                CloseEnd::Rejected(reason) => {
                    Err(TransportError::WebSocketProtocol(reason.clone()))
                }
            };
        }
        loop {
            let Some((frame, length)) = self.parse_frame()? else {
                self.compact();
                return Ok(None);
            };
            self.consumed += length;

            match frame.opcode {
                // RFC 6455 §5.5.1: a close body is absent, or a 2-byte status
                // plus an optional UTF-8 reason. Xray turns 1000 and a missing
                // status into EOF. A one-byte body, any other status, or a
                // reserved code on the wire (1005, 1006, 1015) is an error.
                // Bytes framed ahead of this close are already returned.
                OPCODE_CLOSE => {
                    let outcome = permitted_close(&frame.payload);
                    self.close_end = Some(match &outcome {
                        Ok(()) => CloseEnd::Graceful,
                        Err(reason) => CloseEnd::Rejected(reason.clone()),
                    });
                    return outcome
                        .map(|()| Some(FrameEvent::Close))
                        .map_err(TransportError::WebSocketProtocol);
                }
                OPCODE_PING => return Ok(Some(FrameEvent::Pong(frame.payload))),
                OPCODE_PONG => continue,
                OPCODE_TEXT | OPCODE_BINARY | OPCODE_CONTINUATION => {
                    if frame.payload.is_empty() {
                        continue;
                    }
                    return Ok(Some(FrameEvent::Payload(frame.payload)));
                }
                opcode => {
                    return Err(TransportError::WebSocketProtocol(format!(
                        "unknown opcode 0x{opcode:x}"
                    )))
                }
            }
        }
    }

    /// Drops the bytes already handed out, so a long-lived connection does not
    /// grow its buffer without bound.
    fn compact(&mut self) {
        if self.consumed == 0 {
            return;
        }
        self.buffer.drain(..self.consumed);
        self.consumed = 0;
    }

    fn parse_frame(&self) -> Result<Option<(DecodedFrame, usize)>, TransportError> {
        let bytes = &self.buffer[self.consumed..];
        if bytes.len() < 2 {
            return Ok(None);
        }

        if bytes[0] & RSV_MASK != 0 {
            return Err(TransportError::WebSocketProtocol(
                "reserved bit set with no extension negotiated".to_owned(),
            ));
        }
        // RFC 6455 §5.1: a server must not mask. Accepting one would mean
        // unmasking payload the server never masked.
        if bytes[1] & MASKED != 0 {
            return Err(TransportError::WebSocketProtocol(
                "server frames must not be masked".to_owned(),
            ));
        }

        let opcode = bytes[0] & OPCODE_MASK;
        let is_control = opcode & 0x8 != 0;
        let short_length = (bytes[1] & LENGTH_MASK) as usize;
        let (payload_length, header) = match short_length {
            126 => {
                if bytes.len() < 4 {
                    return Ok(None);
                }
                (u64::from(u16::from_be_bytes([bytes[2], bytes[3]])), 4)
            }
            127 => {
                if bytes.len() < 10 {
                    return Ok(None);
                }
                let mut length = [0u8; 8];
                length.copy_from_slice(&bytes[2..10]);
                (u64::from_be_bytes(length), 10)
            }
            length => (length as u64, 2),
        };

        if is_control {
            if payload_length as usize > MAX_CONTROL_PAYLOAD {
                return Err(TransportError::WebSocketProtocol(
                    "control frame payload exceeds 125 bytes".to_owned(),
                ));
            }
            if bytes[0] & FIN == 0 {
                return Err(TransportError::WebSocketProtocol(
                    "control frames must not be fragmented".to_owned(),
                ));
            }
        } else if payload_length > MAX_INBOUND_PAYLOAD {
            return Err(TransportError::WebSocketProtocol(format!(
                "frame payload of {payload_length} bytes exceeds the 64 MiB limit"
            )));
        }

        let payload_length = payload_length as usize;
        let total = header + payload_length;
        if bytes.len() < total {
            return Ok(None);
        }

        Ok(Some((
            DecodedFrame {
                opcode,
                payload: bytes[header..total].to_vec(),
            },
            total,
        )))
    }
}

struct DecodedFrame {
    opcode: u8,
    payload: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytewise_mask(payload: &[u8], key: [u8; 4]) -> Vec<u8> {
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ key[index % 4])
            .collect()
    }

    #[test]
    fn word_masking_matches_the_rfc_bytewise_definition() {
        let mut rng = rand::thread_rng();
        let source: Vec<u8> = (0..70_000).map(|i| (i * 31 % 251) as u8).collect();
        for len in (0..=40).chain([255, 4095, 65_535, 70_000]) {
            let mut key = [0u8; 4];
            rng.fill_bytes(&mut key);
            let mut masked = source[..len].to_vec();
            apply_mask(&mut masked, key);
            assert_eq!(masked, bytewise_mask(&source[..len], key), "length {len}");
        }
    }

    /// Every form of the length, and the room taken for the longest.
    #[test]
    fn a_write_of_any_length_is_one_frame() {
        for (length, head) in [
            (0, 6),
            (125, 6),
            (126, 8),
            (65_535, 8),
            (65_536, 14),
            (300_001, 14),
        ] {
            let payload: Vec<u8> = (0..length).map(|i| (i * 31 % 251) as u8).collect();
            let frame = encode_client_frame(&payload);
            assert_eq!(frame.len(), head + length);
            assert!(head <= MAX_HEAD);
            assert_eq!(frame[0], FIN | OPCODE_BINARY);
            assert_eq!(frame[1] & MASKED, MASKED);
            let said = match (frame[1] & LENGTH_MASK, head) {
                (127, 14) => u64::from_be_bytes(frame[2..10].try_into().unwrap()),
                (126, 8) => u64::from(u16::from_be_bytes([frame[2], frame[3]])),
                (said @ 0..=125, 6) => u64::from(said),
                other => panic!("{length} bytes: {other:?}"),
            };
            assert_eq!(said, length as u64);
            let key = frame[head - 4..head].try_into().unwrap();
            assert_eq!(bytewise_mask(&frame[head..], key), payload);
        }
    }
}
