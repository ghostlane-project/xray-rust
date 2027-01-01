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

use std::mem::MaybeUninit;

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

/// A control frame's payload may not exceed 125 bytes (RFC 6455 §5.5).
const MAX_CONTROL_PAYLOAD: usize = 125;

/// The payload whose frame, with its head, is a write of `whole` bytes, which
/// is what the carrier sends in whole records. `whole` itself where it is less
/// than one of those.
pub(crate) fn payload_of(whole: usize) -> usize {
    const RECORD: usize = 16 * 1024;

    if whole < RECORD {
        return whole;
    }
    match whole - MAX_HEAD {
        // The head is six bytes shorter with a length of two bytes.
        payload if payload + 6 <= usize::from(u16::MAX) => payload + 6,
        payload => payload,
    }
}

/// Encodes one write as a masked binary message in a frame of its own.
///
/// An empty payload still produces one empty frame, matching gorilla's
/// `WriteMessage`.
pub fn encode_client_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(&mut out, OPCODE_BINARY, payload);
    out
}

/// Appends a whole message, whatever its length: no write is split.
pub(crate) fn encode_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    // One more for a carrier that seals the frame where it is.
    out.reserve_exact(MAX_HEAD + payload.len() + 1);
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

    let room = &mut out.spare_capacity_mut()[..payload.len()];
    copy_masked(room, payload, key);
    // SAFETY: all of `room`, which is so many bytes behind the last one, was
    // written.
    unsafe { out.set_len(out.len() + payload.len()) };
}

/// Writes `from` to `to`, XORed with the repeating 4-byte `key` from its first
/// byte on. Both are of one length. Copied first and masked where it lies, an
/// upload went through the processor twice.
fn copy_masked(to: &mut [MaybeUninit<u8>], from: &[u8], key: [u8; 4]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the processor has AVX2.
        return unsafe { copy_masked_avx2(to, from, key) };
    }
    copy_masked_by_words(to, from, key);
}

/// [`copy_masked_by_words`], which the compiler does here 32 bytes at a time.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn copy_masked_avx2(to: &mut [MaybeUninit<u8>], from: &[u8], key: [u8; 4]) {
    copy_masked_by_words(to, from, key);
}

/// Eight bytes at a time: a word of the key repeated twice keeps the key
/// phase, since eight is a multiple of four, and the compiler vectorizes it.
#[inline(always)]
fn copy_masked_by_words(to: &mut [MaybeUninit<u8>], from: &[u8], key: [u8; 4]) {
    assert_eq!(to.len(), from.len());
    let [a, b, c, d] = key;
    let word = u64::from_ne_bytes([a, b, c, d, a, b, c, d]);
    let (to, to_rest) = to.as_chunks_mut::<8>();
    let (from, from_rest) = from.as_chunks::<8>();
    for (to, from) in to.iter_mut().zip(from) {
        let masked = u64::from_ne_bytes(*from) ^ word;
        *to = masked.to_ne_bytes().map(MaybeUninit::new);
    }
    for ((to, from), key) in to_rest.iter_mut().zip(from_rest).zip(key.iter().cycle()) {
        to.write(from ^ key);
    }
}

/// What a frame asks the connection to do.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameEvent {
    /// So many bytes for the layer above come next, one at least.
    Payload(u64),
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

/// Reads the frames a server sends: a control frame whole, of a data frame its
/// head alone. The payload behind it is the caller's to take, so that it goes
/// where it belongs as it arrives and is never held here.
#[derive(Debug, Default)]
pub struct FrameDecoder {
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

    /// Takes frames off the front of `bytes` up to the next event. `None` when
    /// what is left there is not a whole head or control frame yet: at most
    /// 126 bytes.
    ///
    /// Empty data messages are skipped rather than surfaced: an empty
    /// payload would read as end-of-stream to a caller filling a `ReadBuf`.
    pub fn next_event(&mut self, bytes: &mut &[u8]) -> Result<Option<FrameEvent>, TransportError> {
        match &self.close_end {
            Some(CloseEnd::Graceful) => {
                *bytes = &[];
                return Ok(None);
            }
            Some(CloseEnd::Rejected(reason)) => {
                return Err(TransportError::WebSocketProtocol(reason.clone()))
            }
            None => {}
        }
        loop {
            let Some(head) = FrameHead::parse(bytes)? else {
                return Ok(None);
            };
            if !head.is_control() {
                if !matches!(
                    head.opcode,
                    OPCODE_TEXT | OPCODE_BINARY | OPCODE_CONTINUATION
                ) {
                    return Err(unknown_opcode(head.opcode));
                }
                *bytes = &bytes[head.length..];
                if head.payload_length == 0 {
                    continue;
                }
                return Ok(Some(FrameEvent::Payload(head.payload_length)));
            }

            // Its length was checked: it is at most 125.
            let total = head.length + head.payload_length as usize;
            let Some(payload) = bytes.get(head.length..total) else {
                return Ok(None);
            };
            *bytes = &bytes[total..];
            match head.opcode {
                // RFC 6455 §5.5.1: a close body is absent, or a 2-byte status
                // plus an optional UTF-8 reason. Xray turns 1000 and a missing
                // status into EOF. A one-byte body, any other status, or a
                // reserved code on the wire (1005, 1006, 1015) is an error.
                // Bytes framed ahead of this close are already returned.
                OPCODE_CLOSE => {
                    let outcome = permitted_close(payload);
                    self.close_end = Some(match &outcome {
                        Ok(()) => CloseEnd::Graceful,
                        Err(reason) => CloseEnd::Rejected(reason.clone()),
                    });
                    return outcome
                        .map(|()| Some(FrameEvent::Close))
                        .map_err(TransportError::WebSocketProtocol);
                }
                OPCODE_PING => return Ok(Some(FrameEvent::Pong(payload.to_vec()))),
                OPCODE_PONG => continue,
                opcode => return Err(unknown_opcode(opcode)),
            }
        }
    }
}

fn unknown_opcode(opcode: u8) -> TransportError {
    TransportError::WebSocketProtocol(format!("unknown opcode 0x{opcode:x}"))
}

/// The head of a server's frame.
struct FrameHead {
    opcode: u8,
    /// Of the head itself.
    length: usize,
    payload_length: u64,
}

impl FrameHead {
    fn is_control(&self) -> bool {
        self.opcode & 0x8 != 0
    }

    /// `None` while the head is not whole.
    fn parse(bytes: &[u8]) -> Result<Option<Self>, TransportError> {
        let &[first, second, ref rest @ ..] = bytes else {
            return Ok(None);
        };
        if first & RSV_MASK != 0 {
            return Err(TransportError::WebSocketProtocol(
                "reserved bit set with no extension negotiated".to_owned(),
            ));
        }
        // RFC 6455 §5.1: a server must not mask. Accepting one would mean
        // unmasking payload the server never masked.
        if second & MASKED != 0 {
            return Err(TransportError::WebSocketProtocol(
                "server frames must not be masked".to_owned(),
            ));
        }

        let (length, payload_length) = match second & LENGTH_MASK {
            126 => match rest.first_chunk() {
                Some(length) => (4, u64::from(u16::from_be_bytes(*length))),
                None => return Ok(None),
            },
            127 => match rest.first_chunk() {
                Some(length) => (10, u64::from_be_bytes(*length)),
                None => return Ok(None),
            },
            length => (2, u64::from(length)),
        };
        let head = Self {
            opcode: first & OPCODE_MASK,
            length,
            payload_length,
        };

        if head.is_control() {
            if payload_length > MAX_CONTROL_PAYLOAD as u64 {
                return Err(TransportError::WebSocketProtocol(
                    "control frame payload exceeds 125 bytes".to_owned(),
                ));
            }
            if first & FIN == 0 {
                return Err(TransportError::WebSocketProtocol(
                    "control frames must not be fragmented".to_owned(),
                ));
            }
        } else if payload_length > i64::MAX as u64 {
            // RFC 6455 §5.2: the most significant bit must be 0.
            return Err(TransportError::WebSocketProtocol(
                "a frame's length has its highest bit set".to_owned(),
            ));
        }
        Ok(Some(head))
    }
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

    /// The frame of what a relay is told to write is as long as the write the
    /// carrier asks for, whether that fills records or segments.
    #[test]
    fn a_whole_write_is_one_frame_of_its_length() {
        for whole in [16_384, 65_536, 65_540, 130_144, 131_072, 1 << 20] {
            let payload = payload_of(whole);
            assert_eq!(encode_client_frame(&vec![0; payload]).len(), whole);
        }
        // Six bytes less where the longer head has room for no more.
        assert_eq!(
            encode_client_frame(&vec![0; payload_of(65_545)]).len(),
            65_539
        );
        assert_eq!(payload_of(8 * 1024), 8 * 1024, "less than a record");
    }

    #[test]
    fn word_masking_matches_the_rfc_bytewise_definition() {
        let mut rng = rand::thread_rng();
        let source: Vec<u8> = (0..70_000).map(|i| (i * 31 % 251) as u8).collect();
        for len in (0..=140).chain([255, 4095, 65_535, 69_000]) {
            let mut key = [0u8; 4];
            rng.fill_bytes(&mut key);
            // Wherever the bytes lie, and with whatever the processor has.
            for (at, copy) in [
                (0, copy_masked as fn(&mut [_], &[_], _)),
                (len % 64, copy_masked),
            ]
            .into_iter()
            .chain([(1, copy_masked_by_words as fn(&mut [_], &[_], _))])
            {
                let from = &source[at..at + len];
                let mut to = vec![MaybeUninit::new(0xa5); at + len + 1];
                copy(&mut to[at..at + len], from, key);
                // SAFETY: every byte had a value from the beginning.
                let to: Vec<u8> = to
                    .iter()
                    .map(|byte| unsafe { byte.assume_init() })
                    .collect();
                assert_eq!(to[at..at + len], bytewise_mask(from, key), "length {len}");
                assert!(to[..at]
                    .iter()
                    .chain(&to[at + len..])
                    .all(|&byte| byte == 0xa5));
            }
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
