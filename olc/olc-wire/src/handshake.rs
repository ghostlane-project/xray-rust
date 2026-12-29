//! The session handshake, v3 (`internal/handshake/handshake.go`).
//!
//! The client opens the session's first stream and writes one framed
//! `CLIENT_HELLO` carrying a fresh 128-bit challenge; the server answers on
//! that stream with `SERVER_WELCOME` (a session id, maybe a peer id) or
//! `SERVER_REJECT` (a reason), each echoing the challenge. A reply that echoes
//! another challenge belongs to another client sharing the room and key, and
//! is skipped (handshake.go:128-152).
//!
//! The hello is written byte for byte as Go's `json.Marshal` writes the
//! `Hello` struct with no claims: `{"version":3,"type":"CLIENT_HELLO",
//! "device_id":…,"challenge":…}` (handshake.go:62-69, 117-124). Ghostlane
//! never sets claims; only `pkg/olcrtc/client` passes them.
//!
//! A session's own keys and a server that proves itself (session.go): the
//! hello of an [`Offer`] carries a fresh X25519 public key, the welcome that
//! answers it another, and both ends derive the session's keys from the secret
//! the two agree on with the room key ([`crate::record::KeySet::session`]). A
//! server with an identity signs the transcript of the exchange, and a client
//! that knows the public half ([`ServerKey`]) takes no other welcome. Every
//! field is additive: an end that does not know it ignores it, and the session
//! stays under the room key.
//!
//! Replies are read with `serde_json`. It reads what a Go server writes exactly
//! as Go does (vectors `handshake/client.json`, `handshake/server.json`). On
//! input no Go server produces, the two decoders differ: Go matches object
//! keys in any case, serde_json only as written (a key in another case reads
//! as absent); Go takes the last of a key given twice, serde_json refuses the
//! reply; Go reads invalid UTF-8 and lone surrogate escapes as U+FFFD,
//! serde_json refuses the reply; Go refuses `-0` for an unsigned field,
//! serde_json reads it as 0.

use std::io::Read;
use std::time::Duration;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::signature::{self, ED25519};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::framing::{self, FrameTooLarge, ReadError};
use crate::gojson;

/// The handshake's wire version (handshake.go:32-34).
pub const PROTO_VERSION: i64 = 3;
/// Bytes of challenge, sent as 32 lowercase hex digits (handshake.go:36-39).
pub const CHALLENGE_SIZE: usize = 16;
/// The largest handshake frame body (handshake.go:41-44).
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;
/// How long either side waits for the other's reply (handshake.go:46-48).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// The client's message (handshake.go:55).
pub const TYPE_HELLO: &str = "CLIENT_HELLO";
/// The server's success reply (handshake.go:57).
pub const TYPE_WELCOME: &str = "SERVER_WELCOME";
/// The server's failure reply (handshake.go:59).
pub const TYPE_REJECT: &str = "SERVER_REJECT";
/// Opens the bytes the server's identity signs, and whose digest salts the
/// session's keys.
pub const TRANSCRIPT_PREFIX: &[u8] = b"olcrtc v3 welcome\n";
/// An X25519 public key, and an Ed25519 one.
pub const SHARE_SIZE: usize = 32;
/// An Ed25519 signature.
pub const PROOF_SIZE: usize = 64;

/// A client that has had no welcome sends another hello, on a new stream with
/// a new challenge, this often (client/link.go:38).
pub const HELLO_RESEND_INTERVAL: Duration = Duration::from_secs(2);
/// The most hello streams one handshake opens (client/link.go:40-43).
pub const MAX_HELLO_ATTEMPTS: u32 = 8;

/// The server's reject reasons of its own (handshake.go:214-235); an auth
/// hook's refusal is its error's text (handshake.go:237-243).
pub mod reject_reason {
    /// The hello was not JSON of the right shape.
    pub const MALFORMED_HELLO: &str = "malformed hello";
    /// The first frame was not a `CLIENT_HELLO`.
    pub const EXPECTED_CLIENT_HELLO: &str = "expected CLIENT_HELLO";
    /// The hello's version is not 3.
    pub const PROTOCOL_VERSION_MISMATCH: &str = "protocol version mismatch";
    /// The hello's key share gives no secret.
    pub const INVALID_KEY_SHARE: &str = "invalid key share";
    /// The challenge is not 16 bytes of hex.
    pub const INVALID_CHALLENGE: &str = "invalid handshake challenge";
}

/// One handshake's identity: 16 random bytes (handshake.go:194-201).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Challenge([u8; CHALLENGE_SIZE]);

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = self.to_hex();
        f.debug_tuple("Challenge")
            .field(&std::str::from_utf8(&hex).expect("hex is ASCII"))
            .finish()
    }
}

impl Challenge {
    /// A fresh challenge from the operating system's generator.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0u8; CHALLENGE_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The challenge made of `bytes`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CHALLENGE_SIZE]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CHALLENGE_SIZE] {
        &self.0
    }

    /// The 32 lowercase hex digits it is sent as (`hex.EncodeToString`).
    #[must_use]
    pub fn to_hex(&self) -> [u8; 2 * CHALLENGE_SIZE] {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 2 * CHALLENGE_SIZE];
        for (i, b) in self.0.iter().enumerate() {
            out[2 * i] = DIGITS[usize::from(b >> 4)];
            out[2 * i + 1] = DIGITS[usize::from(b & 0x0f)];
        }
        out
    }

    fn matches(&self, echoed: &str) -> bool {
        echoed.as_bytes() == self.to_hex()
    }
}

/// Appends the framed `CLIENT_HELLO` for `device_id` and `challenge` to `out`
/// (handshake.go:117-124, 263-268), with no key share: the hello of earlier
/// releases. A client sends [`Offer::encode`].
///
/// # Errors
/// [`FrameTooLarge`] when the hello's JSON is over [`MAX_MESSAGE_SIZE`]; `out`
/// is then unchanged.
pub fn encode_hello(
    device_id: &[u8],
    challenge: &Challenge,
    out: &mut Vec<u8>,
) -> Result<(), FrameTooLarge> {
    write_hello(device_id, challenge, None, out)
}

fn write_hello(
    device_id: &[u8],
    challenge: &Challenge,
    share: Option<&[u8; SHARE_SIZE]>,
    out: &mut Vec<u8>,
) -> Result<(), FrameTooLarge> {
    let frame = framing::Frame::begin(out);
    out.extend_from_slice(b"{\"version\":");
    gojson::write_i64(out, PROTO_VERSION);
    out.extend_from_slice(b",\"type\":\"");
    out.extend_from_slice(TYPE_HELLO.as_bytes());
    out.extend_from_slice(b"\",\"device_id\":");
    gojson::write_string(out, device_id);
    out.extend_from_slice(b",\"challenge\":\"");
    out.extend_from_slice(&challenge.to_hex());
    if let Some(share) = share {
        out.extend_from_slice(b"\",\"eph\":\"");
        out.extend_from_slice(to_hex(share).as_bytes());
    }
    out.extend_from_slice(b"\"}");
    frame.finish(out, MAX_MESSAGE_SIZE)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `N` bytes from `2N` hex digits of either case, as `hex.DecodeString`.
fn from_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let hex = hex.as_bytes();
    if hex.len() != 2 * N {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16);
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        *byte = u8::try_from(digit(pair[0])? << 4 | digit(pair[1])?).ok()?;
    }
    Some(out)
}

/// A server's public identity (Ed25519), as a link names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerKey([u8; SHARE_SIZE]);

impl ServerKey {
    /// From 64 hex digits.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        from_hex(hex).map(Self)
    }

    fn signed(&self, message: &[u8], proof: &[u8]) -> bool {
        signature::UnparsedPublicKey::new(&ED25519, self.0)
            .verify(message, proof)
            .is_ok()
    }
}

/// What a session's keys are derived from: the X25519 secret and the digest
/// of the transcript.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    /// The secret the two shares agree on; wiped on drop.
    pub shared: Zeroizing<[u8; 32]>,
    /// SHA-256 of the transcript.
    pub salt: [u8; 32],
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Share(..)")
    }
}

/// The bytes a server's identity signs: the prefix, then each part as its
/// length, four bytes big endian, and its bytes (session.go). `hello` is the
/// JSON body of the client's message as it was sent, so everything the client
/// said is in it, and two ends that read a text differently still have the
/// same bytes.
#[must_use]
pub fn transcript(
    hello: &[u8],
    server_share: &[u8; SHARE_SIZE],
    session_id: &str,
    peer_id: &str,
) -> Vec<u8> {
    let mut out = TRANSCRIPT_PREFIX.to_vec();
    for part in [
        hello,
        server_share,
        session_id.as_bytes(),
        peer_id.as_bytes(),
    ] {
        // Every part is within a frame of at most MAX_MESSAGE_SIZE.
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// One hello's own: its challenge, its key share and what the client asks of
/// the welcome. The private key goes when the offer does.
pub struct Offer {
    challenge: Challenge,
    private: PrivateKey,
    share: [u8; SHARE_SIZE],
    device_id: String,
    pin: Option<ServerKey>,
}

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offer")
            .field("challenge", &self.challenge)
            .field("pinned", &self.pin.is_some())
            .finish_non_exhaustive()
    }
}

impl Offer {
    /// A fresh challenge and key share. With a `pin`, only a welcome that
    /// proves it is taken.
    ///
    /// # Errors
    /// [`HandshakeError::KeyShare`] when the system's generator fails.
    pub fn new(device_id: &str, pin: Option<ServerKey>) -> Result<Self, HandshakeError> {
        let private = PrivateKey::generate(&X25519).map_err(|_| HandshakeError::KeyShare)?;
        Self::with(Challenge::random(), private, device_id, pin)
    }

    /// [`Offer::new`] with a given challenge and private key, for the
    /// vectors.
    ///
    /// # Errors
    /// [`HandshakeError::KeyShare`] for a key that is none.
    #[doc(hidden)]
    pub fn from_parts(
        challenge: Challenge,
        private: &[u8; SHARE_SIZE],
        device_id: &str,
        pin: Option<ServerKey>,
    ) -> Result<Self, HandshakeError> {
        let private =
            PrivateKey::from_private_key(&X25519, private).map_err(|_| HandshakeError::KeyShare)?;
        Self::with(challenge, private, device_id, pin)
    }

    fn with(
        challenge: Challenge,
        private: PrivateKey,
        device_id: &str,
        pin: Option<ServerKey>,
    ) -> Result<Self, HandshakeError> {
        let public = private
            .compute_public_key()
            .map_err(|_| HandshakeError::KeyShare)?;
        let share = public
            .as_ref()
            .try_into()
            .map_err(|_| HandshakeError::KeyShare)?;
        Ok(Self {
            challenge,
            private,
            share,
            device_id: device_id.to_owned(),
            pin,
        })
    }

    /// Appends the framed `CLIENT_HELLO` to `out`.
    ///
    /// # Errors
    /// [`FrameTooLarge`]; `out` is then unchanged.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), FrameTooLarge> {
        out.extend_from_slice(&self.frame()?);
        Ok(())
    }

    /// The framed hello, the same bytes every time: what goes over the wire,
    /// and what the server signs.
    fn frame(&self) -> Result<Vec<u8>, FrameTooLarge> {
        let mut out = Vec::with_capacity(256);
        write_hello(
            self.device_id.as_bytes(),
            &self.challenge,
            Some(&self.share),
            &mut out,
        )?;
        Ok(out)
    }

    /// Reads one reply body against this hello (`readReply`, session.go).
    ///
    /// A welcome with a share gives the session's [`Share`]. With a pin only
    /// the welcome that proves it is an answer; anything else is
    /// [`Reply::PassedOver`]: anyone holding the room key can send it, so the
    /// wait goes on for the server's own.
    ///
    /// # Errors
    /// The [`HandshakeError`] that ends the handshake.
    pub fn read(&self, body: &[u8]) -> Result<Reply, HandshakeError> {
        let pinned = self.pin.is_some();
        let welcome = match parse_reply(body, &self.challenge) {
            Ok(Reply::Welcome(welcome)) => welcome,
            Err(e) if pinned => return Ok(Reply::PassedOver(e)),
            other => return other,
        };
        let w: WelcomeMsg =
            unmarshal(body).map_err(|e| HandshakeError::Parse(format!("parse welcome: {e}")))?;
        match self.agree(&welcome, w.eph.as_deref(), w.proof.as_deref()) {
            Ok(share) => Ok(Reply::Welcome(Welcome { share, ..welcome })),
            Err(e) => Ok(Reply::PassedOver(e)),
        }
    }

    /// The session's share from the welcome's, checked against the pins. An
    /// error means the welcome is not one to take.
    fn agree(
        &self,
        welcome: &Welcome,
        eph: Option<&str>,
        proof: Option<&str>,
    ) -> Result<Option<Share>, HandshakeError> {
        let pinned = self.pin.is_some();
        let unproven = |why| {
            if pinned {
                HandshakeError::Unproven(why)
            } else {
                HandshakeError::KeyShare
            }
        };
        let Some(eph) = eph.filter(|eph| !eph.is_empty()) else {
            // A server of an earlier release.
            return if pinned {
                Err(HandshakeError::Unproven("its welcome carries no proof"))
            } else {
                Ok(None)
            };
        };
        let server: [u8; SHARE_SIZE] =
            from_hex(eph).ok_or_else(|| unproven("its key share is not one"))?;
        let mut shared = Zeroizing::new([0u8; 32]);
        agreement::agree(
            &self.private,
            UnparsedPublicKey::new(&X25519, server),
            (),
            |secret| {
                if secret.len() != shared.len() {
                    return Err(());
                }
                shared.copy_from_slice(secret);
                Ok(())
            },
        )
        .map_err(|()| unproven("its key share gives no secret"))?;
        // An all-zero secret is refused whatever the library does.
        if shared.iter().all(|&b| b == 0) {
            return Err(unproven("its key share gives no secret"));
        }
        // The hello was sent, so it encodes.
        let hello = self.frame().map_err(|_| HandshakeError::KeyShare)?;
        let signed = transcript(
            &hello[framing::HEADER_SIZE..],
            &server,
            &welcome.session_id,
            &welcome.peer_id,
        );
        if let Some(pin) = self.pin {
            let proven = proof
                .and_then(from_hex::<PROOF_SIZE>)
                .is_some_and(|proof| pin.signed(&signed, &proof));
            if !proven {
                return Err(HandshakeError::Unproven("its proof does not verify"));
            }
        }
        Ok(Some(Share {
            shared,
            salt: Sha256::digest(&signed).into(),
        }))
    }
}

/// What the server granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// The session id the server's auth hook gave.
    pub session_id: String,
    /// The routing peer id; empty when the server sent none.
    pub peer_id: String,
    /// What the session's keys derive from; none from a server that offered
    /// no share, whose session stays under the room key.
    pub share: Option<Share>,
}

/// A reply read with [`parse_reply`] or [`Offer::read`].
#[derive(Debug)]
pub enum Reply {
    /// It echoes another challenge: another client's, or none. Wait for the
    /// next one (handshake.go:151-153).
    NotOurs,
    /// It answers this hello and is not taken, for this reason: wait on, and
    /// say why if nothing better comes.
    PassedOver(HandshakeError),
    /// The server took this hello.
    Welcome(Welcome),
}

impl PartialEq for Reply {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NotOurs, Self::NotOurs) => true,
            (Self::Welcome(a), Self::Welcome(b)) => a == b,
            (Self::PassedOver(a), Self::PassedOver(b)) => a.to_string() == b.to_string(),
            _ => false,
        }
    }
}

/// The handshake failed. The variants are the Go errors (handshake.go:88-102),
/// and [`HandshakeError::verdict`] their names in the vectors.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// The server refused, for this reason.
    #[error("handshake rejected: {0}")]
    Rejected(String),
    /// The server speaks another version.
    #[error("incompatible protocol version: server v{0}, client v3")]
    ProtocolVersion(i64),
    /// A reply that is neither a welcome nor a reject.
    #[error("unexpected handshake message: got {0:?}")]
    UnexpectedMessage(String),
    /// A reply's own challenge is not ours.
    #[error("handshake challenge mismatch")]
    ChallengeMismatch,
    /// No welcome proved the server's identity, which the link names.
    #[error("the server did not prove itself: {0}")]
    Unproven(&'static str),
    /// A key share that is no X25519 public key, or one that gives no secret.
    #[error("invalid key share")]
    KeyShare,
    /// A reply that is not JSON of the right shape.
    #[error("{0}")]
    Parse(String),
    /// The stream failed or ended, or a frame was over the limit.
    #[error("read welcome: handshake: {0}")]
    Read(#[from] ReadError),
}

impl HandshakeError {
    /// The verdict's name in the vectors.
    #[must_use]
    pub const fn verdict(&self) -> &'static str {
        match self {
            Self::Rejected(_) => "rejected",
            Self::ProtocolVersion(_) => "protocol_version",
            Self::UnexpectedMessage(_) => "unexpected_message",
            Self::ChallengeMismatch => "challenge_mismatch",
            Self::Unproven(_) => "unproven",
            Self::KeyShare => "key_share",
            Self::Parse(_) => "parse",
            Self::Read(ReadError::TooLarge(_)) => "frame_too_large",
            Self::Read(_) => "read",
        }
    }
}

/// The two fields every reply is first read for (handshake.go:144-147).
#[derive(Deserialize, Default)]
struct Probe {
    #[serde(rename = "type")]
    kind: Option<String>,
    challenge: Option<String>,
}

/// `Welcome` (handshake.go:71-78).
#[derive(Deserialize, Default)]
struct WelcomeMsg {
    version: Option<i64>,
    session_id: Option<String>,
    peer_id: Option<String>,
    challenge: Option<String>,
    eph: Option<String>,
    proof: Option<String>,
}

/// `Reject` (handshake.go:80-86).
#[derive(Deserialize, Default)]
struct RejectMsg {
    // Read and type-checked as Go does, though a reject's version is not
    // compared (handshake.go:183-192).
    #[allow(dead_code)]
    version: Option<i64>,
    reason: Option<String>,
    challenge: Option<String>,
}

/// Go's `json.Unmarshal` into a struct: a top-level `null` leaves it as it
/// was, and absent or `null` fields read as empty.
fn unmarshal<'a, T: Deserialize<'a> + Default>(body: &'a [u8]) -> Result<T, serde_json::Error> {
    serde_json::from_slice::<Option<T>>(body).map(Option::unwrap_or_default)
}

/// Reads one reply body against our `challenge` (`readReply`,
/// handshake.go:138-192).
///
/// # Errors
/// [`HandshakeError::Rejected`] for our reject, and the other variants for a
/// reply that ends the handshake.
pub fn parse_reply(body: &[u8], challenge: &Challenge) -> Result<Reply, HandshakeError> {
    let probe: Probe =
        unmarshal(body).map_err(|e| HandshakeError::Parse(format!("parse reply: {e}")))?;
    if !challenge.matches(probe.challenge.as_deref().unwrap_or("")) {
        return Ok(Reply::NotOurs);
    }
    match probe.kind.as_deref().unwrap_or("") {
        TYPE_WELCOME => {
            let w: WelcomeMsg = unmarshal(body)
                .map_err(|e| HandshakeError::Parse(format!("parse welcome: {e}")))?;
            let version = w.version.unwrap_or(0);
            if version != PROTO_VERSION {
                return Err(HandshakeError::ProtocolVersion(version));
            }
            if !challenge.matches(w.challenge.as_deref().unwrap_or("")) {
                return Err(HandshakeError::ChallengeMismatch);
            }
            Ok(Reply::Welcome(Welcome {
                session_id: w.session_id.unwrap_or_default(),
                peer_id: w.peer_id.unwrap_or_default(),
                share: None,
            }))
        }
        TYPE_REJECT => {
            let r: RejectMsg =
                unmarshal(body).map_err(|e| HandshakeError::Parse(format!("parse reject: {e}")))?;
            if !challenge.matches(r.challenge.as_deref().unwrap_or("")) {
                return Err(HandshakeError::ChallengeMismatch);
            }
            Err(HandshakeError::Rejected(r.reason.unwrap_or_default()))
        }
        other => Err(HandshakeError::UnexpectedMessage(other.to_owned())),
    }
}

/// Reads replies from `r` until ours (`Client`'s loop, handshake.go:128-135),
/// and returns the welcome and how many replies to other challenges it
/// skipped. `buf` holds each frame; it never grows past [`MAX_MESSAGE_SIZE`].
///
/// # Errors
/// The [`HandshakeError`] that ends the handshake.
pub fn read_welcome<R: Read + ?Sized>(
    r: &mut R,
    challenge: &Challenge,
    buf: &mut Vec<u8>,
) -> Result<(Welcome, usize), HandshakeError> {
    let mut skipped = 0;
    loop {
        framing::read(r, MAX_MESSAGE_SIZE, buf)?;
        match parse_reply(buf, challenge)? {
            Reply::NotOurs | Reply::PassedOver(_) => skipped += 1,
            Reply::Welcome(welcome) => return Ok((welcome, skipped)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_is_lowercase_hex() {
        let c = Challenge::from_bytes([0xab; 16]);
        assert_eq!(&c.to_hex(), b"abababababababababababababababab");
        assert!(c.matches("abababababababababababababababab"));
        assert!(!c.matches("ABABABABABABABABABABABABABABABAB"));
        assert_ne!(Challenge::random(), Challenge::random());
    }

    #[test]
    fn a_top_level_null_is_not_ours() {
        let c = Challenge::from_bytes([1; 16]);
        assert_eq!(parse_reply(b"null", &c).unwrap(), Reply::NotOurs);
        assert_eq!(parse_reply(b"[]", &c).unwrap_err().verdict(), "parse");
    }
}
