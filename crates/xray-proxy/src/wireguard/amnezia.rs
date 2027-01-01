//! AmneziaWG's client-side parameters: junk packets (`jc`, `jmin`, `jmax`),
//! padding before each kind of message (`s1`..`s4`), message types of one's own
//! (`h1`..`h4`), signature packets (`i1`..`i5`), and AmneziaWG 3's header
//! protection, content padding, random trailers and timers.
//!
//! Behaviour and the notation of signature packets follow amneziawg-go
//! v3.1.20261221 (MIT). The counter tag, which it no longer reads, follows
//! its v0.2.15.

use super::KeyMaterial;
use rand::{Rng, RngCore};

/// The most junk packets sent ahead of one handshake.
pub const MAX_JUNK_PACKETS: u16 = 128;
/// The most padding before one message: a padded datagram still fits the
/// 4 KiB a received datagram is read into.
pub const MAX_PADDING: u16 = 2048;
/// The largest UDP payload, over IPv4.
pub const MAX_DATAGRAM: usize = 65_507;
/// Room for one `<b>` of a whole datagram and some other tags.
const MAX_SIGNATURE_TEXT: usize = 2 * MAX_DATAGRAM + 4096;

const HEADER_FIELDS: [&str; 4] = ["h1", "h2", "h3", "h4"];
const PADDING_FIELDS: [&str; 4] = ["s1", "s2", "s3", "s4"];
const SIGNATURE_FIELDS: [&str; 5] = ["i1", "i2", "i3", "i4", "i5"];
/// The least padding that holds the header protection's nonce.
pub const HEADER_NONCE: u16 = 12;
/// The most of a timer in seconds, of handshake attempts and of content
/// padding in bytes.
const MAX_SETTING: u32 = 65_535;

/// The four kinds of WireGuard message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Initiation,
    Response,
    CookieReply,
    Transport,
}
impl MessageKind {
    /// In the order a received datagram is matched against them.
    pub const ALL: [Self; 4] = [
        Self::Initiation,
        Self::Response,
        Self::CookieReply,
        Self::Transport,
    ];
    /// WireGuard's own type of the message.
    pub const fn standard_type(self) -> u32 {
        self as u32 + 1
    }
    /// The message's length without padding; a transport message's least.
    pub const fn length(self) -> usize {
        match self {
            Self::Initiation => 148,
            Self::Response => 92,
            Self::CookieReply => 64,
            Self::Transport => 32,
        }
    }
    /// What `datagram` is, by WireGuard's own types and lengths.
    pub fn of_standard(datagram: &[u8]) -> Option<Self> {
        let message_type = u32::from_le_bytes(*datagram.first_chunk()?);
        Self::ALL.into_iter().find(|kind| {
            kind.standard_type() == message_type
                && match kind {
                    Self::Transport => datagram.len() >= kind.length(),
                    _ => datagram.len() == kind.length(),
                }
        })
    }
}

/// The message types one kind may have: sent at random within, accepted
/// anywhere in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderRange {
    from: u32,
    to: u32,
}
impl HeaderRange {
    pub const fn single(value: u32) -> Self {
        Self {
            from: value,
            to: value,
        }
    }
    /// The least and the most.
    pub fn bounds(self) -> (u32, u32) {
        (self.from, self.to)
    }
    /// A number, or `from-to`.
    pub fn parse(text: &str) -> Option<Self> {
        let number = |part: &str| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse::<u32>().ok())
                .flatten()
        };
        let (from, to) = match text.split_once('-') {
            Some((from, to)) => (number(from)?, number(to)?),
            None => (number(text)?, number(text)?),
        };
        (from <= to).then_some(Self { from, to })
    }
    pub fn contains(self, value: u32) -> bool {
        (self.from..=self.to).contains(&value)
    }
    pub fn pick(self) -> u32 {
        if self.from == self.to {
            self.from
        } else {
            rand::thread_rng().gen_range(self.from..=self.to)
        }
    }
    fn overlaps(self, other: Self) -> bool {
        self.from <= other.to && other.from <= self.to
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tag {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    Random(usize),
    Letters(usize),
    Digits(usize),
    Zeros(usize),
}
impl Tag {
    fn length(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Counter => 8,
            Self::Timestamp => 4,
            Self::Random(n) | Self::Letters(n) | Self::Digits(n) | Self::Zeros(n) => *n,
        }
    }
    fn parse(key: &str, value: &str) -> Result<Self, String> {
        let count = || {
            value
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= MAX_DATAGRAM)
                .ok_or_else(|| format!("<{key}> takes a length of at most {MAX_DATAGRAM}"))
        };
        Ok(match key {
            "b" => Self::Bytes(
                hex(value.strip_prefix("0x").unwrap_or(value))
                    .ok_or_else(|| "<b> takes an even number of hex digits".to_owned())?,
            ),
            "c" => Self::Counter,
            "t" => Self::Timestamp,
            "r" => Self::Random(count()?),
            "rc" => Self::Letters(count()?),
            "rd" => Self::Digits(count()?),
            // The reference's tags for the bytes a tag chain carries, which a
            // signature packet has none of.
            "d" | "ds" => Self::Zeros(0),
            // The length of those bytes, zero, in this many bytes.
            "dz" => Self::Zeros(count()?),
            _ => {
                let shown: String = key.chars().take(16).collect();
                return Err(format!("unknown tag <{shown}>"));
            }
        })
    }
}

fn hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((digit(pair[0])? << 4 | digit(pair[1])?) as u8))
        .collect()
}

/// One signature packet, sent ahead of a handshake initiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    tags: Vec<Tag>,
    length: usize,
}
impl Signature {
    /// Reads `<tag value>` after `<tag value>`; text outside them is not read,
    /// as in the reference. `None` when there is no tag, so no packet.
    pub fn parse(text: &str) -> Result<Option<Self>, String> {
        if text.len() > MAX_SIGNATURE_TEXT {
            return Err("is longer than any datagram's notation".to_owned());
        }
        let mut tags = Vec::new();
        let mut length = 0;
        let mut rest = text;
        while let Some(start) = rest.find('<') {
            let after = &rest[start + 1..];
            let end = after.find('>').ok_or("a tag has no closing >")?;
            let mut words = after[..end].split_whitespace();
            let key = words.next().ok_or("an empty tag")?;
            let tag = Tag::parse(key, words.next().unwrap_or(""))?;
            length += tag.length();
            if length > MAX_DATAGRAM {
                return Err(format!(
                    "makes a packet over {MAX_DATAGRAM} bytes, the largest UDP datagram"
                ));
            }
            tags.push(tag);
            rest = &after[end + 1..];
        }
        Ok((!tags.is_empty()).then_some(Self { tags, length }))
    }

    /// The packet's bytes; `counter` is how many signature and junk packets
    /// went before it.
    pub fn packet(&self, counter: u64, unix_time: u32) -> Vec<u8> {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut rng = rand::thread_rng();
        let mut packet = Vec::with_capacity(self.length);
        for tag in &self.tags {
            match tag {
                Tag::Bytes(bytes) => packet.extend_from_slice(bytes),
                Tag::Counter => packet.extend_from_slice(&counter.to_be_bytes()),
                Tag::Timestamp => packet.extend_from_slice(&unix_time.to_be_bytes()),
                Tag::Random(n) => {
                    let start = packet.len();
                    packet.resize(start + n, 0);
                    rng.fill_bytes(&mut packet[start..]);
                }
                Tag::Letters(n) => {
                    packet.extend((0..*n).map(|_| LETTERS[rng.gen_range(0..LETTERS.len())]))
                }
                Tag::Digits(n) => packet.extend((0..*n).map(|_| rng.gen_range(b'0'..=b'9'))),
                Tag::Zeros(n) => packet.resize(packet.len() + n, 0),
            }
        }
        packet
    }
}

/// The parameters as a configuration writes them.
#[derive(Debug, Default, Clone, Copy)]
pub struct AmneziaFields<'a> {
    pub jc: Option<u64>,
    pub jmin: Option<u64>,
    pub jmax: Option<u64>,
    /// `s1`..`s4`.
    pub s: [Option<u64>; 4],
    /// `h1`..`h4`: a number or `from-to`.
    pub h: [Option<&'a str>; 4],
    /// `i1`..`i5`; empty is none.
    pub i: [&'a str; 5],
    /// 32 bytes in base64; empty is none.
    pub header_protection_key: &'a str,
    /// Bytes, a number or `from-to`; empty, 0 and `(off)` leave it unset, as
    /// for the five after it.
    pub content_padding_addition: &'a str,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    /// Seconds.
    pub rekey_after_time: &'a str,
    pub rekey_timeout: &'a str,
    pub reject_after_time: &'a str,
    pub keepalive_timeout: &'a str,
    pub max_handshake_attempts: &'a str,
}

/// AmneziaWG 3's timers, each in seconds but the attempts; `None` is
/// WireGuard's own value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmneziaTimers {
    pub rekey_after: Option<HeaderRange>,
    pub rekey_timeout: Option<HeaderRange>,
    pub reject_after: Option<HeaderRange>,
    pub keepalive_timeout: Option<HeaderRange>,
    pub handshake_attempts: Option<HeaderRange>,
}

/// Why parameters are refused, and which one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {message}")]
pub struct AmneziaError {
    pub field: &'static str,
    pub message: String,
}

fn refuse(field: &'static str, message: impl Into<String>) -> AmneziaError {
    AmneziaError {
        field,
        message: message.into(),
    }
}

/// Parameters that change something on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amnezia {
    junk_count: u16,
    junk_min: u16,
    junk_max: u16,
    padding: [u16; 4],
    headers: [HeaderRange; 4],
    signatures: Vec<Signature>,
    header_key: Option<KeyMaterial>,
    content_padding: Option<HeaderRange>,
    random_trailers: bool,
    disable_cookies: bool,
    timers: AmneziaTimers,
}
impl Amnezia {
    /// `None` when the parameters leave WireGuard as it is.
    pub fn new(fields: AmneziaFields<'_>) -> Result<Option<Self>, AmneziaError> {
        let bounded = |field, value: Option<u64>, most: u64| match value.unwrap_or(0) {
            value if value <= most => Ok(value as u16),
            _ => Err(refuse(field, format!("must be at most {most}"))),
        };
        let junk_count = bounded("jc", fields.jc, MAX_JUNK_PACKETS.into())?;
        let junk_min = bounded("jmin", fields.jmin, MAX_DATAGRAM as u64)?;
        let junk_max = bounded("jmax", fields.jmax, MAX_DATAGRAM as u64)?;
        if junk_min > junk_max {
            return Err(refuse("jmin", "must not be greater than jmax"));
        }
        let mut padding = [0; 4];
        for (index, field) in PADDING_FIELDS.into_iter().enumerate() {
            padding[index] = bounded(field, fields.s[index], MAX_PADDING.into())?;
        }
        let standard = MessageKind::ALL.map(|kind| HeaderRange::single(kind.standard_type()));
        let mut headers = standard;
        for (index, field) in HEADER_FIELDS.into_iter().enumerate() {
            if let Some(text) = fields.h[index] {
                headers[index] = HeaderRange::parse(text).ok_or_else(|| {
                    refuse(
                        field,
                        "must be a number up to 4294967295 or a range from-to with from <= to",
                    )
                })?;
            }
        }
        for (index, field) in HEADER_FIELDS.into_iter().enumerate() {
            if let Some(other) = (0..index).find(|other| headers[*other].overlaps(headers[index])) {
                return Err(refuse(
                    field,
                    format!(
                        "overlaps {}: each kind of message needs types of its own (h1..h4 are 1..4 when absent)",
                        HEADER_FIELDS[other]
                    ),
                ));
            }
        }
        let mut signatures = Vec::new();
        for (index, field) in SIGNATURE_FIELDS.into_iter().enumerate() {
            signatures.extend(
                Signature::parse(fields.i[index]).map_err(|message| refuse(field, message))?,
            );
        }
        let header_key = match fields.header_protection_key {
            "" => None,
            text => {
                let key = KeyMaterial::parse(text)
                    .map_err(|_| refuse("headerProtectionKey", "must be 32 bytes in base64"))?;
                // The reference reads an all-zero key as none.
                key.expose_bytes()
                    .iter()
                    .any(|byte| *byte != 0)
                    .then_some(key)
            }
        };
        if header_key.is_some() {
            if let Some(index) = padding.iter().position(|size| *size < HEADER_NONCE) {
                return Err(refuse(
                    PADDING_FIELDS[index],
                    "must be 12 or more with a headerProtectionKey: the padding holds its nonce",
                ));
            }
        }
        let range = |field, text: &str, least: u32| {
            let unset = matches!(text, "" | "(off)");
            let parsed = if unset {
                None
            } else {
                Some(HeaderRange::parse(text).ok_or_else(|| {
                    refuse(field, "must be a number or a range from-to with from <= to")
                })?)
            };
            match parsed {
                None => Ok(None),
                Some(HeaderRange { from: 0, to: 0 }) => Ok(None),
                Some(range) if range.from >= least && range.to <= MAX_SETTING => Ok(Some(range)),
                Some(_) => Err(refuse(
                    field,
                    format!("must be from {least} to {MAX_SETTING}"),
                )),
            }
        };
        let content_padding = range("contentPaddingAddition", fields.content_padding_addition, 0)?;
        let timers = AmneziaTimers {
            rekey_after: range("rekeyAfterTime", fields.rekey_after_time, 1)?,
            rekey_timeout: range("rekeyTimeout", fields.rekey_timeout, 1)?,
            reject_after: range("rejectAfterTime", fields.reject_after_time, 1)?,
            keepalive_timeout: range("keepaliveTimeout", fields.keepalive_timeout, 1)?,
            handshake_attempts: range("maxHandshakeAttempts", fields.max_handshake_attempts, 1)?,
        };
        let parameters = Self {
            junk_count,
            junk_min,
            junk_max,
            padding,
            headers,
            signatures,
            header_key,
            content_padding,
            random_trailers: fields.random_trailers,
            disable_cookies: fields.disable_cookies,
            timers,
        };
        let changes = junk_count != 0
            || !parameters.signatures.is_empty()
            || parameters.changes_messages()
            || content_padding.is_some()
            || parameters.disable_cookies
            || timers != AmneziaTimers::default();
        Ok(changes.then_some(parameters))
    }

    /// Whether WireGuard's own messages differ on the wire, by padding, type,
    /// header protection or a trailer, and not only by what is sent ahead of
    /// a handshake or by what is inside the encryption.
    pub fn changes_messages(&self) -> bool {
        self.header_key.is_some()
            || self.random_trailers
            || self.padding != [0; 4]
            || MessageKind::ALL
                .iter()
                .any(|kind| self.header(*kind) != HeaderRange::single(kind.standard_type()))
    }
    pub fn padding(&self, kind: MessageKind) -> usize {
        self.padding[kind as usize].into()
    }
    pub fn header(&self, kind: MessageKind) -> HeaderRange {
        self.headers[kind as usize]
    }
    pub fn header_protection_key(&self) -> Option<&KeyMaterial> {
        self.header_key.as_ref()
    }
    /// Bytes added to a transport message inside the encryption.
    pub fn content_padding(&self) -> Option<HeaderRange> {
        self.content_padding
    }
    pub fn random_trailers(&self) -> bool {
        self.random_trailers
    }
    pub fn cookies_disabled(&self) -> bool {
        self.disable_cookies
    }
    pub fn timers(&self) -> AmneziaTimers {
        self.timers
    }
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }
    pub fn junk_count(&self) -> u16 {
        self.junk_count
    }
    /// One junk packet: random bytes, of a length from `jmin` up to and not
    /// including `jmax`, or `jmin` when the two are equal.
    pub fn junk_packet(&self) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let length = if self.junk_max > self.junk_min {
            rng.gen_range(self.junk_min..self.junk_max)
        } else {
            self.junk_min
        };
        let mut packet = vec![0; length.into()];
        rng.fill_bytes(&mut packet);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(text: &str) -> Vec<u8> {
        Signature::parse(text)
            .unwrap()
            .unwrap()
            .packet(7, 0x0102_0304)
    }

    fn refused(fields: AmneziaFields<'_>) -> AmneziaError {
        Amnezia::new(fields).expect_err("accepted")
    }

    #[test]
    fn each_tag_of_the_notation_writes_its_bytes_in_order() {
        assert_eq!(packet("<b 0xc700ff>"), [0xc7, 0, 0xff]);
        assert_eq!(packet("<b C700><b 01>"), [0xc7, 0, 1]);
        assert_eq!(packet("<c>"), [0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(packet("<t>"), [1, 2, 3, 4]);
        assert_eq!(packet("<t ignored>").len(), 4);
        let bytes = packet("<b 0xaa><r 40><rc 300><rd 300><dz 3><d><ds>");
        assert_eq!(bytes.len(), 1 + 40 + 300 + 300 + 3);
        assert_eq!(bytes[0], 0xaa);
        assert!(bytes[41..341].iter().all(u8::is_ascii_alphabetic));
        assert!(bytes[341..641].iter().all(u8::is_ascii_digit));
        assert_eq!(bytes[641..], [0; 3]);
        assert_ne!(packet("<r 40>"), packet("<r 40>"));
        // What stands between tags is not read, and words after the value.
        assert_eq!(packet("x <b 0x01 99> y <b 0x02> z"), [1, 2]);
    }

    #[test]
    fn a_signature_without_a_tag_is_no_packet() {
        for text in ["", "   ", "0xaabb", "b 0xaa>"] {
            assert_eq!(Signature::parse(text), Ok(None), "{text:?}");
        }
        // A tag that writes nothing still makes a packet, of no bytes.
        assert!(packet("<d>").is_empty());
    }

    #[test]
    fn damaged_notation_is_refused_with_words() {
        for (text, words) in [
            ("<b 0xaa", "closing >"),
            ("<>", "empty tag"),
            ("< >", "empty tag"),
            ("<b>", "hex"),
            ("<b 0x>", "hex"),
            ("<b 0xabc>", "hex"),
            ("<b 0xzz>", "hex"),
            ("<b 0x+1>", "hex"),
            ("<b \u{e9}\u{e9}>", "hex"),
            ("<r>", "length"),
            ("<r -1>", "length"),
            ("<rc ten>", "length"),
            ("<rd 65508>", "length"),
            ("<r 99999999999999999999999>", "length"),
            ("<wt 10>", "unknown tag <wt>"),
            ("<b 0x01><nope>", "unknown tag <nope>"),
            ("<r 40000><r 40000>", "largest UDP datagram"),
        ] {
            let error = Signature::parse(text).expect_err(text);
            assert!(error.contains(words), "{text:?}: {error}");
        }
        assert!(Signature::parse(&" ".repeat(200_000))
            .unwrap_err()
            .contains("longer"));
        let long_tag = format!("<{}>", "q".repeat(1000));
        assert!(Signature::parse(&long_tag).unwrap_err().len() < 64);
    }

    #[test]
    fn a_header_is_a_number_or_a_range() {
        assert_eq!(HeaderRange::parse("5"), Some(HeaderRange::single(5)));
        assert_eq!(
            HeaderRange::parse("4294967295"),
            Some(HeaderRange::single(u32::MAX))
        );
        let range = HeaderRange::parse("100-103").unwrap();
        assert!(!range.contains(99) && range.contains(100) && range.contains(103));
        assert!(!range.contains(104));
        let picked: std::collections::BTreeSet<u32> = (0..400).map(|_| range.pick()).collect();
        assert_eq!(picked.into_iter().collect::<Vec<_>>(), [100, 101, 102, 103]);
        assert!(HeaderRange::parse("0-4294967295")
            .unwrap()
            .contains(HeaderRange::parse("0-4294967295").unwrap().pick()));
        for text in [
            "",
            "-",
            "5-",
            "-5",
            "6-5",
            "1-2-3",
            "+5",
            " 5",
            "0x5",
            "4294967296",
        ] {
            assert_eq!(HeaderRange::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn parameters_that_change_nothing_are_plain_wireguard() {
        for fields in [
            AmneziaFields::default(),
            AmneziaFields {
                jc: Some(0),
                jmin: Some(40),
                jmax: Some(70),
                s: [Some(0); 4],
                h: [Some("1"), Some("2"), Some("3"), Some("4")],
                i: ["", "  ", "not a tag", "", ""],
                ..Default::default()
            },
        ] {
            assert_eq!(Amnezia::new(fields), Ok(None), "{fields:?}");
        }
    }

    #[test]
    fn junk_and_signatures_leave_the_messages_as_they_are() {
        let parameters = Amnezia::new(AmneziaFields {
            jc: Some(3),
            jmin: Some(40),
            jmax: Some(44),
            i: ["", "<b 0x01>", "", "", "<b 0x02>"],
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        assert!(!parameters.changes_messages());
        assert_eq!(parameters.junk_count(), 3);
        assert_eq!(parameters.signatures().len(), 2);
        let lengths: std::collections::BTreeSet<usize> =
            (0..400).map(|_| parameters.junk_packet().len()).collect();
        assert_eq!(lengths.into_iter().collect::<Vec<_>>(), [40, 41, 42, 43]);
        let fixed = Amnezia::new(AmneziaFields {
            jc: Some(1),
            jmin: Some(50),
            jmax: Some(50),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        assert_eq!(fixed.junk_packet().len(), 50);
    }

    #[test]
    fn padding_or_a_type_of_its_own_changes_the_messages() {
        for fields in [
            AmneziaFields {
                s: [None, None, None, Some(1)],
                ..Default::default()
            },
            AmneziaFields {
                h: [Some("5"), None, None, None],
                ..Default::default()
            },
        ] {
            assert!(Amnezia::new(fields).unwrap().unwrap().changes_messages());
        }
    }

    #[test]
    fn sizes_over_the_limits_and_overlapping_types_are_refused() {
        let fields = AmneziaFields::default;
        for (refusal, field) in [
            (
                refused(AmneziaFields {
                    jc: Some(129),
                    ..fields()
                }),
                "jc",
            ),
            (
                refused(AmneziaFields {
                    jmax: Some(65_508),
                    ..fields()
                }),
                "jmax",
            ),
            (
                refused(AmneziaFields {
                    jmin: Some(u64::MAX),
                    ..fields()
                }),
                "jmin",
            ),
            (
                refused(AmneziaFields {
                    jmin: Some(2),
                    jmax: Some(1),
                    ..fields()
                }),
                "jmin",
            ),
            (
                refused(AmneziaFields {
                    s: [None, None, Some(2049), None],
                    ..fields()
                }),
                "s3",
            ),
            (
                refused(AmneziaFields {
                    h: [None, Some("x"), None, None],
                    ..fields()
                }),
                "h2",
            ),
            // h4 is 4 when absent.
            (
                refused(AmneziaFields {
                    h: [Some("4"), None, None, None],
                    ..fields()
                }),
                "h4",
            ),
            (
                refused(AmneziaFields {
                    h: [Some("10-20"), Some("30"), Some("20-25"), Some("40")],
                    ..fields()
                }),
                "h3",
            ),
            (
                refused(AmneziaFields {
                    i: ["", "", "", "<x>", ""],
                    ..fields()
                }),
                "i4",
            ),
        ] {
            assert_eq!(refusal.field, field, "{refusal}");
            assert!(!refusal.message.is_empty());
        }
    }

    const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    #[test]
    fn what_amneziawg_3_adds_is_read_and_left_unset_when_off() {
        let parameters = Amnezia::new(AmneziaFields {
            s: [Some(12); 4],
            header_protection_key: KEY,
            content_padding_addition: "10-100",
            random_trailers: true,
            disable_cookies: true,
            rekey_after_time: "100-120",
            rekey_timeout: "3-7",
            reject_after_time: "180",
            keepalive_timeout: "(off)",
            max_handshake_attempts: "0",
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            parameters.header_protection_key().unwrap().expose_bytes()[..2],
            [1, 2]
        );
        assert_eq!(parameters.content_padding().unwrap().bounds(), (10, 100));
        assert!(parameters.random_trailers() && parameters.cookies_disabled());
        let timers = parameters.timers();
        assert_eq!(timers.rekey_after.unwrap().bounds(), (100, 120));
        assert_eq!(timers.rekey_timeout.unwrap().bounds(), (3, 7));
        assert_eq!(timers.reject_after.unwrap().bounds(), (180, 180));
        assert_eq!(timers.keepalive_timeout, None);
        assert_eq!(timers.handshake_attempts, None);
        // An all-zero key and unset settings are plain WireGuard.
        let off = AmneziaFields {
            header_protection_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            content_padding_addition: "0",
            rekey_timeout: "0-0",
            ..Default::default()
        };
        assert_eq!(Amnezia::new(off), Ok(None));
    }

    #[test]
    fn each_of_amneziawg_3_settings_alone_counts() {
        let fields = AmneziaFields::default;
        for (changed, messages) in [
            (
                AmneziaFields {
                    random_trailers: true,
                    ..fields()
                },
                true,
            ),
            (
                AmneziaFields {
                    s: [Some(12); 4],
                    header_protection_key: KEY,
                    ..fields()
                },
                true,
            ),
            (
                AmneziaFields {
                    disable_cookies: true,
                    ..fields()
                },
                false,
            ),
            (
                AmneziaFields {
                    content_padding_addition: "1-2",
                    ..fields()
                },
                false,
            ),
            (
                AmneziaFields {
                    max_handshake_attempts: "15-20",
                    ..fields()
                },
                false,
            ),
        ] {
            let parameters = Amnezia::new(changed).unwrap().expect("changes something");
            assert_eq!(parameters.changes_messages(), messages, "{changed:?}");
        }
    }

    #[test]
    fn a_key_needs_room_for_its_nonce_and_settings_have_bounds() {
        let fields = AmneziaFields::default;
        for (changed, field) in [
            (
                AmneziaFields {
                    header_protection_key: "c2hvcnQ=",
                    ..fields()
                },
                "headerProtectionKey",
            ),
            (
                AmneziaFields {
                    s: [Some(12), Some(12), Some(11), Some(12)],
                    header_protection_key: KEY,
                    ..fields()
                },
                "s3",
            ),
            (
                AmneziaFields {
                    header_protection_key: KEY,
                    ..fields()
                },
                "s1",
            ),
            (
                AmneziaFields {
                    rekey_after_time: "0-5",
                    ..fields()
                },
                "rekeyAfterTime",
            ),
            (
                AmneziaFields {
                    rekey_timeout: "7-3",
                    ..fields()
                },
                "rekeyTimeout",
            ),
            (
                AmneziaFields {
                    reject_after_time: "65536",
                    ..fields()
                },
                "rejectAfterTime",
            ),
            (
                AmneziaFields {
                    keepalive_timeout: "x",
                    ..fields()
                },
                "keepaliveTimeout",
            ),
            (
                AmneziaFields {
                    content_padding_addition: "4294967296",
                    ..fields()
                },
                "contentPaddingAddition",
            ),
        ] {
            assert_eq!(refused(changed).field, field);
        }
    }

    #[test]
    fn a_standard_datagram_is_told_by_type_and_length() {
        let datagram = |message_type: u32, length: usize| {
            let mut bytes = vec![0; length];
            bytes[..4].copy_from_slice(&message_type.to_le_bytes());
            MessageKind::of_standard(&bytes)
        };
        for kind in MessageKind::ALL {
            assert_eq!(datagram(kind.standard_type(), kind.length()), Some(kind));
            assert_eq!(datagram(kind.standard_type(), kind.length() - 1), None);
        }
        assert_eq!(datagram(4, 1452), Some(MessageKind::Transport));
        assert_eq!(datagram(1, 149), None);
        assert_eq!(datagram(0x0100_0001, 148), None);
        assert_eq!(MessageKind::of_standard(&[4, 0]), None);
    }
}
