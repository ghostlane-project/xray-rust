// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The producer control route (`control.go`, `stamp.go`, and the counter and
//! registry of `vkcalls.go`'s `generation`): a small MessagePack subset over
//! the `producerCommand` data channel, and the registry frames of
//! `producerNotification`.
//!
//! The subset is written by hand because no MessagePack library writes it:
//! an integer from 128 to 32,767 goes out as int16 (`D1`), never as uint8 or
//! uint16, which is what the service's own encoder picks.
//!
//! The SFU forwards a consumer as many cameras as it asked for when it joined
//! (36), and a camera's place is taken until a layout stops it: the
//! participant's leaving does not free it. So a hang-up is followed by a
//! layout that stops what its participant sent ([`ControlState::give_back`]).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// The leading byte of the one `producerNotification` kind that is read: a
/// map of stream descriptions to the compact ids this consumer addresses
/// them by.
pub const REGISTRY_KIND: u8 = 1;

/// Sequence numbers on `producerCommand` are the counter modulo this
/// (`commandSeqMod`), except in the first `change-simulcast`.
pub const COMMAND_SEQ_MOD: u64 = 1 << 20;

/// The one simulcast layer the engine declares (`stamp.go`): its rid.
pub const LAYER_RID: &str = "l";
/// The declared layer's width.
pub const LAYER_WIDTH: i64 = 320;
/// The declared layer's height.
pub const LAYER_HEIGHT: i64 = 180;
/// The declared layer's frame rate.
pub const LAYER_FPS: i64 = 15;
/// The declared layer's bitrate in kbit/s.
pub const LAYER_KBPS: i64 = 180;

/// What every layout entry asks for (`LayoutFor`, `layoutEntries`).
pub const TILE_PRIORITY: i64 = 1;
/// The tile width every layout entry asks for.
pub const TILE_WIDTH: i64 = 640;
/// The tile height every layout entry asks for.
pub const TILE_HEIGHT: i64 = 360;

/// The most streams the registry keeps. Go keeps every key it is told; the
/// SFU forwards 36 cameras at a time, so a key past this bound is not kept.
pub const REGISTRY_MAX: usize = 256;

/// The most participants noted at once. Go has no bound; past this one a
/// participant is not noted (its camera is asked for once the registry names
/// it, or never).
pub const PARTICIPANTS_MAX: usize = 256;

/// How long a hung-up participant is remembered (`leftMemory`). A camera
/// asked for just before the hang-up is named within a round trip of it, and
/// must not be asked for again.
pub const LEFT_MEMORY: Duration = Duration::from_secs(60);

/// The most hung-up participants remembered at once. Go has no bound; past
/// this one the one who left longest ago is forgotten.
pub const LEFT_MAX: usize = PARTICIPANTS_MAX;

/// Why a `producerNotification` frame gave no registry. The texts are Go's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// `ErrRegistryShort`.
    #[error("vkcalls: producerNotification shorter than its header")]
    Short,
    /// `ErrRegistryShape`.
    #[error("vkcalls: producerNotification registry is not a one-entry map")]
    Shape,
    /// `ErrNotRegistry`: a frame of another kind, expected and skipped.
    #[error("vkcalls: frame is not a registry update")]
    NotRegistry,
}

/// Why a layout was not encoded. The texts are Go's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    /// `ErrLayoutNoStream`.
    #[error("vkcalls: layout update without any registry stream")]
    NoStream,
    /// `ErrLayoutKeyLong`, with the key's (or the entry's) size.
    #[error("vkcalls: registry stream key exceeds the fixstr bound: {0} bytes")]
    KeyLong(usize),
    /// `ErrLayoutTooMany`, with the number of entries.
    #[error("vkcalls: layout update exceeds the array16 bound: {0} entries")]
    TooMany(usize),
}

/// Stream descriptions and the compact ids this consumer must address them
/// by in `update-display-layout`. Keys are kept as the bytes the service
/// sent, in bytewise order (Go's `sort.Strings`). The ids only count up, one
/// for every stream ever named to this consumer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Registry(BTreeMap<Box<[u8]>, u32>);

impl<K: AsRef<[u8]>, const N: usize> From<[(K, u32); N]> for Registry {
    fn from(entries: [(K, u32); N]) -> Self {
        let mut out = Self::default();
        for (key, id) in entries {
            out.insert(key, id);
        }
        out
    }
}

impl Registry {
    /// Decodes a kind-1 `producerNotification` frame (`ParseRegistry`).
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotRegistry`] for a frame of another kind,
    /// [`RegistryError::Short`] for a truncated one, [`RegistryError::Shape`]
    /// for anything that is not a map of fixstr keys to small ids.
    pub fn parse(frame: &[u8]) -> Result<Self, RegistryError> {
        let Some(&kind) = frame.first() else {
            return Err(RegistryError::Short);
        };
        if kind != REGISTRY_KIND {
            return Err(RegistryError::NotRegistry);
        }
        if frame.len() < 4 {
            return Err(RegistryError::Short);
        }
        let (count, mut pos) = match frame[1] {
            // fixmap
            head if head & 0xF0 == 0x80 => (usize::from(head & 0x0F), 2),
            // map16
            0xDE => (usize::from(u16::from_be_bytes([frame[2], frame[3]])), 4),
            _ => return Err(RegistryError::Shape),
        };
        let mut out = Self::default();
        for _ in 0..count {
            let (key, next) = read_registry_key(frame, pos)?;
            let (id, after) = read_registry_id(frame, next)?;
            out.0.insert(key.into(), id);
            pos = after;
        }
        Ok(out)
    }

    /// The number of streams.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no stream is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The compact id of a stream description.
    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<u32> {
        self.0.get(key.as_ref()).copied()
    }

    /// Sets a stream's compact id.
    pub fn insert(&mut self, key: impl AsRef<[u8]>, id: u32) {
        self.0.insert(key.as_ref().into(), id);
    }

    /// The streams in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], u32)> {
        self.0.iter().map(|(key, id)| (&**key, *id))
    }

    /// The subscription of every registry stream by its compact id, in key
    /// order (`LayoutFor`).
    ///
    /// # Errors
    ///
    /// [`LayoutError::NoStream`] for an empty registry.
    pub fn layout_for(&self) -> Result<Vec<LayoutEntry>, LayoutError> {
        if self.0.is_empty() {
            return Err(LayoutError::NoStream);
        }
        Ok(self
            .0
            .iter()
            .map(|(key, id)| LayoutEntry {
                key: key.to_vec(),
                compact: *id,
                by_compact: true,
                stop: false,
                priority: TILE_PRIORITY,
                width: TILE_WIDTH,
                height: TILE_HEIGHT,
            })
            .collect())
    }
}

/// The fixstr stream description at `pos` and where it ends
/// (`readRegistryKey`).
fn read_registry_key(frame: &[u8], pos: usize) -> Result<(&[u8], usize), RegistryError> {
    let head = *frame.get(pos).ok_or(RegistryError::Short)?;
    if head & 0xE0 != 0xA0 {
        return Err(RegistryError::Shape);
    }
    let end = pos + 1 + usize::from(head & 0x1F);
    let key = frame.get(pos + 1..end).ok_or(RegistryError::Short)?;
    Ok((key, end))
}

/// The compact id at `pos` and where it ends (`readRegistryID`): a positive
/// fixint, or the uint8, uint16 and uint32 forms the service's encoder picks
/// from 128, 256 and 65,536 on.
fn read_registry_id(frame: &[u8], pos: usize) -> Result<(u32, usize), RegistryError> {
    let marker = *frame.get(pos).ok_or(RegistryError::Short)?;
    let size = match marker {
        0..0x80 => return Ok((u32::from(marker), pos + 1)),
        0xCC => 1,
        0xCD => 2,
        0xCE => 4,
        _ => return Err(RegistryError::Shape),
    };
    let end = pos + 1 + size;
    let bytes = frame.get(pos + 1..end).ok_or(RegistryError::Short)?;
    let id = bytes.iter().fold(0, |id, byte| id << 8 | u32::from(*byte));
    Ok((id, end))
}

/// One stream subscription: the tile priority and the size the consumer
/// displays it at, which the SFU uses to pick a simulcast layer.
/// `by_compact` selects the compact-id addressing; otherwise the key goes
/// out as a fixstr. `stop` asks the SFU to stop the stream and gives its
/// place back; the size and the priority say nothing then.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LayoutEntry {
    /// The stream description.
    pub key: Vec<u8>,
    /// The compact id, read when `by_compact` is set.
    pub compact: u32,
    /// Address the stream by `compact`.
    pub by_compact: bool,
    /// Stop the stream.
    pub stop: bool,
    /// The tile priority.
    pub priority: i64,
    /// The tile width; 0 leaves the size unset.
    pub width: i64,
    /// The tile height; 0 leaves the size unset.
    pub height: i64,
}

/// Appends an integer in the wire's form (`appendMPInt`): one byte for
/// 0..=127, the int16 marker for the rest of the int16 range, otherwise the
/// int32 marker with the low 32 bits.
pub fn append_mp_int(dst: &mut Vec<u8>, value: i64) {
    match (u8::try_from(value), i16::try_from(value)) {
        (Ok(small), _) if small < 128 => dst.push(small),
        (_, Ok(short)) => {
            dst.push(0xD1);
            dst.extend_from_slice(&short.to_be_bytes());
        }
        _ => {
            // The low 32 bits, as Go's uint32(value).
            dst.push(0xD2);
            dst.extend_from_slice(&value.to_be_bytes()[4..]);
        }
    }
}

/// The `update-display-layout` frame (`EncodeLayout`):
/// `[0, 0, sequence, nil, [bin(layout)…], nil]`. A blob is the stream key,
/// then variant 0 and the tile layout, or variant 1 alone for a stop.
///
/// # Errors
///
/// [`LayoutError::NoStream`] for no entries or an entry with neither a
/// compact id nor a key, [`LayoutError::TooMany`] past 65,535 entries,
/// [`LayoutError::KeyLong`] for a key of 32 bytes or more.
pub fn encode_layout(sequence: i64, entries: &[LayoutEntry]) -> Result<Vec<u8>, LayoutError> {
    if entries.is_empty() {
        return Err(LayoutError::NoStream);
    }
    let Ok(count) = u16::try_from(entries.len()) else {
        return Err(LayoutError::TooMany(entries.len()));
    };
    // A compact entry is 12 bytes; one asked by a camera key about 30.
    let mut out = Vec::with_capacity(8 + entries.len() * 16);
    append_mp_int(&mut out, 0);
    append_mp_int(&mut out, 0);
    append_mp_int(&mut out, sequence);
    out.push(0xC0);
    match count.to_be_bytes() {
        [0, few] if few < 16 => out.push(0x90 | few),
        [high, low] => out.extend_from_slice(&[0xDC, high, low]),
    }
    for entry in entries {
        // bin8: the length is written once the blob is.
        out.push(0xC4);
        let length_at = out.len();
        out.push(0);
        if entry.by_compact {
            append_mp_int(&mut out, i64::from(entry.compact));
        } else if !entry.key.is_empty() {
            match u8::try_from(entry.key.len()) {
                Ok(length) if length < 32 => out.push(0xA0 | length),
                _ => return Err(LayoutError::KeyLong(entry.key.len())),
            }
            out.extend_from_slice(&entry.key);
        } else {
            return Err(LayoutError::NoStream);
        }
        append_tile(&mut out, entry);
        let blob = out.len() - length_at - 1;
        let Ok(length) = u8::try_from(blob) else {
            return Err(LayoutError::KeyLong(blob));
        };
        out[length_at] = length;
    }
    out.push(0xC0);
    Ok(out)
}

/// What is asked of the stream named before it (`appendTile`): variant 1
/// stops it and is all there is, variant 0 sets its tile layout.
fn append_tile(out: &mut Vec<u8>, entry: &LayoutEntry) {
    if entry.stop {
        out.push(0x01);
        return;
    }
    out.push(0x00);
    append_mp_int(out, entry.priority);
    if entry.width > 0 && entry.height > 0 {
        append_mp_int(out, entry.width);
        append_mp_int(out, entry.height);
    } else {
        out.extend_from_slice(&[0xC0, 0xC0]);
    }
    out.push(0x00); // fit=cv
}

/// The `change-simulcast` frame (`encodeChangeSimulcast`): `07 00 seq 1 1`,
/// then the layer's rid, width, height, frame rate and bitrate in kbit/s
/// (`bitrate` is in bit/s).
#[must_use]
pub fn encode_change_simulcast(
    sequence: i64,
    rid: &str,
    width: i64,
    height: i64,
    fps: i64,
    bitrate: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + rid.len());
    append_mp_int(&mut out, 7);
    append_mp_int(&mut out, 0);
    append_mp_int(&mut out, sequence);
    append_mp_int(&mut out, 1); // the media source: the camera
    append_mp_int(&mut out, 1); // one layer
                                // Go's byte(len(rid)): the low byte, whatever the length.
    out.push(0xA0 | rid.len().to_le_bytes()[0]);
    out.extend_from_slice(rid.as_bytes());
    append_mp_int(&mut out, width);
    append_mp_int(&mut out, height);
    append_mp_int(&mut out, fps);
    // The web client writes bitrate/1e3: kbit/s, not bit/s.
    append_mp_int(&mut out, bitrate / 1000);
    out
}

/// The `report-perf-stat` frame (`encodePerfStatReport`):
/// `[1, 0, sequence, framesDecoded, framesReceived]`.
#[must_use]
pub fn encode_perf_stat_report(
    sequence: i64,
    frames_decoded: u32,
    frames_received: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    append_mp_int(&mut out, 1);
    append_mp_int(&mut out, 0);
    append_mp_int(&mut out, sequence);
    append_mp_int(&mut out, i64::from(frames_decoded));
    append_mp_int(&mut out, i64::from(frames_received));
    out
}

/// The stream description of a participant's camera (`cameraKey`).
#[must_use]
pub fn camera_key(participant: &str) -> String {
    format!("u{participant}:sCAMERA")
}

/// The whole subscription (`layoutEntries`): every registry stream by its
/// compact id, then, sorted, the camera of every participant the registry
/// does not name yet by its string key. The SFU answers a string key with a
/// registry entry for it; without asking, a participant who joins later is
/// never named and never forwarded.
pub fn layout_entries<'a>(
    registry: &Registry,
    participants: impl IntoIterator<Item = &'a str>,
) -> Vec<LayoutEntry> {
    // An empty registry adds nothing.
    let mut entries = registry.layout_for().unwrap_or_default();
    let mut asked: Vec<String> = participants
        .into_iter()
        .map(camera_key)
        .filter(|key| registry.get(key).is_none())
        .collect();
    asked.sort_unstable();
    entries.extend(asked.into_iter().map(|key| LayoutEntry {
        key: key.into_bytes(),
        compact: 0,
        by_compact: false,
        stop: false,
        priority: TILE_PRIORITY,
        width: TILE_WIDTH,
        height: TILE_HEIGHT,
    }));
    entries
}

/// The numeric id in a stream description (`participantOf`): the registry's
/// keys are typed with a participant-type prefix ("u" for USER) before the id
/// and end with the kind of the stream.
fn participant_of(key: &[u8]) -> &[u8] {
    let id = key.split(|byte| *byte == b':').next().unwrap_or_default();
    id.strip_prefix(b"u").unwrap_or(id)
}

/// A counter value as the integer the encoder takes.
fn as_int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// What one connection attempt keeps for the control route: the registry,
/// the other participants, and the sequence counter all three commands
/// share. Go guards the three with one mutex; here the owner holds `&mut`.
#[derive(Debug, Default)]
pub struct ControlState {
    registry: Registry,
    participants: BTreeSet<Box<str>>,
    /// Who hung up lately, and when: a camera named after its participant
    /// left is not kept.
    left: BTreeMap<Box<str>, Instant>,
    seq: u64,
}

impl ControlState {
    /// A fresh attempt's state: nothing known, the counter at zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry so far.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The participants noted so far, sorted.
    pub fn participants(&self) -> impl Iterator<Item = &str> {
        self.participants.iter().map(|id| &**id)
    }

    /// Records another participant and says whether it is new
    /// (`noteParticipant`). Past [`PARTICIPANTS_MAX`] it is not recorded.
    pub fn note_participant(&mut self, id: &str) -> bool {
        if self.participants.contains(id) || self.participants.len() >= PARTICIPANTS_MAX {
            return false;
        }
        self.left.remove(id);
        self.participants.insert(id.into())
    }

    /// Drops a hung-up participant and its streams (`removeStream`) and
    /// returns the entries that stop them: by compact id where the registry
    /// has one, and by its key for a camera asked for and not named yet.
    pub fn remove_stream(&mut self, participant: &str, now: Instant) -> Vec<LayoutEntry> {
        let camera = camera_key(participant);
        let asked = self.participants.remove(participant) && self.registry.get(&camera).is_none();
        self.remember(participant, now);
        let stop = |key: &[u8], compact, by_compact| LayoutEntry {
            key: key.to_vec(),
            compact,
            by_compact,
            stop: true,
            ..LayoutEntry::default()
        };
        let mut stops = Vec::new();
        self.registry.0.retain(|key, id| {
            let theirs = participant_of(key) == participant.as_bytes();
            if theirs {
                stops.push(stop(key, *id, true));
            }
            !theirs
        });
        if asked {
            stops.push(stop(camera.as_bytes(), 0, false));
        }
        stops
    }

    /// Notes a hang-up and forgets the ones that are old (`remember`).
    fn remember(&mut self, participant: &str, now: Instant) {
        self.left
            .retain(|_, at| now.saturating_duration_since(*at) <= LEFT_MEMORY);
        if self.left.len() >= LEFT_MAX {
            let first = self.left.iter().min_by_key(|(_, at)| **at);
            if let Some(id) = first.map(|(id, _)| id.clone()) {
                self.left.remove(&id);
            }
        }
        self.left.insert(participant.into(), now);
    }

    /// The command that gives a hung-up participant's places back
    /// (`giveBack`), `Ok(None)` when it held none. The counter advances
    /// either way, as in [`ControlState::layout`].
    ///
    /// # Errors
    ///
    /// As [`encode_layout`].
    pub fn give_back(
        &mut self,
        participant: &str,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, LayoutError> {
        let stops = self.remove_stream(participant, now);
        let sequence = self.next_seq();
        if stops.is_empty() {
            return Ok(None);
        }
        encode_layout(sequence, &stops).map(Some)
    }

    /// Whether the SFU has named no camera yet for one of the participants
    /// (`someoneWaits`): the call was full when they came, and a place that
    /// is given back is theirs.
    #[must_use]
    pub fn someone_waits(&self) -> bool {
        self.participants()
            .any(|id| self.registry.get(camera_key(id)).is_none())
    }

    /// Folds registry entries in (`nameStreams`) and says how many were not
    /// kept because the registry is at [`REGISTRY_MAX`]. A stream of one who
    /// has just left is not kept either: listing it would take a place
    /// nobody gives back.
    pub fn merge(&mut self, entries: &Registry) -> usize {
        let mut dropped = 0;
        for (key, id) in entries.iter() {
            let gone = std::str::from_utf8(participant_of(key))
                .is_ok_and(|participant| self.left.contains_key(participant));
            if gone {
                continue;
            }
            if let Some(known) = self.registry.0.get_mut(key) {
                *known = id;
            } else if self.registry.0.len() < REGISTRY_MAX {
                self.registry.0.insert(key.into(), id);
            } else {
                dropped += 1;
            }
        }
        dropped
    }

    /// Reads a `producerNotification` frame (`onServiceFrame`) and folds a
    /// registry in. `Ok(n)` is the number of entries the frame held: when it
    /// is not zero the caller sends [`ControlState::layout`] again.
    ///
    /// # Errors
    ///
    /// As [`Registry::parse`]; the caller skips
    /// [`RegistryError::NotRegistry`] silently.
    pub fn on_service_frame(&mut self, frame: &[u8]) -> Result<usize, RegistryError> {
        let entries = Registry::parse(frame)?;
        if !entries.is_empty() {
            self.merge(&entries);
        }
        Ok(entries.len())
    }

    /// The next sequence number (`nextSeq`): the counter, advanced, modulo
    /// [`COMMAND_SEQ_MOD`].
    pub fn next_seq(&mut self) -> i64 {
        self.seq += 1;
        as_int(self.seq % COMMAND_SEQ_MOD)
    }

    /// The `change-simulcast` command sent once when `producerCommand`
    /// opens: the declared layer, under the raw counter (not the modulo), as
    /// Go sends it.
    pub fn change_simulcast(&mut self) -> Vec<u8> {
        self.seq += 1;
        encode_change_simulcast(
            as_int(self.seq),
            LAYER_RID,
            LAYER_WIDTH,
            LAYER_HEIGHT,
            LAYER_FPS,
            LAYER_KBPS * 1000,
        )
    }

    /// The `update-display-layout` command for everything known
    /// (`subscribeAll`). The counter advances even when there is nothing to
    /// ask for (`Ok(None)`), so gaps in the sequence are normal.
    ///
    /// # Errors
    ///
    /// As [`encode_layout`].
    pub fn layout(&mut self) -> Result<Option<Vec<u8>>, LayoutError> {
        let entries = layout_entries(&self.registry, self.participants());
        let sequence = self.next_seq();
        if entries.is_empty() {
            return Ok(None);
        }
        encode_layout(sequence, &entries).map(Some)
    }

    /// The `report-perf-stat` command: both values are the video RTP packets
    /// received so far.
    pub fn perf_stat(&mut self, received: u32) -> Vec<u8> {
        encode_perf_stat_report(self.next_seq(), received, received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A MessagePack fixstr (`mpStr`).
    fn mp_str(key: &str) -> Vec<u8> {
        let mut out = vec![0xA0 | (key.len() as u8 & 0x1F)];
        out.extend_from_slice(key.as_bytes());
        out
    }

    /// One registry entry with a fixint id (`mpEntry`).
    fn mp_entry(key: &str, id: u8) -> Vec<u8> {
        let mut out = mp_str(key);
        out.push(id);
        out
    }

    fn mp_int(value: i64) -> String {
        let mut out = Vec::new();
        append_mp_int(&mut out, value);
        hex(&out)
    }

    // The integer rule (`appendMPInt`): 128..=32767 is int16, which no
    // general MessagePack encoder picks.
    #[test]
    fn integers_take_the_int16_marker_from_128() {
        assert_eq!(mp_int(0), "00");
        assert_eq!(mp_int(127), "7f");
        assert_eq!(mp_int(128), "d10080");
        assert_eq!(mp_int(255), "d100ff");
        assert_eq!(mp_int(256), "d10100");
        assert_eq!(mp_int(32_767), "d17fff");
        assert_eq!(mp_int(32_768), "d200008000");
        assert_eq!(mp_int(65_535), "d20000ffff");
        assert_eq!(mp_int(-1), "d1ffff");
        assert_eq!(mp_int(-32_768), "d18000");
        assert_eq!(mp_int(-32_769), "d2ffff7fff");
        assert_eq!(mp_int(i64::from(u32::MAX)), "d2ffffffff");
        // Past 32 bits the low 32 are written, as Go's uint32(value).
        assert_eq!(mp_int(1 << 32), "d200000000");
        assert_eq!(mp_int((1 << 32) + 5), "d200000005");
    }

    // TestParseRegistry, its seven cases. The first vector is a frame
    // captured from the live SFU (base64 AYG1dTU4ODAwMzkzMDU4OTpzQ0FNRVJBAQ==).
    #[test]
    fn parse_registry_camera_stream_compact_1() {
        let mut frame = vec![0x01, 0x81, 0xB5];
        frame.extend_from_slice(b"u588003930589:sCAMERA");
        frame.push(0x01);
        assert_eq!(
            Registry::parse(&frame),
            Ok(Registry::from([("u588003930589:sCAMERA", 1)]))
        );
    }

    #[test]
    fn parse_registry_three_cameras_in_one_frame() {
        let mut frame = vec![0x01, 0x83];
        frame.extend(mp_entry("u100000000001:sCAMERA", 0x00));
        frame.extend(mp_entry("u100000000002:sCAMERA", 0x01));
        frame.extend(mp_entry("u100000000003", 0x02));
        assert_eq!(
            Registry::parse(&frame),
            Ok(Registry::from([
                ("u100000000001:sCAMERA", 0),
                ("u100000000002:sCAMERA", 1),
                ("u100000000003", 2),
            ]))
        );
    }

    #[test]
    fn parse_registry_map16_with_a_uint8_compact_id() {
        let mut frame = vec![0x01, 0xDE, 0x00, 0x02];
        frame.extend(mp_entry("u1:sCAMERA", 0x05));
        frame.extend(mp_str("u2:sCAMERA"));
        frame.extend([0xCC, 0x80]);
        assert_eq!(
            Registry::parse(&frame),
            Ok(Registry::from([("u1:sCAMERA", 5), ("u2:sCAMERA", 128)]))
        );
    }

    // The ids only count up: a session that stays in a call for days gets into
    // the thousands, and the encoder takes a wider form each time.
    #[test]
    fn parse_registry_reads_the_wide_ids() {
        let mut frame = vec![0x01, 0x83];
        frame.extend(mp_str("u1:sCAMERA"));
        frame.extend([0xCC, 0xFF]);
        frame.extend(mp_str("u2:sCAMERA"));
        frame.extend([0xCD, 0x01, 0x00]);
        frame.extend(mp_str("u3:sCAMERA"));
        frame.extend([0xCE, 0x00, 0x01, 0x02, 0x03]);
        assert_eq!(
            Registry::parse(&frame),
            Ok(Registry::from([
                ("u1:sCAMERA", 255),
                ("u2:sCAMERA", 256),
                ("u3:sCAMERA", 0x0001_0203),
            ]))
        );
    }

    #[test]
    fn parse_registry_refuses_what_go_refuses() {
        // second entry truncated
        let mut frame = vec![0x01, 0x82];
        frame.extend(mp_entry("u1:sCAMERA", 0x00));
        assert_eq!(Registry::parse(&frame), Err(RegistryError::Short));
        // empty frame
        assert_eq!(Registry::parse(&[]), Err(RegistryError::Short));
        // truncated (base64 AQE=)
        assert_eq!(Registry::parse(&[0x01, 0x01]), Err(RegistryError::Short));
        // not a map (base64 AZAA): three bytes are short of the header
        assert_eq!(
            Registry::parse(&[0x01, 0x90, 0x00]),
            Err(RegistryError::Short)
        );
        // not a map, long enough to be read
        assert_eq!(
            Registry::parse(&[0x01, 0x90, 0x00, 0x00]),
            Err(RegistryError::Shape)
        );
        // a key that is not a fixstr
        assert_eq!(
            Registry::parse(&[0x01, 0x81, 0x05, 0x00]),
            Err(RegistryError::Shape)
        );
        // a key running past the frame
        assert_eq!(
            Registry::parse(&[0x01, 0x81, 0xA5, b'u']),
            Err(RegistryError::Short)
        );
        // an id that is no unsigned integer
        assert_eq!(
            Registry::parse(&[0x01, 0x81, 0xA1, b'u', 0xC0]),
            Err(RegistryError::Shape)
        );
        // an id without all of its bytes
        for cut in [&[0xCC][..], &[0xCD, 0x01], &[0xCE, 0x01, 0x02, 0x03]] {
            assert_eq!(
                Registry::parse(&[&[0x01, 0x81, 0xA1, b'u'], cut].concat()),
                Err(RegistryError::Short),
                "{cut:x?}"
            );
        }
        // an empty map is a registry with nothing in it
        assert_eq!(
            Registry::parse(&[0x01, 0x80, 0x00, 0x00]),
            Ok(Registry::default())
        );
    }

    // TestParseRegistryOtherKind: the notification channel carries several
    // kinds.
    #[test]
    fn parse_registry_marks_other_kinds() {
        assert_eq!(
            Registry::parse(&[0x02, 0x91, 0x00]),
            Err(RegistryError::NotRegistry)
        );
    }

    // TestEncodeLayoutGolden: the compact-addressed form the live SFU
    // accepted: sequence 1, one stream at compact id 0, priority 1, 640x360.
    #[test]
    fn encode_layout_golden() {
        let frame = encode_layout(
            1,
            &[LayoutEntry {
                key: b"u604532170515:sCAMERA".to_vec(),
                compact: 0,
                by_compact: true,
                priority: 1,
                width: 640,
                height: 360,
                stop: false,
            }],
        )
        .unwrap();
        assert_eq!(hex(&frame), "000001c091c40a000001d10280d1016800c0");
    }

    // TestEncodeLayoutStringKey: priority 0 is a set value, fixint 0; no
    // size is two nils.
    #[test]
    fn encode_layout_string_key() {
        let frame = encode_layout(
            2,
            &[LayoutEntry {
                key: b"42:sCAMERA".to_vec(),
                ..LayoutEntry::default()
            }],
        )
        .unwrap();
        assert_eq!(
            hex(&frame),
            "000002c091c410aa34323a7343414d4552410000c0c000c0"
        );
    }

    // A compact id goes out as any other integer of the command: the SFU
    // skips a blob whose id is one raw byte from 128 on, and says nothing.
    #[test]
    fn encode_layout_writes_a_wide_id_as_an_integer() {
        let of = |compact| LayoutEntry {
            compact,
            by_compact: true,
            ..LayoutEntry::default()
        };
        let frame = encode_layout(1, &[of(127), of(128), of(40_000)]).unwrap();
        assert_eq!(
            hex(&frame),
            "000001c093c4067f0000c0c000c408d100800000c0c000c40ad200009c400000c0c000c0"
        );
    }

    // A stop is the stream and variant 1, whatever else the entry holds.
    #[test]
    fn encode_layout_stops_a_stream() {
        let by_id = LayoutEntry {
            compact: 300,
            by_compact: true,
            stop: true,
            priority: 1,
            width: 640,
            height: 360,
            ..LayoutEntry::default()
        };
        let by_key = LayoutEntry {
            key: b"u42:sCAMERA".to_vec(),
            stop: true,
            ..LayoutEntry::default()
        };
        assert_eq!(
            hex(&encode_layout(8, &[by_id, by_key]).unwrap()),
            "000008c092c404d1012c01c40dab7534323a7343414d45524101c0"
        );
    }

    // TestEncodeLayoutEmpty.
    #[test]
    fn encode_layout_refuses_no_entries() {
        assert_eq!(encode_layout(1, &[]), Err(LayoutError::NoStream));
        // An entry that names nothing.
        assert_eq!(
            encode_layout(1, &[LayoutEntry::default()]),
            Err(LayoutError::NoStream)
        );
    }

    #[test]
    fn encode_layout_bounds_the_key_and_the_count() {
        let long = LayoutEntry {
            key: vec![b'k'; 32],
            ..LayoutEntry::default()
        };
        assert_eq!(encode_layout(1, &[long]), Err(LayoutError::KeyLong(32)));
        let longest = LayoutEntry {
            key: vec![b'k'; 31],
            ..LayoutEntry::default()
        };
        let frame = encode_layout(1, &[longest]).unwrap();
        assert_eq!(frame[5..8], [0xC4, 37, 0xBF]);
        let entry = LayoutEntry {
            by_compact: true,
            ..LayoutEntry::default()
        };
        assert_eq!(
            encode_layout(1, &vec![entry; 65_536]),
            Err(LayoutError::TooMany(65_536))
        );
    }

    // TestEncodeLayoutManyEntries: sixteen streams and more take array16.
    #[test]
    fn encode_layout_many_entries() {
        let entries: Vec<LayoutEntry> = (0..17)
            .map(|i| LayoutEntry {
                compact: i,
                by_compact: true,
                priority: 1,
                width: 640,
                height: 360,
                ..LayoutEntry::default()
            })
            .collect();
        let frame = encode_layout(3, &entries).unwrap();
        assert_eq!(frame[..7], [0x00, 0x00, 0x03, 0xC0, 0xDC, 0x00, 17]);
        // header, 17 entries of bin8 + 10 bytes, the closing nil
        assert_eq!(frame.len(), 7 + 17 * 12 + 1);
        assert_eq!(frame[frame.len() - 1], 0xC0);
        // Fifteen still fit the fixarray.
        let frame = encode_layout(3, &entries[..15]).unwrap();
        assert_eq!(frame[..5], [0x00, 0x00, 0x03, 0xC0, 0x9F]);
    }

    // TestRegistryLayoutFor: every registry stream, compact-addressed, in
    // key order.
    #[test]
    fn registry_layout_for() {
        let registry = Registry::from([("b:sCAMERA", 1), ("a:sCAMERA", 0)]);
        let entries = registry.layout_for().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, b"a:sCAMERA");
        assert!(entries[0].by_compact);
        assert_eq!(entries[0].compact, 0);
        assert_eq!(entries[1].key, b"b:sCAMERA");
        assert_eq!(entries[1].compact, 1);
        assert_eq!(
            (entries[0].priority, entries[0].width, entries[0].height),
            (1, 640, 360)
        );
        assert_eq!(Registry::default().layout_for(), Err(LayoutError::NoStream));
    }

    fn describe(entries: &[LayoutEntry]) -> String {
        let mut out = Vec::new();
        for e in entries {
            let key = String::from_utf8_lossy(&e.key);
            if e.by_compact {
                out.push(format!("{key}#{}", e.compact));
            } else {
                out.push(format!("{key}#str"));
            }
            assert_eq!(
                (e.priority, e.width, e.height),
                (1, 640, 360),
                "layout fields {e:?}"
            );
        }
        out.join(",")
    }

    // TestLayoutEntriesAskUnknownCamerasByKey: a stream the registry names
    // goes by its compact id; a participant's camera it does not name yet
    // goes by its string key.
    #[test]
    fn layout_entries_ask_unknown_cameras_by_key() {
        let registry = Registry::from([("u1:sCAMERA", 0), ("u3", 2)]);
        let entries = layout_entries(&registry, ["3", "1", "2"]);
        assert_eq!(
            describe(&entries),
            "u1:sCAMERA#0,u3#2,u2:sCAMERA#str,u3:sCAMERA#str"
        );
        assert!(layout_entries(&Registry::default(), []).is_empty());
    }

    fn keys(state: &ControlState) -> String {
        layout_entries(state.registry(), state.participants())
            .iter()
            .map(|e| String::from_utf8_lossy(&e.key).into_owned())
            .collect::<Vec<_>>()
            .join(",")
    }

    // TestGenerationTracksParticipants: a participant noted is asked for by
    // its camera key until the registry names it; one who hangs up leaves
    // both the asked set and the registry. (Go's test then builds layouts
    // from four goroutines under -race; here the state is behind `&mut`.)
    #[test]
    fn the_state_tracks_participants() {
        let mut state = ControlState::new();
        assert_eq!(
            state.merge(&Registry::from([
                ("u7:sCAMERA", 3),
                ("u7", 4),
                ("u8:sCAMERA", 5)
            ])),
            0
        );
        assert!(state.note_participant("9"));
        assert!(
            !state.note_participant("9"),
            "noteParticipant reports a new id once"
        );
        state.note_participant("7");
        assert_eq!(keys(&state), "u7,u7:sCAMERA,u8:sCAMERA,u9:sCAMERA");
        state.remove_stream("7", Instant::now());
        state.remove_stream("9", Instant::now());
        assert_eq!(keys(&state), "u8:sCAMERA");
    }

    // removeStream: every stream whose description names the participant, with
    // the type prefix or without, and nothing of one whose id only starts the
    // same.
    #[test]
    fn remove_stream_stops_only_that_participants_streams() {
        let mut state = ControlState::new();
        state.merge(&Registry::from([
            ("u7", 0),
            ("u7:sCAMERA", 1),
            ("7:sSCREEN", 2),
            ("u77:sCAMERA", 5),
            ("u77", 6),
            ("77:sCAMERA", 7),
        ]));
        let stops = state.remove_stream("7", Instant::now());
        assert!(stops.iter().all(|e| e.stop && e.by_compact), "{stops:?}");
        let ids: Vec<u32> = stops.iter().map(|e| e.compact).collect();
        assert_eq!(ids, [2, 0, 1], "in key order");
        let left: Vec<String> = state
            .registry()
            .iter()
            .map(|(key, id)| format!("{}={id}", String::from_utf8_lossy(key)))
            .collect();
        assert_eq!(left.join(","), "77:sCAMERA=7,u77=6,u77:sCAMERA=5");
        // One nobody knows has nothing to stop.
        assert!(state.remove_stream("7", Instant::now()).is_empty());
        assert_eq!(state.give_back("8", Instant::now()), Ok(None));
    }

    /// The SFU's side of the places, as it behaves live (2026-12-30; Go's
    /// `placedSFU`): a stream takes one with the first entry that sets its
    /// tile and holds it until an entry stops it, whether its participant is
    /// there or not. With no place left the entry is refused. A stream asked
    /// for by its key is named once it has a place, with an id that only
    /// counts up; an entry whose key is no number and no text is skipped.
    struct Sfu {
        places: usize,
        ids: BTreeMap<String, u32>,
        held: BTreeSet<String>,
        refused: usize,
    }

    impl Sfu {
        fn new(places: usize) -> Self {
            Sfu {
                places,
                ids: BTreeMap::new(),
                held: BTreeSet::new(),
                refused: 0,
            }
        }

        /// Takes one layout and returns the registry frame it is answered
        /// with, if a stream got its name.
        fn layout(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
            assert_eq!(frame[..2], [0, 0]);
            // The sequence, whose own bytes can be 0xC0, and the nil behind it.
            let start = match frame[2] {
                0xD1 => 6,
                0xD2 => 8,
                _ => 4,
            };
            assert_eq!(frame[start - 1], 0xC0);
            let (count, mut at) = match frame[start] {
                0xDC => (
                    usize::from(u16::from_be_bytes([frame[start + 1], frame[start + 2]])),
                    start + 3,
                ),
                few => (usize::from(few & 0x0F), start + 1),
            };
            let mut named = Vec::new();
            for _ in 0..count {
                assert_eq!(frame[at], 0xC4);
                let end = at + 2 + usize::from(frame[at + 1]);
                let Some((name, asked)) = self.stream(&frame[at + 2..end]) else {
                    at = end;
                    continue;
                };
                at = end;
                if asked == 0x01 {
                    self.held.remove(&name);
                    continue;
                }
                if !self.held.contains(&name) {
                    if self.held.len() == self.places {
                        self.refused += 1;
                        continue;
                    }
                    self.held.insert(name.clone());
                }
                if !self.ids.contains_key(&name) {
                    let id = u32::try_from(self.ids.len()).unwrap();
                    self.ids.insert(name.clone(), id);
                    named.push((name, id));
                }
            }
            assert_eq!(frame[at..], [0xC0]);
            if named.is_empty() {
                return None;
            }
            let count = u16::try_from(named.len()).unwrap().to_be_bytes();
            let mut out = vec![REGISTRY_KIND, 0xDE, count[0], count[1]];
            for (key, id) in named {
                out.extend(mp_str(&key));
                match id {
                    0..0x80 => out.push(id as u8),
                    0x80..0x100 => out.extend([0xCC, id as u8]),
                    _ => {
                        out.push(0xCD);
                        out.extend(u16::try_from(id).unwrap().to_be_bytes());
                    }
                }
            }
            Some(out)
        }

        /// An entry's stream and the variant behind it.
        fn stream(&self, blob: &[u8]) -> Option<(String, u8)> {
            let (id, rest) = match blob[0] {
                0xD1 => (u16::from_be_bytes([blob[1], blob[2]]).into(), 3),
                small if small < 0x80 => (u32::from(small), 1),
                text if text & 0xE0 == 0xA0 => {
                    let end = 1 + usize::from(text & 0x1F);
                    let key = String::from_utf8(blob[1..end].to_vec()).unwrap();
                    return Some((key, blob[end]));
                }
                _ => return None,
            };
            let (name, _) = self.ids.iter().find(|(_, known)| **known == id)?;
            Some((name.clone(), blob[rest]))
        }

        fn hears(&self, participant: &str) -> bool {
            self.held.contains(&camera_key(participant))
        }
    }

    /// The session's half: what it sends when someone comes, and when
    /// someone leaves (`subscribe_all`, `give_back` of the engine).
    fn asks(state: &mut ControlState, sfu: &mut Sfu) {
        while let Some(frame) = state.layout().unwrap() {
            match sfu.layout(&frame) {
                Some(registry) => state.on_service_frame(&registry).unwrap(),
                None => return,
            };
        }
    }

    fn comes(state: &mut ControlState, sfu: &mut Sfu, participant: &str) {
        assert!(state.note_participant(participant));
        asks(state, sfu);
    }

    fn leaves(state: &mut ControlState, sfu: &mut Sfu, participant: &str) {
        if let Some(frame) = state.give_back(participant, Instant::now()).unwrap() {
            assert_eq!(sfu.layout(&frame), None, "a stop names nothing");
        }
        if state.someone_waits() {
            asks(state, sfu);
        }
    }

    // TestAServerSeesEveryVisitorOfALongCall: far more people than places
    // come and go, a few at a time, and each of them is heard.
    #[test]
    fn everyone_who_comes_is_heard_however_many_came_before() {
        let (mut state, mut sfu) = (ControlState::new(), Sfu::new(36));
        comes(&mut state, &mut sfu, "1");
        for i in 0..400 {
            let guest = (1_000 + i).to_string();
            comes(&mut state, &mut sfu, &guest);
            assert!(sfu.hears(&guest), "guest {i} has no place");
            if i >= 8 {
                leaves(&mut state, &mut sfu, &(1_000 + i - 8).to_string());
            }
        }
        assert!(sfu.hears("1"), "the one who stayed");
        assert_eq!((sfu.held.len(), sfu.refused), (9, 0));
        assert_eq!(state.registry().len(), 9, "the registry does not grow");
    }

    // TestTheNextPlaceGoesToWhoeverWaits.
    #[test]
    fn the_next_place_goes_to_whoever_waits() {
        let (mut state, mut sfu) = (ControlState::new(), Sfu::new(2));
        for guest in ["1", "2", "3"] {
            comes(&mut state, &mut sfu, guest);
        }
        assert!(!sfu.hears("3"), "the call is full");
        leaves(&mut state, &mut sfu, "1");
        assert!(sfu.hears("3") && sfu.hears("2"));
    }

    // TestAStreamNamedAfterItsPublisherLeftTakesNoPlace: a camera asked for
    // by key is named a round trip later. When its participant hung up in
    // between, the stop went by key, and the name must not be listed.
    #[test]
    fn a_stream_named_after_its_publisher_left_takes_no_place() {
        let (mut state, mut sfu) = (ControlState::new(), Sfu::new(36));
        assert!(state.note_participant("7"));
        let ask = state.layout().unwrap().unwrap();
        let registry = sfu.layout(&ask).unwrap();
        let stop = state.give_back("7", Instant::now()).unwrap().unwrap();
        assert!(stop.ends_with(&[b'A', 0x01, 0xC0]), "{}", hex(&stop));
        sfu.layout(&stop);
        assert_eq!(state.on_service_frame(&registry), Ok(1));
        assert!(state.registry().is_empty());
        asks(&mut state, &mut sfu);
        assert!(sfu.held.is_empty(), "{:?}", sfu.held);
        // The same guest again is asked for as anyone new.
        comes(&mut state, &mut sfu, "7");
        assert!(sfu.hears("7") && state.left.is_empty());
    }

    // The memory of who left: a minute, and a bounded number of them.
    #[test]
    fn who_left_is_forgotten_after_a_while() {
        let start = Instant::now();
        let named = Registry::from([("u5:sCAMERA", 1)]);
        let mut state = ControlState::new();
        state.remove_stream("5", start);
        state.merge(&named);
        assert!(state.registry().is_empty());
        state.remove_stream("6", start + LEFT_MEMORY + Duration::from_secs(1));
        state.merge(&named);
        assert_eq!(state.registry().len(), 1);

        let mut state = ControlState::new();
        for i in 0..LEFT_MAX + 3 {
            state.remove_stream(&i.to_string(), start + Duration::from_micros(i as u64));
        }
        assert_eq!(state.left.len(), LEFT_MAX);
        assert!(!state.left.contains_key("2") && state.left.contains_key("3"));
    }

    // The change-simulcast bytes of stamp.go for sequence 1 and the declared
    // layer (the plan's spot check 13).
    #[test]
    fn change_simulcast_golden() {
        let frame = encode_change_simulcast(1, "l", 320, 180, 15, 180_000);
        assert_eq!(hex(&frame), "0700010101a16cd10140d100b40fd100b4");
        // The bitrate travels in kbit/s, rounded down.
        let frame = encode_change_simulcast(300, "m", 640, 360, 20, 500_999);
        assert_eq!(hex(&frame), "0700d1012c0101a16dd10280d1016814d101f4");
    }

    #[test]
    fn perf_stat_report_golden() {
        assert_eq!(
            hex(&encode_perf_stat_report(5, 1_000, 1_000)),
            "010005d103e8d103e8"
        );
        assert_eq!(
            hex(&encode_perf_stat_report(6, 0, 70_000)),
            "01000600d200011170"
        );
        // A counter past 2^31 keeps its 32 bits.
        assert_eq!(
            hex(&encode_perf_stat_report(7, u32::MAX, 0x8000_0001)),
            "010007d2ffffffffd280000001"
        );
    }

    // One counter for the three commands; the first change-simulcast sends
    // the raw counter; a layout with nothing to ask for still takes a
    // number.
    #[test]
    fn the_three_commands_share_one_counter() {
        let mut state = ControlState::new();
        // A registry frame that arrived before the channel opened: nothing
        // to send, the counter moves.
        assert_eq!(state.layout(), Ok(None));
        assert_eq!(
            hex(&state.change_simulcast()),
            "0700020101a16cd10140d100b40fd100b4"
        );
        assert_eq!(state.layout(), Ok(None));
        assert!(state.note_participant("42"));
        let layout = state.layout().unwrap().unwrap();
        // sequence 4, one camera asked by key at priority 1, 640x360
        assert_eq!(
            hex(&layout),
            "000004c091c415ab7534323a7343414d4552410001d10280d1016800c0"
        );
        assert_eq!(hex(&state.perf_stat(9)), "0100050909");
        assert_eq!(state.next_seq(), 6);
    }

    #[test]
    fn the_sequence_wraps_at_two_to_the_twenty_except_in_change_simulcast() {
        let mut state = ControlState {
            seq: COMMAND_SEQ_MOD - 2,
            ..ControlState::default()
        };
        assert_eq!(state.next_seq(), 1_048_575);
        assert_eq!(state.next_seq(), 0);
        // perf-stat under the wrapped number
        assert_eq!(hex(&state.perf_stat(1)), "0100010101");
        // change-simulcast under the raw counter, 2^20 + 2
        assert_eq!(&hex(&state.change_simulcast())[..14], "0700d200100002");
    }

    // onServiceFrame: a registry frame is folded in and asks for a new
    // layout; other kinds and broken frames change nothing.
    #[test]
    fn a_service_frame_folds_the_registry_in() {
        let mut state = ControlState::new();
        state.note_participant("1");
        let mut frame = vec![0x01, 0x82];
        frame.extend(mp_entry("u1:sCAMERA", 0x04));
        frame.extend(mp_entry("u1", 0x05));
        assert_eq!(state.on_service_frame(&frame), Ok(2));
        assert_eq!(state.registry().get("u1:sCAMERA"), Some(4));
        assert_eq!(keys(&state), "u1,u1:sCAMERA");
        // The same key again moves its id.
        let mut again = vec![0x01, 0x81];
        again.extend(mp_entry("u1:sCAMERA", 0x09));
        again.push(0x00);
        assert_eq!(state.on_service_frame(&again), Ok(1));
        assert_eq!(state.registry().get("u1:sCAMERA"), Some(9));
        assert_eq!(
            state.on_service_frame(&[0x06, 0x00]),
            Err(RegistryError::NotRegistry)
        );
        assert_eq!(
            state.on_service_frame(&[0x01, 0x81]),
            Err(RegistryError::Short)
        );
        assert_eq!(state.on_service_frame(&[0x01, 0x80, 0x00, 0x00]), Ok(0));
        assert_eq!(state.registry().len(), 2);
    }

    // Memory: the registry and the participants are bounded; a known key is
    // still updated at the bound.
    #[test]
    fn the_registry_and_the_participants_are_bounded() {
        let mut state = ControlState::new();
        for i in 0..REGISTRY_MAX + 10 {
            let mut one = Registry::default();
            one.insert(format!("u{i}:sCAMERA"), i as u32);
            let dropped = state.merge(&one);
            assert_eq!(dropped, usize::from(i >= REGISTRY_MAX), "entry {i}");
        }
        assert_eq!(state.registry().len(), REGISTRY_MAX);
        assert_eq!(state.merge(&Registry::from([("u0:sCAMERA", 77)])), 0);
        assert_eq!(state.registry().get("u0:sCAMERA"), Some(77));
        // A hang-up makes room.
        state.remove_stream("0", Instant::now());
        assert_eq!(state.merge(&Registry::from([("u999:sCAMERA", 1)])), 0);

        for i in 0..PARTICIPANTS_MAX {
            assert!(state.note_participant(&i.to_string()));
        }
        assert!(!state.note_participant("more"));
        assert_eq!(state.participants().count(), PARTICIPANTS_MAX);
        state.remove_stream("5", Instant::now());
        assert!(state.note_participant("more"));
    }

    #[test]
    fn the_state_is_small() {
        assert!(
            std::mem::size_of::<ControlState>() <= 88,
            "ControlState is {} bytes",
            std::mem::size_of::<ControlState>()
        );
        assert!(
            std::mem::size_of::<LayoutEntry>() <= 56,
            "LayoutEntry is {} bytes",
            std::mem::size_of::<LayoutEntry>()
        );
    }
}
