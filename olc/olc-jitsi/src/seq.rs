// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Kontur Talk's numbered frames (`internal/engine/jitsi/seqframe.go`): the
//! frame mode a session speaks, the lanes that number what goes out, the
//! streams that check what comes in, and the client's receive rules, in the
//! order of the "Wire rules" of the engine's `seqframe.go` and of
//! `jitsi/ktalk_frames.json`, which a test replays.
//!
//! Talk's relay drops a message now and then and nothing above the bridge
//! repairs one, so a session numbers its data frames and a receiver that
//! sees a number missing ends the session cleanly: a client reconnects.
//!
//! This is the client's half. A server's broken stream and its reset, the
//! per-peer lanes and their idle rule and peer mode (a frame to an endpoint
//! whose epoch is not known) are not ported: the vectors' rows that hold only
//! those are skipped by name in the tests. The idle rule in particular is
//! the server's: a client has no keepalive for it, a live smux session meets
//! it never, and a restart at 1 under the same epochs is a gap (reconnect).
//!
//! Memory: [`Lanes`] and [`Streams`] each hold at most [`MAX_STREAMS`]
//! entries of 12 and 21 bytes beside the endpoint's name (an endpoint name
//! comes from the bridge message, so the cap is what keeps a participant from
//! growing the table); a received frame is never copied here, [`Rx`] names
//! its body by range.

use std::collections::HashMap;
use std::ops::Range;
use std::time::Instant;

use crate::epoch::{Admitted, Epochs};
use crate::frame::{parse_seq_frame, SeqKind, SEQ_HEADER};

/// The reason of a reconnect asked for a gap (`requestReconnect`).
pub const REASON_GAP: &str = "sequence gap";

/// The reason of a reconnect asked for by a reset.
pub const REASON_RESET: &str = "the peer reported a sequence gap";

/// What a client logs (warn) when a frame went missing (`clientGapLine`).
pub const CLIENT_GAP_LINE: &str = "jitsi bridge: a frame went missing on the relay - starting over";

/// The most lanes and the most streams a table holds (`maxPeerEpochs`).
pub const MAX_STREAMS: usize = 256;

/// The credential key that names the frame mode (`credentialKeyFrame`).
pub const CREDENTIAL_KEY_FRAME: &str = "frame";

/// The frame mode the credentials name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameMode {
    /// Plain Jitsi: `OLR1` frames, and `OLR2` is dropped.
    Plain,
    /// Kontur Talk: `OLR2` frames, and `OLR1` is dropped.
    Sequenced,
}

/// A frame mode the credentials name that is none of ours
/// (`ErrUnknownFrameMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("jitsi frame mode refused")]
pub struct FrameModeError;

impl FrameMode {
    /// The mode `v` names, trimmed: `""` is plain, `seq1` is sequenced,
    /// anything else is refused.
    ///
    /// # Errors
    /// [`FrameModeError`].
    pub fn from_credential(v: &str) -> Result<Self, FrameModeError> {
        match v.trim() {
            "" => Ok(Self::Plain),
            "seq1" => Ok(Self::Sequenced),
            _ => Err(FrameModeError),
        }
    }
}

/// The number after `last`: 1, 2, ... `0xFFFF_FFFF`, then 1 again. 0 is never
/// the number of a frame (`nextSeq`).
#[must_use]
pub fn next_seq(last: u32) -> u32 {
    if last == u32::MAX {
        1
    } else {
        last + 1
    }
}

/// The numbering toward one destination: the last number used under one
/// pair of epochs (`seqLane`).
#[derive(Debug, Clone, Copy)]
struct Lane {
    sender: u32,
    receiver: u32,
    last: u32,
    /// When the lane was last numbered, for the cap's eviction.
    used: u64,
}

/// What a sender knows of its numbering, one lane per destination (a client
/// has one, under the empty name), at most [`MAX_STREAMS`]: the one unused
/// longest goes first.
#[derive(Debug, Default)]
pub struct Lanes {
    lanes: HashMap<String, Lane>,
    tick: u64,
}

impl Lanes {
    /// The number for a data frame about to go on the bridge toward `dest`
    /// under the pair (`sender`, `receiver`). The lane restarts at 1 when
    /// either epoch differs from the last frame's. A frame takes its number
    /// when it goes on the wire, never when it is queued: call this after the
    /// last staleness check, so a frame dropped as stale takes none, and a
    /// send that fails has spent its number.
    pub fn stamp(&mut self, dest: &str, sender: u32, receiver: u32) -> u32 {
        self.tick += 1;
        if !self.lanes.contains_key(dest) && self.lanes.len() >= MAX_STREAMS {
            let oldest = self
                .lanes
                .iter()
                .min_by_key(|(_, l)| l.used)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.lanes.remove(&k);
            }
        }
        let lane = self.lanes.entry(dest.to_owned()).or_insert(Lane {
            sender,
            receiver,
            last: 0,
            used: 0,
        });
        if lane.sender != sender || lane.receiver != receiver {
            *lane = Lane {
                sender,
                receiver,
                last: 0,
                used: 0,
            };
        }
        lane.last = next_seq(lane.last);
        lane.used = self.tick;
        lane.last
    }

    /// Forgets every lane: the local epoch changed, and the numbers of the
    /// old one mean nothing to the frames after (`resetSeq`).
    pub fn clear(&mut self) {
        self.lanes.clear();
    }

    /// A lane that has already sent `last` frames, for the vectors' wrap row.
    #[cfg(test)]
    pub(crate) fn seed(&mut self, dest: &str, sender: u32, receiver: u32, last: u32) {
        self.tick += 1;
        let used = self.tick;
        self.lanes.insert(
            dest.to_owned(),
            Lane {
                sender,
                receiver,
                last,
                used,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lanes.len()
    }
}

/// What a receiver knows of one sending endpoint: the epoch pair its frames
/// came under and the last number accepted (`seqStream`). A broken stream
/// drops its frames until the endpoint sends under another sender epoch.
#[derive(Debug, Clone, Copy, Default)]
struct Stream {
    sender: u32,
    receiver: u32,
    last: u32,
    broken: bool,
    seen: u64,
}

/// What admission made of a frame the epoch rules accepted (`admitSeq`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Sequence 0: delivered, and no stream is touched.
    Unsequenced,
    /// The next number of its stream, or the start of a new one.
    Deliver,
    /// A number missing or repeated: the stream is broken; `last` is the
    /// last number accepted from the endpoint before it.
    Gap {
        /// The last number accepted.
        last: u32,
    },
    /// A frame on a stream that is already broken.
    Dropped,
}

/// The state of one stream, held back by [`Streams::judge`] until
/// [`Streams::store`].
#[derive(Debug, Clone, Copy)]
pub struct StreamNote(Stream);

/// What a receiver knows of its senders, one stream per sending endpoint, at
/// most [`MAX_STREAMS`]: the one unseen longest goes first.
#[derive(Debug, Default)]
pub struct Streams {
    streams: HashMap<String, Stream>,
    tick: u64,
}

impl Streams {
    /// Whether the numbered frame (`sender`, `receiver`, `seq`) from
    /// `endpoint` is delivered. Sequence 0 is delivered and touches no
    /// stream. A stream is keyed by the sending endpoint; a frame under
    /// another pair of epochs starts a new one, which must begin at 1 when
    /// its receiver epoch is not 0 and may begin anywhere when it is;
    /// otherwise only `last + 1` is delivered (with the wrap), so a
    /// duplicate is a gap. A broken stream answers [`Admit::Dropped`] until
    /// a new sender epoch.
    pub fn admit(&mut self, endpoint: &str, sender: u32, receiver: u32, seq: u32) -> Admit {
        let (admit, note) = self.judge(endpoint, sender, receiver, seq);
        if let Some(st) = note {
            self.store(endpoint, st);
        }
        admit
    }

    /// [`Streams::admit`]'s decision without its effects: what it says, and
    /// the state of the stream it would leave (`None` when it touches no
    /// stream). Nothing moves until [`Streams::store`].
    #[must_use]
    pub fn judge(
        &self,
        endpoint: &str,
        sender: u32,
        receiver: u32,
        seq: u32,
    ) -> (Admit, Option<StreamNote>) {
        if seq == 0 {
            return (Admit::Unsequenced, None);
        }
        let known = self.streams.get(endpoint).copied();
        if known.is_some_and(|st| st.broken && st.sender == sender) {
            return (Admit::Dropped, None);
        }
        let fresh = known.is_none_or(|k| k.sender != sender || k.receiver != receiver);
        let (mut st, ok) = if fresh {
            // The receiver was there for every frame addressed to it, so such
            // a stream starts at 1; one sent before the sender knew us may
            // begin anywhere.
            (
                Stream {
                    sender,
                    receiver,
                    ..Stream::default()
                },
                receiver == 0 || seq == 1,
            )
        } else {
            let k = known.unwrap_or_default();
            (k, seq == next_seq(k.last))
        };
        if ok {
            st.last = seq;
            (Admit::Deliver, Some(StreamNote(st)))
        } else {
            st.broken = true;
            let last = st.last;
            (Admit::Gap { last }, Some(StreamNote(st)))
        }
    }

    /// Writes the state [`Streams::judge`] left for `endpoint`.
    pub fn store(&mut self, endpoint: &str, note: StreamNote) {
        let mut st = note.0;
        if !self.streams.contains_key(endpoint) && self.streams.len() >= MAX_STREAMS {
            let oldest = self
                .streams
                .iter()
                .min_by_key(|(_, s)| s.seen)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.streams.remove(&k);
            }
        }
        self.tick += 1;
        st.seen = self.tick;
        self.streams.insert(endpoint.to_owned(), st);
    }

    /// Forgets every stream: the local epoch changed (`resetSeq`).
    pub fn clear(&mut self) {
        self.streams.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.streams.len()
    }
}

/// What a client's receive made of a data message of the session's magic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rx {
    /// Not for this session, or already dealt with: nothing to do.
    Drop,
    /// Accepted: the body is `payload[body]`, empty for an announce or a
    /// keepalive (nothing to pass up). Nothing has moved yet: the latch, the
    /// peer and the stream take the frame only through [`Pending::commit`],
    /// once the body has opened.
    Deliver {
        /// Where the body is in the payload.
        body: Range<usize>,
        /// What the frame changes once it is known to be genuine.
        pending: Pending,
    },
    /// The session starts over; the reason is [`REASON_GAP`] (the caller logs
    /// [`CLIENT_GAP_LINE`]) or [`REASON_RESET`]. Nothing more is delivered
    /// from that stream. Only from the endpoint latched for the peer.
    Reconnect(&'static str),
    /// A number missing from an endpoint that is not the latched one: the
    /// session starts over only if the body opens (the caller commits
    /// `pending` and asks for the rejoin then); a header alone is not proof.
    Suspect {
        /// Where the body is in the payload.
        body: Range<usize>,
        /// What the frame changes once it is known to be genuine.
        pending: Pending,
        /// The reason of the rejoin.
        reason: &'static str,
    },
}

/// What a frame changes once it is known to be genuine.
#[derive(Debug, Clone, Copy)]
pub struct Pending {
    adm: Admitted,
    stream: Option<StreamNote>,
}

impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        self.adm == other.adm
    }
}

impl Eq for Pending {}

impl Pending {
    /// Only the stream's state: a gap from the latched endpoint breaks its
    /// stream at once, as the latched peer's frames are already trusted.
    pub(crate) fn commit_stream(self, rx: &mut ClientRx<'_>, from: &str) {
        if let Some(note) = self.stream {
            rx.streams.store(from, note);
        }
    }

    /// The frame's body opened: the stream, the peer and the latch take it.
    pub fn commit(self, rx: &mut ClientRx<'_>, from: &str, now: Instant) {
        if let Some(note) = self.stream {
            rx.streams.store(from, note);
        }
        rx.epochs.commit(&self.adm, from, now);
    }
}

/// The parts of a client session the receive rules read and move.
#[derive(Debug)]
pub struct ClientRx<'a> {
    /// The epochs and the latch.
    pub epochs: &'a mut Epochs,
    /// The streams of the sending endpoints.
    pub streams: &'a mut Streams,
}

/// A client's receive of `payload` from endpoint `from` (`deliverBridgeMessageGen`
/// after the window frames), in the Wire rules' order: a frame that is no
/// valid `OLR2` frame is dropped; a reset is judged next, before the epoch
/// rules, and acted on only from the confirmed peer, naming our own epoch,
/// and from the latched endpoint when there is one (a reset has no record to
/// open, and a server answers a gap before it has sent a frame the client could
/// latch; the rule stays the engine's); a data frame goes through the epoch
/// rules ([`Epochs::judge`]) and only a frame they accept is judged by number
/// ([`Streams::judge`]), so a stale frame touches no stream and is never a
/// gap. A header is plaintext, so a frame changes nothing here but the
/// stream of a gap from the latched endpoint: a delivered frame returns what
/// it would change ([`Pending`]) for the caller to commit once its body has
/// opened, and a gap from any other endpoint is a [`Rx::Suspect`].
pub fn receive(rx: &mut ClientRx<'_>, from: &str, payload: &[u8], _now: Instant) -> Rx {
    let Some(f) = parse_seq_frame(payload) else {
        return Rx::Drop;
    };
    if f.kind == SeqKind::Reset {
        let peer = rx.epochs.peer_epoch();
        if peer == 0 || f.sender_epoch != peer || f.receiver_epoch != rx.epochs.local() {
            return Rx::Drop;
        }
        if rx.epochs.endpoint().is_some_and(|ep| ep != from) {
            return Rx::Drop;
        }
        return Rx::Reconnect(REASON_RESET);
    }
    let Some(adm) = rx.epochs.judge(f.sender_epoch, f.receiver_epoch) else {
        return Rx::Drop;
    };
    let (admit, note) = rx
        .streams
        .judge(from, f.sender_epoch, f.receiver_epoch, f.seq);
    let pending = Pending { adm, stream: note };
    let body = SEQ_HEADER..payload.len();
    match admit {
        Admit::Unsequenced | Admit::Deliver => Rx::Deliver { body, pending },
        Admit::Gap { .. } => {
            if rx.epochs.endpoint() == Some(from) {
                pending.commit_stream(rx, from);
                Rx::Reconnect(REASON_GAP)
            } else {
                Rx::Suspect {
                    body,
                    pending,
                    reason: REASON_GAP,
                }
            }
        }
        Admit::Dropped => Rx::Drop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{encode_seq_frame, SeqFrame};

    #[test]
    fn the_frame_mode_comes_from_the_credentials() {
        assert_eq!(FrameMode::from_credential(""), Ok(FrameMode::Plain));
        assert_eq!(FrameMode::from_credential("seq1"), Ok(FrameMode::Sequenced));
        assert_eq!(
            FrameMode::from_credential(" seq1 "),
            Ok(FrameMode::Sequenced)
        );
        assert_eq!(FrameMode::from_credential("  "), Ok(FrameMode::Plain));
        let err = FrameMode::from_credential("seq2").unwrap_err();
        assert_eq!(err.to_string(), "jitsi frame mode refused");
        assert!(FrameMode::from_credential("SEQ1").is_err());
    }

    #[test]
    fn numbers_wrap_to_one_and_never_to_zero() {
        assert_eq!(next_seq(0), 1);
        assert_eq!(next_seq(1), 2);
        assert_eq!(next_seq(u32::MAX - 1), u32::MAX);
        assert_eq!(next_seq(u32::MAX), 1);
    }

    #[test]
    fn a_lane_restarts_when_either_epoch_differs() {
        let mut l = Lanes::default();
        assert_eq!(l.stamp("", 1, 2), 1);
        assert_eq!(l.stamp("", 1, 2), 2);
        assert_eq!(l.stamp("", 1, 3), 1);
        assert_eq!(l.stamp("", 9, 3), 1);
        assert_eq!(l.stamp("other", 9, 3), 1);
        assert_eq!(l.stamp("", 9, 3), 2);
        l.clear();
        assert_eq!(l.stamp("", 9, 3), 1);
    }

    #[test]
    fn the_tables_hold_at_most_max_streams() {
        let mut lanes = Lanes::default();
        for i in 0..MAX_STREAMS + 10 {
            lanes.stamp(&format!("e{i}"), 1, 2);
        }
        assert_eq!(lanes.len(), MAX_STREAMS);
        // The lane unused longest went first: e0 starts over.
        assert_eq!(lanes.stamp("e0", 1, 2), 1);
        assert_eq!(lanes.stamp("e0", 1, 2), 2);

        let mut streams = Streams::default();
        for i in 0..MAX_STREAMS {
            assert_eq!(streams.admit(&format!("e{i}"), 5, 6, 1), Admit::Deliver);
        }
        // e0 is the one seen longest; a new endpoint evicts it and nothing else.
        assert_eq!(streams.admit("new", 5, 6, 1), Admit::Deliver);
        assert_eq!(streams.len(), MAX_STREAMS);
        assert_eq!(streams.admit("e1", 5, 6, 2), Admit::Deliver);
        // e0 was forgotten: its number 2 is the first of a stream, not 1.
        assert_eq!(streams.admit("e0", 5, 6, 2), Admit::Gap { last: 0 });
    }

    #[test]
    fn a_new_pair_restarts_a_broken_stream() {
        let mut s = Streams::default();
        assert_eq!(s.admit("a", 5, 6, 1), Admit::Deliver);
        assert_eq!(s.admit("a", 5, 6, 3), Admit::Gap { last: 1 });
        assert_eq!(s.admit("a", 5, 6, 4), Admit::Dropped);
        assert_eq!(s.admit("a", 5, 6, 0), Admit::Unsequenced);
        assert_eq!(s.admit("a", 7, 6, 1), Admit::Deliver);
        assert_eq!(s.admit("a", 7, 6, 2), Admit::Deliver);
    }

    #[test]
    fn a_stale_frame_touches_no_stream_and_a_delivered_one_moves_the_latch() {
        let now = Instant::now();
        let mut epochs = Epochs::new(10, true);
        epochs.confirm_peer("00000005").unwrap();
        let mut streams = Streams::default();
        let make = |sender, receiver, seq, body: &'static [u8]| {
            encode_seq_frame(&SeqFrame {
                kind: SeqKind::Data,
                sender_epoch: sender,
                receiver_epoch: receiver,
                seq,
                body,
            })
            .unwrap()
        };
        let mut rx = ClientRx {
            epochs: &mut epochs,
            streams: &mut streams,
        };
        // A stale frame (another receiver epoch): dropped, no latch, no stream.
        assert_eq!(
            receive(&mut rx, "srv", &make(5, 11, 1, b"x"), now),
            Rx::Drop
        );
        assert_eq!(rx.epochs.endpoint(), None);
        assert_eq!(rx.streams.len(), 0);
        // A plain frame is not ours.
        let plain = crate::frame::encode_frame(b"x", 5, 10).unwrap();
        assert_eq!(receive(&mut rx, "srv", &plain, now), Rx::Drop);
        // A delivered frame moves nothing until its body has opened.
        let got = receive(&mut rx, "srv", &make(5, 10, 1, b"ab"), now);
        let Rx::Deliver { body, pending } = got else {
            panic!("not delivered: {got:?}");
        };
        assert_eq!(body, 17..19);
        assert_eq!(rx.epochs.endpoint(), None);
        assert_eq!(rx.streams.len(), 0);
        pending.commit(&mut rx, "srv", now);
        assert_eq!(rx.epochs.endpoint(), Some("srv"));
        assert_eq!(rx.streams.len(), 1);
        // A gap from another endpoint is a suspect, not yet an action; the
        // latch stays.
        let got = receive(&mut rx, "other", &make(5, 10, 3, b"x"), now);
        assert!(
            matches!(
                got,
                Rx::Suspect {
                    reason: REASON_GAP,
                    ..
                }
            ),
            "{got:?}"
        );
        assert_eq!(rx.epochs.endpoint(), Some("srv"));
        assert_eq!(rx.streams.len(), 1, "the suspect broke no stream");
        // A gap from the latched endpoint is acted on.
        assert_eq!(
            receive(&mut rx, "srv", &make(5, 10, 3, b"x"), now),
            Rx::Reconnect(REASON_GAP)
        );
        // A reset from the confirmed peer but not from the latched endpoint.
        let reset = encode_seq_frame(&SeqFrame {
            kind: SeqKind::Reset,
            sender_epoch: 5,
            receiver_epoch: 10,
            seq: 1,
            body: &[],
        })
        .unwrap();
        assert_eq!(receive(&mut rx, "other", &reset, now), Rx::Drop);
        assert_eq!(
            receive(&mut rx, "srv", &reset, now),
            Rx::Reconnect(REASON_RESET)
        );
    }

    #[test]
    fn an_unconfirmed_session_ignores_a_reset() {
        let now = Instant::now();
        let mut epochs = Epochs::new(10, true);
        let mut streams = Streams::default();
        let mut rx = ClientRx {
            epochs: &mut epochs,
            streams: &mut streams,
        };
        let reset = encode_seq_frame(&SeqFrame {
            kind: SeqKind::Reset,
            sender_epoch: 5,
            receiver_epoch: 10,
            seq: 0,
            body: &[],
        })
        .unwrap();
        assert_eq!(receive(&mut rx, "srv", &reset, now), Rx::Drop);
    }
}
