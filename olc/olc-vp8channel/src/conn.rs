// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! One KCP plane: `kcpPlane`, `kcpRuntime` and `kcpConn`
//! (`vp8channel/kcp.go`, `kcpconn.go` at 2d4266af), sans-IO.
//!
//! Go runs a plane as goroutines around a `net.PacketConn`: kcp-go's update
//! loop and output goroutine write each KCP packet to `kcpConn.WriteTo`,
//! which wraps it (`[epoch header][packet][CRC-32C]`) into the plane's
//! outbound queue for the paced writer, and blocks while that queue is full;
//! the track reader hands each inbound packet to `deliver`, which checks the
//! CRC and queues it for kcp-go's reader. Here the plane owns the session:
//!
//! - KCP's output queue ([`olc_kcp::session::DEV_BACKLOG`], kcp-go's
//!   `chPostProcessing`) is moved into [`Plane::out`] while it has room
//!   ([`Plane::pump`]); a packet that does not fit stays in KCP's queue, as
//!   Go's blocked `WriteTo` holds it;
//! - an inbound packet goes into KCP at once ([`Plane::deliver`]): Go's
//!   inbound queue (4096, or 1024 on the phone) only ever drops, so there is
//!   none;
//! - messages are read out by the caller ([`Plane::read`]), so a slow reader
//!   leaves them in KCP and its window closes, as Go's `readLoop` blocked in
//!   `onData` does.
//!
//! The data lane's state on the conn (issue #12) is kept here too: when the
//! peer last answered, the hold that drops resent pushes while the lane is
//! dark and the probe it lets through, and the delivery count.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use olc_kcp::kcp::IKCP_WND_RCV;
use olc_kcp::{link, message, Config as KcpConfig, Session};

use crate::channel::{KCP_CONSTRAINED_WND, KCP_OLD_PEER_RCV_WND};
use crate::frames::{stamps_of, Delivery, DeliveryTrack};
use crate::segment::{answers, ours, pushes, window};
use crate::wire::{EpochHeader, EPOCH_HDR_LEN, KCP_MTU, WIRE_CRC_LEN};

/// `outboundQueueSize`: data packets waiting for the writer (server profile).
pub const OUTBOUND_QUEUE: usize = 1536;
/// `constrainedOutboundQueueSize`: the same on the phone.
pub const CONSTRAINED_OUTBOUND_QUEUE: usize = 1024;
/// `controlOutboundQueueSize`.
pub const CONTROL_OUTBOUND_QUEUE: usize = 2048;
/// `ackQueueSize`: packets that only acknowledge the peer, written ahead of
/// the data.
pub const ACK_QUEUE: usize = 256;
/// `canSendHighWatermark`, percent.
pub const CAN_SEND_HIGH_WATERMARK: usize = 90;

/// Packet buffers kept for reuse per plane: what one full batch takes.
const FREE_RETAIN: usize = 64;
/// The capacity of a packet buffer: Go's largest pooled class.
const PACKET_CAP: usize = 1536;

/// A wrapped packet on its way to the writer (`packetBuffer`).
#[derive(Debug)]
pub struct Packet {
    /// `[epoch header][KCP packet][CRC-32C BE]`.
    pub data: Vec<u8>,
    /// When it was queued, on the channel's clock (`queued`).
    pub queued: i64,
}

/// The largest message a plane takes off its KCP stream. The peer's records
/// are at most the transport's message cap, 61,440 bytes (a smux frame of at
/// most 32 KiB in a record of at most 32,820 on a data plane); twice that and
/// a little more is room for any of them, and the length prefix, which no
/// key covers, can no longer ask for megabytes.
pub const MAX_INBOUND_MESSAGE: usize = 128 * 1024;

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The plane is down (Go: `ErrTransportClosed`, `rt == nil`).
    Closed,
    /// Over 8 MiB (`ErrKCPMessageTooLarge`).
    TooLarge,
    /// The send window is full, or the writer has [`Conn::max_unsent`]
    /// packets to write first; Go's `Write` blocks here.
    WouldBlock,
}

/// One KCP session and what rides on it (`kcpRuntime` + `kcpConn`).
#[derive(Debug)]
pub struct Conn {
    /// Tells a restarted plane's session from the one before.
    pub id: u64,
    /// The session.
    pub sess: Session,
    hdr: EpochHeader,
    reader: message::Reader,
    /// A message over the cap ended Go's `readLoop`: nothing more is read.
    read_dead: bool,
    /// [`Plane::take_ended`] has not told the channel yet.
    end_unreported: bool,
    /// When the peer last answered (`lastAck`), channel clock; 0 never.
    pub last_ack: i64,
    hold_every: i64,
    probe_at: i64,
    probe_buf: Vec<u8>,
    /// Pushes written and acknowledgements back (`delivery`).
    pub delivery: DeliveryTrack,
    /// Packets refused by the CRC (`corrupt`).
    pub corrupt: u64,
    /// When the session's timer next flushes.
    pub next_update: Instant,
    /// `maxUnsent`: how many packets may wait in [`Plane::out`] before a
    /// sender waits for the writer; 0, as on the control plane, is no bound.
    /// The data lane sets it every tick.
    ///
    /// KCP's send window bounds what is unacknowledged, and it has to be wide
    /// enough for the longest path; whatever of it the path does not hold
    /// stands in the queue, in one line, and a new stream's first bytes join
    /// the end of that line. What waits above KCP waits in smux instead,
    /// where the streams take turns.
    pub max_unsent: usize,
    /// `peerWindow`: the widest receive window the peer has named, in
    /// segments; 0 until it has said anything. A narrower one says how much
    /// of it is taken just then.
    pub peer_window: usize,
    /// `longest`: the longest packet the peer has sent, in bytes, which says
    /// whether it has these lanes.
    longest: usize,
    /// The window the peer is named goes by that (`named`).
    names_by_peer: bool,
}

/// `IKCP_WND_RCV`: what KCP takes the peer's window for until it names it.
pub const UNNAMED_WINDOW: usize = IKCP_WND_RCV as usize;

impl Conn {
    /// `hold`: drop pushes but one per `every` (ns); 0 lets them through, and
    /// the push kept to probe with goes. Left for the next dark spell it went
    /// out with the stamp of this one, and KCP took all the time between the
    /// two for a round trip: its timer went to a minute, and one more loss left
    /// the lane silent for as long.
    pub fn hold(&mut self, every: i64) {
        self.probe_at = 0;
        self.hold_every = every;
        if every == 0 {
            self.probe_buf.clear();
        }
    }

    /// `rcvWindow`: the receive window a phone names its peer for data, by the
    /// longest packet it has had from it ([`KCP_OLD_PEER_RCV_WND`]).
    fn rcv_window(&self) -> i32 {
        if self.longest == KCP_MTU {
            KCP_CONSTRAINED_WND
        } else {
            KCP_OLD_PEER_RCV_WND
        }
    }

    /// `notePeer`: what a packet of the peer's says of the pushes, of its
    /// receive window and, by its length, of the lanes it has. Anyone in the
    /// room can send one: a packet of another conversation goes no further than
    /// KCP and says nothing here either.
    fn note_peer(&mut self, body: &[u8], now: i64) {
        if !ours(body) {
            return;
        }
        if answers(body) {
            self.last_ack = now;
        }
        self.peer_window = self.peer_window.max(window(body).unwrap_or(0));
        let st = stamps_of(body);
        if st.acked {
            self.delivery.count(st.ack, Delivery::ACK);
        }
        if body.len() > self.longest {
            self.longest = body.len();
            if self.names_by_peer {
                let window = self.rcv_window();
                self.sess.set_window_size(0, window);
            }
        }
    }

    /// Whether pushes are held back.
    #[must_use]
    pub fn holding(&self) -> bool {
        self.hold_every != 0
    }

    /// `keepProbe`: the newest push held back.
    pub fn keep_probe(&mut self, p: &[u8]) {
        self.probe_buf.clear();
        self.probe_buf.extend_from_slice(p);
    }

    /// `withheld`: whether `WriteTo` drops `p` ([`Plane::pump`] inlines it).
    #[cfg(test)]
    fn withheld(&mut self, p: &[u8]) -> bool {
        if self.hold_every == 0 || answers(p) || !pushes(p) {
            return false;
        }
        self.keep_probe(p);
        true
    }

    /// The frame header the packets carry now.
    #[must_use]
    pub fn header(&self) -> &EpochHeader {
        &self.hdr
    }
}

/// `kcpPlane`: a queue to the writer and the session that fills it, which
/// a restart replaces while the queue stays.
#[derive(Debug)]
pub struct Plane {
    /// Wrapped packets for the writer.
    pub out: VecDeque<Packet>,
    /// [`Plane::out`]'s bound.
    pub out_cap: usize,
    /// What only acknowledges the peer, on a data plane (`acks`).
    pub acks: Option<VecDeque<Packet>>,
    /// The live session, `None` before the start and after the close.
    pub rt: Option<Conn>,
    kcp: KcpConfig,
    origin: Instant,
    free: Vec<Vec<u8>>,
    next_id: u64,
    started: bool,
    closed: bool,
}

impl Plane {
    /// `newKCPPlane` (`with_acks` false) or `newDataPlane`. `origin` is the
    /// sessions' clock origin (kcp-go's `refTime`).
    #[must_use]
    pub fn new(out_cap: usize, with_acks: bool, kcp: KcpConfig, origin: Instant) -> Self {
        Self {
            out: VecDeque::new(),
            out_cap,
            acks: with_acks.then(VecDeque::new),
            rt: None,
            kcp,
            origin,
            free: Vec::new(),
            next_id: 1,
            started: false,
            closed: false,
        }
    }

    /// `start`: brings the plane up once; whether this call did.
    pub fn start(&mut self, hdr: EpochHeader, now: Instant) -> bool {
        if self.started || self.closed {
            return false;
        }
        self.started = true;
        self.rt = Some(self.new_conn(hdr, now));
        true
    }

    fn new_conn(&mut self, hdr: EpochHeader, now: Instant) -> Conn {
        let id = self.next_id;
        self.next_id += 1;
        let mut kcp = self.kcp;
        if self.acks.is_some() {
            // A data lane widens its window once the peer has named its own,
            // and says at its every tick how much may wait for it. Until then
            // this is what KCP puts in flight and one message what may wait:
            // with the whole window open from the start, whoever sent first
            // had all of it in line before the lane had looked.
            kcp.snd_wnd = kcp.snd_wnd.min(IKCP_WND_RCV as i32);
        }
        let names_by_peer = self.acks.is_some() && kcp.rcv_wnd == KCP_CONSTRAINED_WND;
        if names_by_peer {
            kcp.rcv_wnd = KCP_OLD_PEER_RCV_WND;
        }
        Conn {
            id,
            sess: Session::new(kcp, self.origin),
            hdr,
            reader: message::Reader::with_limit(MAX_INBOUND_MESSAGE),
            read_dead: false,
            end_unreported: false,
            last_ack: 0,
            hold_every: 0,
            probe_at: 0,
            probe_buf: Vec::new(),
            delivery: DeliveryTrack::default(),
            corrupt: 0,
            next_update: now,
            max_unsent: usize::from(self.acks.is_some()),
            peer_window: 0,
            longest: 0,
            names_by_peer,
        }
    }

    /// `restart`: drops what is queued and replaces the session with a
    /// fresh one stamped with `hdr`.
    pub fn restart(&mut self, hdr: EpochHeader, now: Instant) {
        if self.closed {
            return;
        }
        self.drain();
        self.started = true;
        self.rt = Some(self.new_conn(hdr, now));
    }

    /// `drain`: discards everything queued for the writer.
    pub fn drain(&mut self) {
        while let Some(p) = self.out.pop_front() {
            self.release(p.data);
        }
        if let Some(acks) = self.acks.as_mut() {
            while let Some(p) = acks.pop_front() {
                if self.free.len() < FREE_RETAIN {
                    let mut b = p.data;
                    b.clear();
                    self.free.push(b);
                }
            }
        }
    }

    /// `close`: the session sends what it can, then is gone.
    pub fn close(&mut self, now: Instant) {
        self.closed = true;
        if let Some(rt) = self.rt.as_mut() {
            rt.sess.close(now);
        }
        self.rt = None;
    }

    /// Whether the plane was closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// `setHeader`: re-points the header of the packets from now on.
    pub fn set_header(&mut self, hdr: EpochHeader) {
        if let Some(rt) = self.rt.as_mut() {
            rt.hdr = hdr;
        }
    }

    /// `SetWindowSize(segments, 0)` on the live session (`dataWindow`).
    pub fn set_window(&mut self, segments: usize) {
        if let Some(rt) = self.rt.as_mut() {
            rt.sess
                .set_window_size(i32::try_from(segments).unwrap_or(i32::MAX), 0);
        }
    }

    /// Returns a packet buffer to the free list.
    pub fn release(&mut self, mut b: Vec<u8>) {
        if self.free.len() < FREE_RETAIN && b.capacity() <= PACKET_CAP * 2 {
            b.clear();
            self.free.push(b);
        }
    }

    /// `wrap`: `[header][p][CRC-32C(p)]`, queued at `now_ns`.
    fn wrap(free: &mut Vec<Vec<u8>>, hdr: &EpochHeader, p: &[u8], now_ns: i64) -> Packet {
        let mut data = free.pop().unwrap_or_else(|| Vec::with_capacity(PACKET_CAP));
        link::wrap_into(&mut data, hdr, p);
        Packet {
            data,
            queued: now_ns,
        }
    }

    /// kcp-go's output goroutine writing to `WriteTo`: moves KCP's output
    /// into the queues while they have room. A push the hold withholds is
    /// dropped (and kept as the probe); what only acknowledges goes to
    /// [`Plane::acks`] while it has room, else with the data.
    pub fn pump(&mut self, now_ns: i64) {
        let Some(rt) = self.rt.as_mut() else {
            return;
        };
        while let Some(p) = rt.sess.peek_output() {
            let push = pushes(p);
            let answer = answers(p);
            if rt.hold_every != 0 && !answer && push {
                rt.probe_buf.clear();
                rt.probe_buf.extend_from_slice(p);
                rt.sess.pop_output();
                continue;
            }
            if let (Some(acks), true) = (self.acks.as_mut(), answer && !push) {
                if acks.len() < ACK_QUEUE {
                    let packet = Self::wrap(&mut self.free, &rt.hdr, p, now_ns);
                    acks.push_back(packet);
                    rt.sess.pop_output();
                    continue;
                }
            }
            if self.out.len() >= self.out_cap {
                return;
            }
            let packet = Self::wrap(&mut self.free, &rt.hdr, p, now_ns);
            self.out.push_back(packet);
            rt.sess.pop_output();
        }
    }

    /// `deliver`: a KCP packet off the wire (its CRC-32C trailer still on).
    /// A bad CRC is counted and dropped; KCP resends.
    pub fn deliver(&mut self, payload: &[u8], now: Instant, now_ns: i64) {
        let Some(rt) = self.rt.as_mut() else {
            return;
        };
        let Ok(body) = link::unwrap(payload) else {
            rt.corrupt += 1;
            return;
        };
        rt.note_peer(body, now_ns);
        rt.sess.input(body, now);
        self.pump(now_ns);
    }

    /// The session's timer: flushes when due; the next time it is due.
    pub fn update(&mut self, now: Instant, now_ns: i64) -> Option<Instant> {
        let rt = self.rt.as_mut()?;
        if now >= rt.next_update {
            let ms = rt.sess.update(now);
            rt.next_update = now + Duration::from_millis(u64::from(ms.max(1)));
        }
        let next = rt.next_update;
        self.pump(now_ns);
        Some(next)
    }

    /// `kcpRuntime.send`: one message, its length in front, one write.
    ///
    /// # Errors
    /// [`SendError`].
    pub fn send(&mut self, msg: &[u8], now: Instant, now_ns: i64) -> Result<(), SendError> {
        if self.waits_for_writer() {
            return Err(SendError::WouldBlock);
        }
        let rt = self.rt.as_mut().ok_or(SendError::Closed)?;
        match message::send(&mut rt.sess, msg, now) {
            Ok(()) => {}
            Err(message::SendError::TooLarge) => return Err(SendError::TooLarge),
            Err(message::SendError::WouldBlock) => return Err(SendError::WouldBlock),
        }
        self.pump(now_ns);
        Ok(())
    }

    /// Whether a send would be taken now.
    #[must_use]
    pub fn writable(&self) -> bool {
        self.rt.as_ref().is_some_and(|rt| rt.sess.writable()) && !self.waits_for_writer()
    }

    /// `awaitWriter`: whether the writer has [`Conn::max_unsent`] packets or
    /// more to write before it takes a new message.
    fn waits_for_writer(&self) -> bool {
        self.rt
            .as_ref()
            .is_some_and(|rt| rt.max_unsent != 0 && self.out.len() >= rt.max_unsent)
    }

    /// The next whole message, as `readLoop` reads it.
    pub fn read(&mut self) -> Option<Vec<u8>> {
        let rt = self.rt.as_mut()?;
        if rt.read_dead {
            return None;
        }
        match rt.reader.next(&mut rt.sess) {
            Ok(m) => m,
            Err(_) => {
                rt.read_dead = true;
                rt.end_unreported = true;
                None
            }
        }
    }

    /// Whether the reader has ended since the last call: a length prefix over
    /// [`MAX_INBOUND_MESSAGE`] arrived, and the plane reads nothing more.
    pub fn take_ended(&mut self) -> bool {
        self.rt
            .as_mut()
            .is_some_and(|rt| std::mem::take(&mut rt.end_unreported))
    }

    /// `probe`: the newest push held back, once per hold interval, so the
    /// peer has something to answer while the lane is dark. It waits for no
    /// room, and stays due while there is none held back.
    pub fn probe(&mut self, now_ns: i64) {
        let Some(rt) = self.rt.as_mut() else {
            return;
        };
        if rt.hold_every == 0 || now_ns < rt.probe_at || rt.probe_buf.is_empty() {
            return;
        }
        rt.probe_at = now_ns + rt.hold_every;
        let packet = Self::wrap(&mut self.free, &rt.hdr, &rt.probe_buf, now_ns);
        if self.out.len() < self.out_cap {
            self.out.push_back(packet);
        } else {
            self.release(packet.data);
        }
    }

    /// Bytes this plane holds: the queues, the free list and the session.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let q = |q: &VecDeque<Packet>| q.iter().map(|p| p.data.capacity()).sum::<usize>();
        q(&self.out)
            + self.acks.as_ref().map_or(0, q)
            + self.free.iter().map(Vec::capacity).sum::<usize>()
            + self.rt.as_ref().map_or(0, |rt| {
                rt.sess.held_bytes() + rt.reader.held_bytes() + rt.probe_buf.capacity()
            })
    }

    /// Bytes this plane's KCP session holds (part of
    /// [`Plane::held_bytes`]); none before the session starts.
    #[must_use]
    pub fn kcp_held_bytes(&self) -> usize {
        self.rt.as_ref().map_or(0, |rt| rt.sess.held_bytes())
    }

    /// Gives the free buffers back.
    pub fn trim(&mut self) {
        self.free = Vec::new();
        if let Some(rt) = self.rt.as_mut() {
            rt.sess.trim();
        }
    }
}

/// Whether a wrapped packet is longer than a header and its trailer.
#[must_use]
pub fn carries_packet(data: &[u8]) -> bool {
    data.len() > EPOCH_HDR_LEN + WIRE_CRC_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::tests::seg;
    use crate::segment::{CMD_ACK, CMD_PUSH};
    use crate::wire::epoch_header;

    fn plane(with_acks: bool) -> (Plane, Instant) {
        let now = Instant::now();
        let mut p = Plane::new(8, with_acks, KcpConfig::vp8channel_constrained(), now);
        assert!(p.start(epoch_header(7, 1, 2), now));
        assert!(!p.start(epoch_header(7, 1, 2), now), "once");
        (p, now)
    }

    #[test]
    fn a_message_goes_out_wrapped_and_crc_checked() {
        let (mut a, now) = plane(false);
        a.send(b"hello", now, 1).unwrap();
        assert_eq!(a.out.len(), 1);
        let pk = &a.out[0].data;
        assert_eq!(&pk[..EPOCH_HDR_LEN], &epoch_header(7, 1, 2));
        assert_eq!(a.out[0].queued, 1);
        let body = link::unwrap(&pk[EPOCH_HDR_LEN..]).unwrap();
        assert_eq!(body[4], CMD_PUSH);

        let (mut b, _) = plane(false);
        let wire = pk[EPOCH_HDR_LEN..].to_vec();
        let mut bad = wire.clone();
        bad[30] ^= 1;
        b.deliver(&bad, now, 2);
        assert_eq!(b.rt.as_ref().unwrap().corrupt, 1);
        assert_eq!(b.read(), None);
        b.deliver(&wire, now, 3);
        assert_eq!(b.read().as_deref(), Some(&b"hello"[..]));
        // ACK no-delay: the answer is queued at once.
        assert_eq!(b.out.len(), 1);
    }

    /// The plane's KCP part: none before the session, the session's bytes
    /// once a message waits in it for its answer, and within the plane's.
    #[test]
    fn the_kcp_part_is_the_sessions_own() {
        let now = Instant::now();
        let p = Plane::new(8, false, KcpConfig::vp8channel_constrained(), now);
        assert_eq!(p.kcp_held_bytes(), 0);
        let (mut a, now) = plane(false);
        a.send(&[7u8; 3000], now, 1).unwrap();
        let kcp = a.kcp_held_bytes();
        assert_eq!(kcp, a.rt.as_ref().unwrap().sess.held_bytes());
        assert!(kcp >= 3000, "{kcp}");
        assert!(a.held_bytes() >= kcp);
    }

    #[test]
    fn acknowledgements_take_their_own_queue_on_a_data_plane() {
        let (mut a, now) = plane(true);
        let (mut b, _) = plane(true);
        a.send(b"x", now, 1).unwrap();
        let wire = a.out[0].data[EPOCH_HDR_LEN..].to_vec();
        b.deliver(&wire, now, 2);
        assert_eq!(b.out.len(), 0);
        assert_eq!(b.acks.as_ref().unwrap().len(), 1);
        let ack = &b.acks.as_ref().unwrap()[0].data;
        a.deliver(&ack[EPOCH_HDR_LEN..], now, 9);
        assert_eq!(
            a.rt.as_ref().unwrap().last_ack,
            9,
            "an answer stamps last_ack"
        );
    }

    #[test]
    fn a_full_queue_leaves_the_packet_in_kcp() {
        let (mut a, now) = plane(false);
        for i in 0..20u8 {
            a.send(&[i; 1300], now, 1).unwrap();
        }
        assert_eq!(a.out.len(), 8);
        assert!(a.rt.as_ref().unwrap().sess.output_len() > 0);
        a.out.clear();
        a.pump(2);
        assert_eq!(a.out.len(), 8, "refilled as the writer drains");
    }

    #[test]
    fn a_hold_drops_pushes_keeps_answers_and_probes_once_per_interval() {
        // lane_test.go:256
        let (mut a, now) = plane(true);
        a.rt.as_mut().unwrap().hold(100);
        a.send(b"held", now, 1).unwrap();
        assert!(a.out.is_empty(), "a push is held back");
        a.probe(5);
        assert_eq!(a.out.len(), 1, "the probe is the push held back");
        a.probe(50);
        assert_eq!(a.out.len(), 1, "one per interval");
        a.probe(105);
        assert_eq!(a.out.len(), 2);
        // An acknowledgement is never held.
        let mut ack = seg(CMD_ACK, 1, 0);
        ack[0..4].copy_from_slice(&0xC0FF_EE01u32.to_le_bytes());
        a.rt.as_mut().unwrap().hold(0);
        assert!(!a.rt.as_mut().unwrap().withheld(&ack));
        a.rt.as_mut().unwrap().hold(100);
        assert!(!a.rt.as_mut().unwrap().withheld(&ack));
        assert!(a.rt.as_mut().unwrap().withheld(&seg(CMD_PUSH, 1, 2)));
    }

    /// The push a dark spell kept to probe with goes out stamped with when it
    /// was held back. In the next spell the peer's answer to it would tell KCP
    /// of a round trip as long as the time between them, and KCP waits for
    /// longer than that before it sends anything lost again.
    #[test]
    fn a_spell_probes_with_a_push_of_its_own() {
        let (mut a, now) = plane(true);
        let hold = |a: &mut Plane, every| a.rt.as_mut().unwrap().hold(every);
        hold(&mut a, 100);
        a.send(b"held", now, 1).unwrap();
        hold(&mut a, 0);
        hold(&mut a, 100);
        a.probe(5);
        assert!(a.out.is_empty(), "the push of the spell before");
        a.send(b"held too", now, 6).unwrap();
        a.probe(7);
        assert_eq!(a.out.len(), 1, "the one the spell began with is due still");
    }

    /// A server from before the lanes had a rule for their window keeps under
    /// way all it is named. What it is shows in the length of its packets.
    #[test]
    fn a_phone_names_an_older_server_half_the_window() {
        let phone = KcpConfig::vp8channel_constrained();
        let server = KcpConfig::vp8channel(4096, 4096);
        let (old, new) = (KCP_OLD_PEER_RCV_WND, KCP_CONSTRAINED_WND);
        for (name, with_acks, kcp, steps) in [
            (
                "a phone's data",
                true,
                phone,
                &[
                    (100, old),
                    (KCP_MTU, new),
                    (200, new),
                    (1400, old),
                    (KCP_MTU, old),
                ][..],
            ),
            ("its control plane", false, phone, &[(100, new)]),
            ("a server", true, server, &[(100, 4096), (1400, 4096)]),
        ] {
            let now = Instant::now();
            let mut a = Plane::new(8, with_acks, kcp, now);
            a.start(epoch_header(7, 1, 2), now);
            for (sn, &(length, want)) in (0u32..).zip(steps) {
                let mut push = seg(CMD_PUSH, 1, (length - 24) as u32);
                push[12..16].copy_from_slice(&sn.to_le_bytes());
                push[24..].fill(0); // empty messages
                let mut wire = Vec::new();
                link::wrap_into(&mut wire, &[], &push);
                a.deliver(&wire, now, 1);
                while a.read().is_some() {}
                let answers = a.acks.as_mut().unwrap_or(&mut a.out);
                let named = window(&answers.pop_back().unwrap().data[EPOCH_HDR_LEN..]).unwrap();
                let want = want as usize; // what is not read yet takes room
                assert!(
                    (want - 1..=want).contains(&named),
                    "{name}: {named} segments after a packet of {length}, want {want}"
                );
            }
        }
    }

    #[test]
    fn a_plane_takes_numbers_only_from_its_own_conversation() {
        let (mut a, now) = plane(true);
        let numbers = |a: &Plane| {
            let rt = a.rt.as_ref().unwrap();
            (rt.last_ack, rt.peer_window, rt.longest)
        };
        let before = numbers(&a);
        let mut packet = seg(CMD_ACK, 1, 0);
        packet[6..8].copy_from_slice(&900u16.to_le_bytes());
        for (conv, want) in [(0xC0FF_EE02u32, before), (0xC0FF_EE01, (5, 900, 24))] {
            packet[..4].copy_from_slice(&conv.to_le_bytes());
            let mut wire = Vec::new();
            link::wrap_into(&mut wire, &[], &packet);
            a.deliver(&wire, now, 5);
            assert_eq!(numbers(&a), want, "after a packet of {conv:x}");
        }
    }

    #[test]
    fn a_restart_drains_the_queue_and_starts_a_new_session() {
        let (mut a, now) = plane(false);
        a.send(b"old", now, 1).unwrap();
        let id = a.rt.as_ref().unwrap().id;
        a.restart(epoch_header(7, 3, 0), now);
        assert!(a.out.is_empty());
        assert_ne!(a.rt.as_ref().unwrap().id, id);
        a.close(now);
        assert!(a.rt.is_none());
        a.restart(epoch_header(7, 3, 0), now);
        assert!(a.rt.is_none(), "a closed plane stays closed");
        assert_eq!(a.send(b"x", now, 1), Err(SendError::Closed));
    }
}
