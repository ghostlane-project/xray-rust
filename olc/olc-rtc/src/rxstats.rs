// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Receive statistics, a diagnostic: what each receive stream of a peer
//! got and what the peer told the sender about it, read off str0m's raw
//! packets (`RtcConfig::enable_raw_packets`, which a link turns on in its
//! `Peer::start_tuned`). Said at info every [`EVERY`] per stream, and once
//! more in all when the peer ends; never an address.
//!
//! Per stream (an SSRC the remote sends on; `repair` when its payload type
//! is an RTX one): the RTP packets received, what the last receiver report
//! (or sender report) block str0m sent on it said (the share lost of its
//! interval, the cumulative count lost, the jitter), and the NACK packets
//! str0m sent on it with the sequence numbers they asked for, and what the
//! sender's own reports (RTCP SR) say it sent on it: packets the receiver
//! report counts lost that the sender says it never sent were lost before
//! it (an SFU's sender, or the SFU itself), the rest on the way. Per peer:
//! the transport-wide feedback packets sent, and the path media goes on.
//!
//! On the wire, before str0m ([`RxStats::wire`]): each RTP datagram's
//! SSRC and payload type, whether it carries padding, and whether str0m
//! took it (handed it up raw, which it does right before it registers its
//! transport-wide number); and the transport-wide numbers themselves, one
//! sequence across every stream the remote sends: gaps in it are packets
//! the remote numbered and sent that never arrived, and a numbered packet
//! str0m did not take is one its feedback never acknowledges. The
//! extension's id is learned from the first packet str0m takes with one.
//!
//! And the peer's own receive path ([`Local`]): what the kernel dropped of
//! the UDP socket's datagrams (Linux and Android, off `/proc/net/udp`), how
//! deep the queue between the socket's reader and the driver got and what
//! it dropped, and how busy the driver was, split into what str0m took in,
//! what it put out, and the media sink.
//!
//! All of it is off unless the process is started with [`RX_STATS_ENV`]`=1`
//! ([`enabled`], read once): off, a peer asks str0m for no raw packet, looks
//! at no datagram, reads no kernel count and says none of these lines. The
//! path line (`ICE nominated pair: direct udp`, ` (moved)` when it moves)
//! and the socket's receive buffer line are said either way.

use std::ffi::OsStr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use str0m::format::CodecConfig;
use str0m::rtp::rtcp::Rtcp;
use str0m::rtp::RawPacket;

/// How often the counts are said.
pub(crate) const EVERY: Duration = Duration::from_secs(5);

/// The streams counted, at most (a peer of a call sees a handful).
const STREAMS_KEPT: usize = 32;

#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    packets: u64,
    nacks: u64,
    asked: u64,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.packets += other.packets;
        self.nacks += other.nacks;
        self.asked += other.asked;
    }
}

#[derive(Debug)]
struct Stream {
    ssrc: u32,
    repair: bool,
    now: Counts,
    all: Counts,
    reports: u64,
    fraction_lost: Option<u8>,
    cumulative_lost: Option<u32>,
    jitter: Option<u32>,
    /// The sender's packet count in its first report on the stream, and
    /// the packets received by then.
    sent_first: Option<(u32, u64)>,
    /// Its count in the last report, and in the last report before the
    /// last statistics.
    sent_last: Option<u32>,
    sent_said: Option<u32>,
}

impl Stream {
    fn received(&self) -> u64 {
        self.now.packets + self.all.packets
    }
}

/// The driver's time at work, by part ([`crate::peer`]'s turn).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Turns {
    /// From a wake to the next wait, in all.
    pub busy: Duration,
    /// The longest of those.
    pub longest: Duration,
    /// Handing str0m what was read (`handle_input`: SRTP's decryption,
    /// DTLS, SCTP).
    pub feed: Duration,
    /// Polling str0m to its end (`poll_output`: what it sends, encrypted
    /// and written to the socket, and its events).
    pub pump: Duration,
    /// The media sink, per RTP packet (a link's reorder, frame assembly and
    /// what the frames feed).
    pub sink: Duration,
}

impl Turns {
    /// One turn that took `took`.
    pub(crate) fn turn(&mut self, took: Duration) {
        self.busy += took;
        self.longest = self.longest.max(took);
    }

    fn add(&mut self, other: Turns) {
        self.busy += other.busy;
        self.longest = self.longest.max(other.longest);
        self.feed += other.feed;
        self.pump += other.pump;
        self.sink += other.sink;
    }
}

/// The peer's own receive path at the end of an interval.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Local {
    /// The socket's datagrams the kernel dropped, in all ([`kernel_drops`]);
    /// `None` where it cannot be read.
    pub kernel_drops: Option<u64>,
    /// The deepest the read queue got in the interval, in datagrams.
    pub queue_high: usize,
    /// The datagrams the reader dropped at a full queue, in all.
    pub queue_dropped: u64,
    /// The driver's turns in the interval.
    pub turns: Turns,
}

/// One RTP datagram off the wire, as its clear header says.
#[derive(Debug, PartialEq)]
struct Seen {
    ssrc: u32,
    pt: u8,
    seq: u16,
    /// Its RTP timestamp.
    ts: u32,
    padded: bool,
    /// The header extension's two-byte elements, `(id, value)`.
    elements: Vec<(u8, u16)>,
    /// Its transport-wide number, once the extension's id is known.
    number: Option<u16>,
    taken: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct WireCounts {
    packets: u64,
    padded: u64,
    taken: u64,
    /// Packets whose RTP timestamp moved more than [`TS_STEP`] from the
    /// last packet's on the SSRC, either way: a new timestamp base.
    ts_steps: u64,
    /// Packets whose sequence number moved more than [`SEQ_STEP`] from the
    /// last packet's, either way.
    seq_steps: u64,
}

impl WireCounts {
    fn add(&mut self, o: WireCounts) {
        self.packets += o.packets;
        self.padded += o.padded;
        self.taken += o.taken;
        self.ts_steps += o.ts_steps;
        self.seq_steps += o.seq_steps;
    }
}

/// A timestamp step counted as a new base: ten seconds at 90 kHz.
const TS_STEP: u32 = 900_000;
/// A sequence step counted: a thousand packets.
const SEQ_STEP: u16 = 1000;

#[derive(Debug)]
struct WireRow {
    ssrc: u32,
    pt: u8,
    now: WireCounts,
    all: WireCounts,
    /// The last packet's sequence number and timestamp.
    last: Option<(u16, u32)>,
    /// The last step seen: `(seq, ts)` before and after.
    step: Option<((u16, u32), (u16, u32))>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Numbers {
    seen: u64,
    gaps: u64,
    late: u64,
    untaken: u64,
}

impl Numbers {
    fn add(&mut self, o: Numbers) {
        self.seen += o.seen;
        self.gaps += o.gaps;
        self.late += o.late;
        self.untaken += o.untaken;
    }
}

/// Datagrams kept until str0m has surely seen them (it sees each before
/// the driver reads the next, but a TURN-over-TCP chunk feeds several).
const PENDING_KEPT: usize = 64;

/// The wire's counts ([`RxStats::wire`]).
#[derive(Debug, Default)]
struct Wire {
    pending: std::collections::VecDeque<Seen>,
    twcc_id: Option<u8>,
    rows: Vec<WireRow>,
    max: Option<u64>,
    now: Numbers,
    all: Numbers,
}

impl Wire {
    fn row(&mut self, ssrc: u32, pt: u8) -> Option<&mut WireRow> {
        let i = match self.rows.iter().position(|r| r.ssrc == ssrc && r.pt == pt) {
            Some(i) => i,
            None if self.rows.len() < STREAMS_KEPT => {
                self.rows.push(WireRow {
                    ssrc,
                    pt,
                    now: WireCounts::default(),
                    all: WireCounts::default(),
                    last: None,
                    step: None,
                });
                self.rows.len() - 1
            }
            None => return None,
        };
        Some(&mut self.rows[i])
    }

    /// A transport-wide number seen: a new highest counts the numbers
    /// skipped since the last as gaps; a lower one came late (or twice).
    fn number(&mut self, n: u16) {
        self.now.seen += 1;
        let extended = match self.max {
            Some(max) => extend_u16(max, n),
            None => u64::from(n) + (1 << 16),
        };
        match self.max {
            Some(max) if extended <= max => self.now.late += 1,
            Some(max) => {
                self.now.gaps += extended - max - 1;
                self.max = Some(extended);
            }
            None => self.max = Some(extended),
        }
    }

    /// The datagrams kept down to `keep` are settled, oldest first: one
    /// str0m did not take that is numbered is a number its feedback never
    /// acknowledges.
    fn settle(&mut self, keep: usize) {
        while self.pending.len() > keep {
            if let Some(seen) = self.pending.pop_front() {
                if !seen.taken && seen.number.is_some() {
                    self.now.untaken += 1;
                }
            }
        }
    }
}

/// `n`, a 16-bit number, extended next to `max`, the highest so far.
fn extend_u16(max: u64, n: u16) -> u64 {
    let base = max & !0xffff;
    let candidates = [base.wrapping_sub(1 << 16), base, base + (1 << 16)];
    candidates
        .iter()
        .map(|b| b | u64::from(n))
        .min_by_key(|c| c.abs_diff(max))
        .unwrap_or(u64::from(n))
}

/// The clear header of an RTP datagram (SRTP keeps it in the clear): its
/// SSRC, payload type, sequence number, padding bit and the extension's
/// two-byte elements; `None` for anything else (RTCP, DTLS, STUN).
fn rtp_header(d: &[u8]) -> Option<Seen> {
    if d.len() < 12 || d[0] >> 6 != 2 || (192..=223).contains(&d[1]) {
        return None;
    }
    let padded = d[0] & 0x20 != 0;
    let pt = d[1] & 0x7f;
    let seq = u16::from_be_bytes([d[2], d[3]]);
    let ts = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    let ssrc = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
    let mut at = 12 + 4 * usize::from(d[0] & 0x0f);
    let mut elements = Vec::new();
    if d[0] & 0x10 != 0 && d.len() >= at + 4 {
        let profile = u16::from_be_bytes([d[at], d[at + 1]]);
        let words = usize::from(u16::from_be_bytes([d[at + 2], d[at + 3]]));
        at += 4;
        let end = (at + 4 * words).min(d.len());
        let mut i = at;
        if profile == 0xbede {
            while i < end {
                let id = d[i] >> 4;
                if id == 0 {
                    i += 1;
                    continue;
                }
                if id == 15 {
                    break;
                }
                let len = usize::from(d[i] & 0x0f) + 1;
                if len == 2 && i + 3 <= end {
                    elements.push((id, u16::from_be_bytes([d[i + 1], d[i + 2]])));
                }
                i += 1 + len;
            }
        } else if profile & 0xfff0 == 0x1000 {
            while i + 2 <= end {
                let (id, len) = (d[i], usize::from(d[i + 1]));
                if id == 0 {
                    i += 1;
                    continue;
                }
                if len == 2 && i + 4 <= end {
                    elements.push((id, u16::from_be_bytes([d[i + 2], d[i + 3]])));
                }
                i += 2 + len;
            }
        }
    }
    Some(Seen {
        ssrc,
        pt,
        seq,
        ts,
        padded,
        elements,
        number: None,
        taken: false,
    })
}

/// A peer's counts; empty until str0m hands up its first raw packet.
#[derive(Debug, Default)]
pub(crate) struct RxStats {
    wire: Wire,
    /// The sender and media SSRCs the last transport-wide feedback named.
    feedback_names: Option<(u32, u32)>,
    started: Option<Instant>,
    next: Option<Instant>,
    since: Option<Instant>,
    streams: Vec<Stream>,
    feedback_now: u64,
    feedback_all: u64,
    kernel_last: Option<u64>,
    queue_dropped_last: u64,
    queue_high_all: usize,
    turns_all: Turns,
}

/// The environment variable that turns the receive statistics on for the
/// process: `1` is on, anything else or nothing is off. The gate's live and
/// fake runs set it where they read the lines.
pub const RX_STATS_ENV: &str = "OLC_RX_STATS";

/// Whether the receive statistics are on ([`RX_STATS_ENV`]); read from the
/// environment once per process.
#[must_use]
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| switch_on(std::env::var_os(RX_STATS_ENV).as_deref()))
}

/// The switch's value: on for `1` alone.
fn switch_on(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| v == "1")
}

impl RxStats {
    fn stream(&mut self, ssrc: u32, repair: Option<bool>) -> Option<&mut Stream> {
        let i = match self.streams.iter().position(|s| s.ssrc == ssrc) {
            Some(i) => i,
            None if self.streams.len() < STREAMS_KEPT => {
                self.streams.push(Stream {
                    ssrc,
                    repair: repair.unwrap_or(false),
                    now: Counts::default(),
                    all: Counts::default(),
                    reports: 0,
                    fraction_lost: None,
                    cumulative_lost: None,
                    jitter: None,
                    sent_first: None,
                    sent_last: None,
                    sent_said: None,
                });
                self.streams.len() - 1
            }
            None => return None,
        };
        let s = &mut self.streams[i];
        if let Some(repair) = repair {
            s.repair |= repair;
        }
        Some(s)
    }

    /// One datagram off the wire, before str0m sees it (the driver feeds
    /// one, then polls str0m to its end, so what str0m hands up raw before
    /// the next is this one's). Counted once the first raw packet came.
    pub(crate) fn wire(&mut self, datagram: &[u8]) {
        if self.started.is_none() {
            return;
        }
        let Some(mut seen) = rtp_header(datagram) else {
            return;
        };
        if let Some(row) = self.wire.row(seen.ssrc, seen.pt) {
            row.now.packets += 1;
            row.now.padded += u64::from(seen.padded);
            let here = (seen.seq, seen.ts);
            if let Some(last) = row.last.replace(here) {
                let ts_step = seen
                    .ts
                    .wrapping_sub(last.1)
                    .min(last.1.wrapping_sub(seen.ts))
                    > TS_STEP;
                let seq_step = seen
                    .seq
                    .wrapping_sub(last.0)
                    .min(last.0.wrapping_sub(seen.seq))
                    > SEQ_STEP;
                row.now.ts_steps += u64::from(ts_step);
                row.now.seq_steps += u64::from(seq_step);
                if ts_step || seq_step {
                    row.step = Some((last, here));
                }
            }
        }
        seen.number = self
            .wire
            .twcc_id
            .and_then(|id| seen.elements.iter().find(|e| e.0 == id).map(|e| e.1));
        if let Some(n) = seen.number {
            self.wire.number(n);
        }
        self.wire.pending.push_back(seen);
        self.wire.settle(PENDING_KEPT);
    }

    /// str0m took the datagram with this SSRC, payload type and sequence
    /// number, `twcc` its transport-wide number as str0m read it.
    fn took(&mut self, ssrc: u32, pt: u8, seq: u16, twcc: Option<u16>) {
        let wire = &mut self.wire;
        let Some(seen) = wire
            .pending
            .iter_mut()
            .find(|s| !s.taken && s.ssrc == ssrc && s.pt == pt && s.seq == seq)
        else {
            return;
        };
        seen.taken = true;
        let (ssrc, pt) = (seen.ssrc, seen.pt);
        if wire.twcc_id.is_none() {
            if let Some(v) = twcc {
                wire.twcc_id = seen.elements.iter().find(|e| e.1 == v).map(|e| e.0);
                if wire.twcc_id.is_some() {
                    seen.number = Some(v);
                    wire.number(v);
                }
            }
        }
        if let Some(row) = wire.row(ssrc, pt) {
            row.now.taken += 1;
        }
    }

    /// Takes one raw packet str0m handed up at `now`.
    pub(crate) fn take(&mut self, raw: &RawPacket, table: &CodecConfig, now: Instant) {
        if self.started.is_none() {
            self.started = Some(now);
            self.since = Some(now);
            self.next = Some(now + EVERY);
        }
        match raw {
            RawPacket::RtpRx(header, _) => {
                let pt = header.payload_type;
                let repair = table.params().iter().any(|p| p.resend() == Some(pt));
                if let Some(s) = self.stream(*header.ssrc, Some(repair)) {
                    s.now.packets += 1;
                }
                self.took(
                    *header.ssrc,
                    *pt,
                    header.sequence_number,
                    header.ext_vals.transport_cc,
                );
            }
            RawPacket::RtcpTx(rtcp) => self.sent(rtcp),
            RawPacket::RtcpRx(Rtcp::SenderReport(sr)) => {
                let count = sr.sender_info.sender_packet_count;
                if let Some(s) = self.stream(*sr.sender_info.ssrc, None) {
                    let received = s.received();
                    s.sent_first.get_or_insert((count, received));
                    s.sent_last = Some(count);
                }
            }
            RawPacket::RtcpRx(_) | RawPacket::RtpTx(..) => {}
        }
    }

    fn sent(&mut self, rtcp: &Rtcp) {
        match rtcp {
            Rtcp::ReceiverReport(rr) => {
                for r in rr.reports.iter() {
                    self.reported(*r.ssrc, r.fraction_lost, r.packets_lost, r.jitter);
                }
            }
            Rtcp::SenderReport(sr) => {
                for r in sr.reports.iter() {
                    self.reported(*r.ssrc, r.fraction_lost, r.packets_lost, r.jitter);
                }
            }
            Rtcp::Nack(n) => {
                let asked: u64 = n
                    .reports
                    .iter()
                    .map(|e| 1 + u64::from(e.blp.count_ones()))
                    .sum();
                if let Some(s) = self.stream(*n.ssrc, None) {
                    s.now.nacks += 1;
                    s.now.asked += asked;
                }
            }
            Rtcp::Twcc(t) => {
                self.feedback_now += 1;
                self.feedback_names = Some((*t.sender_ssrc, *t.ssrc));
            }
            _ => {}
        }
    }

    fn reported(&mut self, ssrc: u32, fraction: u8, lost: u32, jitter: u32) {
        if let Some(s) = self.stream(ssrc, None) {
            s.reports += 1;
            s.fraction_lost = Some(fraction);
            s.cumulative_lost = Some(lost);
            s.jitter = Some(jitter);
        }
    }

    /// Whether lines are due at `now`: never before the first raw packet,
    /// then once per [`EVERY`].
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.next.is_some_and(|next| now >= next)
    }

    /// The lines due at `now` ([`Self::is_due`]), the counts of the
    /// interval moved into the totals, `local` the receive path's.
    pub(crate) fn due(
        &mut self,
        name: &str,
        path: &str,
        local: &Local,
        now: Instant,
    ) -> Vec<String> {
        if !self.is_due(now) {
            return Vec::new();
        }
        self.next = Some(now + EVERY);
        let since = self.since.replace(now).unwrap_or(now);
        let span = now.saturating_duration_since(since);
        let mut lines = Vec::with_capacity(self.streams.len() + 1);
        for (i, s) in self.streams.iter_mut().enumerate() {
            let c = s.now;
            s.all.add(c);
            s.now = Counts::default();
            let sent = match (s.sent_said.or(s.sent_first.map(|f| f.0)), s.sent_last) {
                (Some(before), Some(last)) => format!(
                    "; the sender's reports say it sent {} in 5 s",
                    last.wrapping_sub(before)
                ),
                _ => "; no sender report on it".to_owned(),
            };
            s.sent_said = s.sent_last;
            lines.push(stream_line(name, i, s, c, "in 5 s") + &sent);
        }
        let named = self
            .feedback_names
            .map_or_else(String::new, |(sender, media)| {
                format!("; the last named sender ssrc {sender}, media ssrc {media}")
            });
        lines.push(format!(
            "webrtc: {name} receive: {} transport-wide feedback packets in 5 s, {} in all; path {path}{named}",
            self.feedback_now,
            self.feedback_all + self.feedback_now
        ));
        self.feedback_all += self.feedback_now;
        self.feedback_now = 0;
        self.wire.settle(0);
        lines.extend(self.wire_lines(name, false));
        lines.push(self.local_line(name, local, span));
        lines
    }

    /// The wire's lines: per SSRC and payload type, then the transport-wide
    /// numbers; for the interval (its counts moved into the totals), or in
    /// all.
    fn wire_lines(&mut self, name: &str, in_all: bool) -> Vec<String> {
        let wire = &mut self.wire;
        let span = if in_all { "in all" } else { "in 5 s" };
        let mut lines = Vec::with_capacity(wire.rows.len() + 1);
        for r in &mut wire.rows {
            let c = r.now;
            r.all.add(c);
            r.now = WireCounts::default();
            let c = if in_all { r.all } else { c };
            let steps = if c.ts_steps + c.seq_steps == 0 {
                String::new()
            } else {
                let last = r.step.map_or_else(String::new, |((s0, t0), (s1, t1))| {
                    format!(", the last from seq {s0} ts {t0} to seq {s1} ts {t1}")
                });
                format!(
                    "; {} timestamp steps over 10 s and {} sequence steps over 1000{last}",
                    c.ts_steps, c.seq_steps
                )
            };
            lines.push(format!(
                "webrtc: {name} on the wire: ssrc {} pt {}: {} packets {span} ({} with padding), str0m took {}{steps}",
                r.ssrc, r.pt, c.packets, c.padded, c.taken
            ));
        }
        let n = wire.now;
        wire.all.add(n);
        wire.now = Numbers::default();
        let n = if in_all { wire.all } else { n };
        let id = wire
            .twcc_id
            .map_or_else(|| "not learned yet".to_owned(), |id| id.to_string());
        lines.push(format!(
            "webrtc: {name} on the wire: {} transport-wide numbers {span}, {} skipped, {} came late or twice; \
             {} numbered packets str0m did not take; the extension's id {id}",
            n.seen, n.gaps, n.late, n.untaken
        ));
        lines
    }

    /// The receive path's line for an interval of `span`, its counts moved
    /// into the totals.
    fn local_line(&mut self, name: &str, local: &Local, span: Duration) -> String {
        let kernel = match local.kernel_drops {
            // The peer's socket is its own, opened with the peer: the
            // kernel's count starts at 0.
            Some(all) => {
                let before = self.kernel_last.replace(all).unwrap_or(0);
                format!(
                    "the kernel dropped {} of the socket's datagrams in 5 s ({all} since it opened)",
                    all.saturating_sub(before)
                )
            }
            None => "the kernel's drop count cannot be read here".to_owned(),
        };
        let dropped = local.queue_dropped.saturating_sub(self.queue_dropped_last);
        self.queue_dropped_last = local.queue_dropped;
        self.queue_high_all = self.queue_high_all.max(local.queue_high);
        self.turns_all.add(local.turns);
        format!(
            "webrtc: {name} receive path: {kernel}; the read queue held at most {} datagrams, \
             dropped {dropped} in 5 s ({} in all); {}",
            local.queue_high,
            local.queue_dropped,
            turns_text(&local.turns, span)
        )
    }

    /// The lines in all, when the peer ends; none when nothing was counted.
    pub(crate) fn ended(
        &mut self,
        name: &str,
        path: &str,
        local: &Local,
        now: Instant,
    ) -> Vec<String> {
        let Some(started) = self.started else {
            return Vec::new();
        };
        let took = now.saturating_duration_since(started);
        let mut lines = Vec::with_capacity(self.streams.len() + 1);
        for (i, s) in self.streams.iter_mut().enumerate() {
            let c = s.now;
            s.all.add(c);
            s.now = Counts::default();
            let all = s.all;
            let sent = match (s.sent_first, s.sent_last) {
                (Some((first, received_then)), Some(last)) => format!(
                    "; since its first report the sender says it sent {}, {} received",
                    last.wrapping_sub(first),
                    s.received().saturating_sub(received_then)
                ),
                _ => "; no sender report on it".to_owned(),
            };
            lines.push(
                stream_line(
                    name,
                    i,
                    s,
                    all,
                    &format!("in all ({}s, the peer ended)", took.as_secs()),
                ) + &sent,
            );
        }
        self.feedback_all += self.feedback_now;
        self.feedback_now = 0;
        lines.push(format!(
            "webrtc: {name} receive in all: {} transport-wide feedback packets in {}s; path {path}",
            self.feedback_all,
            took.as_secs()
        ));
        self.wire.settle(0);
        lines.extend(self.wire_lines(name, true));
        let since = self.since.unwrap_or(started);
        let _ = self.local_line(name, local, now.saturating_duration_since(since));
        let kernel = match self.kernel_last {
            Some(all) => format!("the kernel dropped {all} of the socket's datagrams"),
            None => "the kernel's drop count cannot be read here".to_owned(),
        };
        lines.push(format!(
            "webrtc: {name} receive path in all: {kernel}; the read queue held at most {} datagrams, \
             dropped {}; {}",
            self.queue_high_all,
            local.queue_dropped,
            turns_text(&self.turns_all, took)
        ));
        lines
    }
}

/// The driver's turns over `span`: the share busy, its longest turn, and
/// the parts.
fn turns_text(t: &Turns, span: Duration) -> String {
    let share = |d: Duration| {
        if span.is_zero() {
            0.0
        } else {
            d.as_secs_f64() * 100.0 / span.as_secs_f64()
        }
    };
    format!(
        "the driver was busy {:.0}% of the time, its longest turn {} ms \
         (str0m in {:.0}%, str0m out {:.0}%, the media sink {:.0}%)",
        share(t.busy),
        t.longest.as_millis(),
        share(t.feed),
        share(t.pump),
        share(t.sink)
    )
}

/// The inode of `sock`, which names its row in `/proc/net/udp`; `None`
/// off Linux and Android, or when `/proc` is closed to the process.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn socket_inode(sock: &impl std::os::fd::AsRawFd) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/self/fd/{}", sock.as_raw_fd())).ok()?;
    link.to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The inode of `sock` (Linux and Android only).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn socket_inode<T>(_sock: &T) -> Option<u64> {
    None
}

/// What the kernel dropped of the datagrams for the socket with `inode`, in
/// all (a full receive buffer above all): the `drops` column of its row in
/// `/proc/net/udp` or `/proc/net/udp6`, as the process's network namespace
/// shows them.
pub(crate) fn kernel_drops(inode: Option<u64>) -> Option<u64> {
    let inode = inode?;
    ["/proc/self/net/udp", "/proc/self/net/udp6"]
        .iter()
        .find_map(|p| drops_in(&std::fs::read_to_string(p).ok()?, inode))
}

/// The `drops` column of the row for `inode` in a `/proc/net/udp` table:
/// `sl local rem st tx:rx tr:when retrnsmt uid timeout inode ref pointer
/// drops`.
fn drops_in(table: &str, inode: u64) -> Option<u64> {
    table.lines().skip(1).find_map(|row| {
        let cols: Vec<&str> = row.split_whitespace().collect();
        if cols.get(9)?.parse::<u64>().ok()? != inode {
            return None;
        }
        cols.get(12)?.parse().ok()
    })
}

fn stream_line(name: &str, i: usize, s: &Stream, c: Counts, span: &str) -> String {
    let report = match (s.fraction_lost, s.cumulative_lost, s.jitter) {
        (Some(f), Some(lost), Some(j)) => format!(
            "the last report block ({} sent) says {:.1}% lost of its interval, {lost} lost in all, jitter {j}",
            s.reports,
            f64::from(f) * 100.0 / 256.0
        ),
        _ => "no report block sent on it".to_owned(),
    };
    let asked = if c.packets > 0 {
        format!(
            " ({:.2}% of the packets)",
            c.asked as f64 * 100.0 / c.packets as f64
        )
    } else {
        String::new()
    };
    format!(
        "webrtc: {name} receive stream {i} ({}): {} packets {span}; {} NACKs asking for {} packets{asked}; {report}",
        if s.repair { "repair" } else { "main" },
        c.packets,
        c.nacks,
        c.asked
    )
}

impl RxStats {
    /// The RTP packets counted so far, on every stream (tests).
    #[cfg(test)]
    pub(crate) fn packets(&self) -> u64 {
        self.streams
            .iter()
            .map(|s| s.now.packets + s.all.packets)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `OLC_RX_STATS=1` alone turns the statistics on; unset is off.
    #[test]
    fn the_switch_is_on_for_one_alone() {
        assert!(!switch_on(None));
        assert!(switch_on(Some(OsStr::new("1"))));
        for off in ["", "0", "true", "yes", " 1", "1 "] {
            assert!(!switch_on(Some(OsStr::new(off))), "{off:?}");
        }
    }

    #[test]
    fn nothing_is_said_before_a_raw_packet() {
        let mut stats = RxStats::default();
        let now = Instant::now();
        let local = Local::default();
        assert!(!stats.is_due(now + EVERY * 2));
        assert!(stats.due("p", "relay", &local, now + EVERY * 2).is_empty());
        assert!(stats.ended("p", "relay", &local, now).is_empty());
    }

    /// The receive path's line says the interval's kernel drops and queue
    /// drops (the totals given are in all), the queue's depth, and the
    /// driver's share busy over the interval, by part.
    #[test]
    fn the_receive_path_line_says_the_interval() {
        let mut stats = RxStats::default();
        let t0 = Instant::now();
        stats.started = Some(t0);
        stats.since = Some(t0);
        stats.next = Some(t0 + EVERY);
        let ms = Duration::from_millis;
        let mut turns = Turns::default();
        turns.turn(ms(1000));
        turns.turn(ms(1500));
        turns.feed = ms(500);
        turns.pump = ms(250);
        turns.sink = ms(1250);
        let first = Local {
            kernel_drops: Some(7),
            queue_high: 12,
            queue_dropped: 0,
            turns,
        };
        let lines = stats.due("p", "direct udp", &first, t0 + EVERY);
        let path = lines.last().unwrap();
        assert_eq!(
            path,
            "webrtc: p receive path: the kernel dropped 7 of the socket's datagrams in 5 s \
             (7 since it opened); the read queue held at most 12 datagrams, dropped 0 in 5 s \
             (0 in all); the driver was busy 50% of the time, its longest turn 1500 ms \
             (str0m in 10%, str0m out 5%, the media sink 25%)"
        );
        let second = Local {
            kernel_drops: Some(40),
            queue_high: 3,
            queue_dropped: 9,
            turns: Turns::default(),
        };
        let lines = stats.due("p", "direct udp", &second, t0 + EVERY * 2);
        let path = lines.last().unwrap();
        assert!(
            path.contains(
                "the kernel dropped 33 of the socket's datagrams in 5 s (40 since it opened)"
            ),
            "{path}"
        );
        assert!(
            path.contains("held at most 3 datagrams, dropped 9 in 5 s (9 in all)"),
            "{path}"
        );
        assert!(path.contains("busy 0% of the time"), "{path}");
        let end = Local {
            kernel_drops: Some(41),
            queue_high: 2,
            queue_dropped: 10,
            turns: Turns::default(),
        };
        let lines = stats.ended("p", "direct udp", &end, t0 + EVERY * 2);
        let all = lines.last().unwrap();
        assert!(
            all.starts_with(
                "webrtc: p receive path in all: the kernel dropped 41 of the socket's datagrams; \
                                  the read queue held at most 12 datagrams, dropped 10;"
            ),
            "{all}"
        );
        assert!(all.contains("its longest turn 1500 ms"), "{all}");
    }

    /// A stream's line says what the sender's reports (SR) say it sent in
    /// the interval, and the line in all what it sent since its first report
    /// against what was received since.
    #[test]
    fn the_sender_reports_say_what_it_sent() {
        use str0m::media::MediaTime;
        use str0m::rtp::rtcp::{ReportList, SenderInfo, SenderReport};

        fn sr(count: u32) -> RawPacket {
            RawPacket::RtcpRx(Rtcp::SenderReport(SenderReport {
                sender_info: SenderInfo {
                    ssrc: 7.into(),
                    ntp_time: std::time::SystemTime::now(),
                    rtp_time: MediaTime::from_90khz(0),
                    sender_packet_count: count,
                    sender_octet_count: 0,
                },
                reports: ReportList::default(),
            }))
        }
        let table = CodecConfig::new_with_defaults();
        let mut stats = RxStats::default();
        let t0 = Instant::now();
        stats.take(&sr(1000), &table, t0);
        stats.stream(7, None).unwrap().now.packets = 40;
        stats.take(&sr(1100), &table, t0);
        let lines = stats.due("p", "direct udp", &Local::default(), t0 + EVERY);
        assert!(
            lines[0].starts_with("webrtc: p receive stream 0 (main): 40 packets in 5 s;")
                && lines[0].ends_with("; the sender's reports say it sent 100 in 5 s"),
            "{}",
            lines[0]
        );
        stats.stream(7, None).unwrap().now.packets = 10;
        stats.take(&sr(1150), &table, t0);
        let lines = stats.due("p", "direct udp", &Local::default(), t0 + EVERY * 2);
        assert!(lines[0].ends_with("it sent 50 in 5 s"), "{}", lines[0]);
        let lines = stats.ended("p", "direct udp", &Local::default(), t0 + EVERY * 2);
        assert!(
            lines[0].ends_with("; since its first report the sender says it sent 150, 50 received"),
            "{}",
            lines[0]
        );
    }

    /// An RTP datagram as SRTP leaves its header: one-byte extension
    /// elements, the transport-wide number among them under `id` 4.
    fn datagram(ssrc: u32, pt: u8, seq: u16, number: u16, padded: bool) -> Vec<u8> {
        let mut d = vec![0x90 | if padded { 0x20 } else { 0 }, pt];
        d.extend_from_slice(&seq.to_be_bytes());
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&ssrc.to_be_bytes());
        // abs-send-time (3 bytes, id 3), then transport-cc (2 bytes, id 4).
        d.extend_from_slice(&[0xbe, 0xde, 0, 2, 0x32, 1, 2, 3, 0x41]);
        d.extend_from_slice(&number.to_be_bytes());
        d.push(0);
        d.extend_from_slice(&[0xaa; 20]);
        d
    }

    /// On the wire: per SSRC and payload type what came and what str0m
    /// took; the transport-wide numbers skipped and late, and the numbered
    /// packets str0m did not take (its feedback never acknowledges them).
    #[test]
    fn the_wire_counts_the_numbers_str0m_never_took() {
        assert_eq!(
            rtp_header(&datagram(1, 104, 1, 100, true)),
            Some(Seen {
                ssrc: 1,
                pt: 104,
                seq: 1,
                ts: 0,
                padded: true,
                elements: vec![(4, 100)],
                number: None,
                taken: false,
            })
        );
        assert_eq!(rtp_header(&[0x80, 200, 0, 6, 0, 0, 0, 1, 0, 0, 0, 0]), None);
        assert_eq!(extend_u16(0x1_fff0, 5), 0x2_0005);
        assert_eq!(extend_u16(0x2_0005, 0xfff0), 0x1_fff0);

        let mut stats = RxStats::default();
        stats.wire(&datagram(1, 104, 0, 99, false));
        assert!(
            stats.wire.pending.is_empty(),
            "nothing before str0m's first raw packet"
        );
        let t0 = Instant::now();
        stats.started = Some(t0);
        stats.since = Some(t0);
        stats.next = Some(t0 + EVERY);
        stats.wire(&datagram(1, 104, 1, 100, false));
        stats.took(1, 104, 1, Some(100));
        stats.wire(&datagram(1, 104, 2, 101, false));
        stats.took(1, 104, 2, Some(101));
        stats.wire(&datagram(1, 104, 3, 105, false));
        stats.wire(&datagram(2, 105, 9, 103, false));
        stats.wire(&datagram(2, 105, 10, 106, true));
        stats.took(2, 105, 10, Some(106));
        let lines = stats.due("p", "direct udp", &Local::default(), t0 + EVERY);
        let wire: Vec<&String> = lines.iter().filter(|l| l.contains("on the wire")).collect();
        assert_eq!(
            wire,
            [
                "webrtc: p on the wire: ssrc 1 pt 104: 3 packets in 5 s (0 with padding), str0m took 2",
                "webrtc: p on the wire: ssrc 2 pt 105: 2 packets in 5 s (1 with padding), str0m took 1",
                "webrtc: p on the wire: 5 transport-wide numbers in 5 s, 3 skipped, 1 came late or twice; \
                 2 numbered packets str0m did not take; the extension's id 4",
            ]
        );
        stats.wire(&datagram(1, 104, 4, 107, false));
        let lines = stats.ended("p", "direct udp", &Local::default(), t0 + EVERY);
        assert!(
            lines.iter().any(|l| l
                == "webrtc: p on the wire: 6 transport-wide numbers in all, 3 skipped, 1 came late or twice; \
                    3 numbered packets str0m did not take; the extension's id 4"),
            "{lines:#?}"
        );
    }

    /// A timestamp base switched on one SSRC, and a sequence number that
    /// jumps, are counted on the row with the last step.
    #[test]
    fn the_wire_counts_timestamp_and_sequence_steps() {
        let t0 = Instant::now();
        let mut stats = RxStats {
            started: Some(t0),
            since: Some(t0),
            next: Some(t0 + EVERY),
            ..RxStats::default()
        };
        let at = |seq: u16, ts: u32| {
            let mut d = datagram(1, 104, seq, seq, false);
            d[4..8].copy_from_slice(&ts.to_be_bytes());
            d
        };
        stats.wire(&at(1, 3000));
        stats.wire(&at(2, 6000));
        stats.wire(&at(3, 1_000_000_000));
        stats.wire(&at(4, 1_000_003_000));
        stats.wire(&at(5000, 1_000_006_000));
        let lines = stats.due("p", "direct udp", &Local::default(), t0 + EVERY);
        assert!(
            lines.iter().any(|l| l
                == "webrtc: p on the wire: ssrc 1 pt 104: 5 packets in 5 s (0 with padding), str0m took 0; \
                    1 timestamp steps over 10 s and 1 sequence steps over 1000, the last from seq 4 ts 1000003000 \
                    to seq 5000 ts 1000006000"),
            "{lines:#?}"
        );
    }

    /// The row of the inode asked for, its last column; another inode's row
    /// is not it.
    #[test]
    fn the_drops_column_is_read_off_the_inode_row() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 1220: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   107        0 21733 2 0000000000000000 0
 1427: 0100007F:A1B8 00000000:0000 07 00000000:00031100 00:00000000 00000000     0        0 998877 2 0000000000000000 1543
";
        assert_eq!(drops_in(table, 998_877), Some(1543));
        assert_eq!(drops_in(table, 21733), Some(0));
        assert_eq!(drops_in(table, 5), None);
    }

    /// On Linux the count is the kernel's own: a socket nobody reads, its
    /// buffer small, drops what overflows it, and says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_counts_what_a_full_socket_dropped() {
        let quiet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&quiet)
            .set_recv_buffer_size(4096)
            .unwrap();
        let inode = socket_inode(&quiet);
        assert!(inode.is_some());
        assert_eq!(kernel_drops(inode), Some(0));
        let out = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..200 {
            out.send_to(&[7u8; 1000], quiet.local_addr().unwrap())
                .unwrap();
        }
        let dropped = kernel_drops(inode).unwrap();
        assert!(
            dropped > 0,
            "the kernel dropped nothing of 200 datagrams into a 4 KiB buffer"
        );
    }
}
