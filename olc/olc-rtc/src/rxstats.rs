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
//! str0m sent on it with the sequence numbers they asked for. Per peer: the
//! transport-wide feedback packets sent, and the path media goes on.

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
}

/// A peer's counts; empty until str0m hands up its first raw packet.
#[derive(Debug, Default)]
pub(crate) struct RxStats {
    started: Option<Instant>,
    next: Option<Instant>,
    streams: Vec<Stream>,
    feedback_now: u64,
    feedback_all: u64,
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

    /// Takes one raw packet str0m handed up at `now`.
    pub(crate) fn take(&mut self, raw: &RawPacket, table: &CodecConfig, now: Instant) {
        if self.started.is_none() {
            self.started = Some(now);
            self.next = Some(now + EVERY);
        }
        match raw {
            RawPacket::RtpRx(header, _) => {
                let pt = header.payload_type;
                let repair = table.params().iter().any(|p| p.resend() == Some(pt));
                if let Some(s) = self.stream(*header.ssrc, Some(repair)) {
                    s.now.packets += 1;
                }
            }
            RawPacket::RtcpTx(rtcp) => self.sent(rtcp),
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
            Rtcp::Twcc(_) => self.feedback_now += 1,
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

    /// The lines due at `now`, the counts of the interval moved into the
    /// totals; none before the first raw packet or before [`EVERY`] passed.
    pub(crate) fn due(&mut self, name: &str, path: &str, now: Instant) -> Vec<String> {
        match self.next {
            Some(next) if now >= next => {}
            _ => return Vec::new(),
        }
        self.next = Some(now + EVERY);
        let mut lines = Vec::with_capacity(self.streams.len() + 1);
        for (i, s) in self.streams.iter_mut().enumerate() {
            let c = s.now;
            s.all.add(c);
            s.now = Counts::default();
            lines.push(stream_line(name, i, s, c, "in 5 s"));
        }
        lines.push(format!(
            "webrtc: {name} receive: {} transport-wide feedback packets in 5 s, {} in all; path {path}",
            self.feedback_now,
            self.feedback_all + self.feedback_now
        ));
        self.feedback_all += self.feedback_now;
        self.feedback_now = 0;
        lines
    }

    /// The lines in all, when the peer ends; none when nothing was counted.
    pub(crate) fn ended(&mut self, name: &str, path: &str, now: Instant) -> Vec<String> {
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
            lines.push(stream_line(name, i, s, all, &format!("in all ({}s, the peer ended)", took.as_secs())));
        }
        self.feedback_all += self.feedback_now;
        self.feedback_now = 0;
        lines.push(format!(
            "webrtc: {name} receive in all: {} transport-wide feedback packets in {}s; path {path}",
            self.feedback_all,
            took.as_secs()
        ));
        lines
    }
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
        format!(" ({:.2}% of the packets)", c.asked as f64 * 100.0 / c.packets as f64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_said_before_a_raw_packet() {
        let mut stats = RxStats::default();
        let now = Instant::now();
        assert!(stats.due("p", "relay", now + EVERY * 2).is_empty());
        assert!(stats.ended("p", "relay", now).is_empty());
    }
}
