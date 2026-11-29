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
//! And the peer's own receive path ([`Local`]): what the kernel dropped of
//! the UDP socket's datagrams (Linux and Android, off `/proc/net/udp`), how
//! deep the queue between the socket's reader and the driver got and what
//! it dropped, and how busy the driver was, split into what str0m took in,
//! what it put out, and the media sink.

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

/// A peer's counts; empty until str0m hands up its first raw packet.
#[derive(Debug, Default)]
pub(crate) struct RxStats {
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
        lines.push(format!(
            "webrtc: {name} receive: {} transport-wide feedback packets in 5 s, {} in all; path {path}",
            self.feedback_now,
            self.feedback_all + self.feedback_now
        ));
        self.feedback_all += self.feedback_now;
        self.feedback_now = 0;
        lines.push(self.local_line(name, local, span));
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
