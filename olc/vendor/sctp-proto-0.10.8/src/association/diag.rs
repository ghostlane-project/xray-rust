//! XRAY-DIAG (not for landing): the association's sending events in words.
//!
//! Off unless [`DIAG_EVENTS`] is set (the client sets it with its receive
//! statistics, `OLC_RX_STATS=1`). Each line carries its own UTC time to the
//! millisecond, so it can be lined up with the bridge's and the server's logs:
//!
//! - `msgs`: every [`MSG_BATCH`] messages of a stream as they got their TSNs
//!   (first and last SSN and TSN, how many, bytes, the smallest and the
//!   largest), so the boundaries handed to SCTP are counted without a line
//!   per message;
//! - `ANOMALY`: a TSN that does not follow the previous one, an SSN that does
//!   not follow the stream's previous one, a fragment without its beginning, a
//!   beginning while the stream's previous message has no end;
//! - `rtx`: each retransmitted DATA chunk (why: `T3` or `fast`), with its TSN,
//!   stream, SSN, B/E bits, PPID, length and how often it has been sent;
//! - `T3`, `fast recovery`: the timer and the recovery, with cwnd, ssthresh
//!   and what is in flight;
//! - `SACK`: a SACK with gap blocks or duplicate TSNs;
//! - `FORWARD-TSN`, `abandon`, `RECONFIG`: anything that skips or resets.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rustc_hash::FxHashMap;

use crate::chunk::chunk_payload_data::ChunkPayloadData;

/// Whether the events are kept. The client sets it once, at start.
pub static DIAG_EVENTS: AtomicBool = AtomicBool::new(false);

/// At most this many lines wait for the client to take them; the rest are
/// counted.
const KEPT: usize = 16 * 1024;

pub(crate) fn on() -> bool {
    DIAG_EVENTS.load(Ordering::Relaxed)
}

/// The wall clock's time of day, UTC, to the millisecond.
fn now() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let s = d.as_secs() % 86_400;
    alloc::format!(
        "{:02}:{:02}:{:02}.{:03}",
        s / 3600,
        s / 60 % 60,
        s % 60,
        d.subsec_millis()
    )
}

/// Messages per `msgs` line.
pub(crate) const MSG_BATCH: u32 = 64;

/// The messages of a stream since its last `msgs` line.
#[derive(Debug, Clone, Copy)]
struct Batch {
    first_ssn: u16,
    first_tsn: u32,
    count: u32,
    bytes: usize,
    min: usize,
    max: usize,
}

/// A message being given its TSNs.
#[derive(Debug, Clone, Copy)]
struct Open {
    ssn: u16,
    first_tsn: u32,
    frags: u32,
    bytes: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Diag {
    lines: Vec<String>,
    dropped: u64,
    last_tsn: Option<u32>,
    open: FxHashMap<u16, Open>,
    last_ssn: FxHashMap<u16, u16>,
    batch: FxHashMap<u16, Batch>,
}

impl Diag {
    pub(crate) fn push(&mut self, what: core::fmt::Arguments<'_>) {
        if self.lines.len() >= KEPT {
            self.dropped += 1;
            return;
        }
        self.lines.push(alloc::format!("{} {what}", now()));
    }

    pub(crate) fn take(&mut self) -> Vec<String> {
        let mut out = core::mem::take(&mut self.lines);
        if self.dropped > 0 {
            out.push(alloc::format!(
                "{} {} events were not kept",
                now(),
                self.dropped
            ));
            self.dropped = 0;
        }
        out
    }

    /// A DATA chunk that has just been given its TSN, sent for the first time.
    pub(crate) fn sent(&mut self, c: &ChunkPayloadData) {
        if let Some(prev) = self.last_tsn {
            if c.tsn != prev.wrapping_add(1) {
                self.push(format_args!(
                    "ANOMALY tsn {} follows {} (sid {} ssn {})",
                    c.tsn, prev, c.stream_identifier, c.stream_sequence_number
                ));
            }
        }
        self.last_tsn = Some(c.tsn);
        let sid = c.stream_identifier;
        let mut open = self.open.get(&sid).copied();
        if c.beginning_fragment {
            if let Some(o) = open {
                self.push(format_args!(
                    "ANOMALY sid {sid} ssn {} begins at tsn {} while ssn {} from tsn {} has no end",
                    c.stream_sequence_number, c.tsn, o.ssn, o.first_tsn
                ));
            }
            if !c.unordered {
                if let Some(&last) = self.last_ssn.get(&sid) {
                    if c.stream_sequence_number != last.wrapping_add(1) {
                        self.push(format_args!(
                            "ANOMALY sid {sid} ssn {} follows ssn {last} (tsn {})",
                            c.stream_sequence_number, c.tsn
                        ));
                    }
                }
            }
            open = Some(Open {
                ssn: c.stream_sequence_number,
                first_tsn: c.tsn,
                frags: 0,
                bytes: 0,
            });
        } else {
            match open {
                None => self.push(format_args!(
                    "ANOMALY sid {sid} tsn {} ssn {} is a fragment without its beginning",
                    c.tsn, c.stream_sequence_number
                )),
                Some(o) if o.ssn != c.stream_sequence_number => self.push(format_args!(
                    "ANOMALY sid {sid} tsn {} has ssn {} inside ssn {} (from tsn {})",
                    c.tsn, c.stream_sequence_number, o.ssn, o.first_tsn
                )),
                Some(_) => {}
            }
        }
        let Some(mut o) = open else {
            return;
        };
        o.frags += 1;
        o.bytes += c.user_data.len();
        if c.ending_fragment {
            self.open.remove(&sid);
            if !c.unordered {
                self.last_ssn.insert(sid, o.ssn);
            }
            let b = self.batch.entry(sid).or_insert(Batch {
                first_ssn: o.ssn,
                first_tsn: o.first_tsn,
                count: 0,
                bytes: 0,
                min: usize::MAX,
                max: 0,
            });
            b.count += 1;
            b.bytes += o.bytes;
            b.min = b.min.min(o.bytes);
            b.max = b.max.max(o.bytes);
            if b.count >= MSG_BATCH {
                let b = self.batch.remove(&sid).expect("just counted");
                self.push(format_args!(
                    "msgs sid {sid} ssn {}..{} tsn {}..{} count {} bytes {} min {} max {}",
                    b.first_ssn, o.ssn, b.first_tsn, c.tsn, b.count, b.bytes, b.min, b.max
                ));
            }
        } else {
            self.open.insert(sid, o);
        }
    }

    /// A DATA chunk sent once more.
    pub(crate) fn retransmitted(&mut self, why: &str, c: &ChunkPayloadData) {
        self.push(format_args!(
            "rtx {why} tsn {} sid {} ssn {} B {} E {} U {} ppid {} len {} nsent {}",
            c.tsn,
            c.stream_identifier,
            c.stream_sequence_number,
            c.beginning_fragment,
            c.ending_fragment,
            c.unordered,
            c.payload_type as u32,
            c.user_data.len(),
            c.nsent
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn chunk(tsn: u32, ssn: u16, b: bool, e: bool) -> ChunkPayloadData {
        ChunkPayloadData {
            tsn,
            stream_identifier: 1,
            stream_sequence_number: ssn,
            beginning_fragment: b,
            ending_fragment: e,
            user_data: Bytes::from_static(b"0123456789"),
            payload_type: crate::chunk::chunk_payload_data::PayloadProtocolIdentifier::String,
            ..Default::default()
        }
    }

    fn anomalies(lines: &[String]) -> Vec<&String> {
        lines.iter().filter(|l| l.contains("ANOMALY")).collect()
    }

    #[test]
    fn messages_in_order_are_counted_a_batch_a_line_with_no_anomaly() {
        let mut d = Diag::default();
        // One message of three fragments, then whole ones: 64 in all.
        d.sent(&chunk(10, 0, true, false));
        d.sent(&chunk(11, 0, false, false));
        d.sent(&chunk(12, 0, false, true));
        for i in 1..u16::try_from(MSG_BATCH).unwrap() {
            d.sent(&chunk(12 + u32::from(i), i, true, true));
        }
        let lines = d.take();
        assert!(anomalies(&lines).is_empty(), "{lines:?}");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].ends_with("msgs sid 1 ssn 0..63 tsn 10..75 count 64 bytes 660 min 10 max 30"),
            "{lines:?}"
        );
        // The next message starts the next batch.
        d.sent(&chunk(76, 64, true, true));
        assert!(d.take().is_empty());
    }

    #[test]
    fn a_skipped_tsn_a_skipped_ssn_and_a_lost_end_are_anomalies() {
        let mut d = Diag::default();
        d.sent(&chunk(10, 0, true, true));
        d.sent(&chunk(12, 1, true, true)); // tsn 11 never given
        d.sent(&chunk(13, 3, true, true)); // ssn 2 never given
        d.sent(&chunk(14, 4, true, false));
        d.sent(&chunk(15, 5, true, true)); // ssn 4 has no end
        d.sent(&chunk(16, 5, false, true)); // a fragment without its beginning
        let lines = d.take();
        let a = anomalies(&lines);
        assert_eq!(a.len(), 5, "{lines:?}");
        assert!(a[0].contains("tsn 12 follows 10"), "{a:?}");
        assert!(a[1].contains("ssn 3 follows ssn 1"), "{a:?}");
        // The lost end is said twice: ssn 4 has none, so ssn 5 follows 3.
        assert!(a[2].contains("ssn 5 begins at tsn 15 while ssn 4"), "{a:?}");
        assert!(a[3].contains("ssn 5 follows ssn 3"), "{a:?}");
        assert!(a[4].contains("without its beginning"), "{a:?}");
    }
}
