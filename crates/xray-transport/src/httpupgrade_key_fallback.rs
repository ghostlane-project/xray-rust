//! HTTPUpgrade: one retry without `Sec-Websocket-Key` and
//! `Sec-Websocket-Version`, when the server refused the upgrade that carried
//! them.
//!
//! Xray-core's HTTPUpgrade client makes a valid WebSocket key when the config
//! has none, because a CDN or a reverse proxy in front of an HTTPUpgrade
//! server expects a real WebSocket handshake. Xray up to v26.4.25 sent neither
//! header, and sing-box's HTTPUpgrade server (v1.13.20,
//! `transport/v2rayhttpupgrade/server.go`) still answers 404 to any request
//! that has a `Sec-WebSocket-Key`.
//!
//! What a dial does about it (`TransportDialer`, the HTTPUpgrade arm, which
//! owns the underlying stream and so can open another):
//!
//! 1. The upgrade goes out as `connect_httpupgrade` writes it, keyed.
//! 2. When the server REFUSES the upgrade ([`Refusal`]: a 4xx other than
//!    429, or a close before a response head), that connection is dropped and
//!    one more is made, a new TCP connection and, where the line has TLS, a
//!    new handshake, and the upgrade is sent without the two headers, as
//!    Xray v26.4.25 sent it. Nothing else of the request changes.
//! 3. Where the retry gets its 101, the server is remembered for
//!    [`HTTPUPGRADE_KEY_MEMORY_TTL`], by address, port, `Host` and path, and
//!    later dials start keyless and cost one connection. When the retry fails
//!    too, the dial fails with the first attempt's error and nothing is
//!    remembered.
//!
//! Never when the config sets `Sec-WebSocket-Key` or `Sec-WebSocket-Version`
//! itself, under any spelling of the name (`config_sets_key`): the request
//! is the user's and goes out once, as written.
//!
//! Not a refusal, so no second attempt: a connect or TLS error, a read or
//! write error (a reset included), a head that never ends, a 101 whose
//! headers fail validation, and a server that stays silent. The last is
//! decided on purpose: sing-box answers, and a second connection after a
//! timeout would only double the wait the outbound's deadline already sets.
//! `ed` carries no payload in this transport, so the two attempts differ in
//! nothing but the two headers.
//!
//! The memory is process-wide, holds at most
//! [`HTTPUPGRADE_KEY_MEMORY_CAPACITY`] lines (the oldest goes first), keeps no
//! task or timer, and is emptied by `NetworkChanges::retire_pooled`. A dial
//! under way at the change learnt its outcome on the old network, so it writes nothing. A
//! keyless first attempt that fails takes the line out of the memory.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use tokio::time::Instant;
use xray_routing::{Target, TargetAddr};

use crate::stream::HttpUpgradeConfig;

/// How long one line's outcome is kept: the time the REALITY hello memory
/// keeps its own.
pub const HTTPUPGRADE_KEY_MEMORY_TTL: Duration =
    crate::reality_hello_fallback::REALITY_HELLO_MEMORY_TTL;

/// How many lines the memory holds; one more pushes the oldest out.
pub const HTTPUPGRADE_KEY_MEMORY_CAPACITY: usize = 64;

/// How a server refused the upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It answered with this status code, not 101.
    Status(u16),
    /// It closed the connection before a response head was complete.
    ClosedBeforeResponse,
}

/// What a dialer tells its host, for the host's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpUpgradeKeyEvent {
    /// The keyed upgrade was refused; the retry without the key follows.
    KeylessTried { refused: Refusal },
    /// The retry got its 101; the line is remembered for `ttl`.
    Remembered { ttl: Duration },
    /// The retry did not get a 101 either: `refused` says how, `None` when it
    /// ended another way (a connect or read error, a bad 101).
    KeylessFailed { refused: Option<Refusal> },
}

/// Receives each [`HttpUpgradeKeyEvent`] with the server it is about, the
/// target the dial was asked for.
pub type HttpUpgradeKeyReport = Arc<dyn Fn(&Target, HttpUpgradeKeyEvent) + Send + Sync>;

/// One HTTPUpgrade line as the memory knows it: two lines on one address
/// differ by `Host` and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LineKey {
    addr: TargetAddr,
    port: u16,
    host: String,
    path: String,
}

impl LineKey {
    fn new(server: &Target, config: &HttpUpgradeConfig) -> Self {
        Self {
            addr: server.addr.clone(),
            port: server.port,
            host: config.host.clone(),
            path: config.path.clone(),
        }
    }
}

/// A line as [`plan`] found it: its key, and the memory's epoch at that
/// moment. A network reset moves the epoch on, and an outcome a dial brings
/// back from an earlier epoch is not written.
pub(crate) struct PlannedLine {
    line: LineKey,
    epoch: u64,
}

struct Entry {
    line: LineKey,
    until: Instant,
}

/// The lines where the keyless form worked, oldest first. Every method takes
/// the time, so nothing here owns a clock.
struct KeylessMemory {
    entries: VecDeque<Entry>,
    /// How many times the memory was emptied.
    epoch: u64,
}

impl KeylessMemory {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            epoch: 0,
        }
    }

    fn planned(&self, line: LineKey) -> PlannedLine {
        PlannedLine {
            line,
            epoch: self.epoch,
        }
    }

    fn recall(&mut self, line: &LineKey, now: Instant) -> bool {
        let Some(index) = self.entries.iter().position(|entry| entry.line == *line) else {
            return false;
        };
        if self.entries[index].until <= now {
            self.entries.remove(index);
            return false;
        }
        true
    }

    /// Writes the line, and says whether it did. Nothing is written for a
    /// dial planned before the memory was last emptied.
    fn remember(&mut self, planned: PlannedLine, now: Instant) -> bool {
        if planned.epoch != self.epoch {
            return false;
        }
        let PlannedLine { line, .. } = planned;
        self.entries
            .retain(|entry| entry.until > now && entry.line != line);
        while self.entries.len() >= HTTPUPGRADE_KEY_MEMORY_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            line,
            until: now + HTTPUPGRADE_KEY_MEMORY_TTL,
        });
        true
    }

    /// Takes the line out, unless the dial was planned before the memory was
    /// last emptied: what is there now was learnt after it.
    fn forget(&mut self, planned: &PlannedLine) {
        if planned.epoch == self.epoch {
            self.entries.retain(|entry| entry.line != planned.line);
        }
    }

    /// Lets the buffer go with the entries, and starts a new epoch.
    fn clear(&mut self) {
        self.entries = VecDeque::new();
        self.epoch = self.epoch.wrapping_add(1);
    }
}

static MEMORY: Mutex<KeylessMemory> = Mutex::new(KeylessMemory::new());

fn memory() -> MutexGuard<'static, KeylessMemory> {
    MEMORY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How one dial opens.
pub(crate) enum KeyPlan {
    /// The keyed upgrade; on a refusal, the one retry without the key.
    KeyedFirst(PlannedLine),
    /// Without the key at once: it worked on this line within the memory's
    /// time.
    KeylessFirst(PlannedLine),
}

/// The plan for a dial of `config` to `server`, or `None` when the dial runs
/// as the config wrote it: the config sets the key or the version itself.
pub(crate) fn plan(config: &HttpUpgradeConfig, server: &Target) -> Option<KeyPlan> {
    if config_sets_key(config) {
        return None;
    }
    let line = LineKey::new(server, config);
    let mut memory = memory();
    let keyless = memory.recall(&line, Instant::now());
    let planned = memory.planned(line);
    Some(if keyless {
        KeyPlan::KeylessFirst(planned)
    } else {
        KeyPlan::KeyedFirst(planned)
    })
}

/// Whether the config's own headers name `Sec-WebSocket-Key` or
/// `Sec-WebSocket-Version`, in any case: then the request is the user's, and
/// the dial sends it once.
pub(crate) fn config_sets_key(config: &HttpUpgradeConfig) -> bool {
    config.headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("sec-websocket-key")
            || name.eq_ignore_ascii_case("sec-websocket-version")
    })
}

/// Writes the line `planned` names, and says whether it was written.
pub(crate) fn remember(planned: PlannedLine) -> bool {
    memory().remember(planned, Instant::now())
}

pub(crate) fn forget(planned: &PlannedLine) {
    memory().forget(planned);
}

/// Empties the memory: the network the outcomes were seen on is gone.
pub(crate) fn forget_all() {
    memory().clear();
}

/// How many lines the process-wide memory holds, expired ones included until
/// they are next looked at. For tests.
#[doc(hidden)]
pub fn remembered_lines() -> usize {
    memory().entries.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_routing::Network;

    fn line(index: usize) -> LineKey {
        LineKey {
            addr: TargetAddr::Domain(format!("server-{index}.example")),
            port: 443,
            host: "front.example".to_owned(),
            path: "/line".to_owned(),
        }
    }

    fn config(headers: &[(&str, &str)]) -> HttpUpgradeConfig {
        HttpUpgradeConfig {
            path: "/line".to_owned(),
            host: "front.example".to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn a_line_is_recalled_until_its_time_is_up_and_then_forgotten() {
        let mut memory = KeylessMemory::new();
        let start = Instant::now();
        memory.remember(memory.planned(line(1)), start);

        let late = start + HTTPUPGRADE_KEY_MEMORY_TTL - Duration::from_millis(1);
        assert!(memory.recall(&line(1), late));
        assert!(!memory.recall(&line(2), late));

        let after = start + HTTPUPGRADE_KEY_MEMORY_TTL;
        assert!(!memory.recall(&line(1), after));
        assert!(memory.entries.is_empty(), "an expired entry is dropped");
    }

    #[test]
    fn the_time_is_the_reality_memorys() {
        assert_eq!(
            HTTPUPGRADE_KEY_MEMORY_TTL,
            crate::reality_hello_fallback::REALITY_HELLO_MEMORY_TTL
        );
        assert_eq!(HTTPUPGRADE_KEY_MEMORY_TTL.as_secs(), 600);
    }

    #[test]
    fn host_and_path_tell_two_lines_on_one_address_apart() {
        let mut memory = KeylessMemory::new();
        let now = Instant::now();
        let mut other_path = line(1);
        other_path.path = "/other".to_owned();
        let mut other_host = line(1);
        other_host.host = "other.example".to_owned();
        memory.remember(memory.planned(line(1)), now);
        assert!(memory.recall(&line(1), now));
        assert!(!memory.recall(&other_path, now));
        assert!(!memory.recall(&other_host, now));
    }

    #[test]
    fn the_oldest_line_goes_first_when_the_memory_is_full() {
        let mut memory = KeylessMemory::new();
        let now = Instant::now();
        for index in 0..=HTTPUPGRADE_KEY_MEMORY_CAPACITY {
            memory.remember(memory.planned(line(index)), now);
        }
        assert_eq!(memory.entries.len(), HTTPUPGRADE_KEY_MEMORY_CAPACITY);
        assert!(!memory.recall(&line(0), now), "the oldest was pushed out");
        assert!(memory.recall(&line(HTTPUPGRADE_KEY_MEMORY_CAPACITY), now));
    }

    #[test]
    fn a_new_proof_renews_the_time() {
        let mut memory = KeylessMemory::new();
        let start = Instant::now();
        memory.remember(memory.planned(line(1)), start);
        let later = start + HTTPUPGRADE_KEY_MEMORY_TTL / 2;
        memory.remember(memory.planned(line(1)), later);
        assert_eq!(memory.entries.len(), 1);
        let near_end = start + HTTPUPGRADE_KEY_MEMORY_TTL + Duration::from_secs(1);
        assert!(memory.recall(&line(1), near_end));
    }

    /// A dial planned before the memory was emptied brings its outcome back
    /// from the old network: it writes nothing and takes nothing out.
    #[test]
    fn a_dial_planned_before_a_reset_writes_and_forgets_nothing() {
        let mut memory = KeylessMemory::new();
        let now = Instant::now();
        let stale = memory.planned(line(1));
        memory.clear();
        assert!(!memory.remember(stale, now));
        assert!(memory.entries.is_empty());

        let fresh = memory.planned(line(2));
        assert!(memory.remember(memory.planned(line(2)), now));
        let stale_again = PlannedLine {
            line: line(2),
            epoch: fresh.epoch.wrapping_sub(1),
        };
        memory.forget(&stale_again);
        assert!(memory.recall(&line(2), now), "learnt after the reset");
        memory.forget(&fresh);
        assert!(!memory.recall(&line(2), now));
    }

    #[test]
    fn a_config_that_names_the_key_or_the_version_in_any_case_is_the_users() {
        assert!(!config_sets_key(&config(&[])));
        assert!(!config_sets_key(&config(&[("X-Other", "1")])));
        for name in [
            "Sec-WebSocket-Key",
            "Sec-Websocket-Key",
            "sec-websocket-key",
            "SEC-WEBSOCKET-VERSION",
            "Sec-WebSocket-Version",
        ] {
            assert!(config_sets_key(&config(&[(name, "v")])), "{name}");
        }
        let server = Target::new(
            TargetAddr::Domain("a.example".to_owned()),
            443,
            Network::Tcp,
        );
        assert!(plan(&config(&[("Sec-WebSocket-Key", "")]), &server).is_none());
    }
}
