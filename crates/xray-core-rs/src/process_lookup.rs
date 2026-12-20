//! Which program a flow comes from, for a routing rule's `process`.
//!
//! A SOCKS inbound that reads `userCarriesSource` is told where the program
//! stands (see `xray_proxy::inbound::ProgramSide`); this module asks the
//! system who owns that socket. Only Windows can answer; elsewhere nothing is
//! found and a `process` rule never matches. Answers are kept for a few
//! seconds per source, and the system call runs off the reactor threads.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xray_config::ProcessImage;
use xray_proxy::inbound::ProgramSide;

/// How long an answer, found or not, is kept for the same source.
const KEEP: Duration = Duration::from_secs(3);
/// Past this many sources the cache is emptied rather than grown.
const MAX_KEPT: usize = 4096;

/// Asks the system for the owner of a local socket.
pub(crate) trait ProcessFinder: Send + Sync + std::fmt::Debug {
    /// The program whose socket is at `local`, UDP when `udp`.
    fn find(&self, udp: bool, local: SocketAddr) -> Option<ProcessImage>;

    /// Whether this system can answer at all.
    fn supported(&self) -> bool {
        true
    }
}

/// The system's own tables.
#[derive(Debug)]
pub(crate) struct SystemFinder;

impl ProcessFinder for SystemFinder {
    #[cfg(windows)]
    fn find(&self, udp: bool, local: SocketAddr) -> Option<ProcessImage> {
        xray_transport::process_owner::find_owner(udp, local)
            .ok()
            .flatten()
            .map(|owner| ProcessImage {
                pid: owner.pid,
                path: owner.path,
            })
    }

    #[cfg(not(windows))]
    fn find(&self, _udp: bool, _local: SocketAddr) -> Option<ProcessImage> {
        None
    }

    fn supported(&self) -> bool {
        cfg!(windows)
    }
}

type Kept = HashMap<(bool, SocketAddr), (Instant, Option<Arc<ProcessImage>>)>;

#[derive(Debug)]
pub(crate) struct ProcessLookup {
    finder: Arc<dyn ProcessFinder>,
    kept: Mutex<Kept>,
}

impl Default for ProcessLookup {
    fn default() -> Self {
        Self::new(Arc::new(SystemFinder))
    }
}

impl ProcessLookup {
    pub(crate) fn new(finder: Arc<dyn ProcessFinder>) -> Self {
        Self {
            finder,
            kept: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn supported(&self) -> bool {
        self.finder.supported()
    }

    /// The program at `side`, from the cache or the system.
    pub(crate) async fn find(&self, side: ProgramSide) -> Option<Arc<ProcessImage>> {
        let key = (side.udp, side.addr);
        if let Some(answer) = self.cached(key) {
            return answer;
        }
        let finder = Arc::clone(&self.finder);
        let found = tokio::task::spawn_blocking(move || finder.find(key.0, key.1))
            .await
            .ok()
            .flatten()
            .map(Arc::new);
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kept.len() >= MAX_KEPT {
            kept.clear();
        }
        kept.insert(key, (Instant::now(), found.clone()));
        found
    }

    fn cached(&self, key: (bool, SocketAddr)) -> Option<Option<Arc<ProcessImage>>> {
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.get(&key)
            .filter(|(at, _)| at.elapsed() < KEEP)
            .map(|(_, answer)| answer.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    pub(crate) struct Fake {
        pub asked: AtomicUsize,
        pub answers: HashMap<(bool, SocketAddr), ProcessImage>,
    }

    impl ProcessFinder for Fake {
        fn find(&self, udp: bool, local: SocketAddr) -> Option<ProcessImage> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.answers.get(&(udp, local)).cloned()
        }
    }

    fn side(udp: bool, addr: &str) -> ProgramSide {
        ProgramSide {
            udp,
            addr: addr.parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn an_answer_is_kept_per_source_and_a_miss_too() {
        let mut fake = Fake::default();
        fake.answers.insert(
            (false, "10.0.0.2:5000".parse().unwrap()),
            ProcessImage {
                pid: 7,
                path: "C:\\Apps\\a.exe".into(),
            },
        );
        let fake = Arc::new(fake);
        let lookup = ProcessLookup::new(fake.clone());
        for _ in 0..3 {
            let found = lookup.find(side(false, "10.0.0.2:5000")).await.unwrap();
            assert_eq!(found.path, "C:\\Apps\\a.exe");
            assert!(lookup.find(side(false, "10.0.0.2:5001")).await.is_none());
        }
        assert_eq!(fake.asked.load(Ordering::SeqCst), 2);
        // The same address on the other protocol is another source.
        assert!(lookup.find(side(true, "10.0.0.2:5000")).await.is_none());
        assert_eq!(fake.asked.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    #[cfg(not(windows))]
    async fn the_system_finder_finds_nothing_off_windows() {
        let lookup = ProcessLookup::default();
        assert!(!lookup.supported());
        assert!(lookup.find(side(false, "127.0.0.1:1")).await.is_none());
    }
}
