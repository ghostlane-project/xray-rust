//! Which program a flow comes from, for a routing rule's `process`.
//!
//! A SOCKS inbound that reads `userCarriesSource` is told where the program
//! stands (see `xray_proxy::inbound::ProgramSide`); this module asks the
//! system who owns that socket. Only Windows can answer; elsewhere nothing is
//! found and a `process` rule never matches. Nothing is cached: the
//! system call runs for every flow, off the reactor threads.

use std::net::SocketAddr;
use std::sync::Arc;

use xray_config::ProcessImage;
use xray_proxy::inbound::ProgramSide;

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

/// Asks the system, for every flow: an attribution is never kept past the
/// flow it was made for, because a port goes to another program the moment
/// its socket closes.
#[derive(Debug)]
pub(crate) struct ProcessLookup {
    finder: Arc<dyn ProcessFinder>,
}

impl Default for ProcessLookup {
    fn default() -> Self {
        Self::new(Arc::new(SystemFinder))
    }
}

impl ProcessLookup {
    pub(crate) fn new(finder: Arc<dyn ProcessFinder>) -> Self {
        Self { finder }
    }

    pub(crate) fn supported(&self) -> bool {
        self.finder.supported()
    }

    /// The program at `side` now, read on the blocking pool.
    pub(crate) async fn find(&self, side: ProgramSide) -> Option<Arc<ProcessImage>> {
        let finder = Arc::clone(&self.finder);
        tokio::task::spawn_blocking(move || finder.find(side.udp, side.addr))
            .await
            .ok()
            .flatten()
            .map(Arc::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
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
    async fn every_flow_reads_the_system_afresh() {
        let source: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let fake = Arc::new(Fake::default());
        let lookup = ProcessLookup::new(fake.clone());
        assert!(lookup.find(side(false, "10.0.0.2:5000")).await.is_none());
        assert!(lookup.find(side(false, "10.0.0.2:5000")).await.is_none());
        assert_eq!(fake.asked.load(Ordering::SeqCst), 2, "a miss is not kept");
        let mut changing = Fake::default();
        changing.answers.insert(
            (false, source),
            ProcessImage {
                pid: 7,
                path: "C:\\Apps\\a.exe".into(),
            },
        );
        let changing = Arc::new(changing);
        let lookup = ProcessLookup::new(changing.clone());
        for _ in 0..3 {
            assert_eq!(
                lookup.find(side(false, "10.0.0.2:5000")).await.unwrap().pid,
                7
            );
        }
        assert_eq!(
            changing.asked.load(Ordering::SeqCst),
            3,
            "an answer is not kept either"
        );
    }

    #[tokio::test]
    #[cfg(not(windows))]
    async fn the_system_finder_finds_nothing_off_windows() {
        let lookup = ProcessLookup::default();
        assert!(!lookup.supported());
        assert!(lookup.find(side(false, "127.0.0.1:1")).await.is_none());
    }
}
