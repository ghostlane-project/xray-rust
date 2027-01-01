//! Which program a flow comes from, for a routing rule's `process`.
//!
//! A SOCKS inbound that reads `userCarriesSource` is told where the program
//! stands, and the system's tunnel reads it off the packets (see
//! `xray_proxy::inbound::ProgramSide`). This module asks who owns that socket:
//! the host, where it gave a finder ([`crate::ProgramFinderPolicy`]), or else
//! Windows, Linux or macOS. Elsewhere nothing is found and a `process` rule
//! never matches. Nothing is cached: the question is asked for every flow,
//! off the reactor threads.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use xray_config::ProcessImage;
use xray_proxy::inbound::ProgramSide;

use crate::{ProgramFinderPolicy, ProgramFlow};

/// Asks the system for the owner of a local socket.
pub(crate) trait ProcessFinder: Send + Sync + std::fmt::Debug {
    /// The program whose socket is at `local`, UDP when `udp`, sending to
    /// `far` where that is known.
    fn find(&self, udp: bool, local: SocketAddr, far: Option<SocketAddr>) -> Option<ProcessImage>;

    /// Whether this system can answer at all.
    fn supported(&self) -> bool {
        true
    }
}

/// The system's own tables.
#[derive(Debug)]
pub(crate) struct SystemFinder;

impl ProcessFinder for SystemFinder {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn find(&self, udp: bool, local: SocketAddr, far: Option<SocketAddr>) -> Option<ProcessImage> {
        xray_transport::process_owner::find_owner(udp, local, far)
            .ok()
            .flatten()
            .map(|owner| ProcessImage {
                pid: owner.pid,
                path: owner.path,
                packages: Vec::new(),
            })
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    fn find(&self, _: bool, _: SocketAddr, _: Option<SocketAddr>) -> Option<ProcessImage> {
        None
    }

    fn supported(&self) -> bool {
        cfg!(any(windows, target_os = "linux", target_os = "macos"))
    }
}

/// Asks the system, for every flow: an attribution is never kept past the
/// flow it was made for, because a port goes to another program the moment
/// its socket closes.
#[derive(Debug)]
pub(crate) struct ProcessLookup {
    finder: Arc<dyn ProcessFinder>,
    /// Asked instead of the system, where there is one.
    host: RwLock<Option<ProgramFinderPolicy>>,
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
            host: RwLock::new(None),
        }
    }

    pub(crate) fn set_host(&self, policy: Option<ProgramFinderPolicy>) {
        *self.host.write().unwrap_or_else(|lock| lock.into_inner()) = policy;
    }

    fn host(&self) -> Option<ProgramFinderPolicy> {
        self.host
            .read()
            .unwrap_or_else(|lock| lock.into_inner())
            .clone()
    }

    pub(crate) fn supported(&self) -> bool {
        self.host().is_some() || self.finder.supported()
    }

    /// The program at `side` now, asked of the host or read on the blocking
    /// pool.
    pub(crate) async fn find(&self, side: ProgramSide) -> Option<Arc<ProcessImage>> {
        if let Some(host) = self.host() {
            let flow = ProgramFlow {
                protocol: if side.udp { 17 } else { 6 },
                source: side.addr,
                destination: side.far,
            };
            let packages = host.find(flow).await;
            return (!packages.is_empty()).then(|| {
                Arc::new(ProcessImage {
                    packages,
                    ..ProcessImage::default()
                })
            });
        }
        let finder = Arc::clone(&self.finder);
        tokio::task::spawn_blocking(move || finder.find(side.udp, side.addr, side.far))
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
        fn find(
            &self,
            udp: bool,
            local: SocketAddr,
            _: Option<SocketAddr>,
        ) -> Option<ProcessImage> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.answers.get(&(udp, local)).cloned()
        }
    }

    fn side(udp: bool, addr: &str) -> ProgramSide {
        ProgramSide {
            udp,
            addr: addr.parse().unwrap(),
            far: None,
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
                packages: Vec::new(),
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
    async fn a_hosts_finder_is_asked_instead_of_the_system() {
        let fake = Arc::new(Fake::default());
        let lookup = ProcessLookup::new(fake.clone());
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let told = Arc::clone(&asked);
        let host = move |flow: ProgramFlow| {
            told.lock().unwrap().push(flow);
            match flow.protocol {
                6 => vec!["a.b".to_owned(), "c.d".to_owned()],
                _ => Vec::new(),
            }
        };
        lookup.set_host(Some(ProgramFinderPolicy::new(Arc::new(host))));
        let far = Some("203.0.113.7:443".parse().unwrap());
        let flow = ProgramSide {
            far,
            ..side(false, "10.0.0.2:5000")
        };
        let found = lookup.find(flow).await.unwrap();
        assert_eq!(found.packages, ["a.b", "c.d"]);
        assert_eq!(found.shown(), "a.b");
        assert!(lookup.find(side(true, "10.0.0.2:5000")).await.is_none());
        assert_eq!(asked.lock().unwrap()[0].destination, far);
        assert_eq!(fake.asked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    async fn the_system_finder_finds_nothing_where_it_cannot_ask() {
        let lookup = ProcessLookup::default();
        assert!(!lookup.supported());
        assert!(lookup.find(side(false, "127.0.0.1:1")).await.is_none());
    }
}
