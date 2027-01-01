//! A host's own answer to which program a flow comes from, asked instead of
//! the system: on Android only the app can ask
//! (`ConnectivityManager.getConnectionOwnerUid`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::host_calls::HostPool;

/// The flow whose owner is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramFlow {
    /// IP protocol number: TCP (6) or UDP (17).
    pub protocol: u8,
    /// The program's own end.
    pub source: SocketAddr,
    /// The far end, where it is known: a SOCKS login does not say it.
    pub destination: Option<SocketAddr>,
}

/// Called concurrently on a bounded host-worker pool. Must return promptly.
/// Do not call core lifecycle methods from this callback.
pub trait ProgramFinder: Send + Sync + 'static {
    /// The names of the owner: on Android its packages, which one uid may
    /// have several of. Empty when it is not known.
    fn find(&self, flow: ProgramFlow) -> Vec<String>;
}

impl<F: Fn(ProgramFlow) -> Vec<String> + Send + Sync + 'static> ProgramFinder for F {
    fn find(&self, flow: ProgramFlow) -> Vec<String> {
        self(flow)
    }
}

/// How long a flow waits for the host.
const LIMIT: Duration = Duration::from_secs(1);

static HOST: HostPool = HostPool::new("xray-program");

/// The host's finder and the bounds it is asked within.
#[derive(Clone)]
pub struct ProgramFinderPolicy {
    finder: Arc<dyn ProgramFinder>,
}

impl ProgramFinderPolicy {
    pub fn new(finder: Arc<dyn ProgramFinder>) -> Self {
        Self { finder }
    }

    /// The owner's names; empty when the host does not know them, or does not
    /// say in time.
    pub(crate) async fn find(&self, flow: ProgramFlow) -> Vec<String> {
        let finder = Arc::clone(&self.finder);
        HOST.call(LIMIT, move || finder.find(flow))
            .await
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for ProgramFinderPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramFinderPolicy")
    }
}
