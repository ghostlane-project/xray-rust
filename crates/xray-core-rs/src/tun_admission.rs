//! Optional host policy for new TUN flows. No host code runs on the packet loop.
use std::net::SocketAddr;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{oneshot, watch, Semaphore, SemaphorePermit};
use tokio::time::{timeout_at, Instant};

/// Addresses are the original application tuple, before FakeDNS restoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunFlow {
    pub id: u64,
    /// IP protocol number: TCP (6) or UDP (17).
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Called concurrently on a bounded host-worker pool. Must return promptly.
/// Do not call core lifecycle methods from this callback.
pub trait TunFlowAdmission: Send + Sync + 'static {
    fn admit(&self, flow: TunFlow) -> bool;
}

impl<F: Fn(TunFlow) -> bool + Send + Sync + 'static> TunFlowAdmission for F {
    fn admit(&self, flow: TunFlow) -> bool {
        self(flow)
    }
}

/// What is known of a flow the host was asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Carried,
    Refused,
    /// The host has said nothing, and the flow is not carried now. It was
    /// refused by nobody, and may be asked about again.
    Unanswered,
}

/// A timeout bounds the decision, not the execution of arbitrary host code.
/// Four process-wide workers and 64 queued jobs bound stalled callbacks, even
/// across repeated core recreation. Queued cancelled jobs do not call the host.
/// A flow that finds no place among them waits for one within the timeout.
/// Without one the host was not asked, and the flow is not carried, whatever
/// `fail_open` says: many flows at once would get past the host otherwise.
#[derive(Clone)]
pub struct TunAdmissionPolicy {
    callback: Arc<dyn TunFlowAdmission>,
    timeout: Duration,
    fail_open: bool,
}

impl TunAdmissionPolicy {
    pub fn new(
        callback: Arc<dyn TunFlowAdmission>,
        timeout: Duration,
        fail_open: bool,
    ) -> Result<Self, &'static str> {
        if timeout < Duration::from_millis(1) || timeout > Duration::from_secs(5) {
            return Err("TUN admission timeout must be in 1..5000 ms");
        }
        Ok(Self {
            callback,
            timeout,
            fail_open,
        })
    }

    pub(crate) async fn admit(&self, flow: TunFlow, shutdown: watch::Receiver<bool>) -> bool {
        self.ask(flow, shutdown).await == Verdict::Carried
    }

    pub(crate) async fn ask(&self, flow: TunFlow, mut shutdown: watch::Receiver<bool>) -> Verdict {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => Verdict::Unanswered,
            verdict = self.answer(flow) => verdict,
        }
    }

    async fn answer(&self, flow: TunFlow) -> Verdict {
        let silent = if self.fail_open {
            Verdict::Carried
        } else {
            Verdict::Unanswered
        };
        let Some(pool) = WORKERS.get_or_init(worker_pool) else {
            return silent;
        };
        let deadline = Instant::now() + self.timeout;
        let Ok(Ok(place)) = timeout_at(deadline, PLACES.acquire()).await else {
            return Verdict::Unanswered;
        };
        let (result, answered) = oneshot::channel();
        let job = Job {
            callback: Arc::clone(&self.callback),
            flow,
            result,
            _place: place,
        };
        if pool.try_send(job).is_err() {
            return silent;
        }
        match timeout_at(deadline, answered).await {
            Ok(Ok(true)) => Verdict::Carried,
            Ok(Ok(false)) => Verdict::Refused,
            _ => silent,
        }
    }
}

struct Job {
    callback: Arc<dyn TunFlowAdmission>,
    flow: TunFlow,
    result: oneshot::Sender<bool>,
    /// Held until the host has answered, or need not any more.
    _place: SemaphorePermit<'static>,
}

const HOST_WORKERS: usize = 4;
/// What the workers have in hand and what waits for them.
const JOBS: usize = HOST_WORKERS + 64;
static PLACES: Semaphore = Semaphore::const_new(JOBS);
static WORKERS: OnceLock<Option<mpsc::SyncSender<Job>>> = OnceLock::new();

fn worker_pool() -> Option<mpsc::SyncSender<Job>> {
    // Room for every job there can be: a place is free again before its
    // worker has taken the next one.
    let (tx, rx) = mpsc::sync_channel::<Job>(JOBS);
    let rx = Arc::new(Mutex::new(rx));
    for index in 0..HOST_WORKERS {
        let rx = Arc::clone(&rx);
        std::thread::Builder::new()
            .name(format!("xray-tun-policy-{index}"))
            .spawn(move || loop {
                let job = match rx.lock() {
                    Ok(receiver) => receiver.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else {
                    return;
                };
                if job.result.is_closed() {
                    continue;
                }
                let allowed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    job.callback.admit(job.flow)
                }))
                .unwrap_or(false);
                let _ = job.result.send(allowed);
            })
            .ok()?;
    }
    Some(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn flow() -> TunFlow {
        TunFlow {
            id: 1,
            protocol: 6,
            source: "198.18.0.2:1000".parse().unwrap(),
            destination: "198.18.0.3:443".parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn admission_timeout_cancel_and_panic_are_bounded() {
        let _turn = TURN.lock().await;
        let (stop, shutdown) = watch::channel(false);
        for fail_open in [false, true] {
            let policy = TunAdmissionPolicy::new(
                Arc::new(|_| {
                    std::thread::sleep(Duration::from_millis(50));
                    true
                }),
                Duration::from_millis(5),
                fail_open,
            )
            .unwrap();
            assert_eq!(policy.admit(flow(), shutdown.clone()).await, fail_open);
        }
        let panic_policy = TunAdmissionPolicy::new(
            Arc::new(|_| panic!("host panic")),
            Duration::from_secs(1),
            true,
        )
        .unwrap();
        assert!(!panic_policy.admit(flow(), shutdown.clone()).await);
        stop.send_replace(true);
        assert!(!panic_policy.admit(flow(), shutdown).await);
    }

    /// A host that answers `allowed` once `gate` is open, and counts what it
    /// was asked.
    fn held_back(
        allowed: bool,
    ) -> (
        Arc<dyn TunFlowAdmission>,
        Arc<AtomicUsize>,
        impl Fn() + Send + 'static,
    ) {
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let asked = Arc::new(AtomicUsize::new(0));
        let callback = {
            let (gate, asked) = (Arc::clone(&gate), Arc::clone(&asked));
            move |_| {
                asked.fetch_add(1, Ordering::SeqCst);
                let (open, opened) = &*gate;
                let guard = open.lock().unwrap();
                drop(opened.wait_while(guard, |open| !*open).unwrap());
                allowed
            }
        };
        let open = move || {
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
        };
        (Arc::new(callback), asked, open)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn many_flows_at_once_wait_for_the_host_and_none_gets_past_it() {
        // The workers are one process's: the tests that hold them take turns.
        let _turn = TURN.lock().await;
        let (_stop, shutdown) = watch::channel(false);
        for (allowed, verdict) in [(true, Verdict::Carried), (false, Verdict::Refused)] {
            for fail_open in [false, true] {
                let host = move |_| {
                    std::thread::sleep(Duration::from_millis(1));
                    allowed
                };
                let limit = Duration::from_secs(5);
                let policy = TunAdmissionPolicy::new(Arc::new(host), limit, fail_open).unwrap();
                let mut asked = tokio::task::JoinSet::new();
                for _ in 0..5 * JOBS {
                    let (policy, shutdown) = (policy.clone(), shutdown.clone());
                    asked.spawn(async move { policy.ask(flow(), shutdown).await });
                }
                let said = asked.join_all().await;
                assert!(said.iter().all(|one| *one == verdict), "{said:?}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flow_without_a_place_is_not_carried_and_nobody_has_refused_it() {
        let _turn = TURN.lock().await;
        let (_stop, shutdown) = watch::channel(false);
        let (host, asked, open) = held_back(true);
        let policy = |limit, fail_open| {
            TunAdmissionPolicy::new(Arc::clone(&host), limit, fail_open).unwrap()
        };
        let slow = policy(Duration::from_secs(5), true);
        let mut first = tokio::task::JoinSet::new();
        for _ in 0..JOBS {
            let (slow, shutdown) = (slow.clone(), shutdown.clone());
            first.spawn(async move { slow.ask(flow(), shutdown).await });
        }
        while PLACES.available_permits() > 0 || asked.load(Ordering::SeqCst) < HOST_WORKERS {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        for fail_open in [false, true] {
            let hasty = policy(Duration::from_millis(20), fail_open);
            let said = hasty.ask(flow(), shutdown.clone()).await;
            assert_eq!(said, Verdict::Unanswered, "fail_open: {fail_open}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), HOST_WORKERS);
        // Whoever does not wait any more is not asked about, and its place is
        // another's once a worker has passed it by.
        first.abort_all();
        while first.join_next().await.is_some() {}
        open();
        let next = policy(Duration::from_secs(5), false);
        assert_eq!(next.ask(flow(), shutdown).await, Verdict::Carried);
        assert_eq!(asked.load(Ordering::SeqCst), HOST_WORKERS + 1);
        while PLACES.available_permits() < JOBS {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}
