//! Calls into the host's code, which may block or never return. No host code
//! runs on a reactor thread or on the packet loop: each kind of call has four
//! process-wide workers of its own and 64 places to wait in, so a callback
//! that stalls holds up its own kind alone, across repeated core recreation
//! too.

use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{oneshot, Semaphore};
use tokio::time::{timeout_at, Instant};

pub(crate) const HOST_WORKERS: usize = 4;
/// What the workers have in hand and what waits for them.
pub(crate) const JOBS: usize = HOST_WORKERS + 64;

/// Why a call has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missed {
    /// No place came free in time: the host was not asked.
    NoPlace,
    /// The host has said nothing in time, or there is no worker to ask it.
    Silent,
    /// The host's code panicked.
    Panicked,
}

type Job = Box<dyn FnOnce() + Send>;

pub(crate) struct HostPool {
    name: &'static str,
    pub(crate) places: Semaphore,
    workers: OnceLock<Option<mpsc::SyncSender<Job>>>,
}

impl HostPool {
    pub(crate) const fn new(name: &'static str) -> Self {
        Self {
            name,
            places: Semaphore::const_new(JOBS),
            workers: OnceLock::new(),
        }
    }

    /// Asks the host on a worker and waits at most `limit` for a place and the
    /// answer together. A call whose asker has gone does not reach the host.
    pub(crate) async fn call<T: Send + 'static>(
        &'static self,
        limit: Duration,
        host: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Missed> {
        let Some(pool) = self.workers.get_or_init(|| self.start()) else {
            return Err(Missed::Silent);
        };
        let deadline = Instant::now() + limit;
        let Ok(Ok(place)) = timeout_at(deadline, self.places.acquire()).await else {
            return Err(Missed::NoPlace);
        };
        let (result, answered) = oneshot::channel();
        let job: Job = Box::new(move || {
            // Held until the host has answered, or need not any more.
            let _place = place;
            if !result.is_closed() {
                let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(host));
                let _ = result.send(said.map_err(|_| Missed::Panicked));
            }
        });
        if pool.try_send(job).is_err() {
            return Err(Missed::Silent);
        }
        match timeout_at(deadline, answered).await {
            Ok(Ok(said)) => said,
            _ => Err(Missed::Silent),
        }
    }

    fn start(&self) -> Option<mpsc::SyncSender<Job>> {
        // Room for every job there can be: a place is free again before its
        // worker has taken the next one.
        let (tx, rx) = mpsc::sync_channel::<Job>(JOBS);
        let rx = Arc::new(Mutex::new(rx));
        for index in 0..HOST_WORKERS {
            let rx = Arc::clone(&rx);
            std::thread::Builder::new()
                .name(format!("{}-{index}", self.name))
                .spawn(move || loop {
                    let job = match rx.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => return,
                    };
                    let Ok(job) = job else {
                        return;
                    };
                    job();
                })
                .ok()?;
        }
        Some(tx)
    }
}
