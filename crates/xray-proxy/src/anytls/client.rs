//! The sessions of one outbound: a stream takes the newest idle one or opens
//! another, and gives it back when it ends.

use std::{
    fmt,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
    time::{Instant, Interval},
};
use xray_routing::Target;
use zeroize::Zeroizing;

use super::{
    frame::{stream_target, WireError},
    padding::PaddingScheme,
    session::{lock, SchemeSlot, Session},
};

/// Local credential work bound, in UTF-8 bytes.
pub const MAX_PASSWORD_LENGTH: usize = 4096;
/// The most idle sessions kept, whatever a burst of flows leaves behind: each
/// holds a connection and its TLS state.
pub const MAX_IDLE_SESSIONS: usize = 32;
/// What an idle session is read with.
const IDLE_READ: usize = 8 * 1024;

/// The stream a session runs over, once TLS or REALITY is up.
pub trait Carrier: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Carrier for T {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlePolicy {
    /// How often idle sessions are looked over.
    pub check_interval: Duration,
    /// How long a session may stay idle.
    pub timeout: Duration,
    /// The newest sessions that stay whatever their age.
    pub min_idle: usize,
}

struct Shared<S> {
    hash: Zeroizing<[u8; 32]>,
    scheme: Arc<SchemeSlot>,
    policy: IdlePolicy,
    pool: Mutex<Pool<S>>,
}

struct Pool<S> {
    idle: Vec<Idle<S>>,
    sequence: u64,
    /// Sessions of an earlier one were opened on a network that is gone.
    generation: u64,
    closed: bool,
    /// Reads the idle sessions and drops the old ones, while there are any.
    keeper: Option<JoinHandle<()>>,
    keeping: bool,
    waker: Option<Waker>,
}

struct Idle<S> {
    session: Box<Session<S>>,
    since: Instant,
}

impl<S> Pool<S> {
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// One outbound's password, scheme and idle sessions.
pub struct Client<S: Carrier>(Arc<Shared<S>>);

impl<S: Carrier> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AnyTlsClient(<redacted>)")
    }
}

impl<S: Carrier> Client<S> {
    /// The password is borrowed, never retained.
    pub fn new(password: &str, policy: IdlePolicy) -> Result<Self, WireError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LENGTH {
            return Err(WireError::PasswordLength);
        }
        let mut hash = Zeroizing::new([0; 32]);
        hash.copy_from_slice(&Sha256::digest(password.as_bytes()));
        Ok(Self(Arc::new(Shared {
            hash,
            scheme: Arc::new(Mutex::new(Arc::new(PaddingScheme::default()))),
            policy,
            pool: Mutex::new(Pool {
                idle: Vec::new(),
                sequence: 0,
                generation: 0,
                closed: false,
                keeper: None,
                keeping: false,
                waker: None,
            }),
        })))
    }

    /// A stream to `target` on the newest idle session, if one is left.
    pub fn reuse(&self, target: &Target) -> Result<Option<Stream<S>>, WireError> {
        let target = stream_target(target)?;
        let mut scratch = [0; 512];
        loop {
            let session = {
                let mut pool = lock(&self.0.pool);
                let newest = (0..pool.idle.len()).max_by_key(|&i| pool.idle[i].session.sequence);
                newest.map(|index| pool.idle.swap_remove(index).session)
            };
            let Some(mut session) = session else {
                return Ok(None);
            };
            // What has arrived since the keeper last looked: the server may
            // have closed it.
            if session.poll_idle(&mut Context::from_waker(Waker::noop()), &mut scratch) {
                session.attach(target);
                return Ok(Some(Stream {
                    session: Some(session),
                    shared: self.0.clone(),
                }));
            }
        }
    }

    /// A stream to `target` on a new session over `carrier`.
    pub fn open(&self, carrier: S, target: &Target) -> Result<Stream<S>, WireError> {
        let target = stream_target(target)?;
        let mut session = Box::new(Session::new(
            carrier,
            self.0.hash.clone(),
            self.0.scheme.clone(),
        ));
        {
            let mut pool = lock(&self.0.pool);
            pool.sequence += 1;
            session.sequence = pool.sequence;
            session.generation = pool.generation;
        }
        session.attach(target);
        Ok(Stream {
            session: Some(session),
            shared: self.0.clone(),
        })
    }

    /// The network changed: idle sessions go, and those in use are not kept.
    pub fn retire(&self) {
        let idle = {
            let mut pool = lock(&self.0.pool);
            pool.generation += 1;
            pool.wake();
            std::mem::take(&mut pool.idle)
        };
        drop(idle);
    }

    /// Drops the idle sessions and keeps no more.
    pub fn close(&self) {
        lock(&self.0.pool).closed = true;
        self.retire();
    }

    /// Waits for the task that [`close`](Self::close) ends.
    pub async fn join(&self) {
        let keeper = lock(&self.0.pool).keeper.take();
        if let Some(keeper) = keeper {
            let _ = keeper.await;
        }
    }

    /// The sessions waiting for a stream.
    pub fn idle_sessions(&self) -> usize {
        lock(&self.0.pool).idle.len()
    }

    /// The md5 of the scheme that the next new session uses.
    pub fn scheme_md5(&self) -> String {
        lock(&self.0.scheme).md5().to_owned()
    }
}

impl<S: Carrier> Drop for Client<S> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Keeps `session` for the next stream.
fn put<S: Carrier>(shared: &Arc<Shared<S>>, mut session: Box<Session<S>>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let mut pool = lock(&shared.pool);
    if pool.closed || session.generation != pool.generation || !session.detach() {
        return;
    }
    pool.idle.push(Idle {
        session,
        since: Instant::now(),
    });
    let mut evicted = None;
    if pool.idle.len() > MAX_IDLE_SESSIONS {
        let oldest = (0..pool.idle.len()).min_by_key(|&i| pool.idle[i].session.sequence);
        evicted = oldest.map(|index| pool.idle.swap_remove(index));
    }
    if pool.keeping {
        pool.wake();
    } else {
        pool.keeping = true;
        pool.keeper = Some(runtime.spawn(keep(Arc::downgrade(shared), shared.policy)));
    }
    drop(pool);
    drop(evicted);
}

/// Reads the idle sessions, which writes what they have queued, and closes
/// those past their time. Ends when none is left.
async fn keep<S: Carrier>(shared: Weak<Shared<S>>, policy: IdlePolicy) {
    let period = policy.check_interval.max(Duration::from_millis(1));
    let mut interval = tokio::time::interval_at(Instant::now() + period, period);
    let mut scratch = vec![0; IDLE_READ];
    poll_fn(|cx| poll_keep(&shared, cx, &mut interval, &mut scratch)).await;
}

fn poll_keep<S: Carrier>(
    shared: &Weak<Shared<S>>,
    cx: &mut Context<'_>,
    interval: &mut Interval,
    scratch: &mut [u8],
) -> Poll<()> {
    let Some(shared) = shared.upgrade() else {
        return Poll::Ready(());
    };
    let mut gone = Vec::new();
    let mut pool = lock(&shared.pool);
    pool.waker = Some(cx.waker().clone());
    let mut index = 0;
    while index < pool.idle.len() {
        if pool.idle[index].session.poll_idle(cx, scratch) {
            index += 1;
        } else {
            gone.push(pool.idle.swap_remove(index));
        }
    }
    while Pin::new(&mut *interval).poll_tick(cx).is_ready() {
        let now = Instant::now();
        // Newest first: those are the ones `min_idle` keeps.
        pool.idle
            .sort_unstable_by_key(|idle| std::cmp::Reverse(idle.session.sequence));
        let mut kept = 0;
        for mut idle in std::mem::take(&mut pool.idle) {
            if now.duration_since(idle.since) < shared.policy.timeout {
                kept += 1;
            } else if kept < shared.policy.min_idle {
                kept += 1;
                idle.since = now;
            } else {
                gone.push(idle);
                continue;
            }
            pool.idle.push(idle);
        }
    }
    let done = pool.closed || pool.idle.is_empty();
    if done {
        pool.keeping = false;
        pool.waker = None;
    }
    drop(pool);
    drop(gone);
    if done {
        Poll::Ready(())
    } else {
        Poll::Pending
    }
}

/// One stream to one target, over a session of its own while it lasts.
pub struct Stream<S: Carrier> {
    session: Option<Box<Session<S>>>,
    shared: Arc<Shared<S>>,
}

impl<S: Carrier> fmt::Debug for Stream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AnyTlsStream(<redacted>)")
    }
}

impl<S: Carrier> Stream<S> {
    fn session(&mut self) -> &mut Session<S> {
        self.session.as_mut().expect("held until drop")
    }

    pub fn carrier(&self) -> &S {
        self.session.as_ref().expect("held until drop").carrier()
    }
}

impl<S: Carrier> Drop for Stream<S> {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            put(&self.shared, session);
        }
    }
}

impl<S: Carrier> AsyncRead for Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().session().poll_read(cx, output)
    }
}

impl<S: Carrier> AsyncWrite for Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().session().poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().session().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().session().poll_shutdown(cx)
    }
}
