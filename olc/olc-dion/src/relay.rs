// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! A guest's TURN pass without a call: the guest is made ([`auth::issue`]), joins
//! the signalling up to `you_joined`, which names the call's ICE servers, and
//! leaves at once. No peer connection, no media.
//!
//! [`Provider`] hands these passes to the core's `relay` UDP mask
//! (`xray_transport::relay`), which sends Hysteria 2 through the relay they
//! name. It keeps each room's pass in memory until ten minutes before it
//! ends, asks for one pass of a room at a time, and remembers a failure for
//! a few seconds, so a client that redials does not make a guest per dial.
//!
//! A pass spends nothing of a session's join budget
//! ([`crate::session::Settings::max_joins`]): that budget is a room
//! session's, set with its link, and bounds a supervisor that rejoins. The
//! provider's own rules bound these joins.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use olc_net::net::{self, Lookup, PeerProtector, RawFd, Scope};
use tokio::time::Instant;
use xray_transport::relay::{
    set_relay_pass_provider, RelayEnv, RelayPass, RelayPassError, RelayPassProvider,
};
use xray_transport::{DnsQueryStrategy, SocketHandle};
use zeroize::Zeroizing;

use crate::auth::{self, AuthError, DEFAULT_NAME};
use crate::signal::frames::{self, Event, IceServer};
use crate::signal::{self, Signal};
use crate::{Error, Waits};

/// The service's name in a `relay` mask.
pub const SERVICE: &str = "dion";
/// A pass is asked for anew this long before it ends.
const RENEW_BEFORE: Duration = Duration::from_secs(10 * 60);
/// How long a pass whose end is unknown is kept.
const UNDATED_PASS: Duration = Duration::from_secs(60 * 60);
/// How long a failure is remembered.
const FAILURE_KEPT: Duration = Duration::from_secs(10);

/// What a call's guest may relay with.
#[derive(Clone)]
pub struct DionPass {
    /// The `turn:` URLs of one credential.
    pub servers: Vec<String>,
    /// The long-term credential's user name.
    pub username: Zeroizing<String>,
    /// The long-term credential's password.
    pub password: Zeroizing<String>,
    /// The end the user name states, when it is a TURN REST one
    /// (`<unix seconds>:<name>`).
    pub valid_until: Option<SystemTime>,
}

impl std::fmt::Debug for DionPass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DionPass")
            .field("servers", &self.servers.len())
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// A pass for `room` (a slug or a link), from the API at `api`, or the
/// service's own.
///
/// # Errors
/// The guest's ([`Error::Auth`]), the signalling's, [`Error::NoYouJoined`],
/// or [`Error::Signal`] when the call names no TURN server.
pub async fn relay_pass(room: &str, api: Option<&str>, waits: &Waits) -> Result<DionPass, Error> {
    let guest = auth::issue(room, DEFAULT_NAME, api).await?;
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let url =
        Zeroizing::new(signal::connect_wss(&guest.http, &guest.api, &guest.token, &id).await?);
    let (socket, mut events) = Signal::dial(&url, waits).await?;
    let joined = async {
        socket
            .send(&frames::subscribe_conference(&guest.event_id, &id))
            .await?;
        loop {
            match events.recv().await {
                Some(Event::YouJoined { ice_servers }) => return Ok(ice_servers),
                Some(Event::Closed(_)) | None => return Err(Error::NoYouJoined),
                Some(_) => {}
            }
        }
    };
    let joined = tokio::time::timeout(waits.join, joined)
        .await
        .unwrap_or(Err(Error::NoYouJoined));
    // Leaving is the close frame, whatever the join came to.
    socket.close().await;
    pass_of(&joined?).ok_or_else(|| Error::Signal("dion: the call named no TURN server".to_owned()))
}

/// The `turn:` URLs that share the first TURN entry's credential.
fn pass_of(servers: &[IceServer]) -> Option<DionPass> {
    let turn = |url: &&String| url.starts_with("turn:");
    let first = servers.iter().find(|server| {
        !server.username.is_empty()
            && !server.credential.is_empty()
            && server.urls.iter().any(|url| turn(&url))
    })?;
    let mut urls: Vec<String> = Vec::new();
    for server in servers {
        if server.username == first.username && server.credential == first.credential {
            for url in server.urls.iter().filter(turn) {
                if !urls.contains(url) {
                    urls.push(url.clone());
                }
            }
        }
    }
    let valid_until = first
        .username
        .split_once(':')
        .and_then(|(end, _)| end.parse::<u64>().ok())
        .and_then(|end| UNIX_EPOCH.checked_add(Duration::from_secs(end)));
    Some(DionPass {
        servers: urls,
        username: Zeroizing::new(first.username.clone()),
        password: first.credential.clone(),
        valid_until,
    })
}

/// What is known of one room.
enum Held {
    /// A pass, to be used until then.
    Pass(DionPass, SystemTime),
    Failed(RelayPassError, Instant),
}

#[derive(Default)]
struct Room {
    /// One request at a time.
    asking: Arc<tokio::sync::Mutex<()>>,
    held: Mutex<Option<Held>>,
}

impl Room {
    fn answer(&self) -> Option<Result<RelayPass, RelayPassError>> {
        match self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()?
        {
            Held::Pass(pass, until) => (SystemTime::now() < *until).then(|| Ok(relay(pass))),
            Held::Failed(error, at) => (at.elapsed() < FAILURE_KEPT).then_some(Err(*error)),
        }
    }

    fn keep(&self, held: Held) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(held);
    }
}

fn relay(pass: &DionPass) -> RelayPass {
    RelayPass {
        servers: pass.servers.clone(),
        username: pass.username.clone(),
        password: pass.password.clone(),
    }
}

/// The `dion` passes of the `relay` mask.
#[derive(Default)]
pub struct Provider {
    api: Option<String>,
    waits: Waits,
    /// By slug. The rooms are the configuration's: there are few.
    rooms: Mutex<HashMap<String, Arc<Room>>>,
}

impl Provider {
    /// A provider that asks the API at `api` instead of the service's own,
    /// for the tests' fakes.
    #[must_use]
    pub fn at(api: &str, waits: Waits) -> Self {
        Self {
            api: Some(api.to_owned()),
            waits,
            rooms: Mutex::default(),
        }
    }

    fn room(&self, slug: String) -> Arc<Room> {
        self.rooms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(slug)
            .or_default()
            .clone()
    }
}

#[async_trait]
impl RelayPassProvider for Provider {
    async fn pass(
        &self,
        service: &str,
        room: &str,
        env: &RelayEnv,
    ) -> Result<RelayPass, RelayPassError> {
        if service != SERVICE {
            return Err(RelayPassError("this build has no pass for the service"));
        }
        let slug =
            auth::parse_room(room).ok_or(RelayPassError("the room is not a room link or slug"))?;
        let held = self.room(slug.clone());
        let asking = held.asking.clone().lock_owned().await;
        if let Some(answer) = held.answer() {
            return answer;
        }
        let (api, waits, scope) = (self.api.clone(), self.waits, scope(env));
        // A task of its own: a dial that gives up leaves the request to
        // finish, and the next one finds its pass.
        let task = tokio::spawn(net::scoped(scope, async move {
            let _asking = asking;
            let asked = match ensure_tls(api.as_deref()) {
                Ok(()) => relay_pass(&slug, api.as_deref(), &waits)
                    .await
                    .map_err(|error| reason(&error)),
                Err(error) => Err(error),
            };
            match asked {
                Ok(pass) => {
                    let until = match pass.valid_until {
                        Some(end) => end.checked_sub(RENEW_BEFORE).unwrap_or(UNIX_EPOCH),
                        None => SystemTime::now() + UNDATED_PASS,
                    };
                    let answer = relay(&pass);
                    held.keep(Held::Pass(pass, until));
                    Ok(answer)
                }
                Err(error) => {
                    held.keep(Held::Failed(error, Instant::now()));
                    Err(error)
                }
            }
        }));
        task.await
            .unwrap_or(Err(RelayPassError("asking for the pass failed")))
    }

    fn forget(&self, service: &str, room: &str) {
        let Some(slug) = auth::parse_room(room).filter(|_| service == SERVICE) else {
            return;
        };
        let held = self.room(slug);
        held.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

/// What the caller may be told: words that hold no secret.
fn reason(error: &Error) -> RelayPassError {
    RelayPassError(match error {
        Error::Auth(AuthError::RoomGone) => "the room is gone",
        Error::Auth(AuthError::Api(_)) => "the service refused a guest",
        Error::Auth(AuthError::Transport(_)) => "the service did not answer",
        Error::WssRefused(_) => "the service refused the guest's call",
        Error::NoYouJoined => "the call did not take the guest in",
        _ => "the service gave no pass",
    })
}

/// The signalling's TLS, a browser's hello, unless the process has one.
fn ensure_tls(api: Option<&str>) -> Result<(), RelayPassError> {
    if api.is_none() && !olc_net::stream::tls_connector_installed() {
        olc_net::shaped_tls::install(olc_net::shaped_tls::FINGERPRINT)
            .map_err(|_| RelayPassError("the TLS of the request could not be set up"))?;
    }
    Ok(())
}

/// The dial's protector, as the olc sockets take one.
struct Protected(Arc<dyn xray_transport::SocketProtector>);

impl PeerProtector for Protected {
    fn allows(&self, fd: RawFd, peer: Option<std::net::SocketAddr>) -> bool {
        #[allow(clippy::useless_conversion)]
        let socket = SocketHandle::from_raw(i64::from(fd));
        match peer {
            Some(peer) => self.0.protect_to(socket, peer),
            None => self.0.protect(socket),
        }
        .is_ok()
    }
}

/// The dial's protection and resolver for the request's sockets.
fn scope(env: &RelayEnv) -> Scope {
    let resolver = env.resolver.clone();
    let lookup: Lookup = Arc::new(move |host: String| {
        let resolver = resolver.clone();
        Box::pin(async move {
            let found = resolver
                .resolve_all_with_strategy(&host, 443, DnsQueryStrategy::UseIp)
                .await
                .map_err(|_| std::io::Error::other("lookup failed"))?;
            Ok(found.ips().collect())
        })
    });
    Scope {
        protector: env
            .protector
            .clone()
            .map(|p| -> Arc<dyn PeerProtector> { Arc::new(Protected(p)) }),
        lookup: Some(lookup),
    }
}

/// Installs the process's `dion` passes, once: every core and session of the
/// process shares what is cached.
pub fn install() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| set_relay_pass_provider(Arc::new(Provider::default())));
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use xray_transport::{SocketProtector, SystemDnsResolver};

    use super::*;
    use crate::auth::tests::SLUG;
    use crate::testing::{bounded, FakeDion};

    fn waits() -> Waits {
        Waits {
            join: Duration::from_secs(2),
            ..Waits::default()
        }
    }

    fn env() -> RelayEnv {
        RelayEnv {
            resolver: Arc::new(SystemDnsResolver),
            protector: None,
        }
    }

    fn end_in(seconds: u64) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + seconds
    }

    /// A fake whose `you_joined` names a relay with this user name.
    async fn fake(username: &str) -> FakeDion {
        let dion = FakeDion::start().await;
        dion.set(|s| {
            s.ice_servers = vec![
                json!({"urls": ["stun:203.0.113.4:3478"]}),
                json!({"urls": ["turn:203.0.113.5:3478?transport=udp",
                                "turns:relay.example.com:443?transport=tcp"],
                       "username": username, "credential": "synthetic-credential"}),
                json!({"urls": ["turn:203.0.113.5:443?transport=tcp"],
                       "username": username, "credential": "synthetic-credential"}),
                json!({"urls": ["turn:203.0.113.6:3478"],
                       "username": "another", "credential": "another"}),
            ];
        });
        dion
    }

    #[tokio::test]
    async fn a_pass_is_the_join_up_to_you_joined() {
        let end = end_in(7200);
        let username = format!("{end}:guest");
        let dion = fake(&username).await;
        let api = dion.api.base.clone();
        let pass = bounded(relay_pass(SLUG, Some(&api), &waits()))
            .await
            .unwrap();
        assert_eq!(
            pass.servers,
            [
                "turn:203.0.113.5:3478?transport=udp",
                "turn:203.0.113.5:443?transport=tcp"
            ]
        );
        assert_eq!(*pass.username, username);
        assert_eq!(*pass.password, "synthetic-credential");
        assert_eq!(
            pass.valid_until,
            Some(UNIX_EPOCH + Duration::from_secs(end))
        );
        assert!(!format!("{pass:?}").contains("synthetic-credential"));
        bounded(async {
            while dion.read(|s| s.close_codes.is_empty()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        dion.read(|s| {
            let sent: Vec<&str> = s.frames.iter().map(|f| f.method.as_str()).collect();
            assert_eq!(sent, [frames::SUBSCRIBE]);
            assert!(s.offers.is_empty());
        });
    }

    #[tokio::test]
    async fn a_room_is_asked_once_until_its_pass_ends_or_is_forgotten() {
        let dion = fake(&format!("{}:guest", end_in(7200))).await;
        let provider = Arc::new(Provider::at(&dion.api.base, waits()));
        let (env, link) = (env(), format!("https://dion.vc/event/{SLUG}"));
        let (first, second) = bounded(async {
            tokio::join!(
                provider.pass("dion", SLUG, &env),
                provider.pass("dion", &link, &env)
            )
        })
        .await;
        assert_eq!(first.unwrap().servers, second.unwrap().servers);
        bounded(provider.pass("dion", SLUG, &env)).await.unwrap();
        assert_eq!(dion.read(|s| s.registers), 1);
        provider.forget("dion", &link);
        bounded(provider.pass("dion", SLUG, &env)).await.unwrap();
        assert_eq!(dion.read(|s| s.registers), 2);
    }

    #[tokio::test]
    async fn a_pass_about_to_end_is_not_kept_and_an_undated_one_is() {
        for (username, registers) in [(format!("{}:guest", end_in(300)), 2), ("guest".into(), 1)] {
            let dion = fake(&username).await;
            let provider = Provider::at(&dion.api.base, waits());
            for _ in 0..2 {
                bounded(provider.pass("dion", SLUG, &env())).await.unwrap();
            }
            assert_eq!(dion.read(|s| s.registers), registers, "{username}");
        }
    }

    #[tokio::test]
    async fn a_failure_names_no_room_and_is_kept_a_while() {
        let dion = fake("guest").await;
        dion.set(|s| s.register_status = 403);
        let provider = Provider::at(&dion.api.base, waits());
        for _ in 0..3 {
            let error = bounded(provider.pass("dion", SLUG, &env()))
                .await
                .unwrap_err();
            assert_eq!(error, RelayPassError("the service refused a guest"));
        }
        assert_eq!(dion.read(|s| s.registers), 1);
        let other = bounded(provider.pass("vkteams", SLUG, &env())).await;
        assert!(other.is_err());
        let unread = bounded(provider.pass("dion", "not a room", &env())).await;
        assert_eq!(
            unread.unwrap_err(),
            RelayPassError("the room is not a room link or slug")
        );
    }

    #[tokio::test]
    async fn a_call_that_does_not_answer_the_join_gives_no_pass() {
        let dion = fake("guest").await;
        dion.set(|s| s.silent_join = true);
        let waits = Waits {
            join: Duration::from_millis(200),
            ..Waits::default()
        };
        let error = bounded(relay_pass(SLUG, Some(&dion.api.base), &waits))
            .await
            .unwrap_err();
        assert_eq!(error, Error::NoYouJoined);
    }

    struct Counting(AtomicUsize);

    impl SocketProtector for Counting {
        fn protect(&self, _: SocketHandle) -> std::io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn every_socket_of_the_request_is_the_dials_to_protect() {
        let dion = fake("guest").await;
        let provider = Provider::at(&dion.api.base, waits());
        let counting = Arc::new(Counting(AtomicUsize::new(0)));
        let env = RelayEnv {
            protector: Some(counting.clone()),
            ..env()
        };
        bounded(provider.pass("dion", SLUG, &env)).await.unwrap();
        // The lookup, the registration, connect/wss and the signalling.
        assert_eq!(counting.0.load(Ordering::SeqCst), 4);
    }
}
