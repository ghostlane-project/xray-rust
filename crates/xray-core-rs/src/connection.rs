use ghostlane_atomic64::AtomicU64;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::sync::Notify;
use xray_config::ProcessImage;
use xray_proxy::inbound::InboundUser;
use xray_routing::{Network, Target, TargetAddr};

use crate::outbound::reroute::KnownFlow;
use crate::outbound::{OutboundRouter, RoutePath, RoutingPolicyState};
use crate::sniffing::Sniffed;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    pub const fn from_raw(value: u64) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Opening,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub id: ConnectionId,
    pub state: ConnectionState,
    pub inbound_tag: Option<String>,
    pub outbound_tag: Option<String>,
    pub network: Network,
    pub target: Target,
    pub started_unix_ms: u64,
    /// The rule and the balancers that led it to its outbound.
    pub path: RoutePath,
    /// The name it was routed by, where that is not `target`'s.
    pub site: Option<Box<str>>,
    /// The program it comes from, where that is known: its file's path, or on
    /// Android its first package.
    pub program: Option<Box<str>>,
    /// Payload bytes from the client to the target so far.
    pub uplink_bytes: u64,
    /// Payload bytes from the target to the client so far.
    pub downlink_bytes: u64,
    /// When it ended, for one of [`ConnectionSnapshot::ended`].
    pub ended_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub revision: u64,
    pub connections: Vec<ConnectionInfo>,
    /// The last connections that ended, the oldest first. They are kept only
    /// for a host that asked lately: see [`ConnectionRegistry::snapshot`].
    pub ended: Vec<ConnectionInfo>,
}

/// Where a connection comes from and how it was routed, beside its tags.
#[derive(Debug, Clone, Default)]
pub(crate) struct Origin {
    pub(crate) path: RoutePath,
    pub(crate) site: Option<Box<str>>,
    client: Option<Box<Client>>,
    said: Option<Box<Said>>,
    /// It is a question of the core itself.
    own: bool,
}

/// What the first datagrams of a flow said, and the later ones do not say
/// again. Nobody tells the client when the host closes the flow: it sends on.
#[derive(Debug, Clone)]
pub(crate) struct Said {
    client: Option<SocketAddr>,
    target: Target,
    pub(crate) sniffed: Sniffed,
}

impl Said {
    fn is_of(&self, client: Option<SocketAddr>, target: &Target) -> bool {
        self.client == client && self.target == *target
    }
}

/// Who is at the other end of a connection, where anything is known of it.
#[derive(Debug, Clone)]
struct Client {
    /// The name it logged in by.
    user: Option<InboundUser>,
    program: Option<Arc<ProcessImage>>,
}

impl Origin {
    /// One routed as `path` has it, by the name in `route_target` if that is
    /// not where it goes, `dial_target`.
    pub(crate) fn new(path: RoutePath, route_target: &Target, dial_target: &Target) -> Self {
        let site = match &route_target.addr {
            TargetAddr::Domain(name) if route_target.addr != dial_target.addr => {
                Some(name.as_str().into())
            }
            _ => None,
        };
        Self {
            path,
            site,
            ..Self::default()
        }
    }

    /// From a client that logged in as `user`, if it did, and is `program`,
    /// if that is known.
    pub(crate) fn of_client(
        mut self,
        user: Option<&str>,
        program: Option<Arc<ProcessImage>>,
    ) -> Self {
        let user = user
            .filter(|user| !user.is_empty())
            .map(InboundUser::from_email);
        if user.is_some() || program.is_some() {
            self.client = Some(Box::new(Client { user, program }));
        }
        self
    }

    /// A flow of datagrams, by what its first ones said.
    pub(crate) fn said(mut self, said: Option<Box<Said>>) -> Self {
        self.said = said;
        self
    }

    /// A question of the core itself, such as one for a name. The rules were
    /// not asked about it as about a connection that came in by its inbound.
    pub(crate) fn own(mut self) -> Self {
        self.own = true;
        self
    }
}

/// Per-outbound connection and payload byte accounting.
///
/// Byte counters count relayed application payload: uplink flows from the
/// inbound client toward the target, downlink flows back. Transport framing,
/// encryption and handshake overhead are not included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccounting {
    pub outbound_tag: Option<String>,
    pub opened_connections: u64,
    pub completed_connections: u64,
    pub host_closed_connections: u64,
    /// Payload bytes of completed connections only. A connection adds its
    /// bytes here once, when it leaves the active inventory.
    pub uplink_bytes: u64,
    /// Downlink counterpart of `uplink_bytes`.
    pub downlink_bytes: u64,
    /// Payload bytes relayed so far by the connections that are still opening
    /// or active, read when the snapshot is taken. When such a connection
    /// completes, its bytes move from here to `uplink_bytes`, so
    /// `uplink_bytes + active_uplink_bytes` never decreases between snapshots.
    pub active_uplink_bytes: u64,
    /// Downlink counterpart of `active_uplink_bytes`.
    pub active_downlink_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccountingSnapshot {
    /// The registry revision shared with [`ConnectionSnapshot`]. It advances
    /// when a connection opens, becomes active, is asked to close, or
    /// completes; relayed bytes alone do not advance it, so active byte
    /// counters can differ between snapshots with the same revision.
    pub revision: u64,
    pub outbounds: Vec<OutboundAccounting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectionCloseError {
    #[error("connection {0} was not found")]
    NotFound(u64),
}

#[derive(Debug)]
struct ConnectionEntry {
    /// Without its program, which `client` has.
    info: ConnectionInfo,
    client: Option<Box<Client>>,
    said: Option<Box<Said>>,
    own: bool,
    close: CloseSender,
    host_close_requested: bool,
    traffic: Arc<ConnectionTraffic>,
}

/// Tells whoever serves a connection that the host closes it.
///
/// Every connection has one and few are ever closed by the host, so it is a
/// flag and a place to wait: 64 bytes. A `watch` channel in its place takes
/// 344, and 144 in the task that waits for it.
#[derive(Debug, Clone, Default)]
pub(crate) struct CloseSignal(Arc<Close>);

#[derive(Debug, Default)]
struct Close {
    /// [`ASKED`] and [`FORGOTTEN`].
    state: AtomicU8,
    changed: Notify,
}

/// The host asked for the connection to be closed.
const ASKED: u8 = 1;
/// The connection left the registry: nobody will ask.
const FORGOTTEN: u8 = 2;

impl CloseSignal {
    /// Whether the host has asked for the connection to be closed.
    pub(crate) fn is_asked(&self) -> bool {
        self.0.state.load(Ordering::Acquire) & ASKED != 0
    }

    /// Asks for it.
    pub(crate) fn ask(&self) {
        self.set(ASKED);
    }

    fn set(&self, state: u8) {
        self.0.state.fetch_or(state, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

/// The registry's end of a [`CloseSignal`].
#[derive(Debug)]
struct CloseSender(CloseSignal);

impl Drop for CloseSender {
    fn drop(&mut self) {
        self.0.set(FORGOTTEN);
    }
}

#[derive(Debug, Default)]
pub(crate) struct ConnectionTraffic {
    pub(crate) uplink_bytes: AtomicU64,
    pub(crate) downlink_bytes: AtomicU64,
}

impl ConnectionTraffic {
    pub(crate) fn record_uplink(&self, bytes: u64) {
        self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_downlink(&self, bytes: u64) {
        self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// How many of the connections that ended are kept for a host that looks.
const KEPT: usize = 200;
/// A host that has not asked for so long does not look any more.
const LOOKS_FOR: Duration = Duration::from_secs(30);
/// Of how many flows that the host closed it is kept what they said, and for
/// how long: as long as a flow lives on which nobody says anything.
const SAID: usize = 256;
const SAID_FOR: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct ConnectionRegistryState {
    revision: u64,
    active: BTreeMap<ConnectionId, ConnectionEntry>,
    accounting: BTreeMap<Option<String>, OutboundAccounting>,
    ended: VecDeque<ConnectionInfo>,
    /// When the host last asked for the connections.
    looked: Option<Instant>,
    /// Whose rules the connections were last held to, and the revision of
    /// those rules. `None` until the host asks for it.
    held_to: Option<(Weak<OutboundRouter>, u64)>,
    /// What flows said that the host closed, and when, the oldest first.
    said: VecDeque<(Instant, Box<Said>)>,
}

impl ConnectionRegistryState {
    /// Keeps what ended at `now` if the host looks, and nothing otherwise.
    fn keep(&mut self, entry: &ConnectionEntry, now: Instant) {
        let looks = self
            .looked
            .is_some_and(|looked| now.saturating_duration_since(looked) < LOOKS_FOR);
        if !looks {
            self.looked = None;
            self.ended = VecDeque::new();
            return;
        }
        if self.ended.len() >= KEPT {
            self.ended.pop_front();
        }
        self.ended.push_back(ConnectionInfo {
            ended_unix_ms: Some(unix_millis()),
            ..entry.info_now()
        });
    }
}

impl ConnectionEntry {
    fn info_now(&self) -> ConnectionInfo {
        ConnectionInfo {
            uplink_bytes: self.traffic.uplink_bytes.load(Ordering::Acquire),
            downlink_bytes: self.traffic.downlink_bytes.load(Ordering::Acquire),
            program: self.program().map(|program| program.shown().into()),
            ..self.info.clone()
        }
    }

    /// Marks it as closed by the host. What its flow said is in `said` before
    /// anybody hears of it, and the client's next datagram finds it there.
    fn close(&mut self, said: &mut VecDeque<(Instant, Box<Said>)>) -> CloseSignal {
        self.host_close_requested = true;
        if let Some(its) = self.said.take() {
            if said.len() >= SAID {
                said.pop_front();
            }
            said.push_back((Instant::now(), its));
        }
        self.close.0.clone()
    }

    fn program(&self) -> Option<&ProcessImage> {
        self.client.as_deref()?.program.as_deref()
    }

    /// What the rules are told of it when they are asked again.
    fn known(&self) -> KnownFlow<'_> {
        let client = self.client.as_deref();
        let user = client.and_then(|client| client.user.as_ref());
        KnownFlow {
            inbound_tag: self.info.inbound_tag.as_deref(),
            user: user.map(InboundUser::as_str),
            program: self.program(),
            target: &self.info.target,
            site: self.info.site.as_deref(),
        }
    }
}

#[derive(Debug, Default)]
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    state: Mutex<ConnectionRegistryState>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(ConnectionRegistryState::default()),
        }
    }

    /// The connections there are, and the last ones that ended. Those are
    /// kept from a call on for half a minute, and dropped when no other call
    /// follows: a host that shows connections asks every second or so.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.looked = Some(Instant::now());
        ConnectionSnapshot {
            revision: state.revision,
            connections: state
                .active
                .values()
                .map(ConnectionEntry::info_now)
                .collect(),
            ended: state.ended.iter().cloned().collect(),
        }
    }

    /// Whether `flows` or more running TCP flows have one and the same target.
    pub fn one_target_has(&self, flows: usize) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.active.len() < flows {
            return false;
        }
        let mut counts = HashMap::new();
        let targets = state.active.values().map(|entry| &entry.info.target);
        targets
            .filter(|target| target.network == Network::Tcp)
            .any(|target| {
                let count = counts.entry(target).or_insert(0);
                *count += 1;
                *count >= flows
            })
    }

    pub fn accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Completed totals and live counters are read under the same lock that
        // `finish` holds while it moves a connection's bytes into the totals,
        // so a snapshot counts every byte exactly once. `outbounds` keeps the
        // map's key order, and `register` creates an outbound's entry before
        // its first connection, so every active tag is found.
        let mut outbounds = state.accounting.values().cloned().collect::<Vec<_>>();
        for entry in state.active.values() {
            let tag = entry.info.outbound_tag.as_deref();
            let Ok(index) = outbounds
                .binary_search_by(|accounting| accounting.outbound_tag.as_deref().cmp(&tag))
            else {
                continue;
            };
            let accounting = &mut outbounds[index];
            accounting.active_uplink_bytes = accounting
                .active_uplink_bytes
                .saturating_add(entry.traffic.uplink_bytes.load(Ordering::Acquire));
            accounting.active_downlink_bytes = accounting
                .active_downlink_bytes
                .saturating_add(entry.traffic.downlink_bytes.load(Ordering::Acquire));
        }
        OutboundAccountingSnapshot {
            revision: state.revision,
            outbounds,
        }
    }

    /// What is known of a flow from `client` to `target` whose first datagrams
    /// say `sniffed`. Where they say nothing, it may be the rest of a flow that
    /// the host closed, and then it is what the first ones of that said.
    pub(crate) fn said(
        &self,
        client: Option<SocketAddr>,
        target: &Target,
        sniffed: Option<Sniffed>,
    ) -> Option<Box<Said>> {
        if let Some(sniffed) = sniffed {
            let target = target.clone();
            return Some(Box::new(Said {
                client,
                target,
                sniffed,
            }));
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (_, said) = state.said.iter().rev().find(|(at, said)| {
            client.is_some() && said.is_of(client, target) && at.elapsed() < SAID_FOR
        })?;
        Some(said.clone())
    }

    pub fn close(&self, id: ConnectionId) -> Result<u64, ConnectionCloseError> {
        let close = {
            let state = &mut *self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = state.active.get_mut(&id) else {
                return Err(ConnectionCloseError::NotFound(id.get()));
            };
            let close = entry.close(&mut state.said);
            state.revision = state.revision.saturating_add(1);
            (close, state.revision)
        };
        close.0.ask();
        Ok(close.1)
    }

    /// Asks every connection in the inventory to close, as
    /// [`Self::close`] asks one, and returns how many were asked. A
    /// connection already asked, by an earlier call or by [`Self::close`],
    /// is neither asked nor counted again, and a call that asks none leaves
    /// the revision as it is. A connection registered after the call is
    /// left alone.
    pub fn close_all(&self) -> u64 {
        self.close_those(|_| true)
    }

    /// As [`Self::close_all`], of the connections that went by the balancer
    /// at place `index` of `routing.balancers`, be it the one their rule
    /// names or one further on.
    pub fn close_group(&self, index: usize) -> u64 {
        self.close_those(|info| info.path.groups().any(|group| group == index))
    }

    fn close_those(&self, which: impl Fn(&ConnectionInfo) -> bool) -> u64 {
        let closes = {
            let state = &mut *self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let closes = state
                .active
                .values_mut()
                .filter(|entry| !entry.host_close_requested && which(&entry.info))
                .map(|entry| entry.close(&mut state.said))
                .collect::<Vec<_>>();
            if !closes.is_empty() {
                state.revision = state.revision.saturating_add(1);
            }
            closes
        };
        for close in &closes {
            close.ask();
        }
        closes.len() as u64
    }

    /// Closes the connections that the rules `router` has now lead another
    /// way than they went ([`OutboundRouter::still_leads`]), and returns how
    /// many there were. One that older rules led and that is not here yet, as
    /// its name was still being looked up, is held to them when it comes.
    pub(crate) fn close_rerouted(&self, router: &Arc<OutboundRouter>) -> u64 {
        let policy = router.routing_policy_state();
        let ids: Vec<ConnectionId> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.held_to = Some((Arc::downgrade(router), policy.revision()));
            state.active.keys().copied().collect()
        };
        // One at a time, so that no flow waits for all the others.
        let rerouted = ids.into_iter().filter(|id| self.hold(*id, router, &policy));
        rerouted.count() as u64
    }

    /// Holds connection `id` to the rules of `policy` if older ones led it.
    /// Whether it had to be closed.
    fn hold(&self, id: ConnectionId, router: &OutboundRouter, policy: &RoutingPolicyState) -> bool {
        let close = {
            let state = &mut *self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = state.active.get_mut(&id) else {
                return false;
            };
            let path = entry.info.path;
            if entry.own || entry.host_close_requested || !path.is_before(policy.revision()) {
                return false;
            }
            let outbound = entry.info.outbound_tag.as_deref();
            let close = match router.still_leads(policy, entry.known(), path, outbound) {
                Some(path) => {
                    entry.info.path = path;
                    None
                }
                None => Some(entry.close(&mut state.said)),
            };
            // A rule may have another place now, which the snapshot tells.
            if close.is_some() || entry.info.path.rule() != path.rule() {
                state.revision = state.revision.saturating_add(1);
            }
            close
        };
        if let Some(close) = &close {
            close.ask();
        }
        close.is_some()
    }

    /// Whether what went by `path` was led by rules older than those the
    /// connections were held to.
    pub(crate) fn is_outdated(&self, path: RoutePath) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        matches!(state.held_to, Some((_, revision)) if path.is_before(revision))
    }

    #[cfg(test)]
    pub(crate) fn register(
        self: &Arc<Self>,
        inbound_tag: Option<String>,
        outbound_tag: Option<String>,
        target: Target,
    ) -> ConnectionLease {
        self.register_from(inbound_tag, outbound_tag, target, Origin::default())
    }

    pub(crate) fn register_from(
        self: &Arc<Self>,
        inbound_tag: Option<String>,
        outbound_tag: Option<String>,
        target: Target,
        origin: Origin,
    ) -> ConnectionLease {
        let id = loop {
            let value = self.next_id.fetch_add(1, Ordering::Relaxed);
            if let Some(id) = ConnectionId::from_raw(value) {
                break id;
            }
        };
        let close = CloseSignal::default();
        let traffic = Arc::new(ConnectionTraffic::default());
        let info = ConnectionInfo {
            id,
            state: ConnectionState::Opening,
            inbound_tag,
            outbound_tag: outbound_tag.clone(),
            network: target.network,
            target,
            started_unix_ms: unix_millis(),
            path: origin.path,
            site: origin.site,
            program: None,
            uplink_bytes: 0,
            downlink_bytes: 0,
            ended_unix_ms: None,
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // What this flow says itself is instead of what was kept for it.
        let its = origin.said.as_ref();
        state.said.retain(|(at, said)| {
            at.elapsed() < SAID_FOR && !its.is_some_and(|its| said.is_of(its.client, &its.target))
        });
        state.active.insert(
            id,
            ConnectionEntry {
                info,
                client: origin.client,
                said: origin.said,
                own: origin.own,
                close: CloseSender(close.clone()),
                host_close_requested: false,
                traffic: Arc::clone(&traffic),
            },
        );
        let accounting = state
            .accounting
            .entry(outbound_tag.clone())
            .or_insert_with(|| OutboundAccounting {
                outbound_tag,
                opened_connections: 0,
                completed_connections: 0,
                host_closed_connections: 0,
                uplink_bytes: 0,
                downlink_bytes: 0,
                active_uplink_bytes: 0,
                active_downlink_bytes: 0,
            });
        accounting.opened_connections = accounting.opened_connections.saturating_add(1);
        state.revision = state.revision.saturating_add(1);
        let late = match &state.held_to {
            Some((router, revision)) if origin.path.is_before(*revision) => router.upgrade(),
            _ => None,
        };
        drop(state);
        if let Some(router) = late {
            self.hold(id, &router, &router.routing_policy_state());
        }
        ConnectionLease {
            id,
            registry: Arc::downgrade(self),
            close,
            traffic,
            finished: false,
        }
    }

    fn mark_active(&self, id: ConnectionId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = state.active.get_mut(&id) else {
            return;
        };
        if entry.info.state != ConnectionState::Active {
            entry.info.state = ConnectionState::Active;
            state.revision = state.revision.saturating_add(1);
        }
    }

    fn finish(&self, id: ConnectionId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = state.active.remove(&id) else {
            return;
        };
        let uplink_bytes = entry.traffic.uplink_bytes.load(Ordering::Acquire);
        let downlink_bytes = entry.traffic.downlink_bytes.load(Ordering::Acquire);
        if let Some(accounting) = state.accounting.get_mut(&entry.info.outbound_tag) {
            accounting.completed_connections = accounting.completed_connections.saturating_add(1);
            accounting.host_closed_connections = accounting
                .host_closed_connections
                .saturating_add(u64::from(entry.host_close_requested));
            accounting.uplink_bytes = accounting.uplink_bytes.saturating_add(uplink_bytes);
            accounting.downlink_bytes = accounting.downlink_bytes.saturating_add(downlink_bytes);
        }
        state.keep(&entry, Instant::now());
        state.revision = state.revision.saturating_add(1);
    }
}

pub(crate) struct ConnectionLease {
    id: ConnectionId,
    registry: Weak<ConnectionRegistry>,
    close: CloseSignal,
    traffic: Arc<ConnectionTraffic>,
    finished: bool,
}

impl std::fmt::Debug for ConnectionLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionLease")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ConnectionLease {
    pub(crate) fn close_signal(&self) -> &CloseSignal {
        &self.close
    }

    pub(crate) fn traffic(&self) -> Arc<ConnectionTraffic> {
        Arc::clone(&self.traffic)
    }

    /// [`Self::traffic`] for whoever has the lease.
    pub(crate) fn counted(&self) -> &ConnectionTraffic {
        &self.traffic
    }

    pub(crate) fn mark_active(&self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.mark_active(self.id);
        }
    }

    pub(crate) fn finish(mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.finish(self.id);
        }
        self.finished = true;
    }
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Some(registry) = self.registry.upgrade() {
            registry.finish(self.id);
        }
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Waits until the host asks for the connection to be closed, or the
/// connection has left the registry.
#[allow(clippy::manual_async_fn)] // it would hold `close` twice
pub(crate) fn wait_for_connection_close(close: &CloseSignal) -> impl Future<Output = ()> + '_ {
    async move {
        // It is told of every change from here on, so one between the look
        // and the wait is not missed.
        let changed = close.0.changed.notified();
        if close.0.state.load(Ordering::Acquire) == 0 {
            changed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use xray_config::{ProcessImage, SniffingDestination};
    use xray_routing::{Network, Target, TargetAddr};

    use super::{
        ConnectionCloseError, ConnectionRegistry, ConnectionState, Origin, KEPT, SAID, SAID_FOR,
    };
    use crate::outbound::groups::GroupPath;
    use crate::sniffing::{Sniffed, SniffedProtocol, SniffedTarget};
    use crate::RoutePath;

    fn target() -> Target {
        Target::new(
            TargetAddr::Domain("example.test".to_owned()),
            443,
            Network::Tcp,
        )
    }

    #[test]
    fn snapshot_close_and_accounting_share_one_revisioned_registry() {
        let registry = Arc::new(ConnectionRegistry::new());
        let lease = registry.register(
            Some("http-in".to_owned()),
            Some("proxy-a".to_owned()),
            target(),
        );
        let id = lease.id;
        lease.mark_active();

        let snapshot = registry.snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].id, id);
        assert_eq!(snapshot.connections[0].state, ConnectionState::Active);

        let close = lease.close_signal().clone();
        assert!(!close.is_asked());
        registry.close(id).unwrap();
        assert!(close.is_asked());
        lease.traffic.uplink_bytes.store(128, Ordering::Release);
        lease.traffic.downlink_bytes.store(256, Ordering::Release);
        lease.finish();

        assert!(registry.snapshot().connections.is_empty());
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds.len(), 1);
        assert_eq!(accounting.outbounds[0].opened_connections, 1);
        assert_eq!(accounting.outbounds[0].completed_connections, 1);
        assert_eq!(accounting.outbounds[0].host_closed_connections, 1);
        assert_eq!(accounting.outbounds[0].uplink_bytes, 128);
        assert_eq!(accounting.outbounds[0].downlink_bytes, 256);
        assert_eq!(accounting.outbounds[0].active_uplink_bytes, 0);
        assert_eq!(accounting.outbounds[0].active_downlink_bytes, 0);
        assert_eq!(
            registry.close(id),
            Err(ConnectionCloseError::NotFound(id.get()))
        );
    }

    /// The two things a connection waits for ends with: the host's request,
    /// and the registry's end of the signal gone with its entry.
    #[tokio::test]
    async fn a_wait_ends_when_the_host_asks_and_when_the_connection_is_gone() {
        let registry = Arc::new(ConnectionRegistry::new());
        let (asked, left) = (
            registry.register(None, None, target()),
            registry.register(None, None, target()),
        );
        let signals = [asked.close_signal().clone(), left.close_signal().clone()];
        let mut waits = signals.iter().map(|signal| {
            // Two of them wait at once for the same connection.
            let waits = [(); 2].map(|()| Box::pin(super::wait_for_connection_close(signal)));
            (signal, waits)
        });
        let (mut asked_waits, mut left_waits) = (waits.next().unwrap(), waits.next().unwrap());
        for wait in asked_waits.1.iter_mut().chain(&mut left_waits.1) {
            assert!(futures_util::poll!(wait).is_pending());
        }

        registry.close(asked.id).unwrap();
        for wait in asked_waits.1 {
            wait.await;
        }
        assert!(asked_waits.0.is_asked());
        for wait in &mut left_waits.1 {
            assert!(futures_util::poll!(wait).is_pending());
        }

        left.finish();
        for wait in left_waits.1 {
            wait.await;
        }
        assert!(!left_waits.0.is_asked(), "nobody asked for it");
        // It is told to whoever comes later, too.
        super::wait_for_connection_close(left_waits.0).await;
    }

    #[test]
    fn what_closes_a_connection_takes_no_more_than_a_flag_and_a_place_to_wait() {
        assert!(std::mem::size_of::<super::Close>() <= 48);
        let signal = super::CloseSignal::default();
        let wait = super::wait_for_connection_close(&signal);
        assert!(std::mem::size_of_val(&wait) <= 96);
    }

    #[test]
    fn the_flows_of_one_target_are_counted_together() {
        let registry = Arc::new(ConnectionRegistry::new());
        let udp = Target {
            network: Network::Udp,
            ..target()
        };
        let elsewhere = Target {
            port: 8443,
            ..target()
        };
        let open = |target| registry.register(None, None, target);
        let _others = [open(udp.clone()), open(udp), open(elsewhere)];
        let one = open(target());
        assert!(registry.one_target_has(1));
        assert!(!registry.one_target_has(2));

        let two = open(target());
        assert!(registry.one_target_has(2));
        assert!(!registry.one_target_has(3));

        two.finish();
        assert!(!registry.one_target_has(2));
        one.finish();
    }

    #[test]
    fn close_all_asks_every_registered_connection_once_and_no_later_one() {
        let registry = Arc::new(ConnectionRegistry::new());
        assert_eq!(registry.close_all(), 0);
        let revision = registry.snapshot().revision;
        assert_eq!(registry.close_all(), 0);
        assert_eq!(registry.snapshot().revision, revision);

        let opening = registry.register(None, Some("proxy".to_owned()), target());
        let active = registry.register(None, Some("proxy".to_owned()), target());
        active.mark_active();
        let revision = registry.snapshot().revision;
        assert_eq!(registry.close_all(), 2);
        assert!(registry.snapshot().revision > revision);
        assert!(opening.close_signal().is_asked());
        assert!(active.close_signal().is_asked());

        // Asked already and not yet gone: neither counted nor a new revision.
        let revision = registry.snapshot().revision;
        assert_eq!(registry.close_all(), 0);
        assert_eq!(registry.snapshot().revision, revision);

        let later = registry.register(None, Some("proxy".to_owned()), target());
        assert!(!later.close_signal().is_asked());
        // One closed by id is not asked again either; the later one is.
        let closed_by_id = registry.register(None, Some("proxy".to_owned()), target());
        registry.close(closed_by_id.id).unwrap();
        assert_eq!(registry.close_all(), 1);
        assert!(later.close_signal().is_asked());
        drop((opening, active, later, closed_by_id));
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds[0].completed_connections, 4);
        assert_eq!(accounting.outbounds[0].host_closed_connections, 4);
    }

    #[test]
    fn dropping_a_lease_removes_it_and_completes_zero_byte_accounting() {
        let registry = Arc::new(ConnectionRegistry::new());
        let lease = registry.register(None, None, target());
        drop(lease);

        assert!(registry.snapshot().connections.is_empty());
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds[0].opened_connections, 1);
        assert_eq!(accounting.outbounds[0].completed_connections, 1);
        assert_eq!(accounting.outbounds[0].uplink_bytes, 0);
    }

    #[test]
    fn accounting_reports_live_bytes_of_active_connections_per_outbound() {
        let registry = Arc::new(ConnectionRegistry::new());
        let first = registry.register(None, Some("proxy".to_owned()), target());
        let second = registry.register(None, Some("proxy".to_owned()), target());
        let direct = registry.register(None, Some("direct".to_owned()), target());
        let untagged = registry.register(None, None, target());
        first.mark_active();
        let revision = registry.accounting_snapshot().revision;

        first.traffic.record_uplink(10);
        first.traffic.record_downlink(100);
        second.traffic.record_uplink(1);
        direct.traffic.record_downlink(7);
        untagged.traffic.record_uplink(3);

        let live = registry.accounting_snapshot();
        assert_eq!(
            live.revision, revision,
            "relayed bytes must not advance the revision"
        );
        let tags = live
            .outbounds
            .iter()
            .map(|accounting| accounting.outbound_tag.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(tags, [None, Some("direct"), Some("proxy")]);
        let totals = live
            .outbounds
            .iter()
            .map(|accounting| {
                (
                    accounting.uplink_bytes,
                    accounting.downlink_bytes,
                    accounting.active_uplink_bytes,
                    accounting.active_downlink_bytes,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(totals, [(0, 0, 3, 0), (0, 0, 0, 7), (0, 0, 11, 100)]);

        first.traffic.record_downlink(20);
        first.finish();
        let after_first = registry.accounting_snapshot();
        let proxy = &after_first.outbounds[2];
        assert_eq!(proxy.completed_connections, 1);
        assert_eq!((proxy.uplink_bytes, proxy.downlink_bytes), (10, 120));
        assert_eq!(
            (proxy.active_uplink_bytes, proxy.active_downlink_bytes),
            (1, 0)
        );
        assert!(
            proxy.uplink_bytes + proxy.active_uplink_bytes
                >= live.outbounds[2].uplink_bytes + live.outbounds[2].active_uplink_bytes
        );

        drop(second);
        drop(direct);
        drop(untagged);
        let closed = registry.accounting_snapshot();
        let totals = closed
            .outbounds
            .iter()
            .map(|accounting| {
                (
                    accounting.uplink_bytes,
                    accounting.downlink_bytes,
                    accounting.active_uplink_bytes,
                    accounting.active_downlink_bytes,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(totals, [(3, 0, 0, 0), (0, 7, 0, 0), (11, 120, 0, 0)]);
    }

    /// One that went by rule `rule` and these balancers.
    fn by(rule: usize, groups: &[usize]) -> Origin {
        let mut path = GroupPath::default();
        for group in groups {
            path.push(*group);
        }
        let address = Target::new(
            TargetAddr::Ip("192.0.2.7".parse().unwrap()),
            443,
            Network::Tcp,
        );
        let program = ProcessImage {
            path: "/bin/app".to_owned(),
            ..ProcessImage::default()
        };
        Origin::new(RoutePath::new(rule, path), &target(), &address)
            .of_client(Some("alice"), Some(Arc::new(program)))
    }

    #[test]
    fn a_connection_keeps_how_it_was_routed() {
        let registry = Arc::new(ConnectionRegistry::new());
        let _routed = registry.register_from(None, Some("s1".to_owned()), target(), by(4, &[2, 0]));
        let _plain = registry.register(None, None, target());
        let shown = registry.snapshot().connections;
        assert_eq!(shown[0].path.rule(), Some(4));
        assert_eq!(shown[0].path.groups().collect::<Vec<_>>(), [2, 0]);
        assert_eq!(shown[0].site.as_deref(), Some("example.test"));
        assert_eq!(shown[0].program.as_deref(), Some("/bin/app"));
        assert_eq!(shown[1].path.rule(), None);
        assert_eq!(shown[1].path.groups().count(), 0);
        assert_eq!(shown[1].site, None, "its target has the name");

        // It was asked for by one name, and another was found in what it said.
        let found = Target::new(
            TargetAddr::Domain("said.test".to_owned()),
            443,
            Network::Tcp,
        );
        let origin = Origin::new(RoutePath::default(), &found, &target());
        assert_eq!(origin.site.as_deref(), Some("said.test"));
    }

    #[test]
    fn a_choice_in_a_group_closes_what_went_by_it_and_nothing_else() {
        let registry = Arc::new(ConnectionRegistry::new());
        let inner = registry.register_from(None, None, target(), by(0, &[1, 3]));
        let outer = registry.register_from(None, None, target(), by(0, &[1]));
        let other = registry.register_from(None, None, target(), by(1, &[3, 2]));
        let plain = registry.register(None, None, target());
        assert_eq!(registry.close_group(1), 2);
        assert_eq!(registry.close_group(1), 0, "they are asked already");
        let asked = |lease: &super::ConnectionLease| {
            registry
                .state
                .lock()
                .unwrap()
                .active
                .get(&lease.id)
                .unwrap()
                .host_close_requested
        };
        assert!(asked(&inner) && asked(&outer));
        assert!(!asked(&other) && !asked(&plain));
        assert_eq!(registry.close_group(3), 1);
    }

    /// A program sends from a port of its own to one address, and only its
    /// first datagram says the name of the site.
    #[test]
    fn what_a_closed_flow_said_is_there_for_the_rest_of_it() {
        let client = |port| Some(SocketAddr::from(([10, 0, 0, 2], port)));
        let to = |port| Target::new(TargetAddr::Ip([203, 0, 113, 7].into()), port, Network::Udp);
        let says = |name: &str| {
            let site = Target::new(TargetAddr::Domain(name.to_owned()), 443, Network::Udp);
            Some(Sniffed {
                protocol: SniffedProtocol::Quic,
                target: Some(SniffedTarget {
                    route_target: site,
                    dial_target: to(443),
                    protocol: SniffingDestination::Quic,
                }),
            })
        };
        let registry = Arc::new(ConnectionRegistry::new());
        let open = |port, sniffed| {
            let said = registry.said(client(port), &to(443), sniffed);
            registry.register_from(None, None, to(443), Origin::default().said(said))
        };
        let known = |client, target: &Target| {
            let said = registry.said(client, target, None)?;
            match said.sniffed.target.unwrap().route_target.addr {
                TargetAddr::Domain(name) => Some(name),
                TargetAddr::Ip(_) => None,
            }
        };
        let kept = || registry.state.lock().unwrap().said.len();

        let first = open(1, says("a.test"));
        let _silent = open(2, None);
        assert_eq!(known(client(1), &to(443)), None, "it lives");
        registry.close(first.id).unwrap();
        assert_eq!(known(client(1), &to(443)).as_deref(), Some("a.test"));
        assert_eq!(known(client(2), &to(443)), None);
        assert_eq!(known(client(1), &to(80)), None);
        assert_eq!(known(None, &to(443)), None);

        // The rest of it is a flow like the first, and closed like it.
        let rest = open(1, None);
        assert_eq!(kept(), 0);
        assert_eq!(registry.close_all(), 2);
        assert_eq!(known(client(1), &to(443)).as_deref(), Some("a.test"));
        assert_eq!(kept(), 1, "of the silent one there is nothing to keep");
        drop(rest);

        // Another connection of that port says another name, and ends.
        drop(open(1, says("b.test")));
        assert_eq!(known(client(1), &to(443)), None);
        // One may still be ending when the next one is there.
        let _two = [open(1, says("a.test")), open(1, says("b.test"))];
        registry.close_all();
        assert_eq!(known(client(1), &to(443)).as_deref(), Some("b.test"));

        // Two clients of whom nobody knows the address are not one.
        let said = registry.said(None, &to(443), says("a.test"));
        let _unknown = registry.register_from(None, None, to(443), Origin::default().said(said));
        assert_eq!(registry.close_all(), 1);
        assert_eq!(known(None, &to(443)), None);

        // So many are kept, and for so long.
        let all: Vec<_> = (0..=SAID as u16)
            .map(|port| open(port, says("c.test")))
            .collect();
        assert_eq!(registry.close_all(), all.len() as u64);
        assert_eq!(kept(), SAID);
        assert_eq!(known(client(0), &to(443)), None, "the oldest");
        assert!(known(client(1), &to(443)).is_some());
        for (at, _) in &mut registry.state.lock().unwrap().said {
            *at -= SAID_FOR;
        }
        assert_eq!(known(client(1), &to(443)), None);
        let _next = registry.register(None, None, target());
        assert_eq!(kept(), 0);
    }

    #[test]
    fn what_ended_is_kept_for_a_host_that_looks_and_not_for_ever() {
        let registry = Arc::new(ConnectionRegistry::new());
        drop(registry.register(None, None, target()));
        assert_eq!(registry.snapshot().ended.len(), 0, "nobody looked");

        for _ in 0..KEPT + 5 {
            drop(registry.register(None, None, target()));
        }
        let ended = registry.snapshot().ended;
        assert_eq!(ended.len(), KEPT);
        assert!(ended.iter().all(|info| info.ended_unix_ms.is_some()));
        assert!(ended.windows(2).all(|pair| pair[0].id < pair[1].id));

        // The host closed its page half a minute ago.
        registry.state.lock().unwrap().looked =
            std::time::Instant::now().checked_sub(super::LOOKS_FOR);
        drop(registry.register(None, None, target()));
        assert!(registry.state.lock().unwrap().ended.is_empty());
    }
}
