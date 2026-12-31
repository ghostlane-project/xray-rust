use ghostlane_atomic64::AtomicU64;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::sync::Notify;
use xray_routing::{Network, Target};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub revision: u64,
    pub connections: Vec<ConnectionInfo>,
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
    info: ConnectionInfo,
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

#[derive(Debug, Default)]
struct ConnectionRegistryState {
    revision: u64,
    active: BTreeMap<ConnectionId, ConnectionEntry>,
    accounting: BTreeMap<Option<String>, OutboundAccounting>,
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

    pub fn snapshot(&self) -> ConnectionSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ConnectionSnapshot {
            revision: state.revision,
            connections: state
                .active
                .values()
                .map(|entry| entry.info.clone())
                .collect(),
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

    pub fn close(&self, id: ConnectionId) -> Result<u64, ConnectionCloseError> {
        let close = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = state.active.get_mut(&id) else {
                return Err(ConnectionCloseError::NotFound(id.get()));
            };
            entry.host_close_requested = true;
            let close = entry.close.0.clone();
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
        let closes = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let closes = state
                .active
                .values_mut()
                .filter(|entry| !entry.host_close_requested)
                .map(|entry| {
                    entry.host_close_requested = true;
                    entry.close.0.clone()
                })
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

    pub(crate) fn register(
        self: &Arc<Self>,
        inbound_tag: Option<String>,
        outbound_tag: Option<String>,
        target: Target,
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
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active.insert(
            id,
            ConnectionEntry {
                info,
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
        drop(state);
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
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use xray_routing::{Network, Target, TargetAddr};

    use super::{ConnectionCloseError, ConnectionRegistry, ConnectionState};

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
}
