use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ghostlane_atomic64::AtomicU64;
use tokio::sync::{mpsc, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use xray_proxy::tuic::{decode_packet, fragment_packet, Packet, Reassembler, ReassemblyLimits};
use xray_routing::{Network, Target};

use super::client::{packet_command, send_command, Shared, Verdict};
use super::{TuicClient, TuicError, TuicUdpRelayMode};
use crate::hysteria::udp::Activity;
use crate::hysteria::HysteriaLimits;

pub struct TuicDatagram {
    pub source: Target,
    pub payload: Vec<u8>,
}

struct Queued {
    packet: TuicDatagram,
    _bytes: OwnedSemaphorePermit,
}

struct RetryDelivery {
    sender: mpsc::Sender<Queued>,
    queued: Queued,
}

struct Sink {
    sender: mpsc::Sender<Queued>,
    activity: Arc<Activity>,
}

struct Entries {
    closed: bool,
    next_id: u16,
    sessions: HashMap<u16, Sink>,
    reassembly: Reassembler,
}

/// The connection's UDP associations and what arrives for them.
pub(super) struct Registry {
    entries: Mutex<Entries>,
    queued_bytes: Arc<Semaphore>,
    limits: HysteriaLimits,
    epoch: Instant,
    evicted: AtomicU64,
    /// Associations that are done, for the server to drop.
    dissociated: mpsc::UnboundedSender<u16>,
}

impl Registry {
    pub fn new(limits: HysteriaLimits, dissociated: mpsc::UnboundedSender<u16>) -> Self {
        Self {
            entries: Mutex::new(Entries {
                closed: false,
                next_id: 0,
                sessions: HashMap::new(),
                reassembly: Reassembler::new(ReassemblyLimits {
                    payload: limits.udp_payload_bytes,
                    timeout: limits.fragment_timeout,
                    ..ReassemblyLimits::default()
                }),
            }),
            queued_bytes: Arc::new(Semaphore::new(limits.udp_queue_bytes)),
            limits,
            epoch: Instant::now(),
            evicted: AtomicU64::new(0),
            dissociated,
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn tick(&self) -> u64 {
        // Saturates far below `Activity::EVICTED` for any real connection.
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(Activity::EVICTED - 1)
            .min(Activity::EVICTED - 1)
    }

    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.entries().sessions.len()
    }

    pub fn has_partial(&self) -> bool {
        self.entries().reassembly.buffered_packets() > 0
    }

    pub fn expire(&self) {
        self.entries().reassembly.expire(Instant::now());
    }

    pub fn close(&self) {
        let mut entries = self.entries();
        entries.closed = true;
        entries.sessions.clear();
        entries.reassembly = Reassembler::new(ReassemblyLimits::default());
        self.queued_bytes.close();
    }

    fn register(&self) -> Result<(u16, mpsc::Receiver<Queued>, Arc<Activity>), TuicError> {
        let mut entries = self.entries();
        if entries.closed {
            return Err(TuicError::Closed);
        }
        if entries.sessions.len() >= self.limits.max_udp_sessions {
            // UDP has no close: a flow whose client is done keeps its session
            // until the runtime's idle timeout. At the cap the least recently
            // active one closes, as in a NAT table.
            let oldest = entries
                .sessions
                .iter()
                .min_by_key(|(id, sink)| (sink.activity.at(), **id))
                .map(|(id, _)| *id);
            if let Some(id) = oldest {
                if let Some(sink) = entries.sessions.remove(&id) {
                    sink.activity.evict();
                    entries.reassembly.remove_association(id);
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // Ids come round after 65,536 sessions, past the live ones.
        let mut id = entries.next_id;
        while entries.sessions.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        entries.next_id = id.wrapping_add(1);
        let (sender, receiver) = mpsc::channel(self.limits.udp_queue_packets);
        let activity = Arc::new(Activity::new(self.tick()));
        entries.sessions.insert(
            id,
            Sink {
                sender,
                activity: Arc::clone(&activity),
            },
        );
        Ok((id, receiver, activity))
    }

    /// Forgets a session that has gone. An evicted one's id may have been
    /// taken again, which `activity` tells apart.
    fn remove(&self, id: u16, activity: &Arc<Activity>) {
        let mut entries = self.entries();
        if entries
            .sessions
            .get(&id)
            .is_some_and(|sink| Arc::ptr_eq(&sink.activity, activity))
        {
            entries.sessions.remove(&id);
            entries.reassembly.remove_association(id);
        }
    }

    fn feed(&self, command: &[u8]) -> Option<RetryDelivery> {
        // A heartbeat or another command carries nothing for a session.
        let Ok(Some(packet)) = decode_packet(command) else {
            return None;
        };
        let tick = self.tick();
        let mut entries = self.entries();
        let Entries {
            sessions,
            reassembly,
            ..
        } = &mut *entries;
        // What arrives for an unknown association is dropped before it can
        // take reassembly room.
        let sink = sessions.get(&packet.association)?;
        sink.activity.touch(tick);
        let Ok(Some(whole)) = reassembly.feed(&packet, Instant::now()) else {
            return None;
        };
        let source = super::source(whole.address)?;
        let permit = Arc::clone(&self.queued_bytes)
            .try_acquire_many_owned(whole.payload.len() as u32)
            .ok()?;
        let queued = Queued {
            packet: TuicDatagram {
                source,
                payload: whole.payload,
            },
            _bytes: permit,
        };
        match sink.sender.try_send(queued) {
            Err(mpsc::error::TrySendError::Full(queued)) => Some(RetryDelivery {
                sender: sink.sender.clone(),
                queued,
            }),
            _ => None,
        }
    }

    pub async fn deliver(&self, command: &[u8]) {
        if let Some(retry) = self.feed(command) {
            // A receive batch can fill a small queue before its ready
            // consumer runs: give it a turn, without the lock, then drop.
            tokio::task::yield_now().await;
            let _ = retry.sender.try_send(retry.queued);
        }
    }
}

/// One UDP association: every packet names its own address, so one session
/// reaches any peer and hears from any.
pub struct TuicUdpSession {
    shared: Arc<Shared>,
    id: u16,
    receiver: AsyncMutex<mpsc::Receiver<Queued>>,
    packet_id: AtomicU16,
    activity: Arc<Activity>,
    /// The server knows of the association once a packet has gone out.
    sent: AtomicBool,
}

impl TuicClient {
    /// Opens a UDP session. At `max_udp_sessions` this closes the least
    /// recently active session, whose `recv` then returns `Closed`.
    pub fn open_udp(&self) -> Result<TuicUdpSession, TuicError> {
        if !self.is_live() {
            return Err(TuicError::Closed);
        }
        let (id, receiver, activity) = self.shared.udp.register()?;
        Ok(TuicUdpSession {
            shared: Arc::clone(&self.shared),
            id,
            receiver: AsyncMutex::new(receiver),
            packet_id: AtomicU16::new(0),
            activity,
            sent: AtomicBool::new(false),
        })
    }
}

impl TuicUdpSession {
    pub fn association_id(&self) -> u16 {
        self.id
    }

    pub async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), TuicError> {
        let mut ascii = String::new();
        let address = super::address(target, Network::Udp, &mut ascii)?;
        let shared = &self.shared;
        if payload.len() > shared.limits.udp_payload_bytes {
            return Err(TuicError::DatagramSize);
        }
        if !shared.is_live() || !self.activity.touch(shared.udp.tick()) {
            return Err(TuicError::Closed);
        }
        let packet = Packet {
            association: self.id,
            packet_id: self.packet_id.fetch_add(1, Ordering::Relaxed),
            fragment_total: 1,
            fragment_id: 0,
            address,
            payload,
        };
        timeout(shared.limits.operation_timeout, async {
            match shared.udp_relay {
                TuicUdpRelayMode::Quic => {
                    let command = packet_command(&packet)?;
                    self.keep_early(&command).await;
                    self.sent.store(true, Ordering::Release);
                    send_command(&shared.connection, command).await
                }
                TuicUdpRelayMode::Native => {
                    let limit = shared
                        .connection
                        .max_datagram_size()
                        .ok_or(TuicError::DatagramSend)?;
                    let fragments =
                        fragment_packet(packet, limit).map_err(|_| TuicError::DatagramSize)?;
                    for fragment in fragments {
                        let command = packet_command(&fragment)?;
                        self.keep_early(&command).await;
                        self.sent.store(true, Ordering::Release);
                        shared
                            .connection
                            .send_datagram_wait(command)
                            .await
                            .map_err(|_| TuicError::DatagramSend)?;
                    }
                    Ok(())
                }
            }
        })
        .await
        .map_err(|_| TuicError::Timeout)?
    }

    /// In early data a packet is kept for a server that refuses it; past what
    /// may be kept, it waits for the server's answer instead.
    async fn keep_early(&self, command: &bytes::Bytes) {
        if self.shared.is_early() && !self.shared.early_packets.keep(command) {
            let _ = self
                .shared
                .verdict
                .clone()
                .wait_for(|verdict| *verdict != Verdict::Unknown)
                .await;
        }
    }

    /// Cancel-safe: timing out or dropping this future does not close the
    /// session or discard a packet. Receive has no idle deadline; the runtime
    /// owns flow idle policy and cancellation.
    pub async fn recv(&self) -> Result<TuicDatagram, TuicError> {
        if !self.shared.is_live() {
            return Err(TuicError::Closed);
        }
        let queued = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(TuicError::Closed)?;
        Ok(queued.packet)
    }
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.shared.udp.remove(self.id, &self.activity);
        // An evicted id may be another session's by now: the server is told
        // only about one that is free.
        if self.sent.load(Ordering::Acquire)
            && !self.shared.udp.entries().sessions.contains_key(&self.id)
        {
            let _ = self.shared.udp.dissociated.send(self.id);
        }
    }
}
