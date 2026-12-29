//! The keys of one join's lanes (`internal/muxconn/session.go`, the client's
//! half): the room key's set until a welcome agreed on a session, that
//! session's set from then on.
//!
//! From the switch on everything is sealed under the session's keys, and what
//! arrives is tried under them first. The server switches when it has a record
//! of ours under them, so what it sent before that is still under the room
//! key: each lane takes room-key records until a session record has opened on
//! it, and none after. One that opens a smux stream is never taken after the
//! switch, and the datagram lane takes none. So somebody else who holds the
//! room key cannot put a record into the session.
//!
//! A record with nothing in it says the sender has switched ([`marker`]). A
//! one-byte record `00` under the keys of the session being left, sent right
//! before a record that opens a stream, says this client has left it: how a
//! server that still holds that session tells its client back from anybody
//! else with the room key.
//!
//! [`marker`]: LinkKeys::marker

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use olc_wire::record::{KeySet, Lane, OpenError, SealError, RECORD_HEADER_SIZE, WIRE_OVERHEAD};

use crate::scan;

/// The whole of the record sent under the keys being left.
const FAREWELL: [u8; 1] = [0];

const fn bit(lane: Lane) -> u8 {
    match lane {
        Lane::Data => 1,
        Lane::Control => 2,
        Lane::Udp => 4,
    }
}

/// The keys the lanes of one join seal and open with.
#[derive(Debug)]
pub struct LinkKeys {
    room: Arc<KeySet>,
    session: OnceLock<Arc<KeySet>>,
    /// Lanes that take no room-key record any more.
    closed: AtomicU8,
    /// The lane the hello goes on, and the keys of the session before this
    /// join, until a session is adopted.
    leaving: Mutex<Option<(Lane, Arc<KeySet>)>>,
}

impl LinkKeys {
    /// The keys of a join: the room key's `set`, and no session yet.
    #[must_use]
    pub fn room(set: Arc<KeySet>) -> Arc<Self> {
        Arc::new(Self {
            room: set,
            session: OnceLock::new(),
            closed: AtomicU8::new(0),
            leaving: Mutex::new(None),
        })
    }

    /// What the welcome agreed on: from here on the lanes seal under the
    /// session's keys, and no datagram is taken under the room key. None, from
    /// a server that offered none, leaves them on the room key. Either way
    /// there is no session to say farewell to any more. A join adopts one
    /// session.
    pub fn adopt(&self, session: Option<Arc<KeySet>>) {
        *self.leaving() = None;
        let Some(session) = session else { return };
        if self.session.set(session).is_ok() {
            self.closed.fetch_or(bit(Lane::Udp), Ordering::AcqRel);
        }
    }

    /// Whether the lanes run on a session's own keys.
    #[must_use]
    pub fn switched(&self) -> bool {
        self.session.get().is_some()
    }

    /// What the lanes seal under now.
    #[must_use]
    pub fn sending(&self) -> &KeySet {
        self.session.get().unwrap_or(&self.room)
    }

    /// Seals `record` in place under [`LinkKeys::sending`].
    ///
    /// # Errors
    /// As [`KeySet::seal_in_place`].
    pub fn seal_in_place(&self, lane: Lane, record: &mut [u8]) -> Result<(), SealError> {
        self.sending().seal_in_place(lane, record)
    }

    /// The switch marker of `lane`, once a session is adopted: nothing before.
    #[must_use]
    pub fn marker(&self, lane: Lane) -> Option<Vec<u8>> {
        let mut record = Vec::with_capacity(WIRE_OVERHEAD);
        self.session.get()?.seal_into(lane, &[], &mut record).ok()?;
        Some(record)
    }

    /// Has every stream open sent on `lane` from now on preceded by a
    /// farewell under `previous`, until a session is adopted.
    pub fn set_leaving(&self, lane: Lane, previous: Arc<KeySet>) {
        *self.leaving() = Some((lane, previous));
    }

    /// The farewell to send right before `plaintext` goes out on `lane`, when
    /// it opens a stream and there is a session to leave.
    #[must_use]
    pub fn farewell(&self, lane: Lane, plaintext: &[u8]) -> Option<Vec<u8>> {
        let leaving = self.leaving();
        let (on, previous) = leaving.as_ref()?;
        if *on != lane || !scan::opened_streams(plaintext).1 {
            return None;
        }
        let mut record = Vec::with_capacity(WIRE_OVERHEAD + FAREWELL.len());
        previous.seal_into(lane, &FAREWELL, &mut record).ok()?;
        Some(record)
    }

    /// Opens `record` in place and returns its plaintext, a slice of it. A
    /// switch marker and a farewell come back empty: nothing to deliver.
    ///
    /// # Errors
    /// As [`KeySet::open_in_place`]; a room-key record the switch refuses is
    /// [`OpenError::Authentication`].
    pub fn open_in_place<'r>(
        &self,
        lane: Lane,
        record: &'r mut [u8],
    ) -> Result<&'r mut [u8], OpenError> {
        let Some(session) = self.session.get() else {
            return self.room.open_in_place(lane, record);
        };
        // A record that fails the tag is left as it was, so the room key can
        // still try it.
        match session.open_in_place(lane, record).map(|p| p.len()) {
            Ok(len) => {
                if self.closed.load(Ordering::Relaxed) & bit(lane) == 0 {
                    self.closed.fetch_or(bit(lane), Ordering::AcqRel);
                }
                let plaintext = &mut record[RECORD_HEADER_SIZE..RECORD_HEADER_SIZE + len];
                let signal = *plaintext == FAREWELL;
                Ok(if signal { &mut [] } else { plaintext })
            }
            Err(OpenError::Authentication)
                if self.closed.load(Ordering::Acquire) & bit(lane) == 0 =>
            {
                let plaintext = self.room.open_in_place(lane, record)?;
                if scan::opened_streams(plaintext).1 {
                    return Err(OpenError::Authentication);
                }
                Ok(plaintext)
            }
            Err(e) => Err(e),
        }
    }

    fn leaving(&self) -> std::sync::MutexGuard<'_, Option<(Lane, Arc<KeySet>)>> {
        self.leaving.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use olc_wire::record::Role;

    use super::*;

    const PSK: [u8; 32] = [7; 32];
    const SYN: [u8; 8] = [2, 0, 0, 0, 3, 0, 0, 0];
    const PSH: [u8; 9] = [2, 2, 1, 0, 3, 0, 0, 0, b'x'];

    struct Ends {
        ours: Arc<LinkKeys>,
        server_room: KeySet,
        server: KeySet,
    }

    fn ends() -> Ends {
        let room = KeySet::new(&PSK, Role::Client).unwrap();
        let server_room = KeySet::new(&PSK, Role::Server).unwrap();
        let server = server_room.session(&[1; 32], &[2; 32]).unwrap();
        let session = Arc::new(room.session(&[1; 32], &[2; 32]).unwrap());
        let ours = LinkKeys::room(Arc::new(room));
        ours.adopt(Some(session));
        Ends {
            ours,
            server_room,
            server,
        }
    }

    fn sealed(keys: &KeySet, lane: Lane, plaintext: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        keys.seal_into(lane, plaintext, &mut record).unwrap();
        record
    }

    fn taken(ours: &LinkKeys, lane: Lane, mut record: Vec<u8>) -> Option<Vec<u8>> {
        ours.open_in_place(lane, &mut record)
            .ok()
            .map(|p| p.to_vec())
    }

    #[test]
    fn each_lane_closes_to_the_room_key_on_its_own() {
        let e = ends();
        let room = |lane, p: &[u8]| sealed(&e.server_room, lane, p);
        // Before anything under the session's keys, what the server sent
        // before it switched still opens, short of a stream open.
        assert_eq!(
            taken(&e.ours, Lane::Data, room(Lane::Data, &PSH)),
            Some(PSH.to_vec())
        );
        assert_eq!(taken(&e.ours, Lane::Data, room(Lane::Data, &SYN)), None);
        // No datagram goes before a session is up.
        assert_eq!(taken(&e.ours, Lane::Udp, room(Lane::Udp, b"d")), None);
        let data = sealed(&e.server, Lane::Data, &PSH);
        assert_eq!(taken(&e.ours, Lane::Data, data), Some(PSH.to_vec()));
        assert_eq!(taken(&e.ours, Lane::Data, room(Lane::Data, &PSH)), None);
        // The control lane has not heard from the session yet.
        assert_eq!(
            taken(&e.ours, Lane::Control, room(Lane::Control, &PSH)),
            Some(PSH.to_vec())
        );
        let marker = sealed(&e.server, Lane::Control, &[]);
        assert_eq!(taken(&e.ours, Lane::Control, marker), Some(Vec::new()));
        assert_eq!(
            taken(&e.ours, Lane::Control, room(Lane::Control, &PSH)),
            None
        );
    }

    #[test]
    fn a_marker_and_a_farewell_carry_nothing_and_go_under_the_right_keys() {
        let e = ends();
        let bye = sealed(&e.server, Lane::Data, &[0]);
        assert_eq!(taken(&e.ours, Lane::Data, bye), Some(Vec::new()));
        let mut marker = e.ours.marker(Lane::Control).unwrap();
        assert!(e
            .server
            .open_in_place(Lane::Control, &mut marker)
            .unwrap()
            .is_empty());

        // The next join says farewell under the keys it leaves, on the
        // hello's lane, ahead of a stream open only.
        let previous = Arc::new(
            KeySet::new(&PSK, Role::Client)
                .unwrap()
                .session(&[1; 32], &[2; 32])
                .unwrap(),
        );
        let next = LinkKeys::room(Arc::new(KeySet::new(&PSK, Role::Client).unwrap()));
        assert!(next.marker(Lane::Data).is_none());
        next.set_leaving(Lane::Control, previous.clone());
        assert!(next.farewell(Lane::Control, &PSH).is_none());
        assert!(next.farewell(Lane::Data, &SYN).is_none());
        let mut bye = next.farewell(Lane::Control, &SYN).unwrap();
        assert_eq!(
            e.server.open_in_place(Lane::Control, &mut bye).unwrap(),
            [0]
        );
        next.adopt(Some(previous));
        assert!(next.farewell(Lane::Control, &SYN).is_none());
    }

    #[test]
    fn a_join_with_no_session_stays_under_the_room_key() {
        let ours = LinkKeys::room(Arc::new(KeySet::new(&PSK, Role::Client).unwrap()));
        let server = KeySet::new(&PSK, Role::Server).unwrap();
        for lane in Lane::ALL {
            let record = sealed(&server, lane, &SYN);
            assert_eq!(taken(&ours, lane, record), Some(SYN.to_vec()));
        }
        ours.set_leaving(
            Lane::Data,
            Arc::new(server.session(&[1; 32], &[2; 32]).unwrap()),
        );
        ours.adopt(None);
        assert!(ours.farewell(Lane::Data, &SYN).is_none());
        assert!(!ours.switched());
    }
}
