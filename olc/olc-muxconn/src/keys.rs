//! The keys of one join's lanes (`internal/muxconn/session.go`, the client's
//! half): the room key's set until a welcome agreed on a session, that
//! session's set from then on.
//!
//! From the switch on everything is sealed under the session's keys, and
//! nothing else is taken, on any lane, so somebody else who holds the room key
//! cannot put a record into the session or end it. Nothing the session needs
//! is lost by that: under the room key the server sends the one answer this
//! switch follows. It switches when it has a record of ours under the
//! session's keys, and what it may have sent before is a keepalive or a
//! window update, which the next one repeats.
//!
//! No datagram goes or comes before the welcome has said what the session
//! runs on.
//!
//! A record with nothing in it says the sender has switched ([`marker`]). A
//! one-byte record `00` under the keys of the session being left, sent right
//! before a record that opens a stream, says this client has left it: how a
//! server that still holds that session tells its client back from anybody
//! else with the room key.
//!
//! [`marker`]: LinkKeys::marker

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use olc_wire::record::{KeySet, Lane, OpenError, SealError, WIRE_OVERHEAD};

use crate::scan;

/// The whole of the record sent under the keys being left.
const FAREWELL: [u8; 1] = [0];

/// The keys the lanes of one join seal and open with.
#[derive(Debug)]
pub struct LinkKeys {
    room: Arc<KeySet>,
    /// Set by the welcome; None in it leaves the session on the room key.
    adopted: OnceLock<Option<Arc<KeySet>>>,
    /// The lane the hello goes on, and the keys of the session before this
    /// join, until a session is adopted.
    leaving: Mutex<Option<(Lane, KeySet)>>,
}

impl LinkKeys {
    /// The keys of a join: the room key's `set`, and no session yet.
    #[must_use]
    pub fn room(set: Arc<KeySet>) -> Arc<Self> {
        Arc::new(Self {
            room: set,
            adopted: OnceLock::new(),
            leaving: Mutex::new(None),
        })
    }

    /// What the welcome agreed on: from here on the lanes run on the
    /// session's keys alone. None, from a server that offered none, leaves
    /// them on the room key. Either way there is no session to say farewell to
    /// any more. A join adopts once.
    pub fn adopt(&self, session: Option<Arc<KeySet>>) {
        *self.leaving() = None;
        let _ = self.adopted.set(session);
    }

    fn session(&self) -> Option<&KeySet> {
        self.adopted.get()?.as_deref()
    }

    /// Whether the welcome has come, so that a datagram may go.
    #[must_use]
    pub fn answered(&self) -> bool {
        self.adopted.get().is_some()
    }

    /// Whether the lanes run on a session's own keys.
    #[must_use]
    pub fn switched(&self) -> bool {
        self.session().is_some()
    }

    /// What the lanes seal under now.
    #[must_use]
    pub fn sending(&self) -> &KeySet {
        self.session().unwrap_or(&self.room)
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
        self.session()?.seal_into(lane, &[], &mut record).ok()?;
        Some(record)
    }

    /// Has every stream open sent on `lane` from now on preceded by a
    /// farewell under the keys of `previous`, until a session is adopted. The
    /// farewell goes under a sender prefix of its own: the ones that session
    /// ran under would tie this join to it.
    pub fn set_leaving(&self, lane: Lane, previous: &KeySet) {
        *self.leaving() = Some((lane, previous.renewed()));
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
    /// As [`KeySet::open_in_place`]; a room-key record after the switch, and a
    /// datagram before the welcome, is [`OpenError::Authentication`].
    pub fn open_in_place<'r>(
        &self,
        lane: Lane,
        record: &'r mut [u8],
    ) -> Result<&'r mut [u8], OpenError> {
        let Some(session) = self.session() else {
            if lane == Lane::Udp && !self.answered() {
                return Err(OpenError::Authentication);
            }
            return self.room.open_in_place(lane, record);
        };
        let plaintext = session.open_in_place(lane, record)?;
        Ok(if *plaintext == FAREWELL {
            &mut []
        } else {
            plaintext
        })
    }

    fn leaving(&self) -> std::sync::MutexGuard<'_, Option<(Lane, KeySet)>> {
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
    fn no_lane_takes_the_room_key_once_a_session_is_adopted() {
        let e = ends();
        for lane in Lane::ALL {
            for plaintext in [&SYN[..], &PSH, b"d"] {
                let record = sealed(&e.server_room, lane, plaintext);
                assert_eq!(taken(&e.ours, lane, record), None, "{lane:?}");
            }
            let record = sealed(&e.server, lane, &PSH);
            assert_eq!(taken(&e.ours, lane, record), Some(PSH.to_vec()), "{lane:?}");
        }
        let marker = sealed(&e.server, Lane::Control, &[]);
        assert_eq!(taken(&e.ours, Lane::Control, marker), Some(Vec::new()));
    }

    #[test]
    fn a_datagram_needs_a_session() {
        let server = KeySet::new(&PSK, Role::Server).unwrap();
        let ours = LinkKeys::room(Arc::new(KeySet::new(&PSK, Role::Client).unwrap()));
        // The hello and its answer go under the room key; no datagram does
        // before the welcome has said what the session runs on.
        assert!(taken(&ours, Lane::Data, sealed(&server, Lane::Data, &PSH)).is_some());
        assert_eq!(
            taken(&ours, Lane::Udp, sealed(&server, Lane::Udp, b"d")),
            None
        );
        // With a server of an earlier release that is the room key.
        ours.adopt(None);
        let record = sealed(&server, Lane::Udp, b"d");
        assert_eq!(taken(&ours, Lane::Udp, record), Some(b"d".to_vec()));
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
        next.set_leaving(Lane::Control, &previous);
        assert!(next.farewell(Lane::Control, &PSH).is_none());
        assert!(next.farewell(Lane::Data, &SYN).is_none());
        let mut bye = next.farewell(Lane::Control, &SYN).unwrap();
        // Under a prefix of this join's own: the ones the session ran under
        // would tie the two joins together.
        assert_ne!(bye[12..28], previous.prefix(Lane::Control));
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
        for lane in [Lane::Data, Lane::Control] {
            let record = sealed(&server, lane, &SYN);
            assert_eq!(taken(&ours, lane, record), Some(SYN.to_vec()));
        }
        ours.set_leaving(Lane::Data, &server.session(&[1; 32], &[2; 32]).unwrap());
        ours.adopt(None);
        assert!(ours.farewell(Lane::Data, &SYN).is_none());
        assert!(!ours.switched());
    }
}
