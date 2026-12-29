//! The vectors of a session's own keys and a proven server, written by the Go
//! engine (`internal/handshake/session_vectors_test.go`) and copied to
//! `olc/interop/vectors/session/`.

use olc_wire::handshake::{self, Challenge, HandshakeError, Offer, Reply, ServerKey};
use olc_wire::record::{derive_session_keys, KeySet, Lane, Role};
use serde_json::Value;

fn load() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../interop/vectors/session/v3_session.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("the vectors")).expect("JSON")
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key}"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn array<const N: usize>(v: &Value, key: &str) -> [u8; N] {
    unhex(text(v, key)).try_into().expect("the length")
}

fn offer(v: &Value, pinned: bool) -> Offer {
    let pin = pinned.then(|| ServerKey::from_hex(text(v, "server_key")).expect("a key"));
    Offer::from_parts(
        Challenge::from_bytes(array(v, "challenge")),
        &array(v, "client_private"),
        text(v, "device_id"),
        pin,
    )
    .expect("an offer")
}

#[test]
fn the_hello_is_gos() {
    let v = load();
    let mut out = Vec::new();
    offer(&v, false).encode(&mut out).unwrap();
    assert_eq!(&out[4..], text(&v, "hello").as_bytes());
}

#[test]
fn the_transcript_the_salt_and_the_keys_are_gos() {
    let v = load();
    let signed = handshake::transcript(
        &Challenge::from_bytes(array(&v, "challenge")),
        &array(&v, "client_share"),
        &array(&v, "server_share"),
        text(&v, "session_id"),
        text(&v, "peer_id"),
        text(&v, "device_id"),
    );
    assert_eq!(signed, unhex(text(&v, "transcript")));
    let Ok(Reply::Welcome(w)) = offer(&v, true).read(text(&v, "welcome").as_bytes()) else {
        panic!("the server's welcome")
    };
    let share = w.share.expect("a share");
    assert_eq!(share.shared.as_slice(), unhex(text(&v, "shared")));
    assert_eq!(share.salt.as_slice(), unhex(text(&v, "salt")));
    let keys = derive_session_keys(&share.shared, &array(&v, "room_key"), &share.salt);
    assert_eq!(
        keys.client_to_server.as_slice(),
        unhex(text(&v, "client_to_server_key"))
    );
    assert_eq!(
        keys.server_to_client.as_slice(),
        unhex(text(&v, "server_to_client_key"))
    );
}

#[test]
fn every_welcome_gets_gos_verdict() {
    let v = load();
    for case in v["cases"].as_array().expect("cases") {
        let pinned = case["pinned"].as_bool().expect("pinned");
        let name = format!("{} (pinned {pinned})", text(case, "name"));
        let got = match offer(&v, pinned).read(text(case, "welcome").as_bytes()) {
            Ok(Reply::Welcome(w)) if w.share.is_some() => "session",
            Ok(Reply::Welcome(_)) => "room-key",
            Ok(Reply::PassedOver(e)) => {
                if pinned {
                    assert!(matches!(e, HandshakeError::Unproven(_)), "{name}: {e}");
                }
                "passed-over"
            }
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(got, text(case, "verdict"), "{name}");
    }
}

#[test]
fn the_records_seal_and_open_as_gos() {
    let v = load();
    let Ok(Reply::Welcome(w)) = offer(&v, true).read(text(&v, "welcome").as_bytes()) else {
        panic!("the server's welcome")
    };
    let share = w.share.expect("a share");
    let room: [u8; 32] = array(&v, "room_key");
    for record in v["records"].as_array().expect("records") {
        let (from, to) = match text(record, "direction") {
            "client-to-server" => (Role::Client, Role::Server),
            _ => (Role::Server, Role::Client),
        };
        let lane = Lane::ALL
            .into_iter()
            .find(|l| l.aad() == text(record, "aad").as_bytes())
            .expect("a lane");
        let prefix: [u8; 16] = array(record, "prefix");
        let session = |role| {
            KeySet::new(&room, role)
                .unwrap()
                .session_with_prefixes(&share.shared, &share.salt, [prefix; 3])
                .expect("a room-key set")
        };
        let sealer = session(from);
        sealer.set_last_counter(lane, record["counter"].as_u64().unwrap() - 1);
        let plaintext = unhex(text(record, "plaintext"));
        let mut sealed = Vec::new();
        sealer.seal_into(lane, &plaintext, &mut sealed).unwrap();
        assert_eq!(sealed, unhex(text(record, "record")), "{}", record["what"]);
        assert_eq!(
            session(to).open_in_place(lane, &mut sealed).unwrap(),
            plaintext
        );
    }
}

#[test]
fn a_session_set_gives_no_further_session_and_renewing_changes_the_prefixes() {
    let room = KeySet::new(&[4; 32], Role::Client).unwrap();
    let session = room.session(&[1; 32], &[2; 32]).unwrap();
    assert!(session.session(&[1; 32], &[2; 32]).is_none());
    let renewed = room.renewed();
    for lane in Lane::ALL {
        assert_ne!(renewed.prefix(lane), room.prefix(lane));
    }
    // The replay window is one: what the old set took, the new one refuses.
    let server = KeySet::new(&[4; 32], Role::Server).unwrap();
    let mut record = Vec::new();
    server.seal_into(Lane::Data, b"once", &mut record).unwrap();
    let mut copy = record.clone();
    room.open_in_place(Lane::Data, &mut record).unwrap();
    assert!(renewed.open_in_place(Lane::Data, &mut copy).is_err());
}
