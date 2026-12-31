// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from the olcRTC engine (internal/engine/goolom).

//! The signalling's messages: JSON objects with a `uid` and one key that
//! says what they are. What goes out is written as the Go engine writes it;
//! what comes in is read key by key, every string and list bounded.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

use crate::{MAX_ICE_SERVERS, MAX_ICE_TEXT, MAX_ICE_URLS, MAX_SDP};

/// The SFU's peer connections, as candidates name them.
pub const SUBSCRIBER: &str = "SUBSCRIBER";
/// See [`SUBSCRIBER`].
pub const PUBLISHER: &str = "PUBLISHER";
/// The video slots asked for (`sendSetSlots`): the SFU forwards only as many
/// videos as there are slots.
pub const SLOTS: usize = 8;

/// What the web client says it can do (`goolomCapabilitiesOffer`).
const CAPABILITIES: &str = include_str!("capabilities.json");

fn text(mut m: Value, uid: &str) -> String {
    m["uid"] = Value::String(uid.to_owned());
    m.to_string()
}

fn fresh(m: Value) -> String {
    text(m, &uuid::Uuid::new_v4().to_string())
}

/// What the hello says of the guest.
#[derive(Clone, Copy)]
pub struct Hello<'a> {
    /// The display name.
    pub name: &'a str,
    /// The guest's peer id.
    pub peer_id: &'a str,
    /// The room.
    pub room_id: &'a str,
    /// The words that let the guest in.
    pub credentials: &'a str,
}

/// `sendHello`.
#[must_use]
pub fn hello(h: Hello<'_>) -> String {
    let capabilities: Value = serde_json::from_str(CAPABILITIES).unwrap_or_default();
    let participant = json!({"name": h.name, "role": "SPEAKER", "description": ""});
    let mut meta = participant.clone();
    meta["sendAudio"] = json!(false);
    meta["sendVideo"] = json!(true);
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    fresh(json!({"hello": {
        "participantMeta": meta,
        "participantAttributes": participant,
        "sendAudio": false,
        "sendVideo": true,
        "sendSharing": false,
        "participantId": h.peer_id,
        "roomId": h.room_id,
        "serviceName": "telemost",
        "credentials": h.credentials,
        "capabilitiesOffer": capabilities,
        "sdkInfo": {
            "implementation": "browser",
            "version": "5.27.0",
            "userAgent": crate::auth::USER_AGENT,
            "hwConcurrency": cpus,
        },
        "sdkInitializationId": uuid::Uuid::new_v4().to_string(),
        "disablePublisher": false,
        "disableSubscriber": false,
        "disableSubscriberAudio": true,
    }}))
}

/// The acknowledgement of the message `uid`.
#[must_use]
pub fn ack(uid: &str) -> String {
    text(json!({"ack": {"status": {"code": "OK"}}}), uid)
}

/// The answer to the SFU's ping `uid`.
#[must_use]
pub fn pong(uid: &str) -> String {
    text(json!({"pong": {}}), uid)
}

/// The signalling's own ping.
#[must_use]
pub fn ping() -> String {
    fresh(json!({"ping": {}}))
}

/// The goodbye, under `uid` so its acknowledgement can be waited for.
#[must_use]
pub fn leave(uid: &str) -> String {
    text(json!({"leave": {}}), uid)
}

/// The answer to the subscriber's offer number `pc_seq`.
#[must_use]
pub fn subscriber_answer(pc_seq: i64, sdp: &str) -> String {
    fresh(json!({"subscriberSdpAnswer": {"pcSeq": pc_seq, "sdp": sdp}}))
}

/// `sendSetSlots`.
#[must_use]
pub fn set_slots() -> String {
    let slots = vec![json!({"width": 1280, "height": 720}); SLOTS];
    fresh(json!({"setSlots": {
        "slots": slots,
        "audioSlotsCount": 0,
        "key": 1,
        "shutdownAllVideo": null,
        "withSelfView": false,
        "selfViewVisibility": "ON_LOADING_THEN_SHOW",
        "gridConfig": {},
    }}))
}

/// The publisher's offer, with its one video track.
#[must_use]
pub fn publisher_offer(sdp: &str, mid: &str, label: &str) -> String {
    fresh(json!({"publisherSdpOffer": {
        "pcSeq": 1,
        "sdp": sdp,
        "tracks": [{
            "mid": mid,
            "transceiverMid": mid,
            "kind": "VIDEO",
            "priority": 0,
            "label": label,
            "codecs": {},
            "groupId": 1,
            "description": "",
        }],
    }}))
}

/// One of our candidates.
#[must_use]
pub fn candidate(line: &str, target: &str) -> String {
    fresh(json!({"webrtcIceCandidate": {
        "candidate": line,
        "sdpMid": "0",
        "sdpMlineIndex": 0,
        "target": target,
        "pcSeq": 1,
    }}))
}

/// An ICE server of the hello.
#[derive(Clone, PartialEq, Eq)]
pub struct IceServer {
    /// Its URLs.
    pub urls: Vec<String>,
    /// A TURN server's user.
    pub username: String,
    /// A TURN server's password.
    pub credential: String,
}

/// Where telemetry goes, when the server names a place that may be sent to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Telemetry {
    /// An absolute `https` URL.
    pub endpoint: String,
    /// The cadence.
    pub interval: std::time::Duration,
}

/// What one message of the SFU asks for.
#[derive(Debug, Default)]
pub struct Message<'a> {
    /// Its id; empty when it has none, or one too long to answer.
    pub uid: &'a str,
    /// It acknowledges one of ours.
    pub ack: bool,
    /// It is the server's hello.
    pub server_hello: Option<&'a Value>,
    /// It is to be acknowledged.
    pub acked: bool,
    /// It is a ping.
    pub ping: bool,
    /// The call is over.
    pub ended: bool,
    /// The subscriber's offer: its number and its description.
    pub offer: Option<(i64, &'a str)>,
    /// The publisher's answer.
    pub answer: Option<&'a str>,
    /// A candidate: its line and whether it is the publisher's.
    pub candidate: Option<(&'a str, bool)>,
}

/// The keys that are acknowledged and otherwise not read.
const ACKED: &[&str] = &[
    "updateDescription",
    "upsertDescription",
    "removeDescription",
    "slotsConfig",
    "slotsMeta",
    "vadActivity",
    "pong",
];
const END_KEYS: &[&str] = &[
    "conferenceClosed",
    "conferenceEnded",
    "roomClosed",
    "roomEnded",
    "callEnded",
];

/// What is kept of a part of a message.
#[derive(Clone, Copy)]
enum Keep {
    /// That it is there.
    Mark,
    /// A string, a number or a word; a list or an object is only marked.
    Plain,
    /// The first of a list, or the one thing in its place.
    List(usize, &'static Keep),
    /// These parts of an object; anything else is only marked.
    Parts(&'static [(&'static str, Keep)]),
    /// A message: its parts, and each key of [`ACKED`] and [`END_KEYS`].
    Message,
}

const PLAIN_LIST: Keep = Keep::List(MAX_ICE_URLS, &Keep::Plain);
const ICE_SERVER: Keep = Keep::Parts(&[
    ("urls", PLAIN_LIST),
    ("username", Keep::Plain),
    ("credential", Keep::Plain),
]);
const STATE: Keep = Keep::Parts(&[("state", Keep::Plain)]);
/// All that [`read`], [`ice_servers`] and the telemetry look at.
const PARTS: &[(&str, Keep)] = &[
    ("uid", Keep::Plain),
    ("ack", Keep::Mark),
    ("ping", Keep::Mark),
    (
        "serverHello",
        Keep::Parts(&[
            (
                "rtcConfiguration",
                Keep::Parts(&[("iceServers", Keep::List(MAX_ICE_SERVERS, &ICE_SERVER))]),
            ),
            (
                "telemetryConfiguration",
                Keep::Parts(&[
                    ("logEndpoint", Keep::Plain),
                    ("endpoint", Keep::Plain),
                    ("url", Keep::Plain),
                    ("sendingInterval", Keep::Plain),
                ]),
            ),
        ]),
    ),
    (
        "subscriberSdpOffer",
        Keep::Parts(&[("pcSeq", Keep::Plain), ("sdp", Keep::Plain)]),
    ),
    ("publisherSdpAnswer", Keep::Parts(&[("sdp", Keep::Plain)])),
    (
        "webrtcIceCandidate",
        Keep::Parts(&[("candidate", Keep::Plain), ("target", Keep::Plain)]),
    ),
    ("conference", STATE),
    ("conferenceState", STATE),
];

impl Keep {
    /// What is kept of the part `key`, when it is kept at all.
    fn part(self, key: &str) -> Option<Keep> {
        let among = |parts: &[(&str, Keep)]| parts.iter().find(|(k, _)| *k == key).map(|(_, k)| *k);
        match self {
            Self::Parts(parts) => among(parts),
            Self::Message => among(PARTS).or_else(|| {
                let marked = ACKED.contains(&key) || END_KEYS.contains(&key);
                marked.then_some(Self::Mark)
            }),
            _ => None,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Keep {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Value, D::Error> {
        match self {
            Self::Mark => from
                .deserialize_ignored_any(IgnoredAny)
                .map(|_| Value::Null),
            _ => from.deserialize_any(self),
        }
    }
}

impl<'de> Visitor<'de> for Keep {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a part of a message")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Value, A::Error> {
        let Self::List(most, each) = self else {
            while list.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(Value::Null);
        };
        let mut kept = Vec::new();
        while kept.len() < most {
            match list.next_element_seed(*each)? {
                Some(one) => kept.push(one),
                None => return Ok(kept.into()),
            }
        }
        while list.next_element::<IgnoredAny>()?.is_some() {}
        Ok(kept.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        let mut kept = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            match self.part(&key) {
                Some(part) => {
                    kept.insert(key, object.next_value_seed(part)?);
                }
                None => {
                    object.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(match self {
            Self::Parts(_) | Self::Message => kept.into(),
            _ => Value::Null,
        })
    }
}

/// Parses one message and keeps what is read of it. The rest is passed over:
/// a message of small objects is a hundred times its text once it is held.
/// `None` when it is not JSON.
#[must_use]
pub fn parse(text: &str) -> Option<Value> {
    let mut from = serde_json::Deserializer::from_str(text);
    let message = Keep::Message.deserialize(&mut from).ok()?;
    from.end().ok()?;
    Some(message)
}

fn ended(m: &Value) -> bool {
    END_KEYS.iter().any(|k| m.get(k).is_some())
        || ["conference", "conferenceState"].iter().any(|k| {
            m.get(k)
                .and_then(|c| c.get("state"))
                .and_then(Value::as_str)
                .is_some_and(|s| {
                    ["closed", "ended", "finished", "terminated"]
                        .iter()
                        .any(|e| s.eq_ignore_ascii_case(e))
                })
        })
}

fn sdp(m: &Value) -> Option<&str> {
    m.get("sdp")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= MAX_SDP)
}

/// Reads one message. A part of the wrong shape or too long is not there.
#[must_use]
pub fn read(m: &Value) -> Message<'_> {
    let uid = m
        .get("uid")
        .and_then(Value::as_str)
        .filter(|u| u.len() <= MAX_ICE_TEXT)
        .unwrap_or("");
    let offer = m.get("subscriberSdpOffer").and_then(|o| {
        let seq = o.get("pcSeq").and_then(Value::as_i64).unwrap_or(0);
        Some((seq, sdp(o)?))
    });
    let candidate = m.get("webrtcIceCandidate").and_then(|c| {
        let line = c.get("candidate")?.as_str()?;
        // As Go: a line with fewer than eight words is no candidate.
        if line.len() > MAX_ICE_TEXT || line.split_whitespace().count() < 8 {
            return None;
        }
        match c.get("target")?.as_str()? {
            SUBSCRIBER => Some((line, false)),
            PUBLISHER => Some((line, true)),
            _ => None,
        }
    });
    Message {
        uid,
        ack: m.get("ack").is_some(),
        server_hello: m.get("serverHello").filter(|h| h.is_object()),
        acked: ACKED.iter().any(|k| m.get(k).is_some()),
        ping: m.get("ping").is_some(),
        ended: ended(m),
        offer,
        answer: m.get("publisherSdpAnswer").and_then(sdp),
        candidate,
    }
}

fn bounded_text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .filter(|s| s.len() <= MAX_ICE_TEXT)
        .unwrap_or("")
        .to_owned()
}

/// `applyServerHelloConfig`: the hello's ICE servers, a TURN one only with
/// its credentials.
#[must_use]
pub fn ice_servers(hello: &Value) -> Vec<IceServer> {
    let listed = hello
        .get("rtcConfiguration")
        .and_then(|c| c.get("iceServers"))
        .and_then(Value::as_array);
    let mut out = Vec::new();
    for s in listed.into_iter().flatten().take(MAX_ICE_SERVERS) {
        let urls: Vec<String> = match s.get("urls") {
            Some(Value::Array(urls)) => urls.iter().take(MAX_ICE_URLS).collect(),
            Some(one) => vec![one],
            None => vec![],
        }
        .into_iter()
        .map(|u| bounded_text(Some(u)))
        .filter(|u| !u.is_empty())
        .collect();
        if !urls.is_empty() {
            out.push(IceServer {
                urls,
                username: bounded_text(s.get("username")),
                credential: bounded_text(s.get("credential")),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn the_slots_and_the_answers_are_the_engines() {
        let slots = parse(&set_slots());
        let body = &slots["setSlots"];
        assert_eq!(body["slots"].as_array().unwrap().len(), 8);
        assert_eq!(body["slots"][0], json!({"width": 1280, "height": 720}));
        assert_eq!(body["shutdownAllVideo"], Value::Null);
        assert_eq!(body["selfViewVisibility"], "ON_LOADING_THEN_SHOW");
        assert_eq!(
            parse(&ack("a")),
            json!({"uid": "a", "ack": {"status": {"code": "OK"}}})
        );
        assert_eq!(parse(&pong("b")), json!({"uid": "b", "pong": {}}));
        assert!(uuid::Uuid::parse_str(parse(&ping())["uid"].as_str().unwrap()).is_ok());
        let c = parse(&candidate("candidate:x", PUBLISHER));
        assert_eq!(c["webrtcIceCandidate"]["target"], "PUBLISHER");
        assert_eq!(c["webrtcIceCandidate"]["pcSeq"], 1);
    }

    #[test]
    fn what_is_read_of_a_message_is_all_that_is_kept_of_it() {
        let read_of = json!({
            "uid": "u", "ack": {"status": {"code": "OK"}}, "ping": {}, "vadActivity": {"a": [1]},
            "serverHello": {
                "rtcConfiguration": {"iceServers": [
                    {"urls": ["turn:192.0.2.1:1", "turn:192.0.2.1:2"], "username": "n", "credential": "c"},
                    {"urls": "stun:192.0.2.2:3478"},
                ]},
                "telemetryConfiguration": {"logEndpoint": "https://example.com/l", "sendingInterval": 2.5},
            },
            "subscriberSdpOffer": {"pcSeq": 7, "sdp": "v=0"},
            "publisherSdpAnswer": {"sdp": "v=0"},
            "webrtcIceCandidate": {"candidate": "a b c d e f g h", "target": "PUBLISHER"},
            "conference": {"state": "active"}, "roomClosed": null,
        });
        let kept = super::parse(&read_of.to_string()).unwrap();
        assert_eq!(format!("{:?}", read(&kept)), {
            // As the whole message reads, but for what was passed over.
            let mut whole = read_of.clone();
            for mark in ["ack", "ping", "vadActivity"] {
                whole[mark] = Value::Null;
            }
            assert_eq!(kept, whole);
            format!("{:?}", read(&whole))
        });
        assert_eq!(
            ice_servers(&kept["serverHello"]).len(),
            ice_servers(&read_of["serverHello"]).len()
        );

        // Half a megabyte that would be tens of megabytes.
        let many = vec![r#"{"":0}"#; 70_000].join(",");
        for (text, want) in [
            (
                format!(r#"{{"uid":"u","x":[{many}]}}"#),
                json!({"uid": "u"}),
            ),
            (format!(r#"{{"uid":[{many}]}}"#), json!({"uid": null})),
            (
                format!(r#"{{"serverHello":{{"x":[{many}]}}}}"#),
                json!({"serverHello": {}}),
            ),
            (
                format!(r#"{{"serverHello":{{"rtcConfiguration":{{"iceServers":[{many}]}}}}}}"#),
                json!({"serverHello": {"rtcConfiguration": {"iceServers": vec![json!({}); MAX_ICE_SERVERS]}}}),
            ),
            (format!(r#"{{"ping":[{many}]}}"#), json!({"ping": null})),
            (format!("[{many}]"), Value::Null),
        ] {
            assert_eq!(super::parse(&text), Some(want));
        }
        for bad in ["", "{", r#"{"x":[1,}"#, r#"{"uid":"u"} more"#, "made-up"] {
            assert_eq!(super::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_message_is_read_key_by_key_and_bounded() {
        for key in ACKED {
            assert!(read(&json!({"uid": "u", (*key): {}})).acked, "{key}");
        }
        for key in END_KEYS {
            assert!(read(&json!({(*key): {}})).ended, "{key}");
        }
        assert!(read(&json!({"conferenceState": {"state": "Terminated"}})).ended);
        assert!(!read(&json!({"conference": {"state": "active"}})).ended);
        let long = "s".repeat(MAX_SDP + 1);
        let m = json!({"subscriberSdpOffer": {"sdp": long, "pcSeq": 1}});
        assert!(read(&m).offer.is_none());
        let m = json!({"publisherSdpAnswer": {"sdp": long}});
        assert!(read(&m).answer.is_none());
        let line = "candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host";
        let m = json!({"webrtcIceCandidate": {"candidate": line, "target": "PUBLISHER"}});
        assert_eq!(read(&m).candidate, Some((line, true)));
        for bad in [
            json!({"candidate": "candidate:1 1 udp", "target": "PUBLISHER"}),
            json!({"candidate": line, "target": "OTHER"}),
            json!({"candidate": "a ".repeat(MAX_ICE_TEXT), "target": "SUBSCRIBER"}),
        ] {
            assert!(read(&json!({"webrtcIceCandidate": bad}))
                .candidate
                .is_none());
        }
        let m = json!({"uid": "u".repeat(MAX_ICE_TEXT + 1), "ping": {}});
        assert_eq!(read(&m).uid, "");
    }

    #[test]
    fn a_turn_server_keeps_its_credentials_and_the_list_is_bounded() {
        let hello = json!({"rtcConfiguration": {"iceServers": [
            {"urls": ["turn:192.0.2.1:3478"], "username": "made-up", "credential": "made-up-too"},
            {"urls": "stun:192.0.2.2:3478"},
            {"urls": []},
        ]}});
        let got = ice_servers(&hello);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].username, "made-up");
        assert_eq!(got[0].credential, "made-up-too");
        assert_eq!(got[1].urls, ["stun:192.0.2.2:3478"]);
        let many = vec![json!({"urls": vec!["turn:192.0.2.1:1"; 100]}); 100];
        let got = ice_servers(&json!({"rtcConfiguration": {"iceServers": many}}));
        assert_eq!(got.len(), MAX_ICE_SERVERS);
        assert_eq!(got[0].urls.len(), MAX_ICE_URLS);
    }
}
