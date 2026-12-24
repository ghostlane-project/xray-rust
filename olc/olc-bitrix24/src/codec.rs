// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), its LiveKit JSON client.

//! The media server's signalling frames (`codec.go`): LiveKit's old JSON
//! dialect in text frames, each an object whose one key names the signal.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// `targetPublisher`.
pub(crate) const TARGET_PUBLISHER: &str = "PUBLISHER";
/// `targetSubscriber`.
pub(crate) const TARGET_SUBSCRIBER: &str = "SUBSCRIBER";

/// The longest reason or unknown key kept (`reasonShape`, `keyShape`): a
/// word of the protocol, never anything else a log line could say.
const WORD_MAX: usize = 40;

/// Which of the client's peer connections a candidate belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Publisher,
    Subscriber,
}

impl Target {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Publisher => TARGET_PUBLISHER,
            Self::Subscriber => TARGET_SUBSCRIBER,
        }
    }
}

/// A participant as a join or a roster signal names one.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Member {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) sid: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) identity: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) state: String,
}

/// An ICE server of the join. Its `Debug` shows no value.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
pub(crate) struct IceServer {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) urls: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) username: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) credential: String,
}

impl std::fmt::Debug for IceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceServer")
            .field("urls", &self.urls.len())
            .finish_non_exhaustive()
    }
}

/// What the media server's join says.
#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Join {
    pub(crate) identity: String,
    pub(crate) sid: String,
    pub(crate) others: Vec<Member>,
    pub(crate) ice_servers: Vec<IceServer>,
    /// Seconds; 0 when the join does not say.
    pub(crate) ping_interval: u64,
    pub(crate) ping_timeout: u64,
}

/// One server frame. None of it is printed: no `Debug` outside tests.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Frame {
    Join(Join),
    Offer(String),
    Answer(String),
    /// One remote candidate; `None` on a frame that only ends the queue.
    Trickle {
        target: Target,
        candidate: Option<String>,
        last: bool,
    },
    Update(Vec<Member>),
    Leave(String),
    Pong,
    /// A signal this engine passes over, named when its key is a word.
    Unknown(String),
}

impl Frame {
    /// The kind's word (`kindNames`).
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Join(_) => "join",
            Self::Offer(_) => "offer",
            Self::Answer(_) => "answer",
            Self::Trickle { .. } => "trickle",
            Self::Update(_) => "update",
            Self::Leave(_) => "leave",
            Self::Pong => "pong",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Why a frame could not be read. No text of the frame is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    #[error("bitrix24: a frame is not one signal")]
    Shape,
    #[error("bitrix24: a frame is not one signal: unknown trickle target")]
    Target,
}

fn nullable<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn word(s: String, ok: impl Fn(u8) -> bool) -> String {
    if !s.is_empty() && s.len() <= WORD_MAX && s.bytes().all(ok) {
        s
    } else {
        String::new()
    }
}

fn read<T: serde::de::DeserializeOwned>(body: Value) -> Result<T, FrameError> {
    // serde reads a struct from an array too; the engine does not.
    if !body.is_object() && !body.is_null() {
        return Err(FrameError::Shape);
    }
    serde_json::from_value(body).map_err(|_| FrameError::Shape)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoinBody {
    #[serde(default, deserialize_with = "nullable")]
    participant: Member,
    #[serde(default, deserialize_with = "nullable")]
    other_participants: Vec<Member>,
    #[serde(default, deserialize_with = "nullable")]
    ice_servers: Vec<IceServer>,
    #[serde(default, deserialize_with = "nullable")]
    ping_interval: u64,
    #[serde(default, deserialize_with = "nullable")]
    ping_timeout: u64,
}

#[derive(Deserialize)]
struct Description {
    #[serde(default, deserialize_with = "nullable")]
    sdp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrickleBody {
    #[serde(default, deserialize_with = "nullable")]
    candidate_init: String,
    #[serde(default)]
    target: Option<Value>,
    #[serde(default, rename = "final", deserialize_with = "nullable")]
    last: bool,
}

#[derive(Deserialize)]
struct CandidateInit {
    #[serde(default, deserialize_with = "nullable")]
    candidate: String,
}

/// A participant as the two roster signals name one.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Named {
    #[serde(default, deserialize_with = "nullable")]
    user_id: String,
    #[serde(default, deserialize_with = "nullable")]
    sid: String,
}

fn update(n: Named, state: &str) -> Frame {
    Frame::Update(vec![Member {
        sid: n.sid,
        identity: n.user_id,
        state: state.to_owned(),
    }])
}

fn signal(key: String, body: Value) -> Result<Frame, FrameError> {
    Ok(match key.as_str() {
        "join" => {
            let j: JoinBody = read(body)?;
            Frame::Join(Join {
                identity: j.participant.identity,
                sid: j.participant.sid,
                others: j.other_participants,
                ice_servers: j.ice_servers,
                ping_interval: j.ping_interval,
                ping_timeout: j.ping_timeout,
            })
        }
        "offer" => Frame::Offer(read::<Description>(body)?.sdp),
        "answer" => Frame::Answer(read::<Description>(body)?.sdp),
        "trickle" => {
            let t: TrickleBody = read(body)?;
            let target = match &t.target {
                None => Target::Publisher,
                Some(Value::Number(n)) if n.as_u64() == Some(0) => Target::Publisher,
                Some(Value::Number(n)) if n.as_u64() == Some(1) => Target::Subscriber,
                Some(Value::String(s)) if s == TARGET_PUBLISHER => Target::Publisher,
                Some(Value::String(s)) if s == TARGET_SUBSCRIBER => Target::Subscriber,
                Some(_) => return Err(FrameError::Target),
            };
            let candidate = if t.candidate_init.is_empty() {
                None
            } else {
                let c: CandidateInit =
                    serde_json::from_str(&t.candidate_init).map_err(|_| FrameError::Shape)?;
                Some(c.candidate).filter(|c| !c.is_empty())
            };
            Frame::Trickle {
                target,
                candidate,
                last: t.last,
            }
        }
        "participantJoined" => {
            #[derive(Deserialize)]
            struct Body {
                #[serde(default, deserialize_with = "nullable")]
                participant: Named,
            }
            update(read::<Body>(body)?.participant, "ACTIVE")
        }
        "participantLeft" => update(read(body)?, olc_lkdata::STATE_DISCONNECTED),
        "leave" => {
            #[derive(Deserialize)]
            struct Body {
                #[serde(default, deserialize_with = "nullable")]
                reason: String,
            }
            let reason = read::<Body>(body)?.reason;
            Frame::Leave(word(reason, |b| b.is_ascii_uppercase() || b == b'_'))
        }
        "pongResp" => Frame::Pong,
        _ => Frame::Unknown(word(key, |b| b.is_ascii_alphabetic())),
    })
}

/// Reads one server frame: an object with exactly one key, which names the
/// signal.
pub(crate) fn decode(frame: &[u8]) -> Result<Frame, FrameError> {
    let object: serde_json::Map<String, Value> =
        serde_json::from_slice(frame).map_err(|_| FrameError::Shape)?;
    let mut entries = object.into_iter();
    match (entries.next(), entries.next()) {
        (Some((key, body)), None) => signal(key, body),
        _ => Err(FrameError::Shape),
    }
}

#[derive(Serialize)]
struct Sdp<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    sdp: &'a str,
}

/// Writes a value the way a browser's `JSON.stringify` does. The frames hold
/// strings and numbers only, which cannot fail to encode.
fn encode<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

pub(crate) fn offer(sdp: &str) -> String {
    #[derive(Serialize)]
    struct Out<'a> {
        offer: Sdp<'a>,
    }
    encode(&Out {
        offer: Sdp { kind: "offer", sdp },
    })
}

pub(crate) fn answer(sdp: &str) -> String {
    #[derive(Serialize)]
    struct Out<'a> {
        answer: Sdp<'a>,
    }
    encode(&Out {
        answer: Sdp {
            kind: "answer",
            sdp,
        },
    })
}

/// One local candidate, as pion's `ToJSON` writes the init.
pub(crate) fn trickle(candidate: &str, target: Target) -> String {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Init<'a> {
        candidate: &'a str,
        sdp_mid: &'a str,
        #[serde(rename = "sdpMLineIndex")]
        sdp_mline_index: u16,
        username_fragment: Option<&'a str>,
    }
    let init = encode(&Init {
        candidate,
        sdp_mid: "0",
        sdp_mline_index: 0,
        username_fragment: None,
    });
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body<'a> {
        candidate_init: &'a str,
        target: &'a str,
    }
    #[derive(Serialize)]
    struct Out<'a> {
        trickle: Body<'a>,
    }
    encode(&Out {
        trickle: Body {
            candidate_init: &init,
            target: target.as_str(),
        },
    })
}

pub(crate) fn ping(ms: i64) -> String {
    #[derive(Serialize)]
    struct Body {
        timestamp: i64,
        rtt: u32,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Out {
        ping_req: Body,
    }
    encode(&Out {
        ping_req: Body {
            timestamp: ms,
            rtt: 0,
        },
    })
}

#[cfg(test)]
mod tests {
    //! `codec_test.go` and `vectors_test.go`: the signalling's contract with
    //! the Go engine, whose `testdata/bitrix24_signal.json` is
    //! `bitrix24/signal.json` of the engine pin's vectors, byte for byte
    //! (`olc/interop/regen.sh`).

    use super::*;

    fn vectors() -> Value {
        crate::testing::engine_vectors("signal.json")
    }

    fn members(v: &Value) -> Vec<Member> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .map(|m| serde_json::from_value(m.clone()).unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The Go test's `want` as this decoder's frame.
    fn wanted(want: &Value) -> Frame {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let seconds = |v: &Value| v.as_u64().unwrap() / 1_000_000_000;
        match want["kind"].as_str().unwrap() {
            "join" => {
                let j = &want["join"];
                Frame::Join(Join {
                    identity: text(&j["identity"]),
                    sid: text(&j["sid"]),
                    others: members(&j["others"]),
                    ice_servers: serde_json::from_value(j["iceServers"].clone()).unwrap(),
                    ping_interval: seconds(&j["pingInterval"]),
                    ping_timeout: seconds(&j["pingTimeout"]),
                })
            }
            "offer" => Frame::Offer(text(&want["sdp"]["sdp"])),
            "answer" => Frame::Answer(text(&want["sdp"]["sdp"])),
            "trickle" => {
                let t = &want["trickle"];
                Frame::Trickle {
                    target: if t["target"] == TARGET_SUBSCRIBER {
                        Target::Subscriber
                    } else {
                        Target::Publisher
                    },
                    candidate: t["candidate"]["candidate"].as_str().map(str::to_owned),
                    last: t["final"].as_bool().unwrap(),
                }
            }
            "update" => Frame::Update(members(&want["participants"])),
            "leave" => Frame::Leave(text(&want["reason"])),
            "pong" => Frame::Pong,
            "unknown" => Frame::Unknown(text(&want["key"])),
            other => panic!("a kind the vectors did not have: {other}"),
        }
    }

    #[test]
    fn server_frames_decode_as_the_engines() {
        let file = vectors();
        let rows = file["serverFrames"].as_array().unwrap();
        assert_eq!(rows.len(), 17);
        for row in rows {
            let given = row["in"].as_str().unwrap();
            assert_eq!(
                decode(given.as_bytes()),
                Ok(wanted(&row["want"])),
                "{given}"
            );
        }
        for bad in [
            r#"{"offer":{},"answer":{}}"#,
            "[]",
            "not json",
            "{}",
            r#"{"join":[]}"#,
            r#"{"trickle":{"candidateInit":"{}","target":"OTHER"}}"#,
        ] {
            assert!(decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_frames_are_the_engines_text() {
        let file = vectors();
        let frames = &file["clientFrames"];
        let candidate = "candidate:1 1 udp 2122260223 192.0.2.10 50000 typ host";
        for (name, got) in [
            ("offer", offer("v=0\r\n")),
            ("answer", answer("v=0\r\n")),
            ("trickle", trickle(candidate, Target::Publisher)),
            ("ping", ping(1_700_000_000_000)),
        ] {
            assert_eq!(got, frames[name].as_str().unwrap(), "{name}");
        }
    }
}
