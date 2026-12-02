// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The frames of DION's signalling (`internal/engine/dion/signal.go`):
//! JSON-RPC 2.0 without an id. The builders return the frame's text as
//! Go's `json.Marshal` writes it (keys in Go's order, `<`, `>`, `&` and
//! U+2028/9 escaped); [`decode`] reads what the call says.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use zeroize::Zeroizing;

use super::zip;
use crate::offer::{Channel, Transceiver};
use crate::{PRODUCT_VERSION, SUBSCRIPTION_VERSION};

/// `methodConnected`.
pub const CONNECTED: &str = "server:notify:main:connected";
/// `methodYouJoined`.
pub const YOU_JOINED: &str = "server:you_joined";
/// `methodSDPAnswer`.
pub const SDP_ANSWER: &str = "server:sdp_answer";
/// `methodSpeakerJoin`.
pub const SPEAKER_JOINED: &str = "server:speaker_joined";
/// `methodSpeakerLeft`.
pub const SPEAKER_DISCONNECTED: &str = "server:speaker_disconnected";
/// `methodSpeakersRsp`.
pub const SPEAKERS_STATE: &str = "server:response:conf_speakers_state_zip";
/// `methodVideoRsp`.
pub const VIDEO_ANSWER: &str = "server:response:get_video_from_user";
/// `methodScreenRsp`.
pub const SCREEN_ANSWER: &str = "server:response:get_screensharing_from_user";
/// `methodYouKicked`.
pub const YOU_KICKED: &str = "server:you_kicked";
/// `methodScreenOnRsp`.
pub const SCREEN_ON_ANSWER: &str = "server:response:your_screensharing_switch_on";

/// `methodSubscribe`.
pub const SUBSCRIBE: &str = "client:main:request:subscribe:conference";
/// `methodSDPOffer`.
pub const SDP_OFFER: &str = "client:request:media:sdp_offer";
/// `methodCandidates`.
pub const CANDIDATES: &str = "client:request:send_ice_candidates_zip";
/// `methodPCIceStat`.
pub const PC_ICE_STAT: &str = "client:request:pc_ice_stat";
/// `methodClientStat`.
pub const CLIENT_STAT: &str = "client:request:client_stat_zip";
/// `methodSpeakersState`.
pub const SPEAKERS_STATE_REQUEST: &str = "client:request:conf_speakers_state_zip";
/// `methodGetVideo`.
pub const GET_VIDEO: &str = "client:request:get_video_from_user";
/// `methodGetScreen`.
pub const GET_SCREEN: &str = "client:request:get_screensharing_from_user";
/// `methodCamState`.
pub const CAM_STATE: &str = "client:request:cam_state_change";
/// `methodScreenOn`.
pub const SCREEN_ON: &str = "client:request:screensharing_switch_on";
/// `methodScreenQuality`.
pub const SCREEN_QUALITY: &str = "client:request:screensharing_quality_change";
/// `methodScreenOff`.
pub const SCREEN_OFF: &str = "client:request:screensharing_switch_off";

/// The mid of the line the screen share arrives on, as text
/// (`strconv.Itoa(screenRecvMid)`).
const SCREEN_RECV_MID: &str = "14";

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The text is not a JSON object.
    #[error("dion: frame is not a JSON object")]
    NotAnObject,
    /// A known method whose params do not decode.
    #[error("dion: frame params do not decode")]
    Params,
}

/// A frame as the builders write it. The member order is Go's map order
/// (sorted keys).
#[derive(Serialize)]
struct Frame<P: Serialize> {
    jsonrpc: &'static str,
    method: &'static str,
    params: P,
}

/// `json.Marshal`: the JSON text with `<`, `>`, `&` and U+2028/9 written
/// as `\u` escapes (they only occur inside strings).
pub(crate) fn go_json<T: Serialize>(value: &T) -> String {
    let json = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

fn frame<P: Serialize>(method: &'static str, params: P) -> String {
    go_json(&Frame {
        jsonrpc: "2.0",
        method,
        params,
    })
}

/// `sendZip`: the params are the JSON of `v`, zipped, as one string.
fn zipped<T: Serialize>(method: &'static str, v: &T) -> String {
    frame(method, zip::encode(go_json(v).as_bytes()))
}

/// `subscribe`: the join of the conference.
#[must_use]
pub fn subscribe_conference(event_id: &str, session_id: &str) -> String {
    #[derive(Serialize)]
    struct Params<'a> {
        conf_user_session_id: &'a str,
        event_id: &'a str,
        main_user_session_id: Option<()>,
        product_version: &'static str,
        subscription_version: &'static str,
    }
    frame(
        SUBSCRIBE,
        Params {
            conf_user_session_id: session_id,
            event_id,
            main_user_session_id: None,
            product_version: PRODUCT_VERSION,
            subscription_version: SUBSCRIPTION_VERSION,
        },
    )
}

/// `sendOffer`: the offer's text in its zipped envelope, with the lines'
/// descriptors and the channels.
#[must_use]
pub fn sdp_offer(sdp: &str, descriptors: &[Transceiver], channels: &[Channel]) -> String {
    #[derive(Serialize)]
    struct Envelope<'a> {
        r#type: &'static str,
        sdp: &'a str,
    }
    #[derive(Serialize)]
    struct Params<'a> {
        mic_state: bool,
        cam_state: bool,
        noise_suppression_state: bool,
        video_quality: Option<()>,
        screen_sharing_quality: &'static str,
        datachannels: &'a [Channel],
        transceivers: &'a [Transceiver],
        offer: String,
    }
    let envelope = go_json(&Envelope {
        r#type: "offer",
        sdp,
    });
    frame(
        SDP_OFFER,
        Params {
            mic_state: false,
            cam_state: false,
            noise_suppression_state: true,
            video_quality: None,
            screen_sharing_quality: "default",
            datachannels: channels,
            transceivers: descriptors,
            offer: zip::encode(envelope.as_bytes()),
        },
    )
}

/// The browser's `RTCIceCandidateInit` as `sendCandidates` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// The `a=candidate` line's value.
    pub candidate: String,
    /// The mid of the line the candidate belongs to.
    #[serde(rename = "sdpMid")]
    pub sdp_mid: String,
    /// The index of that line.
    #[serde(rename = "sdpMLineIndex")]
    pub sdp_mline_index: u16,
    /// The ICE username fragment of the peer connection the candidate was
    /// gathered by (pion's `ToJSON` names it; Go's `omitempty` leaves an
    /// empty one out).
    #[serde(rename = "usernameFragment", skip_serializing_if = "Option::is_none")]
    pub username_fragment: Option<String>,
}

/// `sendCandidates`: each candidate's JSON in base64, the list zipped.
#[must_use]
pub fn ice_candidates(batch: &[Candidate]) -> String {
    #[derive(Serialize)]
    struct Params {
        candidates: Vec<String>,
    }
    let candidates = batch.iter().map(|c| STANDARD.encode(go_json(c))).collect();
    zipped(CANDIDATES, &Params { candidates })
}

/// `pcIceStat`.
#[must_use]
pub fn pc_ice_stat() -> String {
    #[derive(Serialize)]
    struct Params {
        device: &'static str,
    }
    frame(PC_ICE_STAT, Params { device: "web" })
}

/// A float as Go writes a whole one: without a fraction.
#[allow(clippy::cast_possible_truncation)]
fn go_float<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 9.0e15 {
        // Whole and well inside i64's range.
        return s.serialize_i64(*v as i64);
    }
    s.serialize_f64(*v)
}

/// `clientStatResolution`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatResolution {
    /// Pixels high.
    pub height: i64,
    /// Pixels wide.
    pub width: i64,
}

/// `clientStatRemote`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatRemote {
    /// Jitter, seconds.
    #[serde(serialize_with = "go_float")]
    pub jitter: f64,
    /// Fraction of packets lost.
    #[serde(serialize_with = "go_float")]
    pub fraction_packets_lost: f64,
    /// Packets lost.
    pub packets_lost: i64,
    /// Round trip, seconds.
    #[serde(serialize_with = "go_float")]
    pub rtt: f64,
}

/// `clientStatVideoIn`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatVideoIn {
    /// Bytes received.
    pub bytes_received: i64,
    /// The codec's name.
    pub codec: String,
    /// Whether the line is on.
    pub is_enabled: bool,
    /// Jitter buffer delay.
    #[serde(serialize_with = "go_float")]
    pub jitter_buffer_delay: f64,
    /// Frames the jitter buffer emitted.
    pub jitter_buffer_emitted_count: i64,
    /// Jitter, seconds.
    #[serde(serialize_with = "go_float")]
    pub jitter: f64,
    /// The line's mid.
    pub mid: i64,
    /// Packets lost.
    pub packets_lost: i64,
    /// Packets received.
    pub packets_received: i64,
    /// Frames a second.
    pub framerate: i64,
    /// Freezes.
    pub freeze_count: i64,
    /// The picture's size.
    pub resolution: StatResolution,
    /// The restriction id.
    pub rid: String,
    /// Time frozen.
    pub total_freezes_duration: i64,
    /// The sender's session.
    pub session_id: String,
}

/// `clientStatVideoOut`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatVideoOut {
    /// The line's mid.
    pub mid: i64,
    /// Bytes sent.
    pub bytes_sent: i64,
    /// The codec's name.
    pub codec: String,
    /// Whether the line is on.
    pub is_enabled: bool,
    /// Packets sent.
    pub packets_sent: i64,
    /// What the far end reports.
    pub remote_stats: StatRemote,
    /// The target bitrate.
    pub target_bitrate: i64,
    /// Frames a second.
    pub framerate: i64,
    /// Freezes.
    pub freeze_count: i64,
    /// The picture's size.
    pub resolution: StatResolution,
    /// The restriction id.
    pub rid: String,
    /// Time frozen.
    pub total_freezes_duration: i64,
    /// Our session.
    pub session_id: String,
    /// The scalability mode.
    pub scalability_mode: String,
}

/// `clientStatAudioIn`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatAudioIn {
    /// Bytes received.
    pub bytes_received: i64,
    /// The codec's name.
    pub codec: String,
    /// Whether the line is on.
    pub is_enabled: bool,
    /// Jitter buffer delay.
    #[serde(serialize_with = "go_float")]
    pub jitter_buffer_delay: f64,
    /// Frames the jitter buffer emitted.
    pub jitter_buffer_emitted_count: i64,
    /// Jitter, seconds.
    #[serde(serialize_with = "go_float")]
    pub jitter: f64,
    /// The line's mid.
    pub mid: i64,
    /// Packets lost.
    pub packets_lost: i64,
    /// Packets received.
    pub packets_received: i64,
}

/// `clientStatConnection`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatConnection {
    /// Bytes received.
    pub bytes_received: i64,
    /// Bytes sent.
    pub bytes_sent: i64,
    /// The current round trip, seconds.
    #[serde(serialize_with = "go_float")]
    pub current_rtt: f64,
}

/// `clientStatReport`'s audio member.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatAudio {
    /// What arrives.
    #[serde(rename = "in")]
    pub incoming: StatAudioIn,
}

/// `clientStatReport`'s video member.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatVideo {
    /// What arrives, a line each.
    #[serde(rename = "in")]
    pub incoming: Vec<StatVideoIn>,
    /// What is sent, a line each.
    pub out_v2: Vec<StatVideoOut>,
    /// What is sent, the one line.
    pub out: StatVideoOut,
}

/// `clientStatReport`: what the web client tells the call about its
/// connection every few seconds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientStat {
    /// The report's time, Unix milliseconds.
    pub report_time_unix_ms: i64,
    /// The connection's totals.
    pub connection: StatConnection,
    /// The audio.
    pub audio: StatAudio,
    /// The video.
    pub video: StatVideo,
    /// Always empty: no screen share of ours.
    #[serde(default)]
    pub screensharing: StatScreen,
}

/// `Screensharing struct{}`: an empty object.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatScreen {}

/// `clientStat`.
#[must_use]
pub fn client_stat(report: &ClientStat) -> String {
    zipped(CLIENT_STAT, report)
}

/// `speakersState`: the mosaic the client asks to see.
#[must_use]
pub fn speakers_state() -> String {
    #[derive(Serialize)]
    struct Screen {
        height: u32,
        width: u32,
    }
    #[derive(Serialize)]
    struct Mosaic {
        max_tiles_count: u32,
    }
    #[derive(Serialize)]
    struct Tiles {
        is_mode_blocked: bool,
        mode: &'static str,
        mosaic_params: Mosaic,
    }
    #[derive(Serialize)]
    struct Params {
        input_video_quality: &'static str,
        screen_params: Screen,
        session_ids: [&'static str; 0],
        tile_params: Tiles,
    }
    zipped(
        SPEAKERS_STATE_REQUEST,
        &Params {
            input_video_quality: "auto",
            screen_params: Screen {
                height: 720,
                width: 1280,
            },
            session_ids: [],
            tile_params: Tiles {
                is_mode_blocked: false,
                mode: "mosaic",
                mosaic_params: Mosaic { max_tiles_count: 9 },
            },
        },
    )
}

/// `getScreenShareFrom`: asks for the sharer's screen on the line the
/// client receives it on.
#[must_use]
pub fn get_screensharing(session_id: &str, user_id: &str) -> String {
    #[derive(Serialize)]
    struct Params<'a> {
        session_id: &'a str,
        transceiver_id: &'static str,
        user_id: &'a str,
    }
    frame(
        GET_SCREEN,
        Params {
            session_id,
            transceiver_id: SCREEN_RECV_MID,
            user_id,
        },
    )
}

/// `camOn` (and its off): the camera's state.
#[must_use]
pub fn cam_state_change(on: bool) -> String {
    #[derive(Serialize)]
    struct Params {
        state: bool,
    }
    frame(CAM_STATE, Params { state: on })
}

/// One ICE server the call hands out. The credential is a secret of the
/// call: it is wiped with the value and shown by nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct IceServer {
    /// The server's URLs.
    pub urls: Vec<String>,
    /// The user name.
    pub username: String,
    /// The credential.
    pub credential: Zeroizing<String>,
}

impl fmt::Debug for IceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceServer")
            .field("urls", &self.urls.len())
            .finish_non_exhaustive()
    }
}

/// The screen's sharer as the call names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sharer {
    /// The sharer's session.
    pub session_id: String,
    /// The sharer's user.
    pub user_id: String,
}

/// What a server frame says (`decodeFrame`). A frame that holds nothing
/// the client acts on is [`Event::Other`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The notice that opens the socket.
    Connected,
    /// The join was taken, with the ICE servers.
    YouJoined {
        /// The servers.
        ice_servers: Vec<IceServer>,
    },
    /// The call's answer, unzipped.
    SdpAnswer {
        /// The answer's SDP.
        sdp: String,
    },
    /// A guest joined.
    SpeakerJoined {
        /// The guest's session.
        session_id: String,
        /// The guest's user.
        user_id: String,
    },
    /// A guest left.
    SpeakerDisconnected {
        /// The guest's session.
        session_id: String,
    },
    /// The speakers' state; the sharer is none when nobody shares.
    Speakers {
        /// Who shares the screen.
        sharer: Option<Sharer>,
        /// The sessions the call lists (`speakers.List`), the sharer's
        /// among them when it lists it: a stale mark outlives an answer
        /// that still names its session.
        listed: Vec<String>,
    },
    /// The call's answer to the screen-share request: the code and words
    /// of its error, none for a yes.
    ScreenShare {
        /// The session the answer is about, empty when it names none
        /// (an error frame carries no params).
        session_id: String,
        /// The error, as (code, message).
        error: Option<(i64, String)>,
    },
    /// The call dropped this session.
    YouKicked,
    /// The socket ended; empty after a local close, else why.
    Closed(String),
    /// A frame the client has no use for.
    Other,
}

/// Not in Go: the ICE servers kept of a `you_joined` (a call lists a
/// handful; the TURN servers allocated are cut at six after this).
pub const ICE_SERVERS_MAX: usize = 8;
/// Not in Go: the URLs kept of one ICE server.
pub const ICE_URLS_MAX: usize = 16;
/// Not in Go: the longest URL, user name or credential kept, in bytes. An
/// ICE server past any of these three bounds is left out whole, as the
/// sibling crate `olc-vkcalls` leaves it out: a server that is not what a
/// call hands out is not one to allocate on.
pub const ICE_TEXT_MAX: usize = 512;
/// Not in Go: the speakers kept of a speakers answer. A room seats the
/// server and at most a few dozen guests (twelve were seen live); the rest
/// of a longer list is not read.
pub const SPEAKERS_MAX: usize = 64;
/// Not in Go: the longest session or user id kept of a speakers answer,
/// in bytes. The call's ids are 36 characters; a longer one can never be
/// one this client asked for, so it is left out of the list and is no
/// sharer.
pub const ID_MAX: usize = 128;

/// The servers of a `you_joined` that are within the bounds
/// ([`ICE_SERVERS_MAX`] of them, [`ICE_URLS_MAX`] URLs each, every text at
/// [`ICE_TEXT_MAX`]); an entry past a bound is left out whole, as are
/// entries with no URL (they name nothing to allocate on). What is built
/// here is at most the frame's own size: nothing is cloned per URL.
fn bounded_ice(raw: Vec<IceRaw>) -> Vec<IceServer> {
    let mut out = Vec::new();
    for s in raw {
        if out.len() >= ICE_SERVERS_MAX {
            break;
        }
        let over = s.urls.len() > ICE_URLS_MAX
            || s.urls.iter().any(|u| u.len() > ICE_TEXT_MAX)
            || s.username.len() > ICE_TEXT_MAX
            || s.credential.len() > ICE_TEXT_MAX;
        if over || s.urls.is_empty() {
            continue;
        }
        out.push(IceServer {
            urls: s.urls,
            username: s.username,
            credential: Zeroizing::new(s.credential),
        });
    }
    out
}

/// The session ids of a speakers list: the first [`SPEAKERS_MAX`] entries
/// whose id is within [`ID_MAX`]; the entries after them are skipped
/// without being read into anything.
fn listed<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct List;
    impl<'de> serde::de::Visitor<'de> for List {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a list of speakers")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Vec<String>, A::Error> {
            let mut out = Vec::new();
            while out.len() < SPEAKERS_MAX {
                let Some(s) = seq.next_element::<SpeakerRaw>()? else {
                    return Ok(out);
                };
                if s.session_id.len() <= ID_MAX {
                    out.push(s.session_id);
                }
            }
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(out)
        }
    }
    d.deserialize_seq(List)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct IceRaw {
    urls: Vec<String>,
    username: String,
    credential: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct YouJoinedRaw {
    ice_servers: Vec<IceRaw>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SpeakerRaw {
    session_id: String,
    user_id: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SpeakersRaw {
    #[serde(deserialize_with = "listed")]
    speakers: Vec<String>,
    screensharing: Option<SpeakerRaw>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct AnswerRaw {
    answer: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct EnvelopeRaw {
    sdp: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RpcError {
    code: i64,
    message: String,
}

/// `json.Unmarshal` of params into a struct: `null` and an absent member
/// are the zero value.
fn params_of<T: for<'de> Deserialize<'de> + Default>(
    params: Option<&Value>,
) -> Result<T, FrameError> {
    match params {
        None | Some(Value::Null) => Ok(T::default()),
        Some(v) => T::deserialize(v).map_err(|_| FrameError::Params),
    }
}

/// The method of a frame, empty when it names none or is no JSON object.
#[must_use]
pub fn method(text: &str) -> String {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("method").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}

/// `decodeFrame`: what one server frame says.
///
/// # Errors
/// [`FrameError`] for a text that is no JSON object, or a known method
/// whose params do not decode: Go drops both.
pub fn decode(text: &str) -> Result<Event, FrameError> {
    let frame: Value = serde_json::from_str(text).map_err(|_| FrameError::NotAnObject)?;
    let Value::Object(frame) = frame else {
        return Err(FrameError::NotAnObject);
    };
    let method = frame.get("method").and_then(Value::as_str).unwrap_or("");
    let params = frame.get("params");
    match method {
        CONNECTED => Ok(Event::Connected),
        YOU_JOINED => {
            let p: YouJoinedRaw = params_of(params)?;
            Ok(Event::YouJoined {
                ice_servers: bounded_ice(p.ice_servers),
            })
        }
        SDP_ANSWER => {
            let p: AnswerRaw = params_of(params)?;
            let body = zip::decode(&p.answer).map_err(|_| FrameError::Params)?;
            let envelope: EnvelopeRaw =
                serde_json::from_slice(&body).map_err(|_| FrameError::Params)?;
            Ok(Event::SdpAnswer { sdp: envelope.sdp })
        }
        SPEAKER_JOINED => {
            let p: SpeakerRaw = params_of(params)?;
            Ok(Event::SpeakerJoined {
                session_id: p.session_id,
                user_id: p.user_id,
            })
        }
        SPEAKER_DISCONNECTED => {
            let p: SpeakerRaw = params_of(params)?;
            Ok(Event::SpeakerDisconnected {
                session_id: p.session_id,
            })
        }
        SPEAKERS_STATE => {
            let Some(Value::String(enc)) = params else {
                return Err(FrameError::Params);
            };
            let body = zip::decode(enc).map_err(|_| FrameError::Params)?;
            let p: SpeakersRaw = serde_json::from_slice(&body).map_err(|_| FrameError::Params)?;
            Ok(Event::Speakers {
                listed: p.speakers,
                sharer: p
                    .screensharing
                    .filter(|s| !s.session_id.is_empty())
                    .filter(|s| s.session_id.len() <= ID_MAX && s.user_id.len() <= ID_MAX)
                    .map(|s| Sharer {
                        session_id: s.session_id,
                        user_id: s.user_id,
                    }),
            })
        }
        SCREEN_ANSWER => {
            let error = match frame.get("error") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let e = RpcError::deserialize(v).unwrap_or_default();
                    Some((e.code, e.message))
                }
            };
            // Go ignores params that do not decode: no session then.
            let named: SpeakerRaw = params_of(params).unwrap_or_default();
            Ok(Event::ScreenShare {
                session_id: named.session_id,
                error,
            })
        }
        YOU_KICKED => Ok(Event::YouKicked),
        _ => Ok(Event::Other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn zipped_json(v: &Value) -> String {
        zip::encode(v.to_string().as_bytes())
    }

    fn every_builder() -> Vec<String> {
        let cand = Candidate {
            candidate: "candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host".to_owned(),
            sdp_mid: "0".to_owned(),
            sdp_mline_index: 0,
            username_fragment: None,
        };
        vec![
            subscribe_conference("ev-0001", "s-0001"),
            sdp_offer("v=0\r\n", &[], &[]),
            ice_candidates(&[cand]),
            pc_ice_stat(),
            client_stat(&ClientStat::default()),
            speakers_state(),
            get_screensharing("s-0001", "u-0001"),
            cam_state_change(true),
            cam_state_change(false),
        ]
    }

    #[test]
    fn requests_are_json_rpc_without_id() {
        for text in every_builder() {
            let v: Value = serde_json::from_str(&text).unwrap();
            let object = v.as_object().unwrap();
            let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(keys, ["jsonrpc", "method", "params"], "{text}");
            assert_eq!(object["jsonrpc"], "2.0");
            assert!(object["method"].as_str().unwrap().starts_with("client:"));
        }
    }

    #[test]
    fn requests_name_their_methods_and_params() {
        let v = |t: String| serde_json::from_str::<Value>(&t).unwrap();
        let cam = v(cam_state_change(false));
        assert_eq!(cam["method"], CAM_STATE);
        assert_eq!(cam["params"], json!({"state": false}));
        assert_eq!(v(cam_state_change(true))["params"], json!({"state": true}));
        assert_eq!(v(pc_ice_stat())["params"], json!({"device": "web"}));
        let sub = v(subscribe_conference("e", "s"));
        assert_eq!(
            sub["params"],
            json!({"conf_user_session_id": "s", "event_id": "e", "main_user_session_id": null,
                   "product_version": "6.14.0", "subscription_version": "2.0"})
        );
        let screen = v(get_screensharing("s", "u"));
        assert_eq!(
            screen["params"],
            json!({"session_id": "s", "transceiver_id": "14", "user_id": "u"})
        );
        // The zipped ones carry one string.
        for text in [speakers_state(), client_stat(&ClientStat::default())] {
            let p = &v(text)["params"];
            let body = zip::decode(p.as_str().unwrap()).unwrap();
            assert!(serde_json::from_slice::<Value>(&body).unwrap().is_object());
        }
    }

    #[test]
    fn text_is_written_as_gos_json_writes_it() {
        let text = sdp_offer("a<b>&c\u{2028}", &[], &[]);
        assert!(!text.contains(['<', '>', '&', '\u{2028}']), "{text}");
        assert_eq!(go_json(&"<&>"), "\"\\u003c\\u0026\\u003e\"");
    }

    #[test]
    fn a_whole_float_is_written_without_a_fraction() {
        let mut report = ClientStat::default();
        report.connection.current_rtt = 2.0;
        report.audio.incoming.jitter = 0.5;
        let body = go_json(&report);
        assert!(body.contains(r#""current_rtt":2,"#) || body.contains(r#""current_rtt":2}"#));
        assert!(body.contains(r#""jitter":0.5"#), "{body}");
    }

    #[test]
    fn events_decode_each_server_frame() {
        let answer = zipped_json(&json!({"type": "answer", "sdp": "v=0"}));
        let speakers = zipped_json(&json!({
            "speakers": [{"session_id": "s1", "user_id": "u1", "name": "n1", "cam_state": true, "is_guest": true}],
            "screensharing": {"session_id": "s2", "user_id": "u2", "name": "n2"},
        }));
        let frame = |method: &str, params: Value| {
            json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string()
        };
        let one = |text: String| decode(&text).unwrap();
        assert_eq!(one(frame(CONNECTED, Value::Null)), Event::Connected);
        assert_eq!(
            one(frame("server:notify:main:heartbeat", Value::Null)),
            Event::Other
        );
        assert_eq!(one(frame("server:something:else", json!({}))), Event::Other);
        let Event::YouJoined { ice_servers } = one(frame(
            YOU_JOINED,
            json!({"ice_servers": [{"urls": ["turn:x:3478"], "username": "u", "credential": "c"}]}),
        )) else {
            panic!("not you_joined")
        };
        assert_eq!(ice_servers.len(), 1);
        assert_eq!(ice_servers[0].urls, ["turn:x:3478"]);
        assert_eq!(ice_servers[0].username, "u");
        assert_eq!(*ice_servers[0].credential, "c");
        assert_eq!(
            one(frame(SDP_ANSWER, json!({"answer": answer}))),
            Event::SdpAnswer {
                sdp: "v=0".to_owned()
            }
        );
        assert_eq!(
            one(frame(
                SPEAKER_JOINED,
                json!({"session_id": "s3", "user_id": "u3", "name": "n3", "cam_state": true})
            )),
            Event::SpeakerJoined {
                session_id: "s3".to_owned(),
                user_id: "u3".to_owned()
            }
        );
        assert_eq!(
            one(frame(SPEAKER_DISCONNECTED, json!({"session_id": "s3"}))),
            Event::SpeakerDisconnected {
                session_id: "s3".to_owned()
            }
        );
        assert_eq!(
            one(frame(SPEAKERS_STATE, json!(speakers))),
            Event::Speakers {
                sharer: Some(Sharer {
                    session_id: "s2".to_owned(),
                    user_id: "u2".to_owned()
                }),
                listed: vec!["s1".to_owned()],
            }
        );
        let refused = json!({"jsonrpc": "2.0", "method": SCREEN_ANSWER,
            "error": {"code": 105, "message": "Screen sharing not switched on"}})
        .to_string();
        assert_eq!(
            one(refused),
            Event::ScreenShare {
                session_id: String::new(),
                error: Some((105, "Screen sharing not switched on".to_owned()))
            }
        );
        assert_eq!(
            one(frame(SCREEN_ANSWER, json!({"session_id": "s2"}))),
            Event::ScreenShare {
                session_id: "s2".to_owned(),
                error: None
            }
        );
        assert_eq!(one(frame(YOU_KICKED, Value::Null)), Event::YouKicked);
    }

    #[test]
    fn events_no_sharer() {
        for body in [
            json!({"speakers": [], "screensharing": null}),
            json!({"speakers": [], "screensharing": {}}),
            json!({"speakers": []}),
            json!({"speakers": [], "screensharing": {"user_id": "u"}}),
        ] {
            let text = json!({"method": SPEAKERS_STATE, "params": zipped_json(&body)}).to_string();
            assert!(matches!(
                decode(&text).unwrap(),
                Event::Speakers { sharer: None, .. }
            ));
        }
    }

    #[test]
    fn frames_that_do_not_decode_are_refused() {
        for text in ["not json", "[1]", "\"x\"", "null", ""] {
            assert_eq!(decode(text), Err(FrameError::NotAnObject), "{text:?}");
        }
        for (method, params) in [
            (YOU_JOINED, json!("x")),
            (SDP_ANSWER, json!({"answer": "not base64!"})),
            (SPEAKER_JOINED, json!(7)),
            (SPEAKERS_STATE, json!({})),
            (SPEAKERS_STATE, json!("bm90IGpzb24=")),
        ] {
            let text = json!({"method": method, "params": params}).to_string();
            assert_eq!(decode(&text), Err(FrameError::Params), "{method}");
        }
        // No method, or one the client has no use for, is no error.
        assert_eq!(decode("{}").unwrap(), Event::Other);
        assert_eq!(method(r#"{"method":"a:b"}"#), "a:b");
        assert_eq!(method("nope"), "");
    }

    #[test]
    fn an_ice_server_shows_no_credential() {
        let text = json!({"method": YOU_JOINED, "params": {"ice_servers": [
            {"urls": ["turn:x"], "username": "name-1", "credential": "secret-1"}]}})
        .to_string();
        let shown = format!("{:?}", decode(&text).unwrap());
        assert!(
            !shown.contains("secret-1") && !shown.contains("name-1"),
            "{shown}"
        );
    }

    /// A `you_joined` of one frame that names thousands of URLs and a huge
    /// credential decodes to a bounded list: `olc_rtc::turn::servers` makes
    /// a `TurnServer` per URL with its own copy of the credential, so what
    /// passes this decoder is what is allocated.
    #[test]
    fn an_ice_list_is_bounded_whatever_the_frame_names() {
        let urls: Vec<String> = (0..4000).map(|i| format!("turn:a:{i}")).collect();
        let many_urls = json!({"urls": urls, "username": "u", "credential": "c".repeat(60_000)});
        let one_credential = json!({"urls": ["turn:a:1"], "username": "u",
            "credential": "c".repeat(60_000)});
        let one_url = json!({"urls": ["turn:".to_owned() + &"a".repeat(2000)], "username": "u",
            "credential": "c"});
        let fine = json!({"urls": ["turn:b:1", "turn:b:2"], "username": "u", "credential": "c"});
        let mut servers = vec![many_urls, one_credential, one_url];
        servers.extend((0..300).map(|_| fine.clone()));
        let text = json!({"method": YOU_JOINED, "params": {"ice_servers": servers}}).to_string();
        assert!(text.len() < crate::signal::READ_LIMIT);
        let Event::YouJoined { ice_servers } = decode(&text).unwrap() else {
            panic!("not you_joined")
        };
        assert_eq!(ice_servers.len(), ICE_SERVERS_MAX);
        for s in &ice_servers {
            assert!(s.urls.len() <= ICE_URLS_MAX);
            assert!(s.urls.iter().all(|u| u.len() <= ICE_TEXT_MAX));
            assert!(s.username.len() <= ICE_TEXT_MAX && s.credential.len() <= ICE_TEXT_MAX);
        }
        // The servers within the bounds are the ones kept, in order.
        assert!(ice_servers.iter().all(|s| s.urls[0].starts_with("turn:b:")));
    }

    /// At the bounds, nothing is cut.
    #[test]
    fn an_ice_server_at_the_bounds_is_kept_whole() {
        let url = format!("turn:{}", "a".repeat(ICE_TEXT_MAX - 5));
        let urls: Vec<String> = (0..ICE_URLS_MAX).map(|_| url.clone()).collect();
        let text = json!({"method": YOU_JOINED, "params": {"ice_servers": [
            {"urls": urls, "username": "u".repeat(ICE_TEXT_MAX),
             "credential": "c".repeat(ICE_TEXT_MAX)}]}})
        .to_string();
        let Event::YouJoined { ice_servers } = decode(&text).unwrap() else {
            panic!("not you_joined")
        };
        assert_eq!(ice_servers.len(), 1);
        assert_eq!(ice_servers[0].urls.len(), ICE_URLS_MAX);
    }

    fn speakers_frame(body: &str) -> String {
        json!({"method": SPEAKERS_STATE, "params": zip::encode(body.as_bytes())}).to_string()
    }

    /// A few KB naming a hundred thousand empty speakers is refused or
    /// decodes to a bounded event, never to a list as long as the body.
    #[test]
    fn a_speakers_answer_of_empty_entries_is_bounded() {
        for count in [50_000, 100_000, 300_000] {
            let body = format!(r#"{{"speakers":[{}]}}"#, vec!["{}"; count].join(","));
            let text = speakers_frame(&body);
            assert!(text.len() < 8 << 10, "{} bytes", text.len());
            match decode(&text) {
                Ok(Event::Speakers { listed, .. }) => {
                    assert!(listed.len() <= SPEAKERS_MAX, "{count}: {}", listed.len());
                }
                Ok(other) => panic!("{other:?}"),
                Err(e) => assert_eq!(e, FrameError::Params),
            }
        }
        // Within the zip limit the list is cut at the bound.
        let body = format!(r#"{{"speakers":[{}]}}"#, vec!["{}"; 50_000].join(","));
        let Ok(Event::Speakers { listed, .. }) = decode(&speakers_frame(&body)) else {
            panic!("a body within the limit was refused")
        };
        assert_eq!(listed.len(), SPEAKERS_MAX);
    }

    /// An id past its bound is no entry of the list and no sharer; one at
    /// the bound is kept.
    #[test]
    fn a_speakers_id_past_its_bound_is_left_out() {
        let long = "x".repeat(ID_MAX + 1);
        let at = "y".repeat(ID_MAX);
        let body = json!({"speakers": [{"session_id": long}, {"session_id": at}, {"session_id": "s1"}],
            "screensharing": {"session_id": long, "user_id": "u"}});
        let Ok(Event::Speakers { listed, sharer }) = decode(&speakers_frame(&body.to_string()))
        else {
            panic!("refused")
        };
        assert_eq!(listed, vec![at.clone(), "s1".to_owned()]);
        assert_eq!(sharer, None);
        let body = json!({"speakers": [], "screensharing": {"session_id": at, "user_id": "u"}});
        let Ok(Event::Speakers { sharer, .. }) = decode(&speakers_frame(&body.to_string()))
        else {
            panic!("refused")
        };
        assert_eq!(sharer.map(|s| s.session_id), Some(at));
    }

    /// The figure `SIGNAL_HELD` states follows the bound of an event, and
    /// no event is bigger than that: the zip body is held to the frame's
    /// size, and the worst speakers list is far under it.
    #[test]
    fn the_held_figure_follows_the_event_bound() {
        use crate::signal::{EVENT_MAX, SIGNAL_HELD};
        assert_eq!(SIGNAL_HELD, (crate::EVENTS_BUFFER + 1) * EVENT_MAX);
        // Also a compile-time assertion beside `EVENT_MAX`; read at run time here
        // so the test names the failure.
        let zip = std::hint::black_box(crate::ZIP_LIMIT);
        assert!(zip <= EVENT_MAX, "a zip body may inflate past an event");
        let worst = SPEAKERS_MAX * (ID_MAX + std::mem::size_of::<String>()) + 2 * ID_MAX;
        assert!(worst <= EVENT_MAX / 8, "{worst}");
    }
}
