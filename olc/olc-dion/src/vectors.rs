// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of Go at the engine pin
//! (`olc/interop/vectors/<engine pin 8>/dion/`, made by the overlay's
//! `zz_vectors_test.go` in `internal/auth/dion` and `internal/engine/dion`):
//! what the carrier parses, builds and puts on the wire is what Go's do.

use std::time::Duration;

use olc_interop::{engine_pin, load_engine};
use serde_json::Value;

use crate::auth::parse_room;
use crate::auth::tests::{is_uuid4, Api};
use crate::identity::{self, IDENTITY};
use crate::offer::{Channel, Transceiver};
use crate::signal::frames::{self, Candidate, ClientStat, Event};
use crate::signal::{self, zip, Signal};
use crate::testing::{bounded, Reply, Seen, Stub, WsFake};
use crate::{
    Waits, AUDIO_PAYLOAD_TYPE, BODY_LIMIT, ERROR_LIMIT, EVENTS_BUFFER, MAX_RECONNECTS,
    PRODUCT_VERSION, SUBSCRIPTION_VERSION, VIDEO_PAYLOAD_TYPE, ZIP_LIMIT,
};

fn ms(v: &Value, key: &str) -> Duration {
    Duration::from_millis(
        v[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{key} is not a number")),
    )
}

#[test]
fn constants_are_the_engines() {
    let c = load_engine("dion/constants.json");
    let w = Waits::default();
    assert_eq!(w.join, ms(&c, "join_wait_ms"));
    assert_eq!(w.answer, ms(&c, "answer_wait_ms"));
    assert_eq!(w.ice, ms(&c, "ice_wait_ms"));
    assert_eq!(w.speakers_after_ice, ms(&c, "speakers_after_ice_ms"));
    assert_eq!(w.stat_first, ms(&c, "stat_first_ms"));
    assert_eq!(w.stat_every, ms(&c, "stat_every_ms"));
    assert_eq!(w.screen_retry, ms(&c, "screen_retry_ms"));
    assert_eq!(w.stall_after, ms(&c, "stall_after_ms"));
    assert_eq!(w.stale_expiry, ms(&c, "stale_expiry_ms"));
    assert_eq!(w.connected, ms(&c, "connected_wait_ms"));
    assert_eq!(w.read_idle, ms(&c, "read_idle_ms"));
    assert_eq!(w.handshake, ms(&c, "handshake_wait_ms"));
    assert_eq!(w.write, ms(&c, "write_wait_ms"));
    assert_eq!(w.close_frame, ms(&c, "close_frame_wait_ms"));
    assert_eq!(w.leave, ms(&c, "leave_wait_ms"));
    assert_eq!(u64::from(MAX_RECONNECTS), c["max_reconnects"]);
    assert_eq!(u64::from(VIDEO_PAYLOAD_TYPE), c["video_pt"]);
    assert_eq!(u64::from(AUDIO_PAYLOAD_TYPE), c["audio_pt"]);
    assert_eq!(PRODUCT_VERSION, c["product_version"]);
    assert_eq!(SUBSCRIPTION_VERSION, c["subscription_version"]);
    let limit = |key: &str| c[key].as_u64().unwrap_or_else(|| panic!("{key}"));
    assert!(ZIP_LIMIT as u64 <= limit("zip_limit"));
    assert_eq!(BODY_LIMIT as u64, limit("body_limit"));
    assert_eq!(ERROR_LIMIT as u64, limit("error_limit"));
    assert_eq!(EVENTS_BUFFER as u64, limit("events_buffer"));
    assert_eq!(engine_pin().len(), 40);
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &[Value] {
    v.as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("not a list: {v}"))
}

#[test]
fn auth_parse_room_is_gos() {
    let cases = load_engine("dion/parse_room.json");
    let cases = list(&cases);
    assert!(cases.len() >= 60, "{} cases", cases.len());
    for case in cases {
        let want = str_of(&case["slug"]);
        assert_eq!(
            parse_room(str_of(&case["input"])).as_deref().unwrap_or(""),
            want,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn auth_identity_is_gos() {
    let file = load_engine("dion/identity.json");
    assert_eq!(identity::WEB_ORIGIN, str_of(&file["web_origin"]));
    assert_eq!(identity::API_BASE, str_of(&file["api_base"]));
    assert_eq!(identity::USER_AGENT, str_of(&file["user_agent"]));
    let go = list(&file["identity"]);
    assert_eq!(go.len(), IDENTITY.len());
    for (go, (name, value)) in go.iter().zip(IDENTITY) {
        assert_eq!(str_of(&go[0]), name);
        assert_eq!(str_of(&go[1]), value);
    }
}

/// The header lines Go sent, as (lower-case name, value), without the ones
/// the transport owns, sorted. `X-Request-Id`'s value is its pattern.
fn named_in_go(request: &Value, host: &str) -> Vec<(String, String)> {
    let headers: Vec<&str> = list(&request["headers"]).iter().map(str_of).collect();
    assert_eq!(headers[0], format!("Host: {host}"));
    assert_eq!(headers.last(), Some(&"Accept-Encoding: gzip"));
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter_map(|h| h.split_once(": "))
        .filter(|(n, _)| !["Host", "Content-Length", "Accept-Encoding"].contains(n))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
        .collect();
    out.sort();
    out
}

/// The header lines sent here, in the same form.
fn named_here(seen: &Seen, host: &str) -> Vec<(String, String)> {
    assert_eq!(seen.header("Host"), Some(host));
    assert_eq!(seen.header("Connection"), None);
    assert_eq!(seen.header("Accept-Encoding"), None);
    let mut out: Vec<(String, String)> = seen
        .headers
        .iter()
        .filter(|(n, _)| !["Host", "Content-Length", "Connection"].contains(&n.as_str()))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
        .collect();
    out.sort();
    out
}

/// `X-Request-Id` holds a uuid4 on both sides: the pattern is compared,
/// not the value.
fn id_by_pattern(list: Vec<(String, String)>) -> Vec<(String, String)> {
    list.into_iter()
        .map(|(n, v)| {
            if n == "x-request-id" {
                assert!(v == "<uuid4>" || is_uuid4(&v), "{v}");
                (n, "<uuid4>".to_owned())
            } else {
                (n, v)
            }
        })
        .collect()
}

#[tokio::test]
async fn auth_requests_are_gos() {
    let file = load_engine("dion/requests_api.json");
    let flows = list(&file["flows"]);
    assert_eq!(flows.len(), 2);
    for flow in flows {
        let name = str_of(&flow["flow"]);
        let api = Api::start().await;
        let creds = api
            .issue(str_of(&flow["room"]), str_of(&flow["name"]))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = list(&flow["requests"]);
        let seen = api.stub.seen();
        assert_eq!(seen.len(), want.len(), "{name}");
        for (request, seen) in want.iter().zip(&seen) {
            let what = format!("{name} #{}", request["seq"]);
            assert_eq!(seen.method, str_of(&request["method"]), "{what}");
            assert_eq!(seen.target, str_of(&request["target"]), "{what}");
            assert_eq!(
                String::from_utf8_lossy(&seen.body),
                str_of(&request["body"]),
                "{what}"
            );
            assert_eq!(
                id_by_pattern(named_here(seen, &api.stub.host)),
                id_by_pattern(named_in_go(request, "<api>")),
                "{what}"
            );
            let has_length = list(&request["headers"])
                .iter()
                .any(|h| str_of(h).starts_with("Content-Length: "));
            assert_eq!(
                seen.header("Content-Length").map(str::to_owned),
                has_length.then(|| seen.body.len().to_string()),
                "{what}"
            );
        }
        let go = &flow["credentials"];
        assert_eq!(*creds.url, str_of(&go["url"]), "{name}");
        assert_eq!(*creds.token, str_of(&go["token"]), "{name}");
        assert_eq!(*creds.event_id, str_of(&go["extra"]["event_id"]), "{name}");
        assert_eq!(*creds.slug, str_of(&go["extra"]["slug"]), "{name}");
        assert_eq!(str_of(&go["extra"]["api"]), "<api-url>", "{name}");
        assert_eq!(creds.api, api.stub.base, "{name}");
        assert_eq!(go["extra"].as_object().map(|m| m.len()), Some(3), "{name}");
    }
}

#[tokio::test]
async fn auth_refusals_are_gos() {
    let cases = load_engine("dion/refusal_text.json");
    let cases = list(&cases);
    assert!(cases.len() >= 15, "{} cases", cases.len());
    for case in cases {
        let name = str_of(&case["name"]);
        let api = Api::start().await;
        let status = |r: &Value| u16::try_from(r["status"].as_u64().unwrap()).unwrap();
        api.lookup(status(&case["lookup"]), str_of(&case["lookup"]["body"]));
        api.register(status(&case["register"]), str_of(&case["register"]["body"]));
        let got = api.issue(str_of(&case["room"]), "n").await;
        match (&got, str_of(&case["error"])) {
            (Ok(_), "") => {}
            (Err(e), want) if !want.is_empty() => assert_eq!(e.to_string(), want, "{name}"),
            (got, want) => panic!("{name}: got {got:?}, Go says {want:?}"),
        }
    }
}

#[test]
fn signal_zip_is_gos() {
    let file = load_engine("dion/zip.json");
    let cases = list(&file["cases"]);
    assert!(cases.len() >= 5, "{} cases", cases.len());
    for case in cases {
        let name = &case["name"];
        let want: Value = serde_json::from_str(str_of(&case["json"])).unwrap();
        // Go's zip decodes to its JSON.
        let plain = zip::decode(str_of(&case["zip"])).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            serde_json::from_slice::<Value>(&plain).unwrap(),
            want,
            "{name}"
        );
        // What we write decodes to the same, and its text is Go's.
        assert_eq!(
            zip::decode(&zip::encode(str_of(&case["json"]).as_bytes())).unwrap(),
            str_of(&case["json"]).as_bytes(),
            "{name}"
        );
        assert_eq!(frames::go_json(&want), str_of(&case["json"]), "{name}");
    }
}

/// A frame as Go's vector writes it: the zip-valued fields decoded, as
/// `{"zip": <json>}`.
fn unzipped(text: &str) -> Value {
    let mut frame: Value = serde_json::from_str(text).unwrap();
    let unzip = |v: &Value| -> Value {
        match v {
            Value::String(enc) => {
                let body = zip::decode(enc).expect("a zip field that decodes");
                serde_json::json!({ "zip": serde_json::from_slice::<Value>(&body).unwrap() })
            }
            other => other.clone(),
        }
    };
    match frame["params"].clone() {
        Value::String(_) => frame["params"] = unzip(&frame["params"]),
        Value::Object(params) => {
            for key in ["offer", "answer"] {
                if let Some(v) = params.get(key) {
                    frame["params"][key] = unzip(v);
                }
            }
        }
        _ => {}
    }
    frame
}

/// The reverse: a frame from the vector as the call would send it.
fn zipped(v: &Value) -> Value {
    match v {
        Value::Object(m) if m.len() == 1 && m.contains_key("zip") => {
            Value::String(zip::encode(m["zip"].to_string().as_bytes()))
        }
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), zipped(v))).collect()),
        other => other.clone(),
    }
}

#[test]
fn signal_client_frames_are_gos() {
    let file = load_engine("dion/frames_client.json");
    let report: ClientStat = serde_json::from_value(file["report"].clone()).unwrap();
    let candidate = Candidate {
        candidate: "candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host".to_owned(),
        sdp_mid: "0".to_owned(),
        sdp_mline_index: 0,
        username_fragment: None,
    };
    let transceivers = [
        Transceiver {
            transceiver_id: "0".to_owned(),
            session_id: String::new(),
            direction: "RecvOnly",
            ctype: "Video",
        },
        Transceiver {
            transceiver_id: "12".to_owned(),
            session_id: "s-0001".to_owned(),
            direction: "SendOnly",
            ctype: "Video",
        },
    ];
    let channels = [
        Channel {
            id: 0,
            label: "vad",
        },
        Channel {
            id: 4,
            label: "media_messages",
        },
    ];
    let ours = |name: &str| match name {
        "subscribe_conference" => frames::subscribe_conference("ev-0001", "s-0001"),
        "sdp_offer" => frames::sdp_offer("v=0\r\na=x <&>\r\n", &transceivers, &channels),
        "ice_candidates" => frames::ice_candidates(std::slice::from_ref(&candidate)),
        "pc_ice_stat" => frames::pc_ice_stat(),
        "client_stat" => frames::client_stat(&report),
        "speakers_state" => frames::speakers_state(),
        "get_screensharing" => frames::get_screensharing("s-0001", "u-0001"),
        "cam_state_change" => frames::cam_state_change(true),
        other => panic!("a frame of Go's this port has no builder for: {other}"),
    };
    let go = list(&file["frames"]);
    assert_eq!(go.len(), 8);
    for case in go {
        let name = str_of(&case["name"]);
        assert_eq!(unzipped(&ours(name)), case["frame"], "{name}");
    }
}

/// An event in the words of Go's vector.
fn described(event: Result<Event, frames::FrameError>) -> Value {
    use serde_json::json;
    match event {
        Err(_) => json!({"kind": "dropped"}),
        Ok(Event::Connected) => json!({"kind": "connected"}),
        Ok(Event::Other) => json!({"kind": "other"}),
        Ok(Event::YouJoined { ice_servers }) => json!({
            "kind": "you_joined",
            "ice_servers": ice_servers.iter().map(|s| json!({
                "urls": s.urls, "username": s.username, "credential": *s.credential,
            })).collect::<Vec<_>>(),
        }),
        Ok(Event::SdpAnswer { sdp }) => json!({"kind": "sdp_answer", "sdp": sdp}),
        Ok(Event::SpeakerJoined {
            session_id,
            user_id,
        }) => json!({"kind": "speaker_joined", "session_id": session_id, "user_id": user_id}),
        Ok(Event::SpeakerDisconnected { session_id }) => {
            json!({"kind": "speaker_disconnected", "session_id": session_id})
        }
        Ok(Event::Speakers { sharer, .. }) => json!({
            "kind": "speakers",
            "sharer": sharer.map(|s| json!({"session_id": s.session_id, "user_id": s.user_id})),
        }),
        Ok(Event::ScreenShare { error, .. }) => json!({
            "kind": "screen_share",
            "error": error.map(|(code, message)| json!({"code": code, "message": message})),
        }),
        Ok(Event::YouKicked) => json!({"kind": "you_kicked"}),
        Ok(Event::Closed(_)) => panic!("a decoded frame is never a close"),
    }
}

#[test]
fn signal_server_frames_decode_as_gos() {
    let file = load_engine("dion/frames_server.json");
    let cases = list(&file["cases"]);
    assert!(cases.len() >= 25, "{} cases", cases.len());
    for case in cases {
        let name = str_of(&case["name"]);
        let text = match case.get("frame") {
            Some(frame) => zipped(frame).to_string(),
            None => str_of(&case["text"]).to_owned(),
        };
        assert_eq!(described(frames::decode(&text)), case["event"], "{name}");
    }
}

#[tokio::test]
async fn signal_wss_requests_are_gos() {
    let file = load_engine("dion/requests_wss.json");
    let flow = &file["connect_wss"];
    let stub =
        Stub::start(|_| Reply::new(200, r#"{"url":"wss://signal.example/ws?token=x"}"#)).await;
    let url = bounded(signal::connect_wss(
        &Default::default(),
        &stub.base,
        "tok-1",
        "s-0001",
    ))
    .await
    .unwrap();
    assert_eq!(url, str_of(&flow["url"]));
    let want = list(&flow["requests"]);
    let seen = stub.seen();
    assert_eq!(seen.len(), 1);
    let (request, seen) = (&want[0], &seen[0]);
    assert_eq!(seen.method, str_of(&request["method"]));
    assert_eq!(seen.target, str_of(&request["target"]));
    assert_eq!(
        String::from_utf8_lossy(&seen.body),
        str_of(&request["body"])
    );
    assert_eq!(
        id_by_pattern(named_here(seen, &stub.host)),
        id_by_pattern(named_in_go(request, "<api>"))
    );
    assert_eq!(
        seen.header("Content-Length").map(str::to_owned),
        Some(seen.body.len().to_string())
    );

    // The handshakes: Go's header set, less Accept-Language (the handshake
    // writes Chrome's own, once), and ours less the two lines olc-net adds
    // to look like a browser's.
    let handshakes = list(&file["handshakes"]);
    assert_eq!(handshakes.len(), 3);
    for case in handshakes {
        let name = str_of(&case["flow"]);
        let suffix = str_of(&case["dialled"]).strip_prefix("ws://<ws>").unwrap();
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, "101 Switching Protocols").await;
            ws.send(r#"{"jsonrpc":"2.0","method":"server:notify:main:connected"}"#)
                .await;
            ws
        });
        let (signal, _events) =
            bounded(Signal::dial(&format!("{base}{suffix}"), &Waits::default()))
                .await
                .unwrap();
        let ws = serve.await.unwrap();
        assert_eq!(ws.request_line(), str_of(&case["line"]), "{name}");
        let host = &base["ws://".len()..];
        let ours = |skip: &[&str]| {
            let mut out: Vec<(String, String)> = ws
                .headers()
                .into_iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), v.replace(host, "<ws>")))
                .map(|(n, v)| match n.as_str() {
                    "sec-websocket-key" => (n, "<key>".to_owned()),
                    "x-request-id" => {
                        assert!(is_uuid4(&v), "{v}");
                        (n, "<uuid4>".to_owned())
                    }
                    _ => (n, v),
                })
                .filter(|(n, _)| !skip.contains(&n.as_str()))
                .collect();
            out.sort();
            out
        };
        let mut go: Vec<(String, String)> = list(&case["headers"])
            .iter()
            .map(|h| str_of(h).split_once(": ").unwrap())
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
            .filter(|(n, _)| n != "accept-language")
            .collect();
        go.sort();
        assert_eq!(
            ours(&["pragma", "cache-control", "accept-language"]),
            go,
            "{name}"
        );
        signal.close().await;
    }
}

#[tokio::test]
async fn signal_wss_refusals_are_gos() {
    let cases = load_engine("dion/refusal_wss.json");
    let cases = list(&cases);
    assert!(cases.len() >= 10, "{} cases", cases.len());
    for case in cases {
        let name = str_of(&case["name"]);
        let (status, body) = (
            u16::try_from(case["status"].as_u64().unwrap()).unwrap(),
            str_of(&case["body"]).to_owned(),
        );
        let stub = Stub::start(move |_| Reply::new(status, &body)).await;
        let got = bounded(signal::connect_wss(
            &Default::default(),
            &stub.base,
            "tok-1",
            "s-0001",
        ))
        .await;
        match (&got, str_of(&case["error"])) {
            (Ok(_), "") => {}
            (Err(e), want) if !want.is_empty() => assert_eq!(e.to_string(), want, "{name}"),
            (got, want) => panic!("{name}: got {got:?}, Go says {want:?}"),
        }
    }
}
