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
use crate::testing::Seen;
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
    assert_eq!(seen.header("Connection"), Some("close"));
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
