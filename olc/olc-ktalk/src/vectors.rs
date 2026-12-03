// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of Go at the engine pin
//! (`olc/interop/vectors/<engine pin 8>/ktalk/`, made by the overlay's
//! `zz_vectors_test.go` in `internal/auth/ktalk`): what the provider parses,
//! sends and says is what Go's does.

use olc_interop::load_engine;
use serde_json::Value;

use crate::api::{classify, Call, Class};
use crate::auth::{issue, AuthError, FRAME, SIGNAL_PATH};
use crate::identity;
use crate::link::{parse_link, DOMAIN_SUFFIX};
use crate::testing::{bounded, Fake};

/// The made-up room link of the tests.
pub(crate) const LINK: &str = "https://acme.ktalk.ru/abcdefghijkl";
/// Its room.
pub(crate) const ROOM: &str = "abcdefghijkl";
/// A made-up session token.
pub(crate) const TOKEN: &str = "tok-0123456789abcdef";
/// A made-up conference id.
pub(crate) const CONFERENCE: &str =
    "abcdefghijkl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &[Value] {
    v.as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("not a list: {v}"))
}

#[test]
fn the_link_table_is_the_engines() {
    let file = load_engine("ktalk/link.json");
    let cases = list(&file);
    assert_eq!(cases.len(), 39, "{} cases", cases.len());
    assert_eq!(DOMAIN_SUFFIX, ".ktalk.ru");
    for case in cases {
        let input = str_of(&case["input"]);
        match case.get("error").map(str_of) {
            Some("required") => {
                assert_eq!(parse_link(input), Err(AuthError::RoomRequired), "{input:?}")
            }
            Some("invalid") => assert_eq!(
                parse_link(input),
                Err(AuthError::InvalidRoomUrl),
                "{input:?}"
            ),
            Some(other) => panic!("an error the vector names and we do not know: {other}"),
            None => assert_eq!(
                parse_link(input),
                Ok((
                    str_of(&case["host"]).to_owned(),
                    str_of(&case["room"]).to_owned()
                )),
                "{input:?}"
            ),
        }
    }
}

/// The names the transport owns, which the vector leaves out.
const TRANSPORT_OWNED: [&str; 5] = [
    "host",
    "content-length",
    "accept-encoding",
    "cookie",
    "connection",
];

/// Whether `text` is `pattern`: a `re:` pattern of the vectors is one of the
/// shapes below, anything else is equal.
fn shape_matches(pattern: &str, text: &str) -> bool {
    match pattern.strip_prefix("re:") {
        Some("^[A-Za-z0-9]{15}$") => {
            text.len() == 15 && text.bytes().all(|b| b.is_ascii_alphanumeric())
        }
        Some(other) => panic!("a shape this test does not know: {other}"),
        None => pattern == text,
    }
}

#[tokio::test]
async fn the_three_requests_are_the_engines() {
    let file = load_engine("ktalk/requests.json");
    let flows = list(&file["flows"]);
    assert_eq!(flows.len(), 3);
    for flow in flows {
        let name = str_of(&flow["flow"]);
        let fake = Fake::start().await;
        bounded(issue(
            str_of(&flow["link"]),
            str_of(&flow["name"]),
            Some(&fake.base()),
        ))
        .await
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let seen = fake.stub.seen();
        let want = list(&flow["requests"]);
        assert_eq!(seen.len(), want.len(), "{name}");
        for (got, want) in seen.iter().zip(want) {
            let what = format!("{name} {}", str_of(&want["path"]));
            assert_eq!(got.method, str_of(&want["method"]), "{what}");
            assert_eq!(got.target, str_of(&want["path"]), "{what}");
            assert_eq!(
                got.header("Cookie").is_some(),
                want["cookie"].as_bool().unwrap(),
                "{what}"
            );
            // Names case-insensitively, values exactly.
            let mut have: Vec<(String, String)> = got
                .headers
                .iter()
                .filter(|(n, _)| !TRANSPORT_OWNED.contains(&n.to_ascii_lowercase().as_str()))
                .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
                .collect();
            // The order is Go's: the identity, then Authorization.
            let order: Vec<&str> = have.iter().map(|(n, _)| n.as_str()).collect();
            let mut expect: Vec<String> =
                identity::headers("https://acme.ktalk.ru", got.method == "POST")
                    .iter()
                    .map(|(n, _)| n.to_ascii_lowercase())
                    .collect();
            if got.header("Authorization").is_some() {
                expect.push("authorization".to_owned());
            }
            assert_eq!(order, expect, "{what}: the order");
            have.sort();
            let mut go: Vec<(String, String)> = want["header"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), str_of(v).to_owned()))
                .collect();
            go.sort();
            assert_eq!(have, go, "{what}");
            match want.get("body") {
                None => assert!(got.body.is_empty(), "{what}"),
                Some(shape) => {
                    let body: Value = serde_json::from_slice(&got.body).unwrap();
                    let (body, shape) = (body.as_object().unwrap(), shape.as_object().unwrap());
                    let keys =
                        |m: &serde_json::Map<String, Value>| m.keys().cloned().collect::<Vec<_>>();
                    assert_eq!(keys(body), keys(shape), "{what}");
                    for (k, s) in shape {
                        match s {
                            Value::String(p) => {
                                assert!(shape_matches(p, str_of(&body[k])), "{what}: {k}")
                            }
                            other => assert_eq!(&body[k], other, "{what}: {k}"),
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn every_status_lands_in_the_engines_class() {
    let file = load_engine("ktalk/classes.json");
    let cases = list(&file);
    assert_eq!(cases.len(), 46, "{} cases", cases.len());
    for case in cases {
        let (call, index) = match str_of(&case["call"]) {
            "context" => (Call::Context, 0),
            "session" => (Call::Session, 1),
            "room" => (Call::Room, 2),
            other => panic!("a call the vector names and we do not know: {other}"),
        };
        let status = u16::try_from(case["status"].as_u64().unwrap()).unwrap();
        let body = str_of(&case["body"]);
        let want_class = str_of(&case["class"]);
        let label = format!("{call:?} {status} {body:.40}");
        if want_class != "ok" && status != 200 {
            let class = match want_class {
                "guests_refused" => Class::GuestsRefused,
                "space_unknown" => Class::SpaceUnknown,
                _ => Class::Unreachable,
            };
            assert_eq!(classify(call, status), class, "{label}");
        }
        let fake = Fake::start().await;
        fake.set(index, status, body);
        let got = bounded(issue(LINK, "n", Some(&fake.base()))).await;
        let got_class = match &got {
            Ok(_) => "ok",
            Err(AuthError::GuestsRefused(_)) => "guests_refused",
            Err(AuthError::SpaceUnknown(_)) => "space_unknown",
            Err(AuthError::Unreachable(_)) => "unreachable",
            Err(e) => panic!("{label}: {e:?}"),
        };
        assert_eq!(got_class, want_class, "{label}");
        let text = got.err().map(|e| e.to_string()).unwrap_or_default();
        let want_text = str_of(&case["text"]);
        match case.get("cause_from").and_then(Value::as_u64) {
            Some(from) => {
                let from = usize::try_from(from).unwrap();
                assert_eq!(&text[..from], &want_text[..from], "{label}");
            }
            None => assert_eq!(text, want_text, "{label}"),
        }
    }
}

#[tokio::test]
async fn the_credentials_are_the_engines() {
    let file = load_engine("ktalk/credentials.json");
    let cases = list(&file);
    assert_eq!(cases.len(), 2);
    for case in cases {
        let token = str_of(&case["token"]);
        let conference = str_of(&case["conference"]);
        let fake = Fake::start().await;
        fake.set(1, 200, &format!(r#"{{"token":"{token}"}}"#));
        fake.set(2, 200, &format!(r#"{{"conferenceId":"{conference}"}}"#));
        let link = format!("https://{}/{ROOM}", str_of(&case["host"]));
        let creds = bounded(issue(&link, "", Some(&fake.base()))).await.unwrap();
        assert_eq!(*creds.host, str_of(&case["url"]));
        assert_eq!(*creds.token, str_of(&case["token_out"]));
        let extra = &case["extra"];
        assert_eq!(*creds.conference, str_of(&extra["room"]));
        assert_eq!(*creds.signal, str_of(&extra["signal"]));
        assert_eq!(FRAME, str_of(&extra["frame"]));
        assert!(creds.signal.contains(SIGNAL_PATH));
    }
}
