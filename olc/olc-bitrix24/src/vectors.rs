// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of the Go engine's guest path, replayed.
//! `bitrix24/auth.json` of the engine pin's vectors is the engine's
//! `internal/auth/bitrix24/testdata/bitrix24_auth.json`, which its
//! `vectors_test.go` writes, copied byte for byte by `olc/interop/regen.sh`.
//! The `ask` rows and the
//! host's balancer body are the host's half, which this crate does not have.

use serde_json::Value;

use crate::auth::AuthError;
use crate::room::parse_room;
use crate::testing::{bounded, Answer, Fake, Step, CALL_TOKEN, GUEST_TOKEN};
use crate::{guest, identity, slb};

fn vectors() -> Value {
    crate::testing::engine_vectors("auth.json")
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

#[test]
fn the_room_table_is_the_engines() {
    let file = vectors();
    let rows = file["rooms"].as_array().unwrap();
    assert_eq!(rows.len(), 20);
    for row in rows {
        let (given, portal) = (str_of(&row["in"]), str_of(&row["portal"]));
        let got = parse_room(given);
        if portal.is_empty() {
            let want = if given.is_empty() {
                AuthError::RoomRequired
            } else {
                AuthError::InvalidRoom
            };
            assert_eq!(got, Err(want), "{given:?}");
        } else {
            let room = got.unwrap_or_else(|e| panic!("{given:?}: {e}"));
            assert_eq!(*room.portal, portal, "{given:?}");
            assert_eq!(*room.alias, str_of(&row["alias"]), "{given:?}");
        }
    }
}

#[test]
fn the_page_and_the_request_bodies_are_the_engines() {
    let file = vectors();
    let page = guest::read_guest_page(str_of(&file["page"]).as_bytes());
    let read = &file["page_read"];
    assert_eq!(page.conference_id, str_of(&read["conference_id"]));
    assert_eq!(page.chat_id, str_of(&read["chat_id"]));
    assert_eq!(page.alias, str_of(&read["alias"]));
    assert_eq!(page.sessid, str_of(&read["sessid"]));
    assert_eq!(
        guest::register_form(&page, "", "Guest"),
        str_of(&file["register_form"])
    );
    let call = &file["try_join_call"];
    assert_eq!(guest::join_query(&page.sessid), str_of(&call["query"]));
    assert_eq!(
        guest::join_form(&page.chat_id, &page.sessid),
        str_of(&call["form"])
    );
    assert_eq!(guest::CSRF_HEADER, str_of(&call["csrf_header"]));
    let body = slb::join_body(
        GUEST_TOKEN,
        CALL_TOKEN,
        "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        "11111111-2222-4333-8444-555555555555",
    );
    assert_eq!(
        serde_json::to_string(&body).unwrap(),
        str_of(&file["guest_balancer_body"])
    );
}

#[test]
fn the_browser_headers_are_the_engines() {
    let file = vectors();
    for (key, form) in [("browser_headers", false), ("browser_headers_form", true)] {
        let want = file[key].as_object().unwrap();
        let got = identity::headers("https://acme.bitrix24.ru", form);
        assert_eq!(got.len(), want.len(), "{key}");
        for (name, value) in got {
            assert_eq!(want[name], Value::from(vec![value]), "{key}: {name}");
        }
    }
}

#[tokio::test]
async fn every_refusal_lands_in_the_engines_class() {
    let file = vectors();
    let rows = file["failures"].as_array().unwrap();
    assert_eq!(rows.len(), 11);
    for row in rows {
        let name = str_of(&row["name"]);
        let step = match str_of(&row["step"]) {
            "page" => Step::Page,
            "register" => Step::Register,
            "tryJoinCall" => Step::Call,
            "slb" => Step::Balancer,
            other => panic!("{name}: a step {other}"),
        };
        let status = u16::try_from(row["status"].as_u64().unwrap()).unwrap();
        let mut answer = Answer::new(status, str_of(&row["body"]));
        if let Some(location) = row.get("location") {
            answer = answer.header("Location", str_of(location));
        }
        let fake = Fake::start().await;
        fake.queue(step, vec![answer]);
        let err = bounded(fake.guest("Guest").issue()).await.unwrap_err();
        let class = match err {
            AuthError::ConferenceGone(_) => "conference gone",
            AuthError::NoHost(_) => "no host",
            AuthError::Unreachable(_) => "unreachable",
            _ => "another",
        };
        assert_eq!(class, str_of(&row["class"]), "{name}");
        if status == 302 {
            assert_eq!(fake.requests().len(), 1, "the redirect was followed");
        }
    }
}
