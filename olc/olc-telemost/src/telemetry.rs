// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from the olcRTC engine (internal/engine/goolom/telemetry.go).

//! The web client's reports, sent where the server's hello says and no
//! further than an absolute `https` URL: one at the join, one a period,
//! one at the leave.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::stream;
use serde_json::{json, Value};

use crate::auth::{Credentials, CLIENT_VERSION, USER_AGENT};
use crate::wire::Telemetry;
use crate::MAX_ICE_TEXT;

/// The period when the server names none.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(20);
/// The shortest period taken.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// The longest period taken.
pub const MAX_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// The most one report waits.
const TIMEOUT: Duration = Duration::from_secs(10);

/// `parseTelemetryCfg`: the hello's place for reports, if it may be used.
#[must_use]
pub fn config(hello: &Value) -> Option<Telemetry> {
    let cfg = hello.get("telemetryConfiguration")?;
    let endpoint = ["logEndpoint", "endpoint", "url"]
        .iter()
        .filter_map(|k| cfg.get(k)?.as_str())
        .find(|s| !s.is_empty())?;
    if endpoint.len() > MAX_ICE_TEXT || !endpoint.starts_with("https://") {
        return None;
    }
    stream::parse_url(endpoint).ok()?;
    let interval =
        cfg.get("sendingInterval")
            .and_then(Value::as_f64)
            .map_or(DEFAULT_INTERVAL, |ms| {
                Duration::try_from_secs_f64(ms / 1e3)
                    .unwrap_or(MIN_INTERVAL)
                    .clamp(MIN_INTERVAL, MAX_INTERVAL)
            });
    Some(Telemetry {
        endpoint: endpoint.to_owned(),
        interval,
    })
}

/// The report's body. The data channel's numbers are 0: a video session has
/// none.
#[must_use]
pub fn body(event: &str, at_ms: u64, creds: &Credentials, name: &str) -> String {
    json!({
        "event": event,
        "timestamp": at_ms,
        "peerId": creds.peer_id.as_str(),
        "roomId": creds.room_id.as_str(),
        "displayName": name,
        "implementation": "browser",
        "dataChannel": {"bufferedAmount": 0, "sendQueue": 0},
    })
    .to_string()
}

/// Sends one report; a failure is dropped.
pub(crate) async fn send(to: &Telemetry, event: &str, creds: &Credentials, name: &str) {
    let Ok(target) = stream::parse_url(&to.endpoint) else {
        return;
    };
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let body = body(event, at, creds, name);
    let instance = uuid::Uuid::new_v4().to_string();
    let idempotency = uuid::Uuid::new_v4().to_string();
    let mut headers = vec![
        ("User-Agent", USER_AGENT),
        ("Content-Type", "application/json"),
    ];
    if !creds.room_url.is_empty() {
        headers.push(("Referer", creds.room_url.as_str()));
    }
    headers.extend([
        ("X-Requested-With", "XMLHttpRequest"),
        ("Client-Instance-Id", instance.as_str()),
        ("X-Telemost-Client-Version", CLIENT_VERSION),
        ("Idempotency-Key", idempotency.as_str()),
    ]);
    let request = HttpRequest {
        method: "POST",
        host: &target.authority,
        path: &target.path,
        headers: &headers,
        body: body.as_bytes(),
        max_body: 4096,
        timeout: TIMEOUT,
    };
    // Sent while the room is up: nothing of it stays open behind the room.
    let how = Options::new("telemost report").once();
    let _ = Session::new().fetch(&target, &request, how).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_go_to_https_alone_and_no_oftener_than_a_second() {
        let of = |cfg: Value| config(&json!({"telemetryConfiguration": cfg}));
        for url in ["", "http://example.com/log", "/log", "https://"] {
            assert_eq!(of(json!({"logEndpoint": url})), None, "{url}");
        }
        let got = of(json!({"url": "https://example.com/log", "sendingInterval": 0.5})).unwrap();
        assert_eq!(got.interval, MIN_INTERVAL);
        let got = of(json!({"endpoint": "https://example.com/log"})).unwrap();
        assert_eq!(got.interval, DEFAULT_INTERVAL);
        for (ms, want) in [
            (1e12, MAX_INTERVAL),
            (-1.0, MIN_INTERVAL),
            (30_000.0, Duration::from_secs(30)),
        ] {
            let got = of(json!({"logEndpoint": "https://example.com/l", "sendingInterval": ms}));
            assert_eq!(got.unwrap().interval, want, "{ms}");
        }
        assert_eq!(config(&json!({})), None);
    }

    #[test]
    fn a_report_says_what_the_engines_says() {
        let creds = Credentials {
            peer_id: "p".to_owned().into(),
            room_id: "r".to_owned().into(),
            ..Credentials::default()
        };
        let got: Value = serde_json::from_str(&body("join", 5, &creds, "n")).unwrap();
        assert_eq!(
            got,
            json!({"event": "join", "timestamp": 5, "peerId": "p", "roomId": "r",
                "displayName": "n", "implementation": "browser",
                "dataChannel": {"bufferedAmount": 0, "sendQueue": 0}})
        );
    }
}
