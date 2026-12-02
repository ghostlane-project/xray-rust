// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of Go at the engine pin
//! (`olc/interop/vectors/<engine pin 8>/dion/`, made by the overlay's
//! `zz_vectors_test.go` in `internal/auth/dion` and `internal/engine/dion`):
//! what the carrier parses, builds and puts on the wire is what Go's do.

use std::time::Duration;

use olc_interop::{engine_pin, load_engine};
use serde_json::Value;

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
