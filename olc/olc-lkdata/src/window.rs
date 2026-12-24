// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The relay window's frame and pace (internal/engine/lkdata/window.go,
//! olcrtc#49): a sender may have handed the SFU at most a window of bytes
//! toward one destination that the destination has not echoed. The window
//! itself is [`olc_relaywin`]; the wire of it is here and in
//! [`crate::lanes`].

use std::time::Duration;

use olc_relaywin::Timing;

/// The relay window's frame (`WindowFrame`): version, kind, counter, the
/// window the sender runs: `[1][kind][u64 BE][u32 BE]`, 14 bytes.
const WINDOW_VERSION: u8 = 1;
/// `WindowMark`.
pub const WINDOW_MARK: u8 = 1;
/// `WindowEcho`.
pub const WINDOW_ECHO: u8 = 2;
/// A version 1 frame's length.
pub const WINDOW_FRAME_LEN: usize = 1 + 1 + 8 + 4;
/// `RelayWindow`, the window this side announces: 192 KiB.
pub const RELAY_WINDOW: u64 = 192 << 10;
/// `RelayMarkEvery`.
pub const RELAY_MARK_EVERY: u64 = RELAY_WINDOW / 8;
/// `RelayHorizon`.
pub const RELAY_HORIZON: Duration = Duration::from_secs(3);
/// `RelayProbeAfter`.
pub const RELAY_PROBE_AFTER: Duration = Duration::from_secs(1);
/// `RelayRetry`.
pub const RELAY_RETRY: Duration = Duration::from_millis(250);
/// `RelayDeadAfter`.
pub const RELAY_DEAD_AFTER: Duration = Duration::from_secs(120);

/// `DefaultRelayTiming`.
#[must_use]
pub fn relay_timing() -> Timing {
    Timing {
        window: RELAY_WINDOW,
        mark_every: RELAY_MARK_EVERY,
        probe_after: RELAY_PROBE_AFTER,
        dead_after: RELAY_DEAD_AFTER,
        retry: RELAY_RETRY,
        horizon: RELAY_HORIZON,
        min_window: olc_relaywin::DEFAULT_MIN_WINDOW,
    }
}

/// `WindowFrame.Encode`.
#[must_use]
pub fn window_frame(kind: u8, counter: u64) -> [u8; WINDOW_FRAME_LEN] {
    let mut f = [0u8; WINDOW_FRAME_LEN];
    f[0] = WINDOW_VERSION;
    f[1] = kind;
    f[2..10].copy_from_slice(&counter.to_be_bytes());
    f[10..].copy_from_slice(
        &u32::try_from(RELAY_WINDOW)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    f
}

/// `ParseWindowFrame`: the kind and the counter of a version 1 frame.
#[must_use]
pub fn parse_window_frame(f: &[u8]) -> Option<(u8, u64)> {
    if f.len() != WINDOW_FRAME_LEN
        || f[0] != WINDOW_VERSION
        || !matches!(f[1], WINDOW_MARK | WINDOW_ECHO)
    {
        return None;
    }
    let mut c = [0u8; 8];
    c.copy_from_slice(&f[2..10]);
    Some((f[1], u64::from_be_bytes(c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_frame_is_gos_fourteen_bytes() {
        let f = window_frame(WINDOW_MARK, 0x0102_0304_0506_0708);
        assert_eq!(f, [1, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 3, 0, 0]);
        assert_eq!(
            parse_window_frame(&f),
            Some((WINDOW_MARK, 0x0102_0304_0506_0708))
        );
        assert_eq!(
            parse_window_frame(&window_frame(WINDOW_ECHO, 5)),
            Some((WINDOW_ECHO, 5))
        );
        assert_eq!(parse_window_frame(&f[..13]), None);
        let mut bad = f;
        bad[1] = 3;
        assert_eq!(parse_window_frame(&bad), None);
        bad = f;
        bad[0] = 2;
        assert_eq!(parse_window_frame(&bad), None);
    }
}
