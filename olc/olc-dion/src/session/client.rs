// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The client's part in the call (`roles.go`): which session shares the
//! screen it receives, whether DION confirmed the subscription, when the
//! request was last made, and the stats the web client reports.
//!
//! [`SharerChoice`] is pure: it holds no clock, no task and no socket, so
//! every rule about the sharer is read and tested in one place, with every
//! duration in [`crate::Waits`].

use std::time::{Duration, Instant};

use crate::offer::{AUDIO_RECV_MID, CAMERA_SEND_MID, SCREEN_RECV_MID};
use crate::signal::frames::{
    ClientStat, Sharer, StatAudio, StatAudioIn, StatResolution, StatVideo, StatVideoIn,
    StatVideoOut,
};

/// The codec `client_stat` names (`codecVP8`).
const CODEC_VP8: &str = "VP8";
/// The frame rate `client_stat` names (`statFPS`).
const STAT_FPS: i64 = 25;
/// DION's code for "Screen sharing not switched on" (`screenNotOn`).
pub(crate) const SCREEN_NOT_ON: i64 = 105;

/// What DION's answer to the screen-share request means to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The subscription is confirmed.
    Confirmed,
    /// Code 105: the exit has not switched its share on yet. The request
    /// goes on every retry period, and the speakers state is asked again.
    NotOn,
    /// Any other code. The request goes on all the same.
    Refused(i64),
    /// The answer is about a session that is not the sharer asked for.
    Ignored,
}

/// The sharer the client asks for and what came of it (`generation`'s
/// client fields).
#[derive(Debug, Default)]
pub(crate) struct SharerChoice {
    sharer: Option<Sharer>,
    screen_ok: bool,
    ok_at: Option<Instant>,
    /// When the client last asked the call for the screen share.
    last_try: Option<Instant>,
}

impl SharerChoice {
    /// The session asked for, if any.
    pub(crate) fn sharer(&self) -> Option<&Sharer> {
        self.sharer.as_ref()
    }

    /// DION confirmed the subscription to [`SharerChoice::sharer`].
    pub(crate) const fn screen_ok(&self) -> bool {
        self.screen_ok
    }

    /// When DION confirmed it.
    pub(crate) const fn ok_at(&self) -> Option<Instant> {
        self.ok_at
    }

    /// `clearSharerLocked`.
    pub(crate) fn clear(&mut self) {
        self.sharer = None;
        self.screen_ok = false;
    }

    /// A guest left (`onSpeakerLeft`): whether it was the sharer, now
    /// cleared.
    pub(crate) fn left(&mut self, session_id: &str) -> bool {
        if self.sharer.as_ref().is_some_and(|s| s.session_id == session_id) {
            self.clear();
            return true;
        }
        false
    }

    /// `onClientSpeakers`: the call named `named` as the sharer (or none).
    /// Returns the sharer to ask for now, if it is a new one. `is_me` says
    /// whether a session is this client's own, now or before a rejoin.
    pub(crate) fn speakers(
        &mut self,
        named: Option<&Sharer>,
        ready: bool,
        is_me: impl Fn(&str) -> bool,
    ) -> Option<Sharer> {
        let Some(named) = named else {
            // Nobody shares: a sharer asked for earlier is gone.
            self.clear();
            return None;
        };
        if is_me(&named.session_id) {
            return None;
        }
        if !ready || self.sharer.as_ref().is_some_and(|s| s.session_id == named.session_id) {
            return None;
        }
        self.clear();
        self.sharer = Some(named.clone());
        Some(named.clone())
    }

    /// The client is about to ask the call for the screen share.
    pub(crate) fn asked(&mut self, now: Instant) {
        self.last_try = Some(now);
    }

    /// How long until `retry` has passed since the last ask: zero when it
    /// has, or when none was made (`sleepRetry`'s `left`).
    pub(crate) fn wait_left(&self, now: Instant, retry: Duration) -> Duration {
        self.last_try
            .map_or(Duration::ZERO, |at| (at + retry).saturating_duration_since(now))
    }

    /// `onScreenResult`: DION's answer. `session_id` is the session the
    /// answer names, empty when it names none.
    pub(crate) fn result(
        &mut self,
        session_id: &str,
        code: i64,
        now: Instant,
    ) -> Verdict {
        let Some(sharer) = &self.sharer else {
            return Verdict::Ignored;
        };
        if !session_id.is_empty() && session_id != sharer.session_id {
            return Verdict::Ignored;
        }
        match code {
            0 => {
                self.screen_ok = true;
                self.ok_at = Some(now);
                Verdict::Confirmed
            }
            SCREEN_NOT_ON => Verdict::NotOn,
            other => Verdict::Refused(other),
        }
    }
}

fn resolution() -> StatResolution {
    StatResolution {
        height: 720,
        width: 1280,
    }
}

/// `sendReport`'s report: the web client's stats as Go fills them, a
/// camera out on `CAMERA_SEND_MID`, the call's audio in, and the screen
/// share in once it is confirmed (`screen`: the sharer's session).
pub(crate) fn report(report_time_unix_ms: i64, screen: Option<&str>) -> ClientStat {
    let out = StatVideoOut {
        mid: CAMERA_SEND_MID as i64,
        codec: CODEC_VP8.to_owned(),
        is_enabled: true,
        framerate: STAT_FPS,
        scalability_mode: "L1T1".to_owned(),
        resolution: resolution(),
        ..StatVideoOut::default()
    };
    let incoming = screen
        .map(|session_id| StatVideoIn {
            codec: CODEC_VP8.to_owned(),
            is_enabled: true,
            mid: SCREEN_RECV_MID as i64,
            framerate: STAT_FPS,
            resolution: resolution(),
            session_id: session_id.to_owned(),
            ..StatVideoIn::default()
        })
        .into_iter()
        .collect();
    ClientStat {
        report_time_unix_ms,
        audio: StatAudio {
            incoming: StatAudioIn {
                codec: "opus".to_owned(),
                is_enabled: true,
                mid: AUDIO_RECV_MID as i64,
                ..StatAudioIn::default()
            },
        },
        video: StatVideo {
            incoming,
            out_v2: vec![out.clone()],
            out,
        },
        ..ClientStat::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(id: &str) -> Sharer {
        Sharer {
            session_id: id.to_owned(),
            user_id: format!("u-{id}"),
        }
    }

    #[test]
    fn a_new_sharer_is_asked_for_once() {
        let mut c = SharerChoice::default();
        let none = |_: &str| false;
        // Not ready: nothing is asked for.
        assert_eq!(c.speakers(Some(&named("a")), false, none), None);
        assert_eq!(c.sharer(), None);
        assert_eq!(c.speakers(Some(&named("a")), true, none), Some(named("a")));
        // The same session again is nothing new.
        assert_eq!(c.speakers(Some(&named("a")), true, none), None);
        assert_eq!(c.sharer(), Some(&named("a")));
        // Another one takes the place, and the confirmation is gone.
        c.result("a", 0, Instant::now());
        assert!(c.screen_ok());
        assert_eq!(c.speakers(Some(&named("b")), true, none), Some(named("b")));
        assert!(!c.screen_ok());
        // Nobody shares: the one asked for is gone.
        assert_eq!(c.speakers(None, true, none), None);
        assert_eq!(c.sharer(), None);
    }

    #[test]
    fn the_clients_own_sessions_are_never_asked_for() {
        let mut c = SharerChoice::default();
        let mine = |id: &str| id == "old" || id.is_empty();
        assert_eq!(c.speakers(Some(&named("old")), true, mine), None);
        assert_eq!(c.sharer(), None);
        // It does not clear a sharer asked for already (Go returns first).
        c.speakers(Some(&named("a")), true, mine);
        assert_eq!(c.speakers(Some(&named("old")), true, mine), None);
        assert_eq!(c.sharer(), Some(&named("a")));
    }

    #[test]
    fn answers_are_read_by_their_code() {
        let mut c = SharerChoice::default();
        let now = Instant::now();
        // No sharer asked for yet: nothing to answer.
        assert_eq!(c.result("a", 0, now), Verdict::Ignored);
        c.speakers(Some(&named("a")), true, |_| false);
        assert_eq!(c.result("b", 0, now), Verdict::Ignored);
        assert_eq!(c.result("", 105, now), Verdict::NotOn);
        assert_eq!(c.result("a", 500, now), Verdict::Refused(500));
        assert!(!c.screen_ok());
        assert_eq!(c.result("a", 0, now), Verdict::Confirmed);
        assert!(c.screen_ok());
        assert_eq!(c.ok_at(), Some(now));
        assert!(c.left("a"));
        assert!(!c.screen_ok());
        assert!(!c.left("a"));
    }

    #[test]
    fn two_asks_are_a_retry_period_apart() {
        let mut c = SharerChoice::default();
        let (retry, t0) = (Duration::from_secs(2), Instant::now());
        assert_eq!(c.wait_left(t0, retry), Duration::ZERO);
        c.asked(t0);
        assert_eq!(
            c.wait_left(t0 + Duration::from_millis(500), retry),
            Duration::from_millis(1500)
        );
        assert_eq!(c.wait_left(t0 + retry, retry), Duration::ZERO);
        assert_eq!(c.wait_left(t0 + retry * 2, retry), Duration::ZERO);
    }

    #[test]
    fn the_report_names_the_send_line_and_the_share_once_on() {
        let before = report(1, None);
        assert!(before.video.incoming.is_empty());
        assert_eq!(before.video.out.mid, 12);
        assert_eq!(before.video.out_v2, vec![before.video.out.clone()]);
        assert_eq!(before.audio.incoming.mid, 9);
        assert_eq!(before.audio.incoming.codec, "opus");
        let on = report(2, Some("s-srv"));
        assert_eq!(on.video.incoming.len(), 1);
        assert_eq!(on.video.incoming[0].mid, 14);
        assert_eq!(on.video.incoming[0].session_id, "s-srv");
        assert_eq!(on.video.incoming[0].codec, "VP8");
        assert_eq!(on.video.out.codec, "VP8");
        assert_eq!(on.video.out.framerate, 25);
        assert_eq!(on.video.out.scalability_mode, "L1T1");
        assert_eq!(on.video.out.resolution, resolution());
    }
}
