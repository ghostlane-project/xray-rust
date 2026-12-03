// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! An end-to-end window over the bridge's relay
//! (`internal/engine/jitsi/relaywindow.go`, olcrtc#15), for a single peer.
//!
//! The JVB reads a sender's association as fast as frames arrive and queues
//! them for the receiver in a send buffer of about 2 MB, dropping what does
//! not fit; Kontur Talk's relay drops sooner. So a sender bounds what it has
//! handed the bridge and the destination has not yet taken off it. It
//! follows its frames with a mark carrying how many bytes it has sent; the
//! destination echoes the mark as soon as its receive loop reaches it; the
//! channel is ordered, so an echo means every frame before the mark has been
//! handed up. A build without the window drops the frames unread, and a
//! sender only holds back once an echo has come.
//!
//! The byte accounting is [`olc_relaywin::Windows`] under the one key `""`
//! (Go's `relayKey` for a session that is not in peer mode), at the engine's
//! own numbers ([`default_timing`]): the window is sized per leg, at most
//! [`WINDOW`] (192 KiB), 64 KiB until the leg is measured, three seconds
//! ([`HORIZON`]) of the best rate the leg has shown lately and no less than
//! [`MIN_WINDOW`]. It applies to every Jitsi session, plain and Talk.
//!
//! Bytes are not all the bridge counts. Between a sender's SCTP and their
//! forwarding the videobridge holds the sender's messages in a queue of 50
//! (`AbstractEndpointMessageTransport`'s `incomingMessageQueue`), which drops
//! its oldest when one more comes and logs nothing. When a packet of the
//! sender's is lost on its way, the bridge's SCTP holds every message behind
//! it until the retransmission and then hands them all to that queue at
//! once: past 50, a record is gone and the lane above stalls on it. So the
//! window also bounds the messages it lets out, frames and marks, to
//! [`MESSAGES`], and marks at least every [`MARK_MESSAGES`] frames, so that
//! small frames are echoed in time. This bound is the port's own: the Go
//! engine's window counts bytes alone. It sits beside the byte window and is
//! bounded by it (at most `4 * MESSAGES` counts are kept before the first
//! echo, [`MESSAGES`] after it).
//!
//! This is the state alone: no clock of its own, no I/O. The caller sends
//! what [`RelayWindow::sent`], [`RelayWindow::room`] and
//! [`RelayWindow::on_frame`] ask for, and waits as [`Room::Held`] says.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use olc_relaywin::Windows;
pub use olc_relaywin::{Look, Timing};

use crate::epoch::Epochs;
use crate::frame::{WindowFrame, WindowKind, WINDOW_FRAME_LEN};

/// The most that may be in flight to the destination where the leg is fast
/// enough to carry it: 192 KiB of frames (`relayWindow`), about 260 KB of
/// `EndpointMessage` JSON at the bridge, far under the ~2 MB it holds for one
/// receiver. It was 512 KiB: on Kontur Talk's relay that dropped two or three
/// 16 KiB messages in 6 of 8 runs, and none in 14 with 128, 224 and 320 KiB.
pub const WINDOW: u64 = 192 << 10;
/// A mark every eighth of the window (`relayMarkEvery`), for one ~100-byte
/// message a mark.
pub const MARK_EVERY: u64 = WINDOW / 8;
/// Each destination's window is sized for its leg: this much time of the
/// best rate the leg has shown lately may be in flight (`relayHorizon`).
pub const HORIZON: Duration = Duration::from_secs(3);
/// The least a sized window shrinks to (`relayMinWindow`).
pub const MIN_WINDOW: u64 = olc_relaywin::DEFAULT_MIN_WINDOW;
/// A sender held this long since its last mark marks again, which repairs a
/// lost mark or echo; until a destination has echoed, its frames are marked
/// this often too (`relayProbeAfter`).
pub const PROBE_AFTER: Duration = Duration::from_secs(1);
/// A destination that has held the sender this long without echoing is gone,
/// and its window is turned off (`relayDeadAfter`).
pub const DEAD_AFTER: Duration = Duration::from_secs(30);
/// How often a held sender looks again (`relayRetry`, `PROBE_AFTER / 4`, in
/// milliseconds because `Duration` division is not `const`; a test pins the
/// formula).
pub const RETRY: Duration = Duration::from_millis(250);
/// Messages let out and not yet echoed, frames and marks, at most: under the
/// bridge's queue of 50 by what else of the session's can be in it (its
/// echoes of the peer's marks, at most the peer's eight and a probe, and the
/// keepalive).
pub const MESSAGES: usize = 40;
/// A mark at least every this many frames: with small frames an echo still
/// comes back every fifth of [`MESSAGES`] or so.
pub const MARK_MESSAGES: usize = MESSAGES / 5;
/// The most messages the window keeps a count of before an echo has turned
/// it on (a peer that never echoes must not grow it without end).
const UNECHOED_KEPT: usize = 4 * MESSAGES;
/// The one key of the single peer's window (Go's `relayKey`: `""` for a
/// session that is not in peer mode).
const KEY: &str = "";

/// The window's pace in the engine (`defaultRelayTiming`).
#[must_use]
pub fn default_timing() -> Timing {
    Timing {
        window: WINDOW,
        mark_every: MARK_EVERY,
        probe_after: PROBE_AFTER,
        dead_after: DEAD_AFTER,
        retry: RETRY,
        horizon: HORIZON,
        min_window: MIN_WINDOW,
    }
}

/// May a frame go now (`relayRoom`)?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// Yes.
    Open,
    /// No: the window is full; look again in [`Timing::retry`], or when an
    /// echo or a reset wakes the sender.
    Held,
    /// No, and a probe is due: send a mark with this count.
    Probe(u64),
}

/// What an echo did (`applyEcho`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoResult {
    /// The window moved: wake a held sender.
    pub moved: bool,
    /// This echo is the first: the destination speaks the window.
    pub turned_on: bool,
}

/// What a window frame from the bridge asks for (`handleWindowFrame`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing: not for this session, or no kind that is acted on.
    None,
    /// Echo the mark: send [`WindowKind::Echo`] to `receiver_epoch`.
    SendEcho {
        /// The mark's sender's epoch.
        receiver_epoch: u32,
        /// Its count.
        counter: u64,
    },
    /// An echo was taken.
    Echoed {
        /// Whether it moved the window.
        moved: bool,
        /// Whether it turned the window on.
        turned_on: bool,
    },
}

/// The 21 bytes of a mark or echo from `local` to `receiver`; `None` while
/// the receiver's epoch is not known: only a mark addressed to its epoch is
/// echoed (`sendWindowFrame`).
#[must_use]
pub fn window_frame_bytes(
    kind: WindowKind,
    local: u32,
    receiver: u32,
    counter: u64,
) -> Option<[u8; WINDOW_FRAME_LEN]> {
    (receiver != 0).then(|| {
        WindowFrame {
            kind,
            sender_epoch: local,
            receiver_epoch: receiver,
            counter,
        }
        .encode()
    })
}

/// The window of a single-peer session.
#[derive(Debug)]
pub struct RelayWindow {
    /// The byte window, under [`KEY`].
    wins: Windows,
    /// Bytes counted by the session in all (the count `wins` opens a window
    /// at): the end count of each message below.
    count: u64,
    /// A room check found the window full and has held the sender since;
    /// only a room check that finds room, an echo that moves the window or a
    /// reset ends it (Go's `heldSince`).
    held: bool,
    /// The count at the end of each message let out and not yet echoed, a
    /// mark's being the count it carries. At most [`UNECHOED_KEPT`] before
    /// the first echo; after it, what [`MESSAGES`] lets out plus a probe a
    /// second.
    messages: VecDeque<u64>,
    /// Frames since the last mark.
    since_mark: usize,
    /// When the last mark went out.
    marked_at: Option<Instant>,
    /// When the message bound began to hold the sender.
    msg_held_since: Option<Instant>,
    /// The message bound let a silent destination go: it holds no more until
    /// an echo moves the window again.
    msg_off: bool,
}

impl RelayWindow {
    /// A window with no destination yet.
    #[must_use]
    pub fn new(timing: Timing) -> Self {
        Self {
            wins: Windows::new(timing),
            count: 0,
            held: false,
            messages: VecDeque::new(),
            since_mark: 0,
            marked_at: None,
            msg_held_since: None,
            msg_off: false,
        }
    }

    /// The timers, with every zero field filled in.
    #[must_use]
    pub fn timing(&self) -> Timing {
        self.wins.timing()
    }

    /// An echo has turned the window on.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.look().is_some_and(|l| l.on)
    }

    /// The window filled and still holds the sender.
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.held
    }

    /// The window toward the destination now: its first size until its leg
    /// has sized it, [`WINDOW`] while no window is open (`Windows::size`).
    #[must_use]
    pub fn size(&self) -> u64 {
        self.wins.size(KEY)
    }

    /// Whether the window is on and what is in flight; `None` while no
    /// window is open. It moves nothing (`Windows::look`).
    #[must_use]
    pub fn look(&self) -> Option<Look> {
        self.wins.look(KEY)
    }

    /// Whether a frame may go now; a held window that is due a probe hands
    /// back the count to mark (`relayRoom`).
    pub fn room(&mut self, now: Instant) -> Room {
        let answer = self.wins.room(KEY, now);
        if answer.probe {
            self.held = true;
            self.mark_at(now);
            return Room::Probe(answer.counter);
        }
        if !answer.ok {
            self.held = true;
            return Room::Held;
        }
        if answer.let_go.is_some() {
            // Gone: what waits for it drains as it used to.
            self.messages.clear();
            self.held = false;
            self.msg_held_since = None;
            return Room::Open;
        }
        let on = self.look().is_some_and(|l| l.on);
        if !on || self.msg_off || self.messages.len() < MESSAGES {
            self.msg_held_since = None;
            self.held = false;
            return Room::Open;
        }
        // The message bound holds the sender, and answers as the byte window
        // does: a probe once a probe interval, gone after the dead one.
        let timing = self.wins.timing();
        let since = *self.msg_held_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= timing.dead_after {
            self.msg_off = true;
            self.messages.clear();
            self.msg_held_since = None;
            self.held = false;
            return Room::Open;
        }
        self.held = true;
        if self
            .marked_at
            .is_none_or(|m| now.saturating_duration_since(m) >= timing.probe_after)
        {
            return Room::Probe(self.mark_at(now));
        }
        Room::Held
    }

    /// Counts a frame of `n` bytes that went on the bridge; the count to
    /// mark when a mark is due: every mark interval of the window's size,
    /// every [`MARK_MESSAGES`] frames once the destination has echoed, and
    /// once a probe interval while it has not yet (`relaySent`).
    pub fn sent(&mut self, n: usize, now: Instant) -> Option<u64> {
        let (due, _) = self.wins.sent(KEY, n, now);
        self.count += n as u64;
        let active = self.is_active();
        self.let_out(self.count, active);
        self.since_mark += 1;
        (due || (active && self.since_mark >= MARK_MESSAGES)).then(|| self.mark_at(now))
    }

    /// Takes an echo for `counter` at `now`: it moves the window only for a
    /// count past the last echo and within what was sent, and sizes the
    /// window for its leg (`applyEcho`, after the caller checked whose echo
    /// it is).
    pub fn echo(&mut self, counter: u64, now: Instant) -> EchoResult {
        let (moved, turned_on) = self.wins.apply_echo_at(KEY, counter, Some(now));
        if moved {
            self.held = false;
            self.msg_held_since = None;
            self.msg_off = false;
            // The channel is ordered: the echo of a mark means every message
            // before it has left the bridge.
            while self.messages.front().is_some_and(|&end| end <= counter) {
                self.messages.pop_front();
            }
        }
        EchoResult { moved, turned_on }
    }

    /// Takes a window frame that came from endpoint `from` at `now`: only
    /// what is addressed to this session's epoch counts, and an echo only
    /// from the endpoint and under the epoch this session sends that peer's
    /// frames to (`handleWindowFrame`).
    pub fn on_frame(
        &mut self,
        from: &str,
        f: &WindowFrame,
        epochs: &Epochs,
        now: Instant,
    ) -> Action {
        let local = epochs.local();
        if f.receiver_epoch != local || f.sender_epoch == 0 || f.sender_epoch == local {
            return Action::None;
        }
        match f.kind {
            WindowKind::Mark => Action::SendEcho {
                receiver_epoch: f.sender_epoch,
                counter: f.counter,
            },
            WindowKind::Echo => {
                if f.sender_epoch != epochs.echoer_epoch(from) {
                    return Action::Echoed {
                        moved: false,
                        turned_on: false,
                    };
                }
                let r = self.echo(f.counter, now);
                Action::Echoed {
                    moved: r.moved,
                    turned_on: r.turned_on,
                }
            }
            WindowKind::Other(_) => Action::None,
        }
    }

    /// Forgets the window: this session or its peer starts over
    /// (`resetRelayWindows`). The session's count goes on, so a late echo of
    /// a mark sent before is out of the next window's range.
    pub fn reset(&mut self) {
        self.wins.reset_all();
        self.messages.clear();
        self.since_mark = 0;
        self.marked_at = None;
        self.msg_held_since = None;
        self.msg_off = false;
        self.held = false;
    }

    /// A mark of the count so far went out at `now`; the count.
    fn mark_at(&mut self, now: Instant) -> u64 {
        self.marked_at = Some(now);
        self.since_mark = 0;
        let end = self.count;
        let active = self.is_active();
        self.let_out(end, active);
        end
    }

    /// A message let out, the count at its end.
    fn let_out(&mut self, end: u64, active: bool) {
        self.messages.push_back(end);
        if !active && self.messages.len() > UNECHOED_KEPT {
            self.messages.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{WindowFrame, WindowKind};
    use olc_relaywin::FIRST_SIZED_WINDOW;
    use std::collections::VecDeque;

    const FRAME: usize = 12 * 1024;
    const LOAD: usize = 6 * 512 * 1024 / FRAME;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// A window that has seen an echo, so it holds.
    fn active(t0: Instant) -> RelayWindow {
        let mut w = RelayWindow::new(default_timing());
        let mark = w.sent(FRAME, t0).expect("the first frame is marked");
        assert!(w.echo(mark, t0).moved);
        assert!(w.is_active());
        w
    }

    #[test]
    fn the_constants() {
        assert_eq!(WINDOW, 192 << 10);
        assert_eq!(MARK_EVERY, 24 << 10);
        assert_eq!(HORIZON, secs(3));
        assert_eq!(MIN_WINDOW, 16 << 10);
        assert_eq!(PROBE_AFTER, secs(1));
        assert_eq!(DEAD_AFTER, secs(30));
        assert_eq!(RETRY, PROBE_AFTER / 4);
        assert_eq!(MESSAGES, 40);
        assert_eq!(MARK_MESSAGES, 8);
        let t = default_timing();
        assert_eq!(
            (t.window, t.mark_every, t.horizon, t.min_window),
            (WINDOW, MARK_EVERY, HORIZON, MIN_WINDOW)
        );
        assert_eq!(
            (t.probe_after, t.dead_after, t.retry),
            (PROBE_AFTER, DEAD_AFTER, RETRY)
        );
        assert_eq!(RelayWindow::new(t).timing(), t, "no field is left zero");
    }

    /// `TestAPeerThatNeverEchoesIsSentToAsBefore`: until an echo has come the
    /// window never holds.
    #[test]
    fn a_window_that_never_echoed_never_holds() {
        let t0 = Instant::now();
        let mut w = RelayWindow::new(default_timing());
        for i in 0..LOAD * 2 {
            assert_eq!(w.room(t0), Room::Open, "frame {i}");
            w.sent(FRAME, t0);
        }
        assert!(!w.is_held());
    }

    /// The first frame is marked at once, then every eighth of the window's
    /// size (the first sized window is 64 KiB, so 8 KiB); until the
    /// destination has echoed, once a probe interval too.
    #[test]
    fn marks_come_every_eighth_of_the_window_and_by_the_probe_until_an_echo() {
        let t0 = Instant::now();
        let every = FIRST_SIZED_WINDOW / 8;
        let mut w = RelayWindow::new(default_timing());
        assert_eq!(w.sent(100, t0), Some(100), "the first frame");
        assert_eq!(w.size(), FIRST_SIZED_WINDOW);
        assert_eq!(w.sent(100, t0), None);
        assert_eq!(w.sent(100, t0 + Duration::from_millis(999)), None);
        assert_eq!(
            w.sent(100, t0 + secs(1)),
            Some(400),
            "a probe interval later"
        );
        // Past the mark interval in bytes.
        assert_eq!(w.sent(every as usize, t0 + secs(1)), Some(400 + every));
        // Once active, only the bytes count.
        assert!(w.echo(400, t0 + secs(1)).moved);
        assert_eq!(w.sent(10, t0 + secs(100)), None);
        assert_eq!(
            w.sent(every as usize, t0 + secs(100)),
            Some(400 + every + 10 + every)
        );
    }

    #[test]
    fn an_echo_moves_the_window_only_within_what_was_sent() {
        let t0 = Instant::now();
        let mut w = RelayWindow::new(default_timing());
        w.sent(1000, t0);
        w.sent(1000, t0);
        // Past what was sent, at or behind the last echo: nothing.
        assert!(!w.echo(2001, t0).moved);
        assert!(!w.echo(0, t0).moved);
        assert!(!w.is_active());
        let e = w.echo(1000, t0);
        assert!(e.moved && e.turned_on);
        let e = w.echo(2000, t0);
        assert!(e.moved && !e.turned_on);
        assert!(!w.echo(2000, t0).moved);
        assert!(!w.echo(1500, t0).moved, "behind a later echo");
    }

    /// The bytes: frames of a mark's worth each, so that the messages do
    /// not bind first. A window not yet sized for its leg is 64 KiB, so the
    /// bytes bind well under the cap.
    #[test]
    fn a_full_window_holds_and_an_echo_makes_room() {
        let t0 = Instant::now();
        let mut w = active(t0);
        let size = w.size();
        assert_eq!(size, FIRST_SIZED_WINDOW);
        let mut counter = FRAME as u64;
        let mut guard = 0;
        while w.room(t0) == Room::Open {
            if let Some(m) = w.sent(MARK_EVERY as usize, t0) {
                counter = m;
            }
            guard += 1;
            assert!(guard < 64, "the window never held");
        }
        assert!(w.look().unwrap().in_flight >= size);
        assert!(w.is_held());
        assert_ne!(w.room(t0), Room::Open);
        // The echo of a mark lets some through.
        assert!(w.echo(counter, t0).moved);
        assert_eq!(w.room(t0), Room::Open);
    }

    /// The messages: small frames fill `MESSAGES` long before the bytes do,
    /// a mark goes every `MARK_MESSAGES` frames, and the echo of one makes
    /// room for what it covers.
    #[test]
    fn small_frames_hold_at_the_message_bound_and_are_marked_by_count() {
        let t0 = Instant::now();
        let mut w = active(t0);
        let mut marks = Vec::new();
        let mut frames = 0;
        while w.room(t0) == Room::Open {
            if let Some(m) = w.sent(100, t0) {
                marks.push(m);
            }
            frames += 1;
            assert!(
                frames <= MESSAGES,
                "{frames} frames and the window is still open"
            );
        }
        // Every MARK_MESSAGES frames a mark; frames and marks fill MESSAGES.
        assert_eq!(marks.len(), frames / MARK_MESSAGES);
        assert_eq!(frames + marks.len(), MESSAGES);
        assert!(
            marks
                .windows(2)
                .all(|p| p[1] - p[0] == 100 * MARK_MESSAGES as u64),
            "{marks:?}"
        );
        // An echo of the first mark lets out as many as it covered.
        assert!(w.echo(marks[0], t0).moved);
        for _ in 0..MARK_MESSAGES {
            assert_eq!(w.room(t0), Room::Open);
            w.sent(100, t0);
        }
        assert_ne!(
            w.room(t0),
            Room::Open,
            "a mark's worth and its mark, no more"
        );
    }

    /// `TestALostEchoIsRepairedByAProbe`: a held sender marks again once a
    /// probe interval has passed.
    #[test]
    fn a_held_sender_probes_once_a_second() {
        let t0 = Instant::now();
        let mut w = active(t0);
        w.sent(WINDOW as usize, t0);
        let held_at = t0 + secs(5);
        // Held, and the last mark is old: probe now.
        assert!(matches!(w.room(held_at), Room::Probe(c) if c == FRAME as u64 + WINDOW));
        assert_eq!(w.room(held_at + Duration::from_millis(500)), Room::Held);
        assert!(matches!(w.room(held_at + secs(1)), Room::Probe(_)));
    }

    /// `TestAPeerThatStopsEchoingIsLetGo`: held for `dead`, the window turns
    /// off and the sender is let through, as before.
    #[test]
    fn a_peer_that_stops_echoing_is_let_go() {
        let t0 = Instant::now();
        let mut w = active(t0);
        w.sent(WINDOW as usize, t0);
        assert!(matches!(w.room(t0), Room::Probe(_)) || w.room(t0) == Room::Held);
        assert_ne!(w.room(t0 + secs(29)), Room::Open);
        assert_eq!(w.room(t0 + secs(30)), Room::Open);
        assert!(!w.is_active());
        // And it holds no more, however much goes.
        for _ in 0..LOAD {
            assert_eq!(w.room(t0 + secs(31)), Room::Open);
            w.sent(FRAME, t0 + secs(31));
        }
    }

    /// `TestAnEchoStartsTheDeadClockOver`.
    #[test]
    fn an_echo_starts_the_dead_clock_over() {
        let t0 = Instant::now();
        let timing = Timing {
            probe_after: secs(3600),
            dead_after: secs(60),
            retry: secs(1),
            ..default_timing()
        };
        let mut w = RelayWindow::new(timing);
        w.sent(FRAME, t0);
        let first = FRAME as u64;
        let second = w.sent(MARK_EVERY as usize, t0).unwrap();
        w.sent(2 * WINDOW as usize, t0);
        assert!(w.echo(first, t0).moved);
        assert_eq!(w.room(t0), Room::Held, "the window is on and full");
        assert!(w.echo(second, t0).moved);
        assert_ne!(
            w.room(t0 + secs(120)),
            Room::Open,
            "an echo did not start the clock over"
        );
        assert_eq!(
            w.room(t0 + secs(240)),
            Room::Open,
            "twice the dead period of silence"
        );
    }

    /// A window opened after a reset starts at the session's count, past
    /// every mark sent before: a late echo of one moves nothing
    /// (`TestAnEchoFromBeforeAResetMovesNoWindow`).
    #[test]
    fn an_echo_from_before_a_reset_moves_nothing() {
        let t0 = Instant::now();
        let mut w = active(t0);
        let old_mark = w.sent(MARK_EVERY as usize, t0).unwrap();
        w.reset();
        assert!(!w.is_active());
        assert_eq!(w.room(t0), Room::Open);
        let fresh = w.sent(FRAME, t0).unwrap();
        assert_eq!(fresh, old_mark + FRAME as u64, "the count goes on");
        assert!(!w.echo(old_mark, t0).moved, "a late echo of an old mark");
        assert!(w.echo(fresh, t0).moved);
    }

    fn epochs(local: u32, peer: u32) -> Epochs {
        let mut e = Epochs::new(local, true);
        e.confirm_peer(&format!("{peer:08x}")).unwrap();
        e.latch_endpoint("peer", Instant::now());
        e
    }

    fn frame(kind: WindowKind, from: u32, to: u32, counter: u64) -> WindowFrame {
        WindowFrame {
            kind,
            sender_epoch: from,
            receiver_epoch: to,
            counter,
        }
    }

    /// `TestWindowFramesStayBetweenTheTwoEnds`: only what is addressed to this
    /// session's epoch, from another epoch, counts; a mark is answered by an
    /// echo to the sender's epoch.
    #[test]
    fn frames_count_only_between_the_two_ends() {
        let e = epochs(0xA0A0_A0A0, 0xB0B0_B0B0);
        let mut w = RelayWindow::new(default_timing());
        let now = Instant::now();
        let mark = frame(WindowKind::Mark, 0xB0B0_B0B0, 0xA0A0_A0A0, 77);
        assert_eq!(
            w.on_frame("peer", &mark, &e, now),
            Action::SendEcho {
                receiver_epoch: 0xB0B0_B0B0,
                counter: 77
            }
        );
        // Addressed to another epoch, from our own epoch, from epoch 0.
        for f in [
            frame(WindowKind::Mark, 0xB0B0_B0B0, 0x1234, 1),
            frame(WindowKind::Mark, 0xA0A0_A0A0, 0xA0A0_A0A0, 1),
            frame(WindowKind::Mark, 0, 0xA0A0_A0A0, 1),
            frame(WindowKind::Other(9), 0xB0B0_B0B0, 0xA0A0_A0A0, 1),
        ] {
            assert_eq!(w.on_frame("peer", &f, &e, now), Action::None, "{f:?}");
        }
    }

    /// `TestOnlyThePeersEndpointMovesTheWindow`.
    #[test]
    fn only_the_peers_endpoint_and_epoch_move_the_window() {
        let e = epochs(0xA0A0_A0A0, 0xB0B0_B0B0);
        let t0 = Instant::now();
        let mut w = RelayWindow::new(default_timing());
        w.sent(1000, t0);
        let echo = |from_epoch| frame(WindowKind::Echo, from_epoch, 0xA0A0_A0A0, 1000);
        // Another endpoint, even under the peer's epoch.
        assert_eq!(
            w.on_frame("stranger", &echo(0xB0B0_B0B0), &e, t0),
            Action::Echoed {
                moved: false,
                turned_on: false
            }
        );
        // The peer's endpoint under another epoch.
        assert_eq!(
            w.on_frame("peer", &echo(0xC0C0_C0C0), &e, t0),
            Action::Echoed {
                moved: false,
                turned_on: false
            }
        );
        assert!(!w.is_active());
        assert_eq!(
            w.on_frame("peer", &echo(0xB0B0_B0B0), &e, t0),
            Action::Echoed {
                moved: true,
                turned_on: true
            }
        );
        assert!(w.is_active());
    }

    #[test]
    fn a_frame_to_an_unknown_epoch_is_not_sent() {
        assert_eq!(window_frame_bytes(WindowKind::Mark, 1, 0, 5), None);
        let b = window_frame_bytes(WindowKind::Mark, 1, 2, 5).unwrap();
        assert_eq!(
            WindowFrame::parse(&b),
            Some(frame(WindowKind::Mark, 1, 2, 5))
        );
    }

    // ---- the relay, as it was measured: `relayModel` ----

    /// The bridge in memory: it takes whatever a sender hands it at once,
    /// holds for the receiver up to `BUFFER` bytes of `EndpointMessage` JSON
    /// (data and window frames alike), drops what does not fit, and delivers
    /// in order only while the receiver's leg is up.
    const BUFFER: usize = 2_000_000;
    /// What one 12 KiB frame costs at the bridge: base64 and the wrapper.
    const WIRE: usize = wire(FRAME);
    /// What a frame of `n` bytes costs at the bridge.
    const fn wire(n: usize) -> usize {
        (n + 13 + 8 + 4) * 4 / 3 + 80
    }
    /// What the videobridge holds of one sender's messages between its SCTP
    /// and their forwarding (`AbstractEndpointMessageTransport`'s
    /// `incomingMessageQueue`, jitsi-videobridge): 50, the oldest dropped
    /// when one more comes, nothing logged. Its SCTP hands that queue at once
    /// every message it held behind a lost packet, when the retransmission
    /// fills the hole.
    const BRIDGE_MESSAGES: usize = 50;
    /// What else of the sender's can be in that queue with its frames and
    /// marks: its echoes of the peer's marks (the peer's window holds after
    /// eight marks, and a probe), the keepalive.
    const OTHER_MESSAGES: usize = 10;

    #[derive(Default)]
    struct Relay {
        to_b: VecDeque<(usize, Vec<u8>)>,
        queued: usize,
        to_a: VecDeque<Vec<u8>>,
        dropped: usize,
        stalled: bool,
    }

    /// A sender `a` and a receiver `b` over the relay, on a manual clock.
    struct Pair {
        now: Instant,
        relay: Relay,
        a: RelayWindow,
        a_epochs: Epochs,
        b_epochs: Epochs,
        b_window: RelayWindow,
        next_seq: u64,
        got: Vec<u64>,
        a_epoch: u32,
        b_epoch: u32,
        lose_echoes: bool,
        /// The size of A's data frames.
        frame: usize,
    }

    impl Pair {
        fn new(timing: Timing) -> Self {
            let (a_epoch, b_epoch) = (0xA0A0_A0A0, 0xB0B0_B0B0);
            let mut a_epochs = Epochs::new(a_epoch, true);
            a_epochs.confirm_peer(&format!("{b_epoch:08x}")).unwrap();
            a_epochs.latch_endpoint("b", Instant::now());
            let mut b_epochs = Epochs::new(b_epoch, true);
            b_epochs.confirm_peer(&format!("{a_epoch:08x}")).unwrap();
            b_epochs.latch_endpoint("a", Instant::now());
            Self {
                now: Instant::now(),
                relay: Relay::default(),
                a: RelayWindow::new(timing),
                a_epochs,
                b_epochs,
                b_window: RelayWindow::new(timing),
                next_seq: 0,
                got: Vec::new(),
                a_epoch,
                b_epoch,
                lose_echoes: false,
                frame: FRAME,
            }
        }

        fn put(&mut self, frame: Vec<u8>, cost: usize) {
            if self.relay.queued + cost > BUFFER {
                self.relay.dropped += 1;
                return;
            }
            self.relay.queued += cost;
            self.relay.to_b.push_back((cost, frame));
        }

        /// A tries to send one frame; true when it went.
        fn try_send(&mut self) -> bool {
            match self.a.room(self.now) {
                Room::Open => {}
                Room::Held => return false,
                Room::Probe(c) => {
                    self.send_window(WindowKind::Mark, c);
                    return false;
                }
            }
            let mut data = vec![0u8; self.frame];
            data[..8].copy_from_slice(&self.next_seq.to_be_bytes());
            self.next_seq += 1;
            let f = crate::frame::encode_frame(&data, self.a_epoch, self.b_epoch).unwrap();
            self.put(f, wire(self.frame));
            if let Some(c) = self.a.sent(self.frame + 12, self.now) {
                self.send_window(WindowKind::Mark, c);
            }
            true
        }

        fn send_window(&mut self, kind: WindowKind, counter: u64) {
            if let Some(b) = window_frame_bytes(kind, self.a_epoch, self.b_epoch, counter) {
                self.put(b.to_vec(), 120);
            }
        }

        /// B's leg: delivers while it is up; marks are echoed.
        fn deliver(&mut self) {
            while !self.relay.stalled {
                let Some((cost, f)) = self.relay.to_b.pop_front() else {
                    break;
                };
                self.relay.queued -= cost;
                if let Some(w) = WindowFrame::parse(&f) {
                    if let Action::SendEcho {
                        receiver_epoch,
                        counter,
                    } = self.b_window.on_frame("a", &w, &self.b_epochs, self.now)
                    {
                        let echo = window_frame_bytes(
                            WindowKind::Echo,
                            self.b_epoch,
                            receiver_epoch,
                            counter,
                        )
                        .unwrap();
                        self.relay.to_a.push_back(echo.to_vec());
                    }
                    continue;
                }
                let got = self.b_epochs.receive("a", &f, self.now);
                let body = got.body.expect("a frame for b");
                self.got
                    .push(u64::from_be_bytes(body[..8].try_into().unwrap()));
            }
            if self.lose_echoes {
                self.relay.to_a.clear();
            }
            while let Some(f) = self.relay.to_a.pop_front() {
                let w = WindowFrame::parse(&f).unwrap();
                self.a.on_frame("b", &w, &self.a_epochs, self.now);
            }
        }

        /// A sends frames until it is held or has sent `n`; 1 ms per frame.
        fn pump(&mut self, n: usize) {
            while (self.next_seq as usize) < n {
                if !self.try_send() {
                    break;
                }
                self.now += Duration::from_millis(1);
                self.deliver();
            }
        }
    }

    /// `TestAStalledReceiverLosesNothingAtTheRelay`: six phones' worth of
    /// frames toward a receiver that does not read, then it reads.
    #[test]
    fn a_stalled_receiver_loses_nothing_at_the_relay() {
        let mut p = Pair::new(default_timing());
        // The handshake: one frame over the open leg, so the window is on.
        p.pump(1);
        assert_eq!(p.got, [0]);
        assert!(p.a.is_active(), "the first echo turned the window on");
        p.relay.stalled = true;
        p.pump(LOAD + 1);
        assert!(p.a.is_held(), "the window held the sender back");
        assert!(
            (p.next_seq as usize) < LOAD + 1,
            "{} frames went",
            p.next_seq
        );
        assert_eq!(
            p.relay.dropped, 0,
            "the sender handed the relay more than it holds"
        );
        // The receiver reads again; the sender goes on to the end.
        p.relay.stalled = false;
        p.deliver();
        for _ in 0..10_000 {
            p.pump(LOAD + 1);
            p.deliver();
            if p.got.len() == LOAD + 1 {
                break;
            }
        }
        assert_eq!(p.relay.dropped, 0);
        assert_eq!(
            p.got,
            (0..=LOAD as u64).collect::<Vec<_>>(),
            "in order, every one"
        );
    }

    /// Without the window the same load overruns the relay: the model drops
    /// (the test above would pass on a model that never did).
    #[test]
    fn the_model_does_drop_when_nothing_holds_the_sender() {
        let mut p = Pair::new(default_timing());
        p.relay.stalled = true;
        for _ in 0..LOAD * 2 {
            let mut data = vec![0u8; FRAME];
            data[..8].copy_from_slice(&p.next_seq.to_be_bytes());
            p.next_seq += 1;
            let f = crate::frame::encode_frame(&data, p.a_epoch, p.b_epoch).unwrap();
            p.put(f, WIRE);
        }
        assert!(p.relay.dropped > 0);
    }

    /// `TestAPeerThatNeverEchoesIsSentToAsBefore`, end to end: marks are
    /// lost on the way, the sender is never held.
    #[test]
    fn an_old_peer_that_never_echoes_does_not_hold_the_sender() {
        let mut p = Pair::new(default_timing());
        p.relay.stalled = true;
        p.pump(LOAD + 1);
        assert_eq!(p.next_seq as usize, LOAD + 1);
        assert!(!p.a.is_active());
    }

    /// `TestALostEchoIsRepairedByAProbe`, end to end: with every echo lost the
    /// window lets `WINDOW` through and holds; the probe a held sender sends
    /// once a probe interval brings a fresh echo, and the load goes on.
    #[test]
    fn a_lost_echo_is_repaired_by_a_probe() {
        let timing = Timing {
            probe_after: Duration::from_millis(20),
            dead_after: secs(60),
            retry: Duration::from_millis(5),
            ..default_timing()
        };
        let mut p = Pair::new(timing);
        p.pump(1);
        assert!(p.a.is_active());
        p.lose_echoes = true;
        for _ in 0..50 {
            p.pump(LOAD + 1);
            p.now += Duration::from_millis(30);
            p.deliver();
        }
        assert!(p.a.is_held(), "the sender was never held");
        assert!(
            p.got.len() <= WINDOW as usize / FRAME + 2,
            "{} frames arrived with every echo lost; the window lets {} through",
            p.got.len(),
            WINDOW as usize / FRAME
        );
        p.lose_echoes = false;
        for _ in 0..10_000 {
            p.pump(LOAD + 1);
            p.now += Duration::from_millis(30);
            p.deliver();
            if p.got.len() == LOAD + 1 {
                break;
            }
        }
        assert_eq!(
            p.got.len(),
            LOAD + 1,
            "the sender stayed held after the echoes came back"
        );
        assert_eq!(p.relay.dropped, 0);
    }

    /// A packet of the sender's lost on its way to the bridge holds every
    /// message behind it there until the retransmission, then the bridge's
    /// SCTP releases them all at once into a queue of `BRIDGE_MESSAGES`. The
    /// window keeps what it lets out under that however small the frames
    /// are: bytes alone do not (512 KiB of 1 KiB frames is 512 messages,
    /// and even of 12 KiB frames it is 43 and their marks). The live runs
    /// lost a record of a 5 MiB push this way after an SCTP timeout; the Go
    /// client, whose records were twice as large, none.
    #[test]
    fn a_hole_at_the_bridge_never_holds_more_messages_than_its_queue() {
        for frame in [FRAME, 8 * 1024, 4 * 1024, 1024, 100] {
            let mut p = Pair::new(default_timing());
            p.frame = frame;
            // The handshake, then the hole: nothing reaches B.
            p.pump(1);
            assert!(p.a.is_active(), "{frame} B frames: the first echo");
            p.relay.stalled = true;
            p.pump(1 << 20);
            assert!(
                p.a.is_held(),
                "{frame} B frames: the window held the sender"
            );
            let held = p.relay.to_b.len();
            assert!(
                held + OTHER_MESSAGES <= BRIDGE_MESSAGES,
                "{frame} B frames: {held} messages behind the hole, and the bridge's queue holds {BRIDGE_MESSAGES}"
            );
            // The retransmission: all of it goes on, in order, nothing lost.
            let n = p.next_seq as usize + 200;
            p.relay.stalled = false;
            for _ in 0..100_000 {
                p.deliver();
                p.pump(n);
                if p.got.len() == n {
                    break;
                }
                p.now += Duration::from_millis(5);
            }
            assert_eq!(p.relay.dropped, 0, "{frame} B frames");
            assert_eq!(
                p.got,
                (0..n as u64).collect::<Vec<_>>(),
                "{frame} B frames: in order, every one"
            );
        }
    }

    /// A window with no leg measured yet is 64 KiB, whatever the cap is: what
    /// a new destination is handed at once is queued at the relay however
    /// slow its leg.
    #[test]
    fn a_fresh_window_is_sized_at_64_kib() {
        let t0 = Instant::now();
        let mut w = RelayWindow::new(default_timing());
        assert_eq!(w.look(), None, "no window is open before the first send");
        assert_eq!(w.size(), WINDOW, "a key with no window is asked at the cap");
        w.sent(1, t0);
        assert_eq!(w.size(), 64 << 10);
        assert_eq!(
            w.look(),
            Some(Look {
                on: false,
                in_flight: 1
            })
        );
    }

    /// The message bound is the port's own and stands beside the sized byte
    /// window: forty small frames hold the sender while the bytes are far
    /// under the window.
    #[test]
    fn the_message_bound_still_holds_with_a_sized_window() {
        let t0 = Instant::now();
        let mut w = active(t0);
        let mut frames = 0;
        while w.room(t0) == Room::Open {
            w.sent(100, t0);
            frames += 1;
            assert!(frames <= MESSAGES, "{frames} frames and the window is open");
        }
        let in_flight = w.look().unwrap().in_flight;
        assert!(
            in_flight < w.size() / 4,
            "{in_flight} bytes in flight, a window of {}: the bytes did not bind",
            w.size()
        );
        assert!(w.is_held());
    }

    /// A reconnect forgets the window: the size is the first sized window
    /// again, nothing is in flight, and the session's count goes on.
    #[test]
    fn a_reconnect_resets_the_window() {
        let t0 = Instant::now();
        let mut w = active(t0);
        // A fast leg: each 64 KiB comes back in 100 ms, so the window grows
        // to the cap.
        let mut at = t0;
        let mut total = FRAME as u64;
        for _ in 0..12 {
            let size = w.size() as usize;
            w.sent(size, at);
            total += size as u64;
            assert_ne!(w.room(at), Room::Open, "a window the leg fills holds");
            at += Duration::from_millis(100);
            assert!(w.echo(total, at).moved);
        }
        assert_eq!(w.size(), WINDOW, "the leg carried it to the cap");
        w.reset();
        assert_eq!(w.look(), None, "nothing in flight");
        assert!(!w.is_active() && !w.is_held());
        let mark = w.sent(1000, at).expect("the first frame of a new window");
        assert_eq!(mark, total + 1000, "the count goes on");
        assert_eq!(w.size(), FIRST_SIZED_WINDOW);
        assert_eq!(w.look().unwrap().in_flight, 1000);
    }
}
