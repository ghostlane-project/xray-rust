//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): relaywin.json, the
// relay window (relaywindow.go) driven by scripts of sends, echoes and room
// checks at stated times, as the Rust port's RelayWindow is: what each step
// answers (open, held, or a probe with the count to mark), which marks went
// on the bridge, and whether the window is on and holding a sender afterwards. The
// session is bare: no bridge, no clock but the one the script names. Since the
// engine moved the window into internal/relaywin (sized per leg), the window is
// relaywin.Windows under the session's key "" at the engine's own timing, and
// every step, sends and echoes too, runs at its script time.

package jitsi

import (
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/relaywin"
	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

type zzRelayOp struct {
	Op      string `json:"op"` // sent, echo, room, reset
	N       int    `json:"n,omitempty"`
	Counter uint64 `json:"counter,omitempty"`
	AtMS    int64  `json:"at_ms"`
}

type zzRelayStep struct {
	Op    zzRelayOp `json:"op"`
	Room  string    `json:"room,omitempty"` // open, held or probe
	Probe uint64    `json:"probe,omitempty"`
	Marks []uint64  `json:"marks"`
	On    bool      `json:"on"`
	Full  bool      `json:"full"`
}

type zzRelayScript struct {
	Name  string        `json:"name"`
	Steps []zzRelayStep `json:"steps"`
}

func zzRunRelay(t *testing.T, name string, ops []zzRelayOp) zzRelayScript {
	js := newSilentSession(t)
	var out relayFrames
	js.sendHook = out.hook
	peer := "peer"
	js.peerEndpoint.Store(&peer)
	js.peerEpoch.Store(0xB0B0B0B0)
	js.localEpoch.Store(0xA0A0A0A0)
	// The engine's own timing; every step names its time, so nothing here
	// reads the clock.
	js.relayTiming = defaultRelayTiming()
	js.relayWins = relaywin.New(js.relayTiming)
	base := time.Now()
	script := zzRelayScript{Name: name}
	seen := 0
	// held: a room check found the window full and has held the sender since
	// (the window's own heldSince), which only a room check that finds room,
	// an echo that moves the window, or a reset ends.
	held := false
	for _, op := range ops {
		step := zzRelayStep{Op: op}
		at := base.Add(time.Duration(op.AtMS) * time.Millisecond)
		switch op.Op {
		case "sent":
			if due, counter := js.relayWins.Sent("", op.N, at); due {
				js.sendWindowFrame("", windowMark, js.peerEpochFor(""), counter)
			}
		case "echo":
			if moved, _ := js.relayWins.ApplyEchoAt("", op.Counter, at); moved {
				held = false
			}
		case "room":
			ok, counter, probe := js.relayRoom("", at)
			held = !ok
			switch {
			case probe:
				step.Room, step.Probe = "probe", counter
				js.sendWindowFrame("", windowMark, js.peerEpochFor(""), counter)
			case ok:
				step.Room = "open"
			default:
				step.Room = "held"
			}
		case "reset":
			js.resetRelayWindows()
			held = false
		default:
			t.Fatalf("unknown op %q", op.Op)
		}
		out.mu.Lock()
		step.Marks = []uint64{}
		for _, f := range out.frames[seen:] {
			step.Marks = append(step.Marks, f.counter)
		}
		seen = len(out.frames)
		out.mu.Unlock()
		on, _, open := js.relayWins.Look("")
		step.On, step.Full = open && on, held
		script.Steps = append(script.Steps, step)
	}
	return script
}

func zzRelay(t *testing.T) {
	const w = relayWindow
	scripts := []zzRelayScript{
		// The first send marks; the echo of the mark turns the window on.
		zzRunRelay(t, "an_echo_turns_the_window_on", []zzRelayOp{
			{Op: "room"}, {Op: "sent", N: 1000}, {Op: "room"}, {Op: "echo", Counter: 1000}, {Op: "room"},
			{Op: "sent", N: 100}, {Op: "echo", Counter: 5000}, {Op: "echo", Counter: 1100}, {Op: "echo", Counter: 1100},
		}),
		// A full window holds, probes once a second, and opens on the echo.
		zzRunRelay(t, "a_full_window_holds_and_probes", []zzRelayOp{
			{Op: "sent", N: 1000}, {Op: "echo", Counter: 1000},
			{Op: "sent", N: w - 1000}, {Op: "room", AtMS: 100}, {Op: "sent", N: 1000}, {Op: "room", AtMS: 200},
			{Op: "room", AtMS: 1500}, {Op: "room", AtMS: 1700}, {Op: "room", AtMS: 2800},
			{Op: "echo", Counter: 1000 + w - 1000}, {Op: "room", AtMS: 2900}, {Op: "echo", Counter: 1000 + w}, {Op: "room", AtMS: 3000},
		}),
		// No echo for the dead interval: the window goes off and what waits drains.
		zzRunRelay(t, "a_silent_peer_turns_the_window_off", []zzRelayOp{
			{Op: "sent", N: 1000}, {Op: "echo", Counter: 1000}, {Op: "sent", N: w},
			{Op: "room", AtMS: 0}, {Op: "room", AtMS: 20000}, {Op: "room", AtMS: 29000}, {Op: "room", AtMS: 31000},
			{Op: "room", AtMS: 32000}, {Op: "sent", N: 10},
		}),
		// Counts never start over: a window opened after a reset starts at the session's count.
		zzRunRelay(t, "a_reset_keeps_the_count", []zzRelayOp{
			{Op: "sent", N: 3000}, {Op: "echo", Counter: 3000}, {Op: "reset"}, {Op: "room"},
			{Op: "sent", N: 70000}, {Op: "echo", Counter: 3000}, {Op: "echo", Counter: 73000}, {Op: "room"},
		}),
	}
	// WriteEngine: the sized window exists only at the engine pin, so this
	// file carries it (the port pin's copy under vectors/2d4266af is the
	// unsized window's).
	zzvectors.WriteEngine(t, "jitsi/relaywin.json", zzGenerator,
		[]string{"internal/engine/jitsi/relaywindow.go", "internal/relaywin/relaywin.go"}, scripts)
}
