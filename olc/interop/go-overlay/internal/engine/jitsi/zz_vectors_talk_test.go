//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): what the Rust client of
// Kontur Talk reads from the engine at the pin. ktalk_frames.json is the
// wire's contract, copied as it is with a sidecar that pins its bytes;
// talk_constants.json is the engine's own constants and texts; relay_sized.json
// is the sized relay window (internal/relaywin) driven by scripts at virtual
// times. Every name is made up; nothing here opens a socket.

package jitsi

import (
	"os"
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/relaywin"
	"github.com/openlibrecommunity/olcrtc/internal/testhooks"
	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

const zzTalkGenerator = "internal/engine/jitsi/zz_vectors_talk_test.go"

// zzKtalkFrames copies the engine's own table of the wire and pins its bytes.
func zzKtalkFrames(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	zzvectors.WriteRaw(t, "jitsi/ktalk_frames.json", raw)
	zzvectors.WriteEngine(t, "jitsi/ktalk_frames.pin.json", zzTalkGenerator,
		[]string{"internal/engine/jitsi/testdata/ktalk_frames.json"},
		struct {
			SHA256 string `json:"sha256"`
			Schema int    `json:"schema"`
		}{zzvectors.Sum(raw), 2})
}

type zzTalkConstants struct {
	SeqHeader                int    `json:"seq_header"`
	PlainHeader              int    `json:"plain_header"`
	MaxMessage               int    `json:"max_message"`
	MaxStreams               int    `json:"max_streams"`
	PeerQueueIdleMS          int64  `json:"peer_queue_idle_ms"`
	FrameSeq1                string `json:"frame_seq1"`
	RelayWindow              int    `json:"relay_window"`
	RelayMarkEvery           int    `json:"relay_mark_every"`
	RelayHorizonMS           int64  `json:"relay_horizon_ms"`
	RelayMinWindow           uint64 `json:"relay_min_window"`
	RelayProbeAfterMS        int64  `json:"relay_probe_after_ms"`
	RelayDeadAfterMS         int64  `json:"relay_dead_after_ms"`
	RelayRetryMS             int64  `json:"relay_retry_ms"`
	RelaySCTPDeadlineMS      int64  `json:"relay_sctp_deadline_ms"`
	PresencePollMS           int64  `json:"presence_poll_ms"`
	PresenceGoneAfter        int    `json:"presence_gone_after"`
	CredentialRefreshTimeout int64  `json:"credential_refresh_timeout_ms"`
	QuietLeaveWaitMS         int64  `json:"quiet_leave_wait_ms"`
	QuietLeaveGraceMS        int64  `json:"quiet_leave_grace_ms"`
	KeepaliveMS              int64  `json:"keepalive_ms"`

	RelayPairLog       string `json:"relay_pair_log"`
	DirectPairLog      string `json:"direct_pair_log"`
	FrameGapLog        string `json:"frame_gap_log"`
	ClientGapLine      string `json:"client_gap_line"`
	ICERelayLine       string `json:"ice_relay_line"`
	ICERelayEnv        string `json:"ice_relay_env"`
	ReasonGap          string `json:"reason_gap"`
	ReasonReset        string `json:"reason_reset"`
	ReasonLeft         string `json:"reason_left"`
	ErrSignalURL       string `json:"err_signal_url"`
	ErrFrameMode       string `json:"err_frame_mode"`
	ErrHost            string `json:"err_host"`
	ErrRoom            string `json:"err_room"`
	WithheldSignal     string `json:"withheld_signal"`
	WithheldToken      string `json:"withheld_token"`
	WithheldConference string `json:"withheld_conference"`
	WithheldSpace      string `json:"withheld_space"`
	TheRoom            string `json:"the_room"`
	TheSpace           string `json:"the_space"`
	SignalTokenParam   string `json:"signal_token_param"`
}

func zzTalkConstantsFile(t *testing.T) {
	t.Helper()
	c := zzTalkConstants{
		SeqHeader:                seqHeaderLen,
		PlainHeader:              plainHeaderLen,
		MaxMessage:               bridgeMaxMessageSize,
		MaxStreams:               maxPeerEpochs,
		PeerQueueIdleMS:          peerQueueIdle.Milliseconds(),
		FrameSeq1:                frameSequenced,
		RelayWindow:              relayWindow,
		RelayMarkEvery:           relayMarkEvery,
		RelayHorizonMS:           relayHorizon.Milliseconds(),
		RelayMinWindow:           relayMinWindow,
		RelayProbeAfterMS:        relayProbeAfter.Milliseconds(),
		RelayDeadAfterMS:         relayDeadAfter.Milliseconds(),
		RelayRetryMS:             relayRetry.Milliseconds(),
		RelaySCTPDeadlineMS:      relaySCTPDeadline.Milliseconds(),
		PresencePollMS:           presencePoll.Milliseconds(),
		PresenceGoneAfter:        presenceGoneAfter,
		CredentialRefreshTimeout: credentialRefreshTimeout.Milliseconds(),
		QuietLeaveWaitMS:         quietLeaveWait.Milliseconds(),
		QuietLeaveGraceMS:        quietLeaveGrace.Milliseconds(),
		// bridgeKeepalive's interval is a constant inside the function.
		KeepaliveMS: 10000,

		RelayPairLog:  RelayPairLog,
		DirectPairLog: directPairLog,
		FrameGapLog:   FrameGapLog,
		ClientGapLine: clientGapLine,
		ICERelayLine:  testhooks.ICERelayLine,
		// The names below are literals in the engine's code (the hook's
		// variable and the three reconnect reasons); the vector states them
		// as the engine writes them.
		ICERelayEnv: "OLCRTC_TEST_ICE_RELAY",
		ReasonGap:   "sequence gap",
		ReasonReset: "the peer reported a sequence gap",
		ReasonLeft:  "the peer left the room",

		ErrSignalURL:       ErrSignalURL.Error(),
		ErrFrameMode:       ErrUnknownFrameMode.Error(),
		ErrHost:            ErrHostRequired.Error(),
		ErrRoom:            ErrRoomRequired.Error(),
		WithheldSignal:     withheldSignal,
		WithheldToken:      withheldToken,
		WithheldConference: withheldConference,
		WithheldSpace:      withheldSpace,
		TheRoom:            theRoom,
		TheSpace:           theSpace,
		SignalTokenParam:   signalTokenParam,
	}
	zzvectors.WriteEngine(t, "jitsi/talk_constants.json", zzTalkGenerator,
		[]string{
			"internal/engine/jitsi/seqframe.go, jitsi.go, relaywindow.go, presence.go, reissue.go, withhold.go",
			"internal/engine/jitsi/turnhosts.go, keepalive.go, bridge.go, epoch.go",
			"internal/testhooks/lines.go",
		}, c)
}

// zzSizedOp is one step of a script on a bare relaywin.Windows, key "".
type zzSizedOp struct {
	Op      string `json:"op"` // sent, echo, room, size
	N       int    `json:"n,omitempty"`
	Counter uint64 `json:"counter,omitempty"`
	AtMS    int64  `json:"at_ms"`
}

// zzSizedWant is what the step answered, and the window's state after it.
type zzSizedWant struct {
	// Due and Counter: a mark is due, and the count it carries (sent).
	Due bool `json:"due,omitempty"`
	// Moved and TurnedOn: an echo moved the window, and was the first (echo).
	Moved    bool `json:"moved,omitempty"`
	TurnedOn bool `json:"turned_on,omitempty"`
	// OK, Probe: a room check's answer (room).
	OK      *bool  `json:"ok,omitempty"`
	Probe   bool   `json:"probe,omitempty"`
	Counter uint64 `json:"counter,omitempty"`
	// Size is the window toward the key after the step; On and InFlight are
	// Look's.
	Size     uint64 `json:"size"`
	On       bool   `json:"on"`
	InFlight uint64 `json:"in_flight"`
}

type zzSizedStep struct {
	Op   zzSizedOp   `json:"op"`
	Want zzSizedWant `json:"want"`
}

type zzSizedScript struct {
	Name  string        `json:"name"`
	Steps []zzSizedStep `json:"steps"`
}

func zzRunSized(t *testing.T, name string, ops []zzSizedOp) zzSizedScript {
	t.Helper()
	w := relaywin.New(defaultRelayTiming())
	base := time.Unix(1_000_000, 0)
	script := zzSizedScript{Name: name}
	for _, op := range ops {
		at := base.Add(time.Duration(op.AtMS) * time.Millisecond)
		var want zzSizedWant
		switch op.Op {
		case "sent":
			want.Due, want.Counter = w.Sent("", op.N, at)
		case "echo":
			want.Moved, want.TurnedOn = w.ApplyEchoAt("", op.Counter, at)
		case "room":
			ok, probe, counter := w.Room("", at)
			want.OK, want.Probe, want.Counter = &ok, probe, counter
		case "size":
		default:
			t.Fatalf("unknown op %q", op.Op)
		}
		want.Size = w.Size("")
		on, inFlight, open := w.Look("")
		want.On, want.InFlight = open && on, inFlight
		script.Steps = append(script.Steps, zzSizedStep{Op: op, Want: want})
	}
	return script
}

func zzSizedLast(s zzSizedScript) zzSizedWant { return s.Steps[len(s.Steps)-1].Want }

func zzSized(t *testing.T) {
	t.Helper()
	const first = 64 << 10

	// A fast leg: each 64 KiB the window lets out comes back in 100 ms, so the
	// best rate (about 655 kB/s) is far past 3 s of the cap, and the window
	// grows from its first size to the cap.
	var fast []zzSizedOp
	total := uint64(0)
	send := func(ops *[]zzSizedOp, n int, at int64) {
		*ops = append(*ops, zzSizedOp{Op: "sent", N: n, AtMS: at})
		total += uint64(n)
	}
	echo := func(ops *[]zzSizedOp, at int64) {
		*ops = append(*ops, zzSizedOp{Op: "echo", Counter: total, AtMS: at})
	}
	room := func(ops *[]zzSizedOp, at int64) { *ops = append(*ops, zzSizedOp{Op: "room", AtMS: at}) }
	size := func(ops *[]zzSizedOp, at int64) { *ops = append(*ops, zzSizedOp{Op: "size", AtMS: at}) }
	send(&fast, 1000, 0)
	echo(&fast, 0)
	for at := int64(0); at < 1200; at += 100 {
		send(&fast, first, at)
		room(&fast, at)
		echo(&fast, at+100)
	}
	size(&fast, 1300)
	scriptFast := zzRunSized(t, "a_fast_leg_grows_to_the_cap", fast)
	if got := zzSizedLast(scriptFast).Size; got != relayWindow {
		t.Fatalf("a fast leg: size %d, want the cap %d", got, relayWindow)
	}

	// A slow leg of 8 KiB/s: the best rate times the horizon (24 KiB) is above
	// the floor (16 KiB) and under the cap, so the window settles there.
	total = 0
	var slow []zzSizedOp
	send(&slow, 1000, 0)
	echo(&slow, 0)
	send(&slow, first, 0)
	room(&slow, 0)
	for sec := int64(1); sec <= 12; sec++ {
		slow = append(slow, zzSizedOp{Op: "echo", Counter: 1000 + uint64(sec)*8192, AtMS: sec * 1000})
		send(&slow, 8192, sec*1000)
		room(&slow, sec*1000)
	}
	size(&slow, 12000)
	scriptSlow := zzRunSized(t, "a_slow_leg_settles_at_its_rate_times_the_horizon", slow)
	if got := zzSizedLast(scriptSlow).Size; got != 8192*3 {
		t.Fatalf("a slow leg: size %d, want %d", got, 8192*3)
	}

	// The first sized window is 64 KiB, and a key with no window is asked at
	// the cap.
	total = 0
	var firstOps []zzSizedOp
	size(&firstOps, 0)
	send(&firstOps, 1, 0)
	size(&firstOps, 0)
	scriptFirst := zzRunSized(t, "the_first_sized_window_is_64_kib", firstOps)
	if got := zzSizedLast(scriptFirst).Size; got != first {
		t.Fatalf("first window: size %d, want %d", got, first)
	}

	// An interval in which no sender was held says nothing about the leg: a
	// slow trickle of echoes with the window never full leaves the size alone.
	total = 0
	var idle []zzSizedOp
	send(&idle, 1000, 0)
	echo(&idle, 0)
	send(&idle, 10, 500)
	room(&idle, 500)
	echo(&idle, 1500)
	send(&idle, 10, 2000)
	room(&idle, 2000)
	echo(&idle, 3000)
	size(&idle, 3000)
	scriptIdle := zzRunSized(t, "an_interval_without_a_held_sender_is_not_measured", idle)
	if got := zzSizedLast(scriptIdle).Size; got != first {
		t.Fatalf("an idle leg: size %d, want %d", got, first)
	}

	zzvectors.WriteEngine(t, "jitsi/relay_sized.json", zzTalkGenerator,
		[]string{"internal/relaywin/relaywin.go", "internal/engine/jitsi/relaywindow.go (defaultRelayTiming)"},
		[]zzSizedScript{scriptFast, scriptSlow, scriptFirst, scriptIdle})
}

func TestZZVectorsTalk(t *testing.T) {
	zzKtalkFrames(t)
	zzTalkConstantsFile(t)
	zzSized(t)
}
