// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the live restart test
// of the Kontur Talk carrier. The pinned Go server and the Rust client in one
// room of a real space (the gate's pool room, OLCRTC_GATE_KTALK_ROOMS); a
// pull through the client; the server stopped, and a new server, on the same
// key, in the same room; the client's next whole pull within 15 s; three
// restarts in all, and the client's log says why it rejoined each time (the
// reason is logged: the server's goodbye ends the control stream, or the room
// says the peer left). It joins the live service, so it is
// run by ktalk-live.sh with the output scrubbed, never by hand:
//
//	bash olc/interop/ktalk-live.sh <ghostlane-engine-bin> <rooms-file> restart
//
// It is skipped unless OLCRTC_GATE_KTALK_ROOMS and the Rust client's binary
// are set. The big pull is the origin's (-olcrtc.gate-big-mb: the script sets
// 1, a 1 MiB pull). Nothing of the room, the space or a token reaches a log
// line of this test: it logs counts and scrubbed text only.

package gate

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// restartRuns is how many times the server is stopped and started again.
	restartRuns = 3
	// restartPullWithin is how long the client has, after the new server is
	// in the room, to carry a whole pull.
	restartPullWithin = 15 * time.Second
	// restartReason is the prefix of every reason a reconnect is asked for:
	// the client's log says why it rejoined. A server that stops cleanly ends
	// its control stream first (the reason is then the client's liveness); a
	// server that is gone from the room is "the peer left the room". Either
	// is a reason; a restart with none is a failure.
	restartReason = "jitsi reconnect requested: "
)

// lineRecorder keeps every line written to the process log, and passes it on.
type lineRecorder struct {
	next io.Writer

	mu    sync.Mutex
	lines []string
}

// Write implements io.Writer.
func (r *lineRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.lines = append(r.lines, strings.Split(strings.TrimRight(string(p), "\n"), "\n")...)
	r.mu.Unlock()
	return r.next.Write(p)
}

// reasons are the reasons of every reconnect the client asked for, in order
// (the text after the prefix: a short phrase, no name of the room).
func (r *lineRecorder) reasons() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range r.lines {
		if _, why, ok := strings.Cut(l, restartReason); ok {
			out = append(out, strings.TrimSpace(why))
		}
	}
	return out
}

// count is how many lines hold sub.
func (r *lineRecorder) count(sub string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// tail is the last n lines, scrubbed of secrets.
func (r *lineRecorder) tail(n int, secrets []string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	lines := r.lines
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return Scrub(strings.Join(lines, "\n"), secrets...)
}

// restartServer starts a server on ep again: the same room, the same key, the
// same config, and returns once it has joined. Its scrubbed log is kept in
// dir as srv-again-<n>.log.
func restartServer(ctx context.Context, lt *LocalTarget, ep Endpoint, dir string, n int, opt OpenOptions) (func(), error) {
	binary, err := lt.build(ctx)
	if err != nil {
		return nil, err
	}
	secrets := lt.secrets(ep)
	srv, err := startServer(ctx, binary, lt.opts.WorkDir, RenderServerConfig(ep, lt.token(ep.Provider)), opt)
	if err != nil {
		return nil, err
	}
	stop := func() { srv.stop(filepath.Join(dir, fmt.Sprintf("srv-again-%d.log", n)), secrets) }
	if err := waitForLine(srv.log, linkedLine, lt.linkWait, srv.exited); err != nil {
		tail := clip(Scrub(lastLine(srv.log), secrets...))
		stop()
		return nil, fmt.Errorf("%w; last server line: %s", err, tail)
	}
	return stop, nil
}

// TestRustKtalkLiveRestart is the live restart test.
func TestRustKtalkLiveRestart(t *testing.T) {
	if os.Getenv(envKTalkRooms) == "" || *gateRustBin == "" {
		t.Skip(envKTalkRooms + " and the Rust client's binary (-olcrtc.gate-rust-bin) name the live restart test's room and client")
	}
	if *gateTargetName != targetLocal {
		t.Skip("the live restart test runs with -olcrtc.gate-target=local")
	}
	root := moduleRoot(t)
	lt, _ := localTarget(t, root, "", false)
	talk := Pair{providerKtalk, transportData}
	ctx := runContext(t)
	dir := t.TempDir()
	opt := OpenOptions{}

	rec := &lineRecorder{next: log.Writer()}
	log.SetOutput(rec)
	t.Cleanup(func() { log.SetOutput(rec.next) })

	ep, stopServer, err := lt.Open(ctx, talk, dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	var current func() = stopServer
	t.Cleanup(func() { current() })
	secrets := lt.secrets(ep)

	child, err := startRust(ctx, *gateRustBin, ep, func(cfg *rustConfig) {
		cfg.Provider = providerKtalk
		cfg.Debug = true
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := child.listening(startBudget, stopBudget)
	if err != nil {
		t.Fatalf("the client did not listen: %v", err)
	}
	t.Cleanup(func() { child.halt(stopBudget, t.Logf) })
	dial, err := SocksDialer(addr)
	if err != nil {
		t.Fatal(err)
	}
	hc := HTTPClient(dial, 2*restartPullWithin)
	load := lt.Load()
	pull := func() error {
		_, err := Pull(ctx, hc, load.Big, load.BigBytes)
		return err
	}
	pullSoon := func(within time.Duration) error {
		deadline := time.Now().Add(within)
		var last error
		for time.Now().Before(deadline) {
			if last = pull(); last == nil {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return last
	}
	if err := pullSoon(restartPullWithin * 2); err != nil {
		t.Fatalf("the first pull, before any restart: %v\n%s", err, rec.tail(30, secrets))
	}

	for n := 1; n <= restartRuns; n++ {
		asked := rec.count(restartReason)
		// The client's presence watch counts a server's absence only for one
		// it has seen at a poll (a second apart): let it see this one.
		time.Sleep(3500 * time.Millisecond)
		current()
		// The client says why it rejoins.
		deadline := time.Now().Add(30 * time.Second)
		for rec.count(restartReason) <= asked && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		if got := rec.count(restartReason); got <= asked {
			t.Fatalf("restart %d: the client's log gives no reason for a rejoin\n%s", n, rec.tail(30, secrets))
		}
		stop, err := restartServer(ctx, lt, ep, dir, n, opt)
		if err != nil {
			t.Fatalf("restart %d: the new server: %v", n, err)
		}
		current = stop
		if err := pullSoon(restartPullWithin); err != nil {
			t.Fatalf("restart %d: no whole pull within %s of the new server's join: %v\n%s", n, restartPullWithin, err, rec.tail(30, secrets))
		}
		t.Logf("restart %d: a whole pull after the new server joined; the client's reasons so far: %q", n, rec.reasons())
	}
}
