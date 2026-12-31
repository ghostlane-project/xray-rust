//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.

package telemostfake

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// The Rust client alone in a room: it asks the API for the room's connection
// data, joins, goes on saying its beats are keyframes while nobody answers,
// asks again for a rejoin when its socket is lost, and writes nothing of the
// room to its log.
func TestRustTelemostAsksTheRoomAndRejoins(t *testing.T) {
	bin := os.Getenv("OLCRTC_GATE_RUST_BIN")
	if bin == "" {
		t.Skip("OLCRTC_GATE_RUST_BIN names no client")
	}
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	room := hub.Open()
	config, err := json.Marshal(map[string]any{
		"url": room.ID(), "key": strings.Repeat("5a", 32), "transport": "vp8channel",
		"provider": "telemost", "provider_base": hub.Base(), "socks": "127.0.0.1:0",
		"dns": "127.0.0.1:53", "ice_local_ip": "127.0.0.1", "device_id": "interop", "debug": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(path, config, 0o600); err != nil {
		t.Fatal(err)
	}
	log := &output{}
	cmd := exec.Command(bin, path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("the client said:\n%s", log.String())
		}
	}()

	wait := func(what string, done func(State) bool) State {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			st := room.State()
			if done(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v", what, st)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// A beat every two seconds, each a keyframe; the keepalives between are
	// none.
	st := wait("no beats", func(st State) bool { return len(st.Joins) == 1 && st.Joins[0].Keyframes >= 3 })
	if st.Lookups != 1 || st.Joins[0].Keyframes >= st.Joins[0].Frames {
		t.Fatalf("a client nobody answers: %+v", st)
	}
	room.Drop("")
	st = wait("no rejoin", func(st State) bool { return len(st.Joins) == 2 && st.Joins[1].Frames >= 1 })
	if st.Lookups != 2 {
		t.Errorf("%d lookups for two joins", st.Lookups)
	}
	if len(st.Strays) != 0 || len(st.Refused) != 0 {
		t.Errorf("strays %q, refused %q", st.Strays, st.Refused)
	}
	if strings.Contains(log.String(), room.ID()) {
		t.Error("the client's log carries the room")
	}
}
