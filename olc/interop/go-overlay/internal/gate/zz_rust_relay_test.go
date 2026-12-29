// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the relay cell for the
// Rust client, S8R. The engine's S8 forces a client of the Go build onto the
// TURN-over-443 relay path and pulls and pushes through it (its relayPath
// applies to the cli flavour alone, on the local target, for Kontur Talk's
// datachannel). This is the same cell with the Rust client as that client:
// the Rust client of a build with the ice-test-relay feature, handed the
// relay-only hook (OLCRTC_TEST_ICE_RELAY=turns443) in its own environment
// alone, and an ice_transport_policy of relay in its config. The server child
// never gets the hook (childEnv).
//
// The runner judges a cell by Evaluate(<the scenario's ID>), and the engine's
// Evaluate knows the rules of "S8" and no other id: a scenario registered as
// "S8R" would be failed as having no rules. The overlay's scenario therefore
// carries the ID S8, which no other scenario holds for the rust flavour (the
// engine's own S8 applies to the cli flavour alone), and so the engine's four
// rules judge it, not a copy of them: the relay pair under the hook, every
// big pull whole, the push, no frame gap. S8R is the name the live step's
// -olcrtc.gate-rust-live-scenarios list asks for it by (withRelayCell).
//
// The binary is a shim over a ghostlane-engine built with the ice-test-relay
// feature (olc_engine_client), named by -olcrtc.gate-rust-relay-bin: the
// gate's other cells run the build that ships, with no test feature, and
// this cell alone runs the second. The relay client's log is scrubbed like
// the engine's relay client's (relay-client.log in the cell's directory).

package gate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// scenarioS8R is the name of the relay cell for the Rust client in the live
// step's scenario list.
const scenarioS8R = "S8R"

// relayClientLog is the relay client's scrubbed log in its cell's directory.
const relayClientLog = "relay-client.log"

// relayBinEnv names the shim over the engine built with ice-test-relay.
const relayBinEnv = "OLCRTC_GATE_RUST_RELAY_BIN"

var gateRustRelayBin = flag.String("olcrtc.gate-rust-relay-bin", os.Getenv(relayBinEnv),
	"the relay cell's Rust client (a shim over the engine built with the ice-test-relay feature) for S8R")

// ErrNoRustRelayBin is S8R without a client that has the relay hook.
var ErrNoRustRelayBin = errors.New("S8R needs the Rust client of a build with the ice-test-relay feature: pass -olcrtc.gate-rust-relay-bin")

// relayPathRust runs the relay cell for the Rust client: on the local target,
// for Kontur Talk's datachannel, in the rust flavour (the engine's S8 takes
// the cli flavour of the same pair).
func relayPathRust(t Target, p Pair, client string) bool {
	_, local := t.(*LocalTarget)
	return local && p == Pair{providerKtalk, transportData} && client == rustFlavour
}

// rustRelayScenario is the S8R cell: the engine's runS8 with the Rust client
// as its relay client, judged by the engine's S8 rules (see the top).
func rustRelayScenario() Scenario {
	return Scenario{ID: "S8", Name: "relay path, the Rust client", Applies: relayPathRust, Run: runS8Rust}
}

// withRelayCell is reg, which already holds only the scenarios the list names,
// with the relay cell for the Rust client added when the list names S8R.
func withRelayCell(reg []Scenario, want []string) []Scenario {
	if !slices.Contains(want, scenarioS8R) {
		return reg
	}
	return append(slices.Clone(reg), rustRelayScenario())
}

// runS8Rust is the engine's runS8 with env.RelayClient set to the Rust relay
// client of the target's endpoint.
func runS8Rust(ctx context.Context, env *Env) (Metrics, error) {
	lt, ok := env.Target.(*LocalTarget)
	if !ok {
		return nil, ErrNoRelayClient
	}
	bin := *gateRustRelayBin
	if bin == "" {
		return nil, ErrNoRustRelayBin
	}
	saved := env.RelayClient
	env.RelayClient = func(ctx context.Context, ep Endpoint) (*Tunnel, string, error) {
		return startRustRelayClient(ctx, lt, bin, ep, env.Dir)
	}
	defer func() { env.RelayClient = saved }()
	return runS8(ctx, env)
}

// rustRelayConfig is the relay client's config: the endpoint's room and key,
// the SOCKS port, and the relay-only policy.
func rustRelayConfig(ep Endpoint, socksPort int) rustConfig {
	return rustConfig{
		URL: ep.Room, Key: ep.Key, ServerKey: ep.ServerKey, Transport: ep.Transport, DNS: ep.DNS,
		Socks: "127.0.0.1:" + strconv.Itoa(socksPort), DeviceID: "gate-rust-relay",
		Provider: ep.Provider, ICETransportPolicy: "relay", Debug: true,
	}
}

// startRustRelayClient runs the Rust client (bin) on the endpoint, forced onto
// the relay: its config says ice_transport_policy relay and its environment
// carries the hook (OLCRTC_TEST_ICE_RELAY=turns443), which no other child
// gets. It returns once the SOCKS port listens. Its config and raw log are in
// a private directory (0700, the files 0600). The string is the raw log's
// path, valid until the tunnel is stopped; Stop sends SIGTERM and leaves the
// scrubbed log at dir/relay-client.log.
func startRustRelayClient(ctx context.Context, lt *LocalTarget, bin string, ep Endpoint, dir string) (*Tunnel, string, error) {
	port, err := freeLoopbackPort(ctx)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(rustRelayConfig(ep, port))
	if err != nil {
		return nil, "", fmt.Errorf("relay client: %w", err)
	}
	env := childEnv(os.Environ(), iceRelayEnv+"=turns443")
	child, err := startChild(ctx, bin, lt.opts.WorkDir, "relay-rust-", string(raw), env)
	if err != nil {
		return nil, "", err
	}
	secrets := lt.secrets(ep)
	stop := sync.OnceFunc(func() { child.stop(filepath.Join(dir, relayClientLog), secrets) })
	if err := waitForLine(child.log, socksLine, startBudget, child.exited); err != nil {
		tail := clip(Scrub(lastLine(child.log), secrets...))
		stop()
		if ctx.Err() != nil {
			return nil, "", fmt.Errorf("relay client: %w", ctx.Err())
		}
		return nil, "", fmt.Errorf("relay client: %w; last line: %s", err, tail)
	}
	return &Tunnel{SocksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Stop: stop}, child.log, nil
}

// talkTarget is a local target with the Talk pair, for the tests below.
func talkTarget(t *testing.T) *LocalTarget {
	t.Helper()
	lt, err := NewLocalTarget(LocalOptions{
		WorkDir: t.TempDir(), Providers: []string{providerKtalk}, Transports: []string{transportData},
		KTalkRooms: []string{"https://acme.ktalk.ru/abcdefghijkl"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return lt
}

func TestS8RAppliesToTheRustClientOnTalkAlone(t *testing.T) {
	local := talkTarget(t)
	talk := Pair{providerKtalk, transportData}
	if !relayPathRust(local, talk, rustFlavour) {
		t.Error("S8R does not apply to ktalk/datachannel, rust, local")
	}
	for _, client := range []string{cliFlavour, mobileFlavour, "go"} {
		if relayPathRust(local, talk, client) {
			t.Errorf("S8R applies to the %s flavour", client)
		}
	}
	for _, p := range []Pair{{providerJitsi, transportData}, {providerDion, transportVP8}, {providerMTSLink, transportVP8},
		{providerKtalk, transportVP8}} {
		if relayPathRust(local, p, rustFlavour) {
			t.Errorf("S8R applies to %v", p)
		}
	}
	if relayPathRust(&InteropTarget{}, talk, rustFlavour) {
		t.Error("S8R applies to a target that is not the local one")
	}
	// The engine's own S8 is the cli flavour's: no cell is planned twice.
	if relayPath(local, talk, rustFlavour) || !relayPath(local, talk, cliFlavour) {
		t.Error("the engine's S8 does not apply to the cli flavour alone")
	}
	// The scenario the live step adds is the one that applies; only when asked for.
	base := []Scenario{{ID: "S0", Name: "connect", Applies: always}}
	if got := withRelayCell(base, []string{"S0", "S1"}); len(got) != 1 {
		t.Errorf("the relay cell was added to a list that does not name S8R: %d scenarios", len(got))
	}
	got := withRelayCell(base, []string{"S0", scenarioS8R})
	if len(got) != 2 || got[1].Applies == nil || !got[1].Applies(local, talk, rustFlavour) || got[1].Applies(local, talk, cliFlavour) {
		t.Errorf("the list that names S8R holds %d scenarios, the last not the Rust client's relay cell", len(got))
	}
	if len(base) != 1 {
		t.Error("withRelayCell wrote into the list it was given")
	}
}

func TestS8RIsJudgedByS8sRules(t *testing.T) {
	id := rustRelayScenario().ID
	if id != "S8" {
		t.Fatalf("the relay cell's id is %q: the runner judges by the id, and the engine knows the rules of S8 alone", id)
	}
	good := Metrics{MetricRelayPair: 1, MetricRelayPullOK: 6, MetricRelayPullTotal: 6, MetricPushOK: 1, MetricFrameGaps: 0}
	if f := Evaluate(id, good, Local); len(f) != 0 {
		t.Fatalf("a good cell fails: %v", f)
	}
	for _, tc := range []struct {
		key  string
		bad  float64
		want string
	}{
		{MetricRelayPair, 0, "relay_pair"},
		{MetricRelayPullOK, 5, "relay_pull_ok"},
		{MetricPushOK, 0, "push_ok"},
		{MetricFrameGaps, 1, "frame_gaps"},
	} {
		m := Metrics{}
		for k, v := range good {
			m[k] = v
		}
		m[tc.key] = tc.bad
		f := Evaluate(id, m, Local)
		if len(f) != 1 || !strings.Contains(f[0], tc.want) {
			t.Errorf("%s broken: failures = %v, want one naming it", tc.key, f)
		}
	}
	missing := Metrics{MetricRelayPair: 1, MetricRelayPullOK: 6, MetricRelayPullTotal: 6, MetricPushOK: 1}
	if f := Evaluate(id, missing, Local); len(f) != 1 || f[0] != "frame_gaps not measured" {
		t.Errorf("a missing frame_gaps: failures = %v, want it not measured", f)
	}
}

func TestRustRelayClientGetsTheHookAndTheRelayPolicy(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env.txt")
	// A client that says where it was started from: its environment and its
	// config go to files, and it says the line the gate waits for.
	fake := filepath.Join(dir, "fake-client")
	script := "#!/bin/sh\nenv > \"$FAKE_CLIENT_OUT\"\ncp \"$1\" \"$FAKE_CLIENT_OUT.cfg\"\n" +
		"echo \"" + socksLine + "127.0.0.1:1\" >&2\ntrap 'exit 0' TERM\nwhile :; do sleep 1 & wait $!; done\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_CLIENT_OUT", out)
	// The gate process has the hook set, even: only the relay client may keep it.
	t.Setenv(iceRelayEnv, "other")
	lt := talkTarget(t)
	ep := Endpoint{Provider: providerKtalk, Transport: transportData, Room: "https://acme.ktalk.ru/abcdefghijkl",
		Key: strings.Repeat("6b", 32), DNS: defaultDNS}
	ctx, cancel := context.WithTimeout(context.Background(), 3*startBudget)
	defer cancel()
	tun, rawLog, err := startRustRelayClient(ctx, lt, fake, ep, dir)
	if err != nil {
		t.Fatal(err)
	}
	if rawLog == "" {
		t.Error("no raw log path for the cell to read")
	}
	if _, _, err := net.SplitHostPort(tun.SocksAddr); err != nil {
		t.Errorf("the tunnel's SOCKS address %q: %v", tun.SocksAddr, err)
	}
	tun.Stop()
	tun.Stop() // idempotent

	envText, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	hooks := 0
	for _, line := range strings.Split(string(envText), "\n") {
		if strings.HasPrefix(line, iceRelayEnv+"=") {
			hooks++
			if line != iceRelayEnv+"=turns443" {
				t.Errorf("the hook is %q, want turns443", line)
			}
		}
	}
	if hooks != 1 {
		t.Errorf("the relay client has %d hook entries, want exactly one", hooks)
	}
	cfgText, err := os.ReadFile(out + ".cfg")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgText, &cfg); err != nil {
		t.Fatalf("the relay client's config is not JSON: %v", err)
	}
	if cfg["ice_transport_policy"] != "relay" || cfg["provider"] != providerKtalk || cfg["url"] != ep.Room {
		t.Errorf("the relay client's config: policy %v, provider %v", cfg["ice_transport_policy"], cfg["provider"])
	}
	// The server child is started with the environment startServer builds:
	// never with the hook.
	for _, e := range childEnv(os.Environ(), bridgeDelayEnv+"=0s", privateTargetsEnv+"=1") {
		if strings.HasPrefix(e, iceRelayEnv+"=") {
			t.Errorf("the server child's environment holds %q", e)
		}
	}
	// The scrubbed log is left in the cell's directory, secrets out of it.
	scrubbed, err := os.ReadFile(filepath.Join(dir, relayClientLog))
	if err != nil {
		t.Fatalf("no scrubbed log: %v", err)
	}
	if strings.Contains(string(scrubbed), "abcdefghijkl") {
		t.Error("the scrubbed log holds the room")
	}
}
