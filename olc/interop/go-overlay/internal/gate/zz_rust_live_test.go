// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): T3's SaluteJazz rust
// step, run from the build box. The local target's SaluteJazz pair is a
// fresh anonymous room (the provider's own create call, no account) with the
// pinned server in it; this build's Go client runs S0-S5 there first, then
// the Rust client (olc-client with the shaped-tls feature, provider
// salutejazz) runs them in the same room, so each Rust cell is read against
// the Go cell of the same room minutes earlier:
//
//	go test -tags olcrtc_interop[,olcrtc_lean] ./internal/gate -run '^TestGateRustLive$' -olcrtc.gate \
//	    -olcrtc.gate-target=local -olcrtc.gate-providers=salutejazz -olcrtc.gate-transports=datachannel \
//	    -olcrtc.gate-rust-live -olcrtc.gate-rust-bin=<olc-client>
//
// One run joins the service three times (the server, the Go client, the
// Rust client), besides the one create call and a rejoin for any reconnect
// a cell reports; with -olcrtc.gate-rust-only the Go client stays out, so a
// run is the create call and two joins (the server, the Rust client). Go's known S2/S3 failures on this pair (known.go) apply to
// the rust cells as they do to Go's. olc/interop/live.sh runs it with the
// phones' build tags (the Go client is then the mobile flavour).
//
// The app's release gate runs the same test for Jitsi, Telemost, MTS Link, VK
// Calls and DION too (dion-live.sh and telemost-live.sh run it for those two
// from the build box), in the gate's pool rooms (the OLCRTC_GATE_* of the leg) with the Rust
// client alone and -olcrtc.gate-rust-live-scenarios=S0,S1,S2,S3: the cells of
// the Go legs, under the client rust (scripts/gate-rust-live.sh of the app).
// Kontur Talk (ktalk-live.sh runs it from the build box, the pool of
// OLCRTC_GATE_KTALK_ROOMS) adds S8R, the relay cell with the Rust client.
// Bitrix24 (bitrix24-live.sh, the pool of OLCRTC_GATE_BITRIX24_ROOMS and the
// portal session of OLCRTC_GATE_BITRIX24_SESSION) runs S0-S5, S7, S9 and S10.

package gate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

var gateRustLive = flag.Bool("olcrtc.gate-rust-live", false,
	"run TestGateRustLive: the Rust client in a real SaluteJazz room (joins the live service)")

// gateRustLiveScenarios narrows the live step to some scenarios (the app's
// release gate runs S0-S3 on every carrier, as its Go legs do); empty runs
// every scenario the fakes' targets run.
var gateRustLiveScenarios = flag.String("olcrtc.gate-rust-live-scenarios", "",
	"TestGateRustLive: only these scenarios, comma-separated (S0,S1,S2,S3); empty = all")

var gateRustOnly = flag.Bool("olcrtc.gate-rust-only", false,
	"TestGateRustLive without the Go client: one join fewer (the server and the Rust client)")

// TestGateRustLive is the rust step on the local target's SaluteJazz pair.
// rxStatsEnv turns the Rust client's receive statistics on (olc-rtc's
// rxstats, off by default): the runs whose logs are read for them set it,
// and the client child inherits it.
const rxStatsEnv = "OLC_RX_STATS"

func TestGateRustLive(t *testing.T) {
	if !*gateOn || !*gateRustLive || *gateTargetName != targetLocal {
		t.Skip("the live rust step runs with -olcrtc.gate -olcrtc.gate-rust-live -olcrtc.gate-target=local")
	}
	t.Setenv(rxStatsEnv, "1")
	// SaluteJazz is a fresh anonymous room per run, over datachannel alone,
	// and runs on the live budget below. The other carriers are the gate's
	// pool rooms (the OLCRTC_GATE_*_ROOMS and _HOSTS of the leg), over the
	// carrier's own transports, and run as the Go legs do: a server that did
	// not come up and a client the provider refused are tried once more.
	provider := *gateProviders
	if err := liveProvider(provider, *gateTransports); err != nil {
		t.Fatal(err)
	}
	root := moduleRoot(t)
	local, thresholds, secrets := gateTarget(t, root, "", false)
	var target Target = local
	if provider == providerSaluteJazz {
		// The live budget: one room, and the Rust client joins once.
		target = &onceTarget{Target: local}
	}

	guest := rustClient{bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
		extra: func(cfg *rustConfig) {
			cfg.Provider = provider
			if provider == providerSaluteJazz {
				cfg.MaxJoins = 1
			}
			// What the run is for besides the cells: the preconnect's ALPN
			// (tls: ... picked) and the DTLS line. The gate scrubs the room
			// and the key from what it keeps.
			cfg.Debug = true
		}}

	registryMu.Lock()
	saved := registry
	if provider == providerBitrix24 {
		// S9 and S10 with Rust guests (zz_rust_bitrix24_host_test.go).
		registry = onlyScenarios(bitrix24RustCells(saved, guest, nil), *gateRustLiveScenarios)
	} else {
		registry = onlyScenarios(rtcScenarios(saved), *gateRustLiveScenarios)
		// S8R, Kontur Talk's relay cell with the Rust client as its relay
		// client (zz_rust_relay_test.go), is asked for by name.
		if *gateRustLiveScenarios != "" {
			registry = withRelayCell(registry, strings.Split(*gateRustLiveScenarios, ","))
		}
	}
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	var rust Client = guest
	if provider == providerSaluteJazz {
		rust = &onceClient{Client: rust}
	}
	clients := []Client{rust}
	// Only SaluteJazz has a Go client beside it: the other carriers' pool
	// rooms are the Go legs' too, and a run of both would be two joins of one
	// room at once.
	if !*gateRustOnly && provider == providerSaluteJazz {
		goFlavour := ownFlavour(leanBuild)
		if goFlavour == mobileFlavour {
			phoneSettings(t)
		}
		clients = []Client{flavourClient(goFlavour), rust}
	}
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "live-"+provider)
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	rec := NewRecorder(Report{Target: target.Name(), Runner: runnerName()})
	capture := StartCapture()
	defer capture.Stop()
	opt := Options{
		Target: target, Clients: clients, Thresholds: thresholds, Dir: dir, Recorder: rec, Capture: capture,
		Secrets: &secrets, Logf: t.Logf, ReportPath: filepath.Join(dir, reportName),
	}
	RunPlan(runContext(t), opt, func(name string, cell func() error) {
		t.Run(name, func(t *testing.T) {
			switch err := cell(); {
			case errors.Is(err, ErrKnownFailure):
				t.Log(err)
			case err != nil:
				t.Error(err)
			}
		})
	})
	rep := rec.Report()
	for _, c := range rep.Cells {
		raw, _ := json.Marshal(c.Metrics)
		t.Logf("cell %s: %s %s %q", c.ID, c.Status, raw, c.Failures)
	}
	for _, id := range unreported(rep) {
		t.Errorf("%s: %s", id, reasonDidNotRun)
	}
	for _, line := range knownLines(rep) {
		t.Log(line)
	}
	if why := gateFailure(rep); why != "" {
		t.Errorf("gate: %s; the report goes to %s", why, opt.ReportPath)
	}
}

// errLiveBudget refuses a second room or a second Rust start in a live run.
var errLiveBudget = errors.New("the live step's budget is one room and one Rust start: not tried again")

// onceTarget opens one server, ever: the gate's second try of a server that
// did not come up would be a second room.
type onceTarget struct {
	Target
	opened atomic.Bool
}

func (t *onceTarget) Open(ctx context.Context, p Pair, dir string, opt OpenOptions) (Endpoint, func(), error) {
	if t.opened.Swap(true) {
		return Endpoint{}, nil, errLiveBudget
	}
	return t.Target.Open(ctx, p, dir, opt)
}

// onceClient starts its client once: the gate's second try of a client the
// provider refused would be another join.
type onceClient struct {
	Client
	started atomic.Bool
}

func (c *onceClient) Start(ctx context.Context, ep Endpoint) (*Tunnel, error) {
	if c.started.Swap(true) {
		return nil, errLiveBudget
	}
	return c.Client.Start(ctx, ep)
}
