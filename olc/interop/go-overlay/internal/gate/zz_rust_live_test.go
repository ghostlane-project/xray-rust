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
// The app's release gate runs the same test for Jitsi, MTS Link and VK Calls
// too, in the gate's pool rooms (the OLCRTC_GATE_* of the leg) with the Rust
// client alone and -olcrtc.gate-rust-live-scenarios=S0,S1,S2,S3: the cells of
// the Go legs, under the client rust (scripts/gate-rust-live.sh of the app).

package gate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
func TestGateRustLive(t *testing.T) {
	if !*gateOn || !*gateRustLive || *gateTargetName != targetLocal {
		t.Skip("the live rust step runs with -olcrtc.gate -olcrtc.gate-rust-live -olcrtc.gate-target=local")
	}
	// SaluteJazz is a fresh anonymous room per run, over datachannel alone,
	// and runs on the live budget below. The other carriers are the gate's
	// pool rooms (the OLCRTC_GATE_*_ROOMS and _HOSTS of the leg), over the
	// carrier's own transports, and run as the Go legs do: a server that did
	// not come up and a client the provider refused are tried once more.
	provider := *gateProviders
	switch provider {
	case providerSaluteJazz:
		if *gateTransports != transportData {
			t.Fatalf("the live rust step runs SaluteJazz over datachannel alone: -olcrtc.gate-providers=%s "+
				"-olcrtc.gate-transports=%s", providerSaluteJazz, transportData)
		}
	case "jitsi", "mtslink", "vkcalls":
	default:
		t.Fatalf("the live rust step runs salutejazz, jitsi, mtslink or vkcalls: -olcrtc.gate-providers=%s", provider)
	}
	root := moduleRoot(t)
	local, thresholds, secrets := gateTarget(t, root, "", false)
	var target Target = local
	if provider == providerSaluteJazz {
		// The live budget: one room, and the Rust client joins once.
		target = &onceTarget{Target: local}
	}

	registryMu.Lock()
	saved := registry
	registry = rtcScenarios(saved)
	if *gateRustLiveScenarios != "" {
		want := strings.Split(*gateRustLiveScenarios, ",")
		registry = slices.DeleteFunc(slices.Clone(registry), func(s Scenario) bool { return !slices.Contains(want, s.ID) })
	}
	// XRAY-DIAG (not for landing): on the A/B, S0 pushes liveS0Pushes times,
	// so one run gives several samples of an upload through the bridge.
	if liveAB {
		for i := range registry {
			if registry[i].ID == "S0" {
				registry[i].Run = repeatedS0(liveS0Pushes)
			}
		}
	}
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	var rust Client = rustClient{bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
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
	// The diagnosis's A/B (zz_rust_live_wire_test.go): the Go client right
	// after the Rust client, in the same room against the same server, and
	// the wire counted; every carrier of the live step.
	if liveAB {
		goFlavour := ownFlavour(leanBuild)
		if goFlavour == mobileFlavour {
			phoneSettings(t)
		}
		clients = []Client{wireClient{Client: rust, logf: t.Logf},
			wireClient{Client: flavourClient(goFlavour), logf: t.Logf, verbose: true}}
	}
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "live-"+provider)
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	if liveAB {
		defer startWire(dir, t.Logf)()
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

// liveS0Pushes is how many pushes S0 makes on the A/B (a diagnosis branch).
const liveS0Pushes = 6

// repeatedS0 is S0 with n pushes instead of one: each is logged with its
// time, and the cell's push flag is 1 only if every one went whole.
func repeatedS0(n int) func(ctx context.Context, env *Env) (Metrics, error) {
	return func(ctx context.Context, env *Env) (Metrics, error) {
		m, err := runS0(ctx, env)
		if err != nil || m[MetricPushOK] != 1 {
			return m, err
		}
		for i := 2; i <= n; i++ {
			at := time.Now()
			err := Push(ctx, env.HTTP, env.Load.Sink, pushBytes)
			env.Logf("S0 push %d of %d: %s..%s (%s): %v", i, n, at.UTC().Format("15:04:05.000"),
				time.Now().UTC().Format("15:04:05.000"), time.Since(at).Round(time.Millisecond), err)
			if err != nil {
				m[MetricPushOK] = 0
				break
			}
		}
		return m, nil
	}
}
