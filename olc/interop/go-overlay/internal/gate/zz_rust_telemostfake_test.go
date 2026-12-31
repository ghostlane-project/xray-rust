//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the gate's
// telemostfake target, T2 for the Telemost carrier. Each cell's server is the
// Go server (this module's, built with the olcrtc_interop tag) with the
// Goolom engine in a fresh room of a fake SFU that forwards as the real relay
// does (internal/engine/telemostfake): of a track's keyframes one in ten,
// nothing for a moment after one, everything else at once. The client joins
// the same room as another guest, on direct credentials, and vp8channel and
// KCP run end to end over the carrier's own session code. No Yandex service
// is contacted:
//
//	go test -tags olcrtc_interop ./internal/gate -run '^TestGateRustTelemostFake$' \
//	    -olcrtc.gate-target=telemostfake -olcrtc.gate-rust-bin=<olc-client>
//
// Beyond S0-S5 the test holds:
//
//   - the frames: both ends say of hardly any frame that it is a keyframe;
//   - the room: no request the web client never makes, and video forwarded
//     both ways;
//   - the logs: no line the rust client wrote carries the room, a peer id,
//     credentials or the key.

package gate

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/engine/telemostfake"
)

const (
	targetTelemostFake   = "telemostfake"
	platformTelemostFake = "telemostfake-linux"
	// providerTelemostFake is the provider the server's config names: the
	// overlay's, which asks the fake call's API.
	providerTelemostFake = "telemostfake"
	engineTelemost       = "telemost"
)

// telemostRoom is one cell's room.
type telemostRoom struct {
	room *telemostfake.Room
}

// TelemostFakeTarget is the Go server in a room of the forwarding fake SFU.
type TelemostFakeTarget struct {
	builder *InteropTarget // builds the server binary
	hub     *telemostfake.Hub
	origin  *Origin
	watch   *mtsLogWatch

	mu    sync.Mutex
	rooms map[string]*telemostRoom // by the endpoint's room
	ended []telemostfake.State
}

// Name implements Target.
func (t *TelemostFakeTarget) Name() string { return targetTelemostFake }

// Platform implements Target.
func (t *TelemostFakeTarget) Platform() string { return platformTelemostFake }

// Pairs implements Target: the lane is vp8channel alone.
func (t *TelemostFakeTarget) Pairs() []Pair { return []Pair{{providerTelemost, transportVP8}} }

// Load implements Target.
func (t *TelemostFakeTarget) Load() LoadURLs { return t.origin.URLs }

// point aims the client's config at a guest of the room its URL names. A URL
// that names no room of the target is an error, and the config is left as it
// was.
func (t *TelemostFakeTarget) point(cfg *rustConfig) error {
	t.mu.Lock()
	r, ok := t.rooms[cfg.URL]
	t.mu.Unlock()
	if !ok {
		return errors.New("the telemostfake target holds no room for the client's URL: the client is not started")
	}
	g := r.room.Guest(rustFlavour)
	t.watch.know(g.Secrets...)
	cfg.URL, cfg.Engine, cfg.Token = g.URL, engineTelemost, g.Token
	cfg.IceLocalIP, cfg.Debug = "127.0.0.1", true
	cfg.EngineExtra = g.Extra
	return nil
}

// telemostFlavours checks the flavours the run names: the rust client alone.
func telemostFlavours(flavours []string) error {
	if len(flavours) == 0 {
		return errors.New("-olcrtc.gate-flavours names no flavour: the telemostfake gate has no client to run")
	}
	for _, name := range flavours {
		if name != rustFlavour {
			return fmt.Errorf("flavour %q: the telemostfake target runs the rust client alone", name)
		}
	}
	return nil
}

// Open implements Target: a fresh room, channel and key, the server joined.
func (t *TelemostFakeTarget) Open(ctx context.Context, p Pair, dir string, opt OpenOptions) (Endpoint, func(), error) {
	key, err := NewKey()
	if err != nil {
		return Endpoint{}, nil, err
	}
	channel, err := NewChannel()
	if err != nil {
		return Endpoint{}, nil, err
	}
	identity, serverKey, err := NewIdentity()
	if err != nil {
		return Endpoint{}, nil, err
	}
	room := t.hub.Open()
	ep := Endpoint{Provider: p.Provider, Transport: p.Transport, Room: room.Link(), Channel: channel, Key: key,
		Identity: identity, ServerKey: serverKey, DNS: defaultDNS, VP8FPS: appVP8FPS, VP8Batch: appVP8Batch}
	t.mu.Lock()
	t.rooms[ep.Room] = &telemostRoom{room: room}
	t.mu.Unlock()
	t.watch.know(key, room.ID())
	end := func() {
		st := room.State()
		room.Close()
		t.mu.Lock()
		delete(t.rooms, ep.Room)
		t.ended = append(t.ended, st)
		t.mu.Unlock()
	}
	binary, err := t.builder.build(ctx)
	if err != nil {
		end()
		return Endpoint{}, nil, err
	}
	srv, err := startServer(ctx, binary, t.builder.work, telemostServerConfig(ep, room), opt)
	if err != nil {
		end()
		return Endpoint{}, nil, err
	}
	secrets := append(ep.Secrets(), room.ID(), room.ProviderLink())
	stop := sync.OnceFunc(func() {
		srv.stop(filepath.Join(dir, serverLogName), secrets)
		end()
	})
	if err := waitForLine(srv.log, linkedLine, linkBudget, srv.exited); err != nil {
		tail := clip(Scrub(lastLine(srv.log), secrets...))
		stop()
		return Endpoint{}, nil, fmt.Errorf("%w; last server line: %s", err, tail)
	}
	return ep, stop, nil
}

// telemostServerConfig is the mode: srv YAML of the pair: the overlay's
// provider against the fake's API, which the room link names.
func telemostServerConfig(ep Endpoint, room *telemostfake.Room) string {
	return strings.Join([]string{
		"mode: srv", "auth: { provider: " + providerTelemostFake + " }",
		"room: { id: " + strconv.Quote(room.ProviderLink()) + ", channel: " + strconv.Quote(ep.Channel) + " }",
		cryptoLine(ep.Key, "identity", ep.Identity),
		"net: { transport: " + ep.Transport + ", dns: " + strconv.Quote(ep.DNS) + " }",
		fmt.Sprintf("vp8: { fps: %d, batch_size: %d }", ep.VP8FPS, ep.VP8Batch),
		"udp: { enabled: true }", "debug: true",
	}, "\n") + "\n"
}

// telemostRoomFailures is what a room that ended says against the run. A
// track says of few of its frames that they are keyframes: at its start,
// when the relay asks (a few times), and a client's beats until it is
// answered.
func telemostRoomFailures(st telemostfake.State) []string {
	var out []string
	if len(st.Strays) != 0 {
		out = append(out, fmt.Sprintf("requests the web client never makes: %q", st.Strays))
	}
	if len(st.Refused) != 0 {
		out = append(out, fmt.Sprintf("the call could not take: %q", st.Refused))
	}
	clients := 0
	for _, j := range st.Joins {
		if j.Name == rustFlavour {
			clients++
		}
		if j.Frames == 0 || j.Heard == 0 {
			out = append(out, fmt.Sprintf("guest %s published %d frames and was sent %d packets", j.Name, j.Frames, j.Heard))
		}
		if j.Keyframes == 0 || j.Keyframes > 8+j.Frames/50 {
			out = append(out, fmt.Sprintf("guest %s said of %d frames in %d that they are keyframes", j.Name, j.Keyframes, j.Frames))
		}
	}
	if clients == 0 {
		out = append(out, "no client joined the room")
	}
	return out
}

// TestTelemostRoomFailuresNameWhatARoomSawWrong holds telemostRoomFailures to
// what it names; it needs no client binary.
func TestTelemostRoomFailuresNameWhatARoomSawWrong(t *testing.T) {
	good := []telemostfake.Joined{
		{Name: "Anna K", Frames: 900, Keyframes: 2, Heard: 9},
		{Name: rustFlavour, Frames: 900, Keyframes: 2, Heard: 9},
	}
	if got := telemostRoomFailures(telemostfake.State{Joins: good}); len(got) != 0 {
		t.Errorf("a good room fails: %q", got)
	}
	bad := func(change func(*telemostfake.State), want string) {
		t.Helper()
		st := telemostfake.State{Joins: append([]telemostfake.Joined(nil), good...)}
		change(&st)
		got := telemostRoomFailures(st)
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("failures = %q, want one about %q", got, want)
		}
	}
	bad(func(st *telemostfake.State) { st.Strays = []string{"GET /x"} }, "never makes")
	bad(func(st *telemostfake.State) { st.Refused = []string{"offer"} }, "could not take")
	bad(func(st *telemostfake.State) { st.Joins[1].Heard = 0 }, "guest "+rustFlavour)
	bad(func(st *telemostfake.State) { st.Joins[1].Keyframes = 900 }, "keyframes")
	bad(func(st *telemostfake.State) { st.Joins = st.Joins[:1] }, "no client")
}

// telemostFakeRun is one pass of the gate over a hub.
type telemostFakeRun struct {
	rep      Report
	opt      Options
	target   *TelemostFakeTarget
	watch    *mtsLogWatch
	flavours []string
}

// runTelemostFake is the gate's plan on the telemostfake target over `hub`, with the
// scenarios `plan` makes of S0-S5 (those themselves for a nil one). It fails
// the test for a flavour or a room it cannot serve, and for a cell that fails
// unless `failing` says the run expects one (it is logged then, and the caller
// reads the report). A run with a plan of its own is not the gate's: it keeps
// its logs in a directory of its own beside the gate's and writes no report
// file, so the report in the gate's directory stays the gate's.
func runTelemostFake(t *testing.T, hub *telemostfake.Hub, plan func([]Scenario) []Scenario, failing bool) telemostFakeRun {
	t.Helper()
	root := moduleRoot(t)
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, targetTelemostFake)
	reportPath := filepath.Join(dir, reportName)
	if plan != nil {
		dir += "-" + strings.ToLower(t.Name())
		reportPath = ""
	}
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	capture := StartCapture()
	t.Cleanup(capture.Stop)
	// The watch sits between the logger and the capture: it reads the
	// lines as they were written.
	watch := newMTSLogWatch(log.Writer())
	log.SetOutput(watch)
	target := &TelemostFakeTarget{builder: &InteropTarget{root: root, work: t.TempDir()}, hub: hub, origin: startOrigin(t),
		watch: watch, rooms: make(map[string]*telemostRoom)}

	registryMu.Lock()
	saved := registry
	registry = rtcScenarios(saved)
	if plan != nil {
		registry = plan(registry)
	}
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	flavours := splitList(*gateFlavours)
	if err := telemostFlavours(flavours); err != nil {
		t.Fatal(err)
	}
	var clients []Client
	for range flavours {
		clients = append(clients, mtsWatched{watch: watch, Client: rustClient{
			bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
			extra: func(cfg *rustConfig) {
				if err := target.point(cfg); err != nil {
					t.Fatal(err)
				}
			}}})
	}
	rec := NewRecorder(Report{Target: targetTelemostFake, Runner: runnerName()})
	secrets := []string{}
	opt := Options{
		Target: target, Clients: clients, Thresholds: Local, Dir: dir, Recorder: rec, Capture: capture,
		Secrets: &secrets, Logf: t.Logf, ReportPath: reportPath,
	}
	RunPlan(runContext(t), opt, func(name string, cell func() error) {
		t.Run(name, func(t *testing.T) {
			if err := cell(); err != nil {
				if failing {
					t.Logf("cell failed, as this run expects: %v", err)
					return
				}
				t.Error(err)
			}
		})
	})
	log.SetOutput(watch.next)
	return telemostFakeRun{rep: rec.Report(), opt: opt, target: target, watch: watch, flavours: flavours}
}

// TestGateRustTelemostFake is the gate on the telemostfake target.
func TestGateRustTelemostFake(t *testing.T) {
	if *gateTargetName != targetTelemostFake {
		t.Skip("the Telemost fake-call gate runs with -olcrtc.gate-target=telemostfake")
	}
	hub, err := telemostfake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	run := runTelemostFake(t, hub, nil, false)
	rep, opt, target, watch, flavours := run.rep, run.opt, run.target, run.watch, run.flavours
	for _, c := range rep.Cells {
		t.Logf("cell %s: %s %v %q", c.ID, c.Status, c.Metrics, c.Failures)
	}
	for _, id := range unreported(rep) {
		t.Errorf("%s: %s", id, reasonDidNotRun)
	}
	if why := gateFailure(rep); why != "" {
		t.Errorf("gate: %s; the report goes to %s", why, opt.ReportPath)
	}

	target.mu.Lock()
	ended := append([]telemostfake.State(nil), target.ended...)
	target.mu.Unlock()
	if len(ended) == 0 {
		t.Error("no room was opened and closed")
	}
	for i, st := range ended {
		for _, why := range telemostRoomFailures(st) {
			t.Errorf("room %d: %s", i+1, why)
		}
		for _, j := range st.Joins {
			t.Logf("room %d, %s: %d frames (%d keyframes), %d forwarded (%d), sent %d packets",
				i+1, j.Name, j.Frames, j.Keyframes, j.Forwarded, j.ForwardedKeyframes, j.Heard)
		}
		t.Logf("room %d: %d keyframe requests", i+1, st.PLIs)
	}

	for _, flavour := range flavours {
		lines, leaks, samples, _ := watch.seen(flavour)
		if lines == 0 {
			t.Error("the log watch read no line of the rust client: its secret check checked nothing")
		}
		if leaks != 0 {
			t.Errorf("%d of the rust client's %d log lines carry a secret of the join:\n%s", leaks, lines,
				strings.Join(samples, "\n"))
		}
		t.Logf("rust client: %d log lines, %d with a secret of the join", lines, leaks)
	}
}
