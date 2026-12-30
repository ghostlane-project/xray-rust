// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).
//
// An overlay file (olc/interop in the xray-rust fork): the gate's dionfake
// target, T2 for the DION carrier. Each cell's server is the pinned Go
// server (this module's, built with the olcrtc_interop tag) with the DION
// engine in a fresh room of a fake call that forwards
// (internal/engine/dionfake): real WebRTC against pion, the server's screen
// share written into the mid 14 of the guests that ask for it, their cameras
// into the server's slots. The client joins the same room as another guest,
// and vp8channel and KCP run end to end over the carrier's own session code.
// No DION service is contacted:
//
//	go test -tags olcrtc_interop ./internal/gate -run '^TestGateRustDionFake$' \
//	    -olcrtc.gate-target=dionfake -olcrtc.gate-rust-bin=<olc-client>
//
// The Go server joins through the "dionfake" provider of the overlay
// (internal/engine/builtin, zz_dionfake.go): the engine has no direct
// credentials for DION (its session needs the event id the provider looks
// up, and the provider's API is a constant), so the provider is the
// engine's own, against the fake's API, which the room link names. The
// client is the Rust one, on direct credentials: the event id, the slug and
// the API in the engine's extra, the guest's token the fake registered. Its
// rejoin therefore reuses the token (a direct engine has no provider to ask
// again), which the fake takes.
//
// Beyond S0-S5 the test holds:
//
//   - the room: no request the web client never makes, no call refused that
//     no request of the engines is expected to draw, video forwarded both
//     ways (the server's share to the client, the client's camera to the
//     server), and the lines every guest offered;
//   - the logs: no line the rust client wrote carries a token, an event id,
//     the room's slug or the key (mtsLogWatch, on the lines as written: the
//     gate's own artifacts are scrubbed, which would hide a leak).

package gate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/engine/dionfake"
)

const (
	platformDionFake = "dionfake-linux"
	// providerDionFake is the provider the server's config names: the
	// overlay's, which issues guests of the fake call.
	providerDionFake = "dionfake"
	engineDion       = "dion"
)

// dionRoom is one cell's room.
type dionRoom struct {
	room *dionfake.Room
}

// dionEnd is a room as it ended.
type dionEnd struct {
	url   string
	state dionfake.State
}

// DionFakeTarget is the Go server in a room of the forwarding fake call.
type DionFakeTarget struct {
	builder *InteropTarget // builds the server binary
	hub     *dionfake.Hub
	origin  *Origin
	watch   *mtsLogWatch

	mu    sync.Mutex
	rooms map[string]*dionRoom // by the endpoint's room
	ended []dionEnd
}

// Name implements Target.
func (t *DionFakeTarget) Name() string { return targetDionFake }

// Platform implements Target.
func (t *DionFakeTarget) Platform() string { return platformDionFake }

// Pairs implements Target: DION carries vp8channel alone.
func (t *DionFakeTarget) Pairs() []Pair { return []Pair{{providerDion, transportVP8}} }

// Load implements Target.
func (t *DionFakeTarget) Load() LoadURLs { return t.origin.URLs }

// guest registers a guest of the room at url and tells the watch its secrets.
func (t *DionFakeTarget) guest(url, name string) (dionfake.Guest, bool) {
	t.mu.Lock()
	r, ok := t.rooms[url]
	t.mu.Unlock()
	if !ok {
		return dionfake.Guest{}, false
	}
	g := r.room.Guest(name)
	t.watch.know(g.Secrets...)
	return g, true
}

// point aims the client's config at the guest the target registered for the
// room its URL names. A URL that names no room of the target is an error,
// and the config is left as it was: a cell opens its room before its client
// starts, and a client left on a made-up slug would dial the real service.
func (t *DionFakeTarget) point(cfg *rustConfig) error {
	g, ok := t.guest(cfg.URL, rustFlavour)
	if !ok {
		return errors.New("the dionfake target holds no room for the client's URL: the client is not started")
	}
	cfg.URL, cfg.Engine, cfg.Token = g.URL, engineDion, g.Token
	cfg.IceLocalIP, cfg.Debug = "127.0.0.1", true
	cfg.EngineExtra = g.Extra
	return nil
}

// dionFlavours checks the flavours the run names: the rust client alone, and
// at least one (an empty list would make the log check vacuous).
func dionFlavours(flavours []string) error {
	if len(flavours) == 0 {
		return errors.New("-olcrtc.gate-flavours names no flavour: the dionfake gate has no client to run")
	}
	for _, name := range flavours {
		if name != rustFlavour {
			return fmt.Errorf("flavour %q: the dionfake target runs the rust client alone (the engine has no direct-credentials client for DION)", name)
		}
	}
	return nil
}

// Open implements Target: a fresh room, channel and key, the server joined.
func (t *DionFakeTarget) Open(ctx context.Context, p Pair, dir string, opt OpenOptions) (Endpoint, func(), error) {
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
	t.rooms[ep.Room] = &dionRoom{room: room}
	t.mu.Unlock()
	t.watch.know(key, room.Slug())
	end := func() {
		st := room.State()
		room.Close()
		t.mu.Lock()
		delete(t.rooms, ep.Room)
		t.ended = append(t.ended, dionEnd{url: ep.Room, state: st})
		t.mu.Unlock()
	}
	binary, err := t.builder.build(ctx)
	if err != nil {
		end()
		return Endpoint{}, nil, err
	}
	srv, err := startServer(ctx, binary, t.builder.work, dionServerConfig(ep, room), opt)
	if err != nil {
		end()
		return Endpoint{}, nil, err
	}
	secrets := append(ep.Secrets(), room.Slug(), room.ProviderLink())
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

// dionServerConfig is the mode: srv YAML of the pair: the overlay's provider
// (a guest of the fake call, made from the room link that names the fake's
// API), the app's vp8channel numbers.
func dionServerConfig(ep Endpoint, room *dionfake.Room) string {
	return strings.Join([]string{
		"mode: srv", "auth: { provider: " + providerDionFake + " }",
		"room: { id: " + strconv.Quote(room.ProviderLink()) + ", channel: " + strconv.Quote(ep.Channel) + " }",
		cryptoLine(ep.Key, "identity", ep.Identity),
		"net: { transport: " + ep.Transport + ", dns: " + strconv.Quote(ep.DNS) + " }",
		fmt.Sprintf("vp8: { fps: %d, batch_size: %d }", ep.VP8FPS, ep.VP8Batch),
		"udp: { enabled: true }", "debug: true",
	}, "\n") + "\n"
}

// dionRoomFailures is what a room that ended says against the run.
func dionRoomFailures(st dionfake.State) []string {
	var out []string
	if len(st.Strays) != 0 {
		out = append(out, fmt.Sprintf("requests the web client never makes: %q", st.Strays))
	}
	if len(st.Refused) != 0 {
		out = append(out, fmt.Sprintf("calls the room refused: %q", st.Refused))
	}
	// The client is the guest the target registered under the flavour's name
	// (its credentials are direct); the server's guest is named by the
	// engine, at random.
	clients := 0
	for _, j := range st.Joins {
		if j.Slots != dionfake.Lines {
			out = append(out, fmt.Sprintf("guest %s offered %d video lines to receive on, want %d", j.Guest, j.Slots, dionfake.Lines))
		}
		if j.Guest != rustFlavour {
			if j.Share == 0 || j.Heard == 0 {
				out = append(out, fmt.Sprintf("the server published %d packets of screen share and was sent %d", j.Share, j.Heard))
			}
			continue
		}
		clients++
		if j.Camera == 0 || j.Heard == 0 {
			out = append(out, fmt.Sprintf("guest %s published %d packets of camera and was sent %d", j.Guest, j.Camera, j.Heard))
		}
	}
	if clients == 0 {
		out = append(out, "no client joined the room")
	}
	return out
}

// TestDionRoomFailuresNameWhatARoomSawWrong holds dionRoomFailures to what
// it names; it needs no client binary.
func TestDionRoomFailuresNameWhatARoomSawWrong(t *testing.T) {
	good := dionfake.State{Joins: []dionfake.Joined{
		{Guest: "Anna K", Share: 9, Heard: 9, Slots: dionfake.Lines},
		{Guest: rustFlavour, Camera: 9, Heard: 9, Slots: dionfake.Lines},
	}}
	if got := dionRoomFailures(good); len(got) != 0 {
		t.Errorf("a good room fails: %q", got)
	}
	bad := func(change func(*dionfake.State), want string) {
		t.Helper()
		st := good
		st.Joins = append([]dionfake.Joined(nil), good.Joins...)
		change(&st)
		got := dionRoomFailures(st)
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("failures = %q, want one about %q", got, want)
		}
	}
	bad(func(st *dionfake.State) { st.Strays = []string{"GET /x"} }, "never makes")
	bad(func(st *dionfake.State) { st.Refused = []string{"offer refused"} }, "refused")
	bad(func(st *dionfake.State) { st.Joins[1].Heard = 0 }, "guest "+rustFlavour)
	bad(func(st *dionfake.State) { st.Joins[1].Camera = 0 }, "0 packets of camera")
	bad(func(st *dionfake.State) { st.Joins[0].Share = 0 }, "screen share")
	bad(func(st *dionfake.State) { st.Joins[0].Heard = 0 }, "was sent 0")
	bad(func(st *dionfake.State) { st.Joins[1].Slots = 1 }, "video lines")
	bad(func(st *dionfake.State) { st.Joins = st.Joins[:1] }, "no client")
}

// TestDionFakeRefusesWhatItCannotServe holds the two guards that keep a run
// from going quiet or going out to the real service: a client whose URL
// names no room of the target is refused and left as it was, and a flavour
// list that is empty or names another client fails.
func TestDionFakeRefusesWhatItCannotServe(t *testing.T) {
	target := &DionFakeTarget{rooms: make(map[string]*dionRoom)}
	cfg := rustConfig{URL: "https://dion.vc/event/abc-def-ghi", Engine: "x"}
	before := cfg
	if err := target.point(&cfg); err == nil {
		t.Error("a client with no room was pointed")
	}
	if cfg.URL != before.URL || cfg.Engine != before.Engine || cfg.Token != "" || cfg.EngineExtra != nil {
		t.Errorf("a refused client's config changed: %+v", cfg)
	}
	for _, bad := range [][]string{nil, {}, {"go"}, {rustFlavour, "go"}} {
		if err := dionFlavours(bad); err == nil {
			t.Errorf("flavours %q were accepted", bad)
		}
	}
	if err := dionFlavours([]string{rustFlavour}); err != nil {
		t.Errorf("the rust flavour was refused: %v", err)
	}
}

// dionFakeRun is one pass of the gate over a hub.
type dionFakeRun struct {
	rep      Report
	opt      Options
	target   *DionFakeTarget
	watch    *mtsLogWatch
	flavours []string
}

// runDionFake is the gate's plan on the dionfake target over `hub`, with the
// scenarios `plan` makes of S0-S5 (those themselves for a nil one). It fails
// the test for a flavour or a room it cannot serve, and for a cell that fails
// unless `failing` says the run expects one (it is logged then, and the caller
// reads the report). A run with a plan of its own is not the gate's: it keeps
// its logs in a directory of its own beside the gate's and writes no report
// file, so the report in the gate's directory stays the gate's.
func runDionFake(t *testing.T, hub *dionfake.Hub, plan func([]Scenario) []Scenario, failing bool) dionFakeRun {
	t.Helper()
	root := moduleRoot(t)
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, targetDionFake)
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
	target := &DionFakeTarget{builder: &InteropTarget{root: root, work: t.TempDir()}, hub: hub, origin: startOrigin(t),
		watch: watch, rooms: make(map[string]*dionRoom)}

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
	if err := dionFlavours(flavours); err != nil {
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
	rec := NewRecorder(Report{Target: targetDionFake, Runner: runnerName()})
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
	return dionFakeRun{rep: rec.Report(), opt: opt, target: target, watch: watch, flavours: flavours}
}

// TestGateRustDionFake is the gate on the dionfake target.
func TestGateRustDionFake(t *testing.T) {
	if *gateTargetName != targetDionFake {
		t.Skip("the DION fake-call gate runs with -olcrtc.gate-target=dionfake")
	}
	hub, err := dionfake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	run := runDionFake(t, hub, nil, false)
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

	// The rooms.
	target.mu.Lock()
	ended := append([]dionEnd(nil), target.ended...)
	target.mu.Unlock()
	if len(ended) == 0 {
		t.Error("no room was opened and closed")
	}
	var forwarded, keyframes int64
	asks, refused := 0, 0
	for i, e := range ended {
		for _, why := range dionRoomFailures(e.state) {
			t.Errorf("room %d: %s", i+1, why)
		}
		keyframes += e.state.Keyframes
		asks += e.state.ScreenAsks
		refused += e.state.ScreenRefused
		for _, j := range e.state.Joins {
			forwarded += j.Heard
		}
	}
	t.Logf("%d rooms: %d video packets forwarded, %d keyframe requests passed back, %d screen share requests of which %d refused",
		len(ended), forwarded, keyframes, asks, refused)

	// The logs.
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

const (
	// callRebuiltAfter is when the server's call drops, counted from its join:
	// the client is up and has pulled pages by then.
	callRebuiltAfter = 15 * time.Second
	// callRebuiltGiveUp ends the wait for a page: past the minute and a half
	// after which a client that was told nothing finds out by itself.
	callRebuiltGiveUp = 2 * time.Minute
	callRebuiltTry    = 3 * time.Second
	callRebuiltEvery  = 200 * time.Millisecond
)

// runCallRebuilt is S9 for a server that never stops: its call drops, as a
// relay that puts it out does, and it joins anew by itself and goes on under
// another epoch, where it says goodbye to the sessions it had. The cell's
// client pulls the small resource all along, until a pull is whole that began
// after the server's second join; what counts is the longest time in which it
// got none.
func (t *DionFakeTarget) runCallRebuilt(ctx context.Context, env *Env) (Metrics, error) {
	ctx, cancel := context.WithTimeout(ctx, callRebuiltAfter+callRebuiltGiveUp)
	defer cancel()
	m := Metrics{MetricHostReturnTotal: 1, MetricHostReturnOK: 0}
	last, worst := time.Now(), time.Duration(0)
	for {
		joins := t.serverJoins(env.Endpoint.Room)
		try, done := context.WithTimeout(ctx, callRebuiltTry)
		_, err := Pull(try, env.HTTP, env.Load.Small, smallBytes)
		done()
		if err == nil {
			worst, last = max(worst, time.Since(last)), time.Now()
			if joins > 1 {
				m[MetricHostReturnOK], m[MetricHostReturnMsMax] = 1, ms(worst)
				return m, nil
			}
		}
		if !pause(ctx, callRebuiltEvery) {
			return m, fmt.Errorf("the last page came %s ago", time.Since(last).Round(time.Second))
		}
	}
}

// serverJoins is how many times the server joined the open room at url.
func (t *DionFakeTarget) serverJoins(url string) int {
	t.mu.Lock()
	r, ok := t.rooms[url]
	t.mu.Unlock()
	if !ok {
		return 0
	}
	n := 0
	for _, j := range r.room.State().Joins {
		if j.Guest != rustFlavour {
			n++
		}
	}
	return n
}

// TestGateRustDionFakeServerRejoins holds the client to a server whose call
// is rebuilt: it is back with it in S9's 15 s. A client that took the
// goodbye for a stranger's waited out its liveness window, a minute and a
// half.
func TestGateRustDionFakeServerRejoins(t *testing.T) {
	if *gateTargetName != targetDionFake {
		t.Skip("the DION fake-call gate runs with -olcrtc.gate-target=dionfake")
	}
	t.Setenv("OLCRTC_TEST_PROVIDER_DROP_AFTER", callRebuiltAfter.String())
	hub, err := dionfake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	run := runDionFake(t, hub, func([]Scenario) []Scenario {
		return []Scenario{{ID: "S9", Name: "the server's call rebuilt", Applies: always,
			Run: func(ctx context.Context, env *Env) (Metrics, error) {
				t, ok := env.Target.(*DionFakeTarget)
				if !ok {
					return nil, errors.New("the target has no fake call")
				}
				return t.runCallRebuilt(ctx, env)
			}}}
	}, false)
	if len(run.rep.Cells) != 1 {
		t.Fatalf("%d cells ran, want 1", len(run.rep.Cells))
	}
	c := run.rep.Cells[0]
	t.Logf("cell %s: %s %v %q", c.ID, c.Status, c.Metrics, c.Failures)
}

// gateReports is every report under the gate's directory, by path, as it
// reads now.
func gateReports(t *testing.T) map[string]string {
	t.Helper()
	dir, err := resolveDir(moduleRoot(t), *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]string)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || d.Name() != reportName {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		found[path] = string(body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// TestGateRustDionFakeWithoutHeartbeat holds the client's idle rule to a
// call that goes quiet: the real call sends a heartbeat every 5 s, which is
// what keeps the client (like the engine's, a 60 s read idle limit) from
// dropping a quiet socket. With the heartbeat switched off the hub says
// nothing after the join, and S4 (a quiet minute) must see the client drop
// the socket at its limit and join again: a rejoin the quiet cell counts as
// a reconnect, so the cell does not pass. It runs S4 alone, with its quiet lengthened to 90 s.
func TestGateRustDionFakeWithoutHeartbeat(t *testing.T) {
	if *gateTargetName != targetDionFake {
		t.Skip("the DION fake-call gate runs with -olcrtc.gate-target=dionfake")
	}
	hub, err := dionfake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	hub.SetHeartbeat(0)
	// S4's own minute ends before the client's 60 s idle limit does (the
	// client's last frame from the call comes a few seconds into the cell):
	// the quiet is lengthened to run past it.
	saved := quietAfterLoad
	quietAfterLoad = 90 * time.Second
	t.Cleanup(func() { quietAfterLoad = saved })
	before := gateReports(t)
	run := runDionFake(t, hub, func(all []Scenario) []Scenario {
		return slices.DeleteFunc(all, func(s Scenario) bool { return s.ID != "S4" })
	}, true)
	// The gate's report is read from its directory by whoever ran the set
	// (the app's release gate counts its cells): a run whose cell is meant
	// to fail may leave no report there, nor change the gate's own.
	if after := gateReports(t); !maps.Equal(before, after) {
		t.Errorf("the run that expects a failing cell changed the reports in the gate's directory: %d before, %d after, or one rewritten",
			len(before), len(after))
	}

	cells := 0
	for _, c := range run.rep.Cells {
		if !strings.HasSuffix(c.ID, "/S4") {
			continue
		}
		cells++
		t.Logf("cell %s: %s %v %q", c.ID, c.Status, c.Metrics, c.Failures)
		if fmt.Sprint(c.Status) == "pass" {
			t.Errorf("S4 passed on a call that says nothing: the client held a silent socket past its idle limit")
		}
	}
	if cells == 0 {
		t.Error("S4 did not run")
	}
	run.target.mu.Lock()
	ended := append([]dionEnd(nil), run.target.ended...)
	run.target.mu.Unlock()
	joins := 0
	for _, e := range ended {
		for _, j := range e.state.Joins {
			if j.Guest == rustFlavour {
				joins++
			}
		}
	}
	if joins < 2 {
		t.Errorf("the client joined %d times in a quiet minute with no heartbeat, want at least 2 (the drop at the idle limit and the rejoin)", joins)
	}
}
