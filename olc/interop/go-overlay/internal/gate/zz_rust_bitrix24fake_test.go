// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the gate's
// bitrix24fake target, T2 for the Bitrix24 carrier. Each cell's server is the
// pinned Go server (cmd/olcrtc built with the test hooks and the overlay,
// engine bitrix24 over datachannel) hosting the call of the Go fake of a
// Bitrix24 conference (internal/engine/bitrix24fake: the portal's guest
// calls, the load balancer and the media server): it hosts through the
// "bitrix24fake" provider of the overlay, which is the engine's own Bitrix24
// provider on the fake, and the Rust client is a guest of the same call. It is
// the pinned local target with its pool of one conference link, so the plan,
// the thresholds and the server's start are the pinned ones:
//
//	go test -tags olcrtc_interop ./internal/gate -run '^TestGateRustBitrix24Fake$' \
//	    -olcrtc.gate-target=bitrix24fake -olcrtc.gate-rust-bin=<olc-client>
//
// The cells are the Jitsi fake's without S6 (S0-S5 and S7: S7 the memory cell,
// for the rust flavour alone), and S9 and S10 with Rust guests
// (zz_rust_bitrix24_host_test.go). S6 starts a server that opens its bridge late
// through testhooks.BeforeBridgeOpen, which the pinned engine calls for Jitsi's
// bridge only. Beyond the cells the test holds:
//
//   - the fake: every upgrade answered, and the media server relayed;
//   - the logs: no line the rust client wrote carries the portal, the alias,
//     the chat, the conference, a session id, a token, the join data or a
//     participant id (bitrix24Watch, on the lines as written).
//
// No Bitrix24 service is contacted; every name is made up.

package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/engine/bitrix24fake"
)

const (
	// targetBitrix24Fake is the gate target of the fake conference
	// (bitrix24.sh gate).
	targetBitrix24Fake = "bitrix24fake"
	// providerBitrix24Fake is the provider the server's config names: the
	// overlay's, which hosts the fake's call.
	providerBitrix24Fake = "bitrix24fake"
	// The server's provider finds the fake by these
	// (internal/engine/builtin/zz_bitrix24fake.go).
	bitrix24FakeAPIEnv  = "OLCRTC_BITRIX24FAKE_API"
	bitrix24FakePairEnv = "OLCRTC_BITRIX24FAKE_PAIR"
)

// bitrix24Watch counts the lines of each flavour that carry a secret of the
// fake, the ones it makes as it goes included.
type bitrix24Watch struct {
	*mtsLogWatch
	secrets func() []string

	mu    sync.Mutex
	named map[string]int
	sizes map[string][]string
}

func newBitrix24Watch(next io.Writer, secrets func() []string) *bitrix24Watch {
	return &bitrix24Watch{
		mtsLogWatch: newMTSLogWatch(next), secrets: secrets,
		named: map[string]int{}, sizes: map[string][]string{},
	}
}

// Write implements io.Writer.
func (w *bitrix24Watch) Write(p []byte) (int, error) {
	w.mtsLogWatch.mu.Lock()
	flavour := w.mtsLogWatch.flavour
	w.mtsLogWatch.mu.Unlock()
	secrets := w.secrets()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		for _, s := range secrets {
			if s == "" || !strings.Contains(line, s) {
				continue
			}
			w.mu.Lock()
			w.named[flavour]++
			if len(w.sizes[flavour]) < mtsLeakSamples {
				// Never the text: the line is the leak.
				w.sizes[flavour] = append(w.sizes[flavour], fmt.Sprintf("%s: a secret of %d bytes", flavour, len(s)))
			}
			w.mu.Unlock()
			break
		}
	}
	return w.mtsLogWatch.Write(p)
}

// leaked is how many of one flavour's lines carried a secret.
func (w *bitrix24Watch) leaked(flavour string) (int, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.named[flavour], slices.Clone(w.sizes[flavour])
}

// TestBitrix24LogWatchReadsTheNames holds the watch to what it counts; it
// needs no client binary. A check that reads no line, or that misses the
// portal in one, would pass every run.
func TestBitrix24LogWatchReadsTheNames(t *testing.T) {
	var out strings.Builder
	w := newBitrix24Watch(&out, func() []string { return []string{bitrix24fake.Portal, bitrix24fake.Alias} })
	write := func(flavour, text string) {
		w.running(flavour)
		if n, err := w.Write([]byte(text)); err != nil || n != len(text) {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	write(rustFlavour, "bitrix24: media site a\nheap now 1200 KiB peak 2900 KiB\n")
	if n, _ := w.leaked(rustFlavour); n != 0 {
		t.Errorf("clean lines read as %d lines with a secret", n)
	}
	write(rustFlavour, "dial "+bitrix24fake.Portal+"\nroom "+bitrix24fake.Alias+"\n")
	n, samples := w.leaked(rustFlavour)
	if n != 2 {
		t.Errorf("%d lines read as carrying a secret, want 2", n)
	}
	for _, s := range samples {
		if strings.Contains(s, "acme") || strings.Contains(s, bitrix24fake.Alias) {
			t.Errorf("a sample shows what it was kept for: %q", s)
		}
	}
	if strings.Count(out.String(), "\n") != 4 {
		t.Errorf("the watch did not pass every line on: %q", out.String())
	}
}

// bitrix24Flavours checks the flavours the run names: the rust client alone,
// and at least one (an empty list would make the log check vacuous). The
// engine's Go client has its own Bitrix24 leg in the engine's gate, and here
// its provider would ask the real service.
func bitrix24Flavours(flavours []string) error {
	if len(flavours) == 0 {
		return errors.New("-olcrtc.gate-flavours names no flavour: the bitrix24fake gate has no client to run")
	}
	for _, name := range flavours {
		if name != rustFlavour {
			return fmt.Errorf("flavour %q: the bitrix24fake target runs the rust client alone", name)
		}
	}
	return nil
}

// TestBitrix24FlavoursAreTheRustClientAlone holds the guard; it needs no
// client.
func TestBitrix24FlavoursAreTheRustClientAlone(t *testing.T) {
	for _, bad := range [][]string{nil, {}, {"cli"}, {rustFlavour, "cli"}} {
		if err := bitrix24Flavours(bad); err == nil {
			t.Errorf("flavours %q were accepted", bad)
		}
	}
	if err := bitrix24Flavours([]string{rustFlavour}); err != nil {
		t.Errorf("the rust flavour was refused: %v", err)
	}
}

// bitrix24FakeTarget is the pinned local target with the fake's conference:
// the server is started with the overlay's provider, on a binary built with
// the overlay's tag.
type bitrix24FakeTarget struct {
	*LocalTarget
	builder *InteropTarget // builds the server binary with the overlay's providers
	watch   *bitrix24Watch
	front   *bitrix24fake.Front

	mu      sync.Mutex
	running map[string]*server // each cell's server by its log's path
}

// restartServer stops the server behind ep and starts it again on the same
// log, for S9; the fake's pair file stays. It returns when the new one joined.
func (t *bitrix24FakeTarget) restartServer(ctx context.Context, ep Endpoint) (time.Time, error) {
	t.mu.Lock()
	srv := t.running[ep.ServerLog]
	t.mu.Unlock()
	if srv == nil {
		return time.Time{}, fmt.Errorf("restart: %w", ErrServerExited)
	}
	if err := srv.restart(ctx, t.linkWait, func() error { return nil }); err != nil {
		return time.Time{}, fmt.Errorf("restart: %w", err)
	}
	return time.Now(), nil
}

// Open implements Target: LocalTarget.Open, with the server's provider the
// fake's, which brings its own pair: the pinned Open would mint one from a
// real portal.
func (t *bitrix24FakeTarget) Open(ctx context.Context, p Pair, dir string, opt OpenOptions) (Endpoint, func(), error) {
	ep, err := t.endpoint(ctx, p)
	if err != nil {
		return Endpoint{}, nil, err
	}
	t.watch.know(ep.Key)
	binary, err := t.builder.build(ctx)
	if err != nil {
		return Endpoint{}, nil, err
	}
	srvEp := ep
	srvEp.Provider = providerBitrix24Fake
	srv, err := startServer(ctx, binary, t.opts.WorkDir, RenderServerConfig(srvEp, ""), opt)
	if err != nil {
		return Endpoint{}, nil, err
	}
	secrets := func() []string { return append(t.secrets(ep), t.front.Secrets()...) }
	stop := func() { srv.stop(filepath.Join(dir, serverLogName), secrets()) }
	ep.ServerLog = srv.log
	if err := waitForLine(srv.log, linkedLine, t.linkWait, srv.exited); err != nil {
		tail := clip(Scrub(lastLine(srv.log), secrets()...))
		stop()
		if ctx.Err() != nil {
			return Endpoint{}, nil, fmt.Errorf("server: %w", ctx.Err())
		}
		return Endpoint{}, nil, fmt.Errorf("%w; last server line: %s", err, tail)
	}
	ep.ServerJoined = serverJoined(srv.log)
	t.mu.Lock()
	if t.running == nil {
		t.running = map[string]*server{}
	}
	t.running[srv.log] = srv
	t.mu.Unlock()
	return ep, stop, nil
}

// TestGateRustBitrix24Fake is the gate on the bitrix24fake target.
func TestGateRustBitrix24Fake(t *testing.T) {
	if *gateTargetName != targetBitrix24Fake {
		t.Skip("the Bitrix24 fake-call gate runs with -olcrtc.gate-target=bitrix24fake")
	}
	flavours := splitList(*gateFlavours)
	if err := bitrix24Flavours(flavours); err != nil {
		t.Fatal(err)
	}
	root := moduleRoot(t)
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, targetBitrix24Fake)
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	front, err := bitrix24fake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(front.Close)
	// The server's provider finds the fake by these, and trusts its TLS; the
	// children inherit them.
	t.Setenv(bitrix24FakeAPIEnv, front.Base())
	t.Setenv(bitrix24FakePairEnv, front.PairFile())
	t.Setenv("SSL_CERT_FILE", front.CertFile())

	capture := StartCapture()
	defer capture.Stop()
	watch := newBitrix24Watch(log.Writer(), front.Secrets)
	log.SetOutput(watch)
	local, err := NewLocalTarget(LocalOptions{
		ModuleRoot: root, WorkDir: t.TempDir(), Providers: []string{providerBitrix24},
		Transports: []string{transportData}, Bitrix24Rooms: []string{"https://" + bitrix24fake.Portal + "/video/" + bitrix24fake.Alias},
		DNS: defaultDNS, Origin: startOrigin(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	target := &bitrix24FakeTarget{
		LocalTarget: local, builder: &InteropTarget{root: root, work: t.TempDir()}, watch: watch, front: front,
	}
	rec := NewRecorder(Report{Target: targetBitrix24Fake, Runner: runnerName()})

	guest := rustClient{
		bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
		extra: func(cfg *rustConfig) {
			cfg.Provider = providerBitrix24
			cfg.IceLocalIP, cfg.Debug = "127.0.0.1", true
			cfg.ProviderBase = front.Base()
			cfg.EngineExtra = map[string]string{"ws_url": front.WSURL()}
		}}

	registryMu.Lock()
	saved := registry
	cells := slices.DeleteFunc(jitsiScenarios(saved, rec.Withhold),
		func(s Scenario) bool { return s.ID == "S6" })
	// S9 and S10 with Rust guests, as the live step runs them.
	for _, s := range saved {
		if s.ID == "S9" || s.ID == idTenGuests {
			cells = append(cells, rustHostScenario(s, guest, target.restartServer))
		}
	}
	registry = cells
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	var clients []Client
	for range flavours {
		clients = append(clients, mtsWatched{watch: watch.mtsLogWatch, Client: guest})
	}
	secrets := []string{}
	opt := Options{
		Target: target, Clients: clients, Thresholds: Local, Dir: dir, Recorder: rec, Capture: capture,
		Secrets: &secrets, Logf: t.Logf, ReportPath: filepath.Join(dir, reportName),
	}
	RunPlan(runContext(t), opt, func(name string, cell func() error) {
		t.Run(name, func(t *testing.T) {
			if err := cell(); err != nil {
				t.Error(err)
			}
		})
	})
	log.SetOutput(watch.next)
	rep := rec.Report()
	for _, c := range rep.Cells {
		t.Logf("cell %s: %s %v %q", c.ID, c.Status, c.Metrics, c.Failures)
	}
	for _, id := range unreported(rep) {
		t.Errorf("%s: %s", id, reasonDidNotRun)
	}
	if why := gateFailure(rep); why != "" {
		t.Errorf("gate: %s; the report goes to %s", why, opt.ReportPath)
	}

	// The fake's side.
	for _, r := range front.Requests() {
		if r.Call == bitrix24fake.CallWebSocket && r.Status != http.StatusSwitchingProtocols {
			t.Errorf("an upgrade was answered %d", r.Status)
		}
	}
	if front.Relayed() == 0 {
		t.Error("the media server relayed nothing")
	}
	t.Logf("fake: %d registers, %d balancer calls, %d upgrades, %d packets relayed",
		front.Count(bitrix24fake.CallRegister), front.Count(bitrix24fake.CallBalancer),
		front.Count(bitrix24fake.CallWebSocket), front.Relayed())

	// The logs.
	for _, flavour := range flavours {
		lines, leaks, samples, heap := watch.seen(flavour)
		named, kinds := watch.leaked(flavour)
		if lines == 0 {
			t.Error("the log watch read no line of the rust client: its secret check checked nothing")
		}
		if leaks != 0 {
			t.Errorf("%d of the rust client's %d log lines carry the key:\n%s", leaks, lines, strings.Join(samples, "\n"))
		}
		if named != 0 {
			t.Errorf("%d of the rust client's %d log lines carry a secret of the call:\n%s", named, lines,
				strings.Join(kinds, "\n"))
		}
		t.Logf("rust client: %d log lines, %d with the key, %d with a secret of the call; heap peak %d KiB (0: a build without heap-stats)",
			lines, leaks, named, heap)
	}
}
