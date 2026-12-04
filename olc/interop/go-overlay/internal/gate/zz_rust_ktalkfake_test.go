// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the gate's ktalkfake
// target, T2 for the Kontur Talk carrier. Each cell's server is the pinned Go
// server (cmd/olcrtc built with the test hooks and the overlay, engine jitsi
// over datachannel) in the room of the Go fake of a Jitsi Meet deployment
// (internal/engine/jitsifake) behind the fake of Kontur Talk's guest-session
// API (internal/engine/ktalkfake): the server joins through the "ktalkfake"
// provider of the overlay, which is the engine's own Talk provider on the
// fake's API, and the Rust client is another guest of the same room. It is the
// pinned local target with its pool of one room link, so the plan, the
// thresholds and the server's start are the pinned ones:
//
//	go test -tags olcrtc_interop ./internal/gate -run '^TestGateRustKtalkFake$' \
//	    -olcrtc.gate-target=ktalkfake -olcrtc.gate-rust-bin=<olc-client>
//
// The cells are the Jitsi fake's (S0-S7: S6 with the server's late bridge, S7
// the memory cell, for the rust flavour alone), over datachannel with the sequenced frames the Talk
// session speaks. Beyond them the test holds:
//
//   - the room: a channel per join with Jitsi's own label and protocol, the
//     hello answered, no answer refused;
//   - the front: a guest for every join (the context, session and room calls
//     in step), a token for each, every upgrade answered;
//   - the logs: no line the rust client wrote carries the space, the room,
//     the conference, a token, a JID or a stanza (ktalkWatch, on the lines as
//     written: the gate's own artifacts are scrubbed, which would hide a
//     leak).
//
// No Kontur Talk service is contacted; every name is made up.

package gate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/engine/jitsifake"
	"github.com/openlibrecommunity/olcrtc/internal/engine/ktalkfake"
)

const (
	// targetKtalkFake is the gate target of the Go fake of a Talk space
	// (ktalk.sh gate).
	targetKtalkFake = "ktalkfake"
	// providerKtalkFake is the provider the server's config names: the
	// overlay's, which issues guests of the fake.
	providerKtalkFake = "ktalkfake"
	// ktalkFakeAPIEnv and ktalkFakeTLSEnv tell the server's provider where
	// the fake is (internal/engine/builtin/zz_ktalkfake.go).
	ktalkFakeAPIEnv = "OLCRTC_KTALKFAKE_API"
	ktalkFakeTLSEnv = "OLCRTC_KTALKFAKE_TLS"
)

// ktalkSecretPattern is what the space, the room, the conference or a
// session token looks like in a log line: the made-up names the front uses
// and the shapes of a real one (a token query, a conference id).
var ktalkSecretPattern = regexp.MustCompile(`tok-[0-9A-Za-z]{8,}|sessionToken|[a-z0-9-]+\.ktalk\.ru|abcdefghijkl|[A-Za-z0-9_-]{3,64}_[0-9a-f]{64}`)

// ktalkWatch is the Jitsi watch (the room's name, a JID, a stanza) that also
// counts the lines naming the space, the room, the conference or a token.
type ktalkWatch struct {
	*jitsiWatch

	mu     sync.Mutex
	secret map[string]int
	sample map[string][]string
}

func newKtalkWatch(next io.Writer) *ktalkWatch {
	return &ktalkWatch{jitsiWatch: newJitsiWatch(next), secret: map[string]int{}, sample: map[string][]string{}}
}

// Write implements io.Writer.
func (w *ktalkWatch) Write(p []byte) (int, error) {
	w.jitsiWatch.mtsLogWatch.mu.Lock()
	flavour := w.jitsiWatch.mtsLogWatch.flavour
	w.jitsiWatch.mtsLogWatch.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if m := ktalkSecretPattern.FindString(line); m != "" {
			w.mu.Lock()
			w.secret[flavour]++
			if len(w.sample[flavour]) < mtsLeakSamples {
				// Only the shape that matched, never the text: the line is the leak.
				w.sample[flavour] = append(w.sample[flavour], fmt.Sprintf("%s: a %d-byte match of the Talk names", flavour, len(m)))
			}
			w.mu.Unlock()
		}
	}
	return w.jitsiWatch.Write(p)
}

// named is how many of one flavour's lines named the space, the room, the
// conference or a token.
func (w *ktalkWatch) named(flavour string) (int, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.secret[flavour], slices.Clone(w.sample[flavour])
}

// TestKtalkLogWatchReadsTheNames holds the watch to what it names; it needs
// no client binary. A check that reads no line, or that misses the space in
// one, would pass every run.
func TestKtalkLogWatchReadsTheNames(t *testing.T) {
	var out strings.Builder
	w := newKtalkWatch(&out)
	write := func(flavour, text string) {
		w.running(flavour)
		if n, err := w.Write([]byte(text)); err != nil || n != len(text) {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	write(rustFlavour, "ktalk: guest issued\njitsi: joined\nheap now 1200 KiB peak 2900 KiB\n")
	if n, _ := w.named(rustFlavour); n != 0 {
		t.Errorf("clean lines read as %d lines with a name", n)
	}
	for _, line := range []string{
		"dial acme.ktalk.ru failed",
		"room abcdefghijkl",
		"wss://x/jitsi/xmpp-websocket?sessionToken=tok-0123456789abcdef",
		"Authorization: Session tok-0123456789abcdef",
		"conference " + ktalkfake.Conference,
	} {
		before, _ := w.named(rustFlavour)
		write(rustFlavour, line+"\n")
		after, samples := w.named(rustFlavour)
		if after != before+1 {
			t.Errorf("%q was not read as a name", line)
		}
		for _, s := range samples {
			if strings.Contains(s, "acme") || strings.Contains(s, "abcdefghijkl") || strings.Contains(s, "tok-") {
				t.Errorf("a sample shows what it was kept for: %q", s)
			}
		}
	}
	if n, _ := w.named(cliFlavour); n != 0 {
		t.Errorf("the rust client's lines were counted for the cli: %d", n)
	}
	if n, _ := w.stanzas(rustFlavour); n != 0 {
		t.Errorf("%d lines read as stanzas", n)
	}
	write(rustFlavour, "sent <presence to=\"x\"/>\n")
	if n, _ := w.stanzas(rustFlavour); n != 1 {
		t.Errorf("the Jitsi watch under it did not read a stanza: %d", n)
	}
	if strings.Count(out.String(), "\n") != 9 {
		t.Errorf("the watch did not pass every line on: %q", out.String())
	}
}

// ktalkFlavours checks the flavours the run names: the rust client alone,
// and at least one (an empty list would make the log check vacuous). The
// engine's Go client has its own Talk leg in the engine's gate.
func ktalkFlavours(flavours []string) error {
	if len(flavours) == 0 {
		return errors.New("-olcrtc.gate-flavours names no flavour: the ktalkfake gate has no client to run")
	}
	for _, name := range flavours {
		if name != rustFlavour {
			return fmt.Errorf("flavour %q: the ktalkfake target runs the rust client alone", name)
		}
	}
	return nil
}

// TestKtalkFlavoursAreTheRustClientAlone holds the guard; it needs no client.
func TestKtalkFlavoursAreTheRustClientAlone(t *testing.T) {
	for _, bad := range [][]string{nil, {}, {"cli"}, {rustFlavour, "cli"}} {
		if err := ktalkFlavours(bad); err == nil {
			t.Errorf("flavours %q were accepted", bad)
		}
	}
	if err := ktalkFlavours([]string{rustFlavour}); err != nil {
		t.Errorf("the rust flavour was refused: %v", err)
	}
}

// ktalkFakeTarget is the pinned local target with the fake's room: the
// server is started with the overlay's provider, on a binary built with the
// overlay's tag, and what it opens is told to the watch.
type ktalkFakeTarget struct {
	*LocalTarget
	builder *InteropTarget // builds the server binary with the overlay's providers
	watch   *ktalkWatch
	front   *ktalkfake.Front
}

// Open implements Target: LocalTarget.Open, with the server's provider the
// fake's.
func (t *ktalkFakeTarget) Open(ctx context.Context, p Pair, dir string, opt OpenOptions) (Endpoint, func(), error) {
	ep, err := t.endpoint(ctx, p)
	if err != nil {
		return Endpoint{}, nil, err
	}
	// The room's name is the link's last element: it is the secret.
	t.watch.know(ep.Room[strings.LastIndex(ep.Room, "/")+1:], ep.Key, ktalkfake.Space, ktalkfake.Host, ktalkfake.Conference)
	binary, err := t.builder.build(ctx)
	if err != nil {
		return Endpoint{}, nil, err
	}
	srvEp := ep
	srvEp.Provider = providerKtalkFake
	secrets := append(t.secrets(ep), t.front.Secrets()...)
	srv, err := startServer(ctx, binary, t.opts.WorkDir, RenderServerConfig(srvEp, ""), opt)
	if err != nil {
		return Endpoint{}, nil, err
	}
	stop := func() { srv.stop(filepath.Join(dir, serverLogName), append(secrets, t.front.Secrets()...)) }
	ep.ServerLog = srv.log
	if err := waitForLine(srv.log, linkedLine, t.linkWait, srv.exited); err != nil {
		tail := clip(Scrub(lastLine(srv.log), secrets...))
		stop()
		if ctx.Err() != nil {
			return Endpoint{}, nil, fmt.Errorf("server: %w", ctx.Err())
		}
		return Endpoint{}, nil, fmt.Errorf("%w; last server line: %s", err, tail)
	}
	ep.ServerJoined = serverJoined(srv.log)
	return ep, stop, nil
}

// TestGateRustKtalkFake is the gate on the ktalkfake target.
func TestGateRustKtalkFake(t *testing.T) {
	if *gateTargetName != targetKtalkFake {
		t.Skip("the Kontur Talk fake-room gate runs with -olcrtc.gate-target=ktalkfake")
	}
	flavours := splitList(*gateFlavours)
	if err := ktalkFlavours(flavours); err != nil {
		t.Fatal(err)
	}
	root := moduleRoot(t)
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, targetKtalkFake)
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	hub, err := jitsifake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	front := ktalkfake.NewFront(hub)
	// The server's provider finds the fake by these; the children inherit them.
	t.Setenv(ktalkFakeAPIEnv, front.Base())
	t.Setenv(ktalkFakeTLSEnv, front.TLSBase())

	capture := StartCapture()
	defer capture.Stop()
	watch := newKtalkWatch(log.Writer())
	log.SetOutput(watch)
	// The JIDs the fake binds are ours to know: a log that carries one is a leak.
	for range 80 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		user := hex.EncodeToString(b[:])
		hub.FixJID(user)
		watch.know(user)
	}
	local, err := NewLocalTarget(LocalOptions{
		ModuleRoot: root, WorkDir: t.TempDir(), Providers: []string{providerKtalk}, Transports: []string{transportData},
		KTalkRooms: []string{ktalkfake.Link}, DNS: defaultDNS, Origin: startOrigin(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	target := &ktalkFakeTarget{
		LocalTarget: local, builder: &InteropTarget{root: root, work: t.TempDir()}, watch: watch, front: front,
	}
	rec := NewRecorder(Report{Target: targetKtalkFake, Runner: runnerName()})

	registryMu.Lock()
	saved := registry
	registry = jitsiScenarios(saved, rec.Withhold)
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	var clients []Client
	for range flavours {
		clients = append(clients, mtsWatched{watch: watch.jitsiWatch.mtsLogWatch, Client: rustClient{
			bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
			extra: func(cfg *rustConfig) {
				cfg.Provider = providerKtalk
				cfg.IceLocalIP, cfg.Debug = "127.0.0.1", true
				cfg.ProviderBase = front.Base()
				cfg.EngineExtra = map[string]string{"ws_url": front.WSURL()}
			}}})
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

	// The room, from the fake's side.
	rooms := 0
	hub.EachRoom(func(name string, st jitsifake.State) {
		rooms++
		t.Logf("room %d joins, %d initiates, %d accepts, %d hellos, %d relayed, %d dropped, classes %v",
			st.Joins, st.Initiates, st.Accepts, st.Hellos, st.Relayed, st.Dropped, st.Classes)
		for _, c := range st.Channels {
			if c.Label != "JVB data channel" || c.Protocol != "http://jitsi.org/protocols/colibri" || !c.Ordered {
				t.Errorf("a channel %+v, want Jitsi's own label and protocol, ordered", c)
			}
		}
		if st.Hellos != len(st.Channels) {
			t.Errorf("%d hellos for %d channels", st.Hellos, len(st.Channels))
		}
		for k := range st.Classes {
			if strings.HasPrefix(k, "answer-refused") {
				t.Errorf("the bridge refused a client's answer: %s", k)
			}
		}
		_ = name
	})
	if rooms == 0 {
		t.Error("no room was opened")
	}

	// The front: a guest for every join, a token for each, every upgrade taken.
	contexts, sessions, askedRooms, upgrades := front.Count(ktalkfake.CallContext), front.Count(ktalkfake.CallSession),
		front.Count(ktalkfake.CallRoom), front.Count(ktalkfake.CallWebSocket)
	if contexts == 0 || contexts != sessions || sessions != askedRooms {
		t.Errorf("the guest calls are out of step: %d context, %d session, %d room", contexts, sessions, askedRooms)
	}
	if tokens := len(front.Tokens()); tokens != sessions {
		t.Errorf("%d tokens for %d session calls", tokens, sessions)
	}
	for _, r := range front.Requests() {
		if r.Call == ktalkfake.CallWebSocket && r.Status != 101 {
			t.Errorf("an upgrade was answered %d", r.Status)
		}
	}
	t.Logf("front: %d guests, %d upgrades", contexts, upgrades)

	// The logs.
	for _, flavour := range flavours {
		lines, leaks, samples, heap := watch.seen(flavour)
		stanzas, shapes := watch.stanzas(flavour)
		named, kinds := watch.named(flavour)
		if lines == 0 {
			t.Error("the log watch read no line of the rust client: its secret check checked nothing")
		}
		if leaks != 0 {
			t.Errorf("%d of the rust client's %d log lines carry the room's name or a JID:\n%s", leaks, lines,
				strings.Join(samples, "\n"))
		}
		if stanzas != 0 {
			t.Errorf("%d of the rust client's %d log lines carry a stanza:\n%s", stanzas, lines, strings.Join(shapes, "\n"))
		}
		if named != 0 {
			t.Errorf("%d of the rust client's %d log lines name the space, the room, the conference or a token:\n%s", named, lines,
				strings.Join(kinds, "\n"))
		}
		t.Logf("rust client: %d log lines, %d with a secret, %d with a stanza, %d with a Talk name; heap peak %d KiB (0: a build without heap-stats)",
			lines, leaks, stanzas, named, heap)
	}
}
