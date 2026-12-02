//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).
//
// An overlay file (olc/interop in the xray-rust fork): T2 for the DION
// carrier. The engine's own fake call (dion_test.go: the connect/wss call,
// the signalling socket and a real pion answerer behind the join) with the
// Rust client (olc-client, provider dion, vp8channel) in it as a child
// process:
//
//	OLCRTC_GATE_RUST_BIN=<olc-client> go test -tags olcrtc_interop ./internal/engine/dion -run '^TestRustDion' -v
//
// The fake call has no event lookup and no guest registration (the engine's
// tests join on direct credentials), so the API the client is given is the
// fake's server with those two calls put in front of it (rustServe): the
// lookup answers the test's event, a registration answers a new token each
// time, and every request is recorded with its headers.
//
//   - TestRustDionSendsChromeIdentity: every request the fake sees, the
//     WebSocket handshake included, carries the engine's identity, and the
//     socket asks for socket_version=2.0;
//   - TestRustDionJoinsSubscribesAndHearsTheServer: pion answers the 17-line
//     offer, the client asks the screen share of the fake's sharer on mid 14,
//     VP8 the fake relays into mid 14 reaches the client, and the client's
//     camera reaches the fake on mid 12;
//   - TestRustDionAsksAgainAfter105: a refused request is asked again, never
//     sooner than the retry, and the speakers state with it;
//   - TestRustDionRejoinsWhenKicked, TestRustDionRejoinsWhenTheMediaCloses:
//     a rejoin with a new guest and a new session id;
//   - TestRustDionClosesWithoutSwitchOff: a client has no share to switch
//     off: its end is a close frame and nothing else.
//
// The client's waits are its own (the retry is 2 s, the first speakers
// query comes half a second after ICE): the tests read lower bounds on time
// and wait for what they need, never an upper bound on a gap.

package dion

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pion/rtp"

	authdion "github.com/openlibrecommunity/olcrtc/internal/auth/dion"
)

const (
	// rustBinEnv names the Rust client binary.
	rustBinEnv = "OLCRTC_GATE_RUST_BIN"
	// rustLifetime bounds every client process a test starts.
	rustLifetime = 3 * time.Minute
	// rustStopGrace is how long a stopped client has to say goodbye.
	rustStopGrace = 5 * time.Second
	// rustTraceEnv, set, logs every client's log (stamped to the
	// millisecond as it arrived) whether or not its test failed.
	rustTraceEnv = "OLCRTC_GATE_RUST_TRACE"
	// rustArrived is the client's debug line for the sharer's video
	// arriving on mid 14.
	rustArrived = "dion: screen video arriving"
	// rustConnected is the client's line for its peer connection coming up.
	rustConnected = "dion: peer connection connected"
	// rustRetry is the client's wait between two screen share requests.
	rustRetry = 2 * time.Second
	// rustSlack is what a lower bound on a gap gives for the two clocks
	// (the fake's receive time against the client's timer) and for a loaded
	// runner delaying the receipt of one request: a request received 300 ms
	// late and the next on time gives a gap 300 ms short. The failure the
	// bound names is a retry at 1 s or less, which 500 ms still catches.
	rustSlack = 500 * time.Millisecond
)

// rustKey is the client's key: any 32 bytes, no server holds it.
var rustKey = strings.Repeat("6b", 32)

// rustSecrets is what no line of the client's log may carry: the room's
// slug, the event, the guests' tokens and the key.
var rustSecrets = []string{testSlug, testEvent, "tok1", "tok2", "tok3", rustKey}

func rustBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv(rustBinEnv)
	if bin == "" {
		t.Skip(rustBinEnv + " (the olc-client binary) is not set")
	}
	return bin
}

// rustConfig is what the Rust client reads (olc-client's config.rs), as far
// as a join through the DION provider sets it.
type rustConfig struct {
	URL          string `json:"url"`
	Provider     string `json:"provider"`
	ProviderBase string `json:"provider_base"`
	Key          string `json:"key"`
	Transport    string `json:"transport"`
	DNS          string `json:"dns"`
	Socks        string `json:"socks"`
	DeviceID     string `json:"device_id"`
	Debug        bool   `json:"debug"`
	IceLocalIP   string `json:"ice_local_ip"`
}

// rustDionConfig joins the fake's call through the provider: the event link,
// and the fake's own server as the API.
func rustDionConfig(f *fakeDion) rustConfig {
	return rustConfig{
		URL: "https://dion.vc/event/" + testSlug, Provider: "dion", ProviderBase: f.srv.URL, Key: rustKey,
		Transport: "vp8channel", DNS: "127.0.0.1:53", Socks: "127.0.0.1:0", DeviceID: "client-1", Debug: true,
		IceLocalIP: "127.0.0.1",
	}
}

// rustReq is one request the fake's server saw.
type rustReq struct {
	method, path, query string
	header              http.Header
}

// rustAPI is what stands in front of the fake's server.
type rustAPI struct {
	mu     sync.Mutex
	seen   []rustReq
	guests int
}

// rustServe puts the event lookup and the guest registration in front of
// the fake's server and records every request.
func rustServe(f *fakeDion) *rustAPI {
	api := &rustAPI{}
	inner := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.seen = append(api.seen, rustReq{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone()})
		api.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/conference/v1/events/slug/"):
			if strings.TrimPrefix(r.URL.Path, "/conference/v1/events/slug/") != testSlug {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": testEvent, "slug": testSlug})
		case r.URL.Path == "/platform/v1/users/register/guest" && r.Method == http.MethodPost:
			api.mu.Lock()
			api.guests++
			n := api.guests
			api.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok" + strconv.Itoa(n)})
		default:
			inner.ServeHTTP(w, r)
		}
	})
	return api
}

func (a *rustAPI) requests() []rustReq {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]rustReq(nil), a.seen...)
}

func (a *rustAPI) registered() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.guests
}

// rustProc is one run of the Rust client.
type rustProc struct {
	cmd     *exec.Cmd
	logPath string
	exited  chan struct{}
	cancel  context.CancelFunc
}

// startRust runs the client on cfg until the test ends. Its end is certain:
// the cleanup stops its process group and waits, Pdeathsig kills it with the
// test process, and its context carries rustLifetime.
func startRust(t *testing.T, cfg rustConfig) *rustProc {
	t.Helper()
	bin := rustBin(t)
	dir := t.TempDir()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "client.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "client.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), rustLifetime)
	cmd := exec.CommandContext(ctx, bin, cfgPath)
	cmd.SysProcAttr = rustChildProc()
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = rustStopGrace
	cmd.Stdout = io.Discard
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	p := &rustProc{cmd: cmd, logPath: logFile.Name(), exited: make(chan struct{}), cancel: cancel}
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			_, _ = fmt.Fprintf(logFile, "%s %s\n", time.Now().Format("15:04:05.000"), sc.Text())
		}
		_ = logFile.Close()
		_ = cmd.Wait()
		close(p.exited)
	}()
	t.Cleanup(func() {
		p.stop(t)
		log := p.log()
		for _, secret := range rustSecrets {
			if strings.Contains(log, secret) {
				t.Errorf("the rust client's log carries a secret of the join (%d bytes of it)", len(secret))
			}
		}
		if t.Failed() || os.Getenv(rustTraceEnv) != "" {
			t.Logf("rust client log, last lines:\n%s", rustTail(log, 80))
		}
	})
	return p
}

// stop ends the client and waits for it.
func (p *rustProc) stop(t *testing.T) {
	t.Helper()
	p.cancel()
	select {
	case <-p.exited:
	case <-time.After(rustStopGrace + 5*time.Second):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		t.Errorf("the rust client was still running %s after its stop", rustStopGrace+5*time.Second)
	}
}

// log is the client's log so far.
func (p *rustProc) log() string {
	raw, _ := os.ReadFile(p.logPath)
	return string(raw)
}

func (p *rustProc) logHas(text string) bool { return strings.Contains(p.log(), text) }

func rustTail(log string, n int) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// rustSubscribes is the session id of every subscribe the fake took, in
// order.
func rustSubscribes(f *fakeDion) []string {
	var out []string
	for _, r := range f.all(methodSubscribe) {
		var p struct {
			Conf string `json:"conf_user_session_id"`
		}
		_ = json.Unmarshal(r.params, &p)
		out = append(out, p.Conf)
	}
	return out
}

// rustRelay writes VP8 into the fake's relay line (mid 14) until the test
// ends: the sharer's video.
func rustRelay(t *testing.T, f *fakeDion) {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-done
	})
	go func() {
		defer close(done)
		var seq uint32
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				seq++
				_ = f.relay.WriteRTP(&rtp.Packet{
					Header:  rtp.Header{Version: 2, PayloadType: 96, SequenceNumber: uint16(seq), Timestamp: seq * 1800}, //nolint:gosec // wraps
					Payload: []byte{0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01},
				})
			}
		}
	}()
}

// rustUp starts the client in the fake's call and waits until its peer
// connection is up.
func rustUp(t *testing.T, f *fakeDion) *rustProc {
	t.Helper()
	p := startRust(t, rustDionConfig(f))
	within(t, 40*time.Second, "the client's peer connection", func() bool { return p.logHas(rustConnected) })
	return p
}

// rustWaitSecondJoin waits until the rejoin's peer connection is up too, so
// no test ends while the fake is still answering it.
func rustWaitSecondJoin(t *testing.T, p *rustProc) {
	t.Helper()
	within(t, 40*time.Second, "the rejoin's peer connection", func() bool {
		return strings.Count(p.log(), rustConnected) >= 2
	})
}

var rustUUID4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRustDionSendsChromeIdentity(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	api := rustServe(f)
	rustUp(t, f)

	want := http.Header{}
	authdion.Headers(want)
	ids := map[string]bool{}
	var kinds []string
	for _, r := range api.requests() {
		kind := r.method + " " + r.path
		switch {
		case strings.HasPrefix(r.path, "/conference/v1/events/slug/"):
			kind = "lookup"
		case r.path == "/conference/v1/connect/wss":
			kind = "connect"
		case r.path == "/ws":
			kind = "socket"
		case r.path == "/platform/v1/users/register/guest":
			kind = "register"
		}
		kinds = append(kinds, kind)
		for name, values := range want {
			if name == "X-Request-Id" {
				continue
			}
			// The socket's handshake is olc-net's: Chrome's own
			// Accept-Language, which the identity's would be a second of.
			if kind == "socket" && name == "Accept-Language" {
				continue
			}
			if got := r.header.Get(name); got != values[0] {
				t.Errorf("%s: %s is %q, want %q", kind, name, got, values[0])
			}
		}
		if kind == "socket" {
			if !strings.Contains(r.query, "socket_version=2.0") {
				t.Errorf("the socket's query lacks socket_version=2.0")
			}
			continue
		}
		id := r.header.Get("X-Request-ID")
		if !rustUUID4.MatchString(id) || ids[id] {
			t.Errorf("%s: X-Request-ID %q is no fresh uuid4", kind, id)
		}
		ids[id] = true
	}
	for _, need := range []string{"lookup", "register", "connect", "socket"} {
		found := false
		for _, k := range kinds {
			found = found || k == need
		}
		if !found {
			t.Errorf("no %s request reached the fake (saw %v)", need, kinds)
		}
	}
}

func TestRustDionJoinsSubscribesAndHearsTheServer(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	f.relayMid = "14"
	rustServe(f)
	p := startRust(t, rustDionConfig(f))

	// pion took the 17-line offer (the fake fails the test if it refuses
	// one), and the layout is the engine's.
	within(t, 40*time.Second, "the client's offer", func() bool { return f.count(methodSDPOffer) >= 1 })
	f.mu.Lock()
	offer := f.offers[0]
	f.mu.Unlock()
	sections := mediaSections(offer)
	if len(sections) != 18 || !strings.HasPrefix(sections[17], "application") {
		t.Fatalf("the offer has %d sections, want 17 lines then application: %v", len(sections), sections)
	}
	var params sdpOfferParams
	if err := json.Unmarshal(f.all(methodSDPOffer)[0].params, &params); err != nil {
		t.Fatal(err)
	}
	if len(params.Transceivers) != 17 || len(params.Datachannels) != 5 {
		t.Fatalf("%d transceivers, %d data channels", len(params.Transceivers), len(params.Datachannels))
	}
	if strings.Contains(offer, "H264") || strings.Contains(offer, "VP9") {
		t.Error("the offer names a codec other than VP8")
	}

	// The screen share of the fake's sharer, on mid 14, and no camera.
	within(t, 40*time.Second, "the screen share subscription", func() bool { return f.count(methodGetScreen) >= 1 })
	var m map[string]string
	_ = json.Unmarshal(f.all(methodGetScreen)[0].params, &m)
	if m["session_id"] != "s-server" || m["transceiver_id"] != "14" || m["user_id"] != "u-server" {
		t.Fatalf("subscription %v", m)
	}
	if f.count(methodGetVideo) != 0 || f.count(methodScreenOn) != 0 {
		t.Fatal("the client pulled a camera or switched a share on")
	}

	// What the relay writes into mid 14 reaches the client.
	rustRelay(t, f)
	within(t, 20*time.Second, "the relay's video reaching the client", func() bool { return p.logHas(rustArrived) })

	// What the client publishes reaches the fake on mid 12.
	select {
	case mid := <-f.publishedMid:
		if mid != "12" {
			t.Fatalf("the track went out on mid %s, want 12", mid)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the fake never saw the published track")
	}
	within(t, 10*time.Second, "cam_state_change", func() bool { return f.count(methodCamState) >= 1 })
	var cs struct {
		State bool `json:"state"`
	}
	_ = json.Unmarshal(f.all(methodCamState)[0].params, &cs)
	if !cs.State {
		t.Fatal("cam_state_change false")
	}
}

func TestRustDionAsksAgainAfter105(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	f.screenCodes = []int{105, 105, 0}
	rustServe(f)
	startRust(t, rustDionConfig(f))

	within(t, 40*time.Second, "three requests", func() bool { return f.count(methodGetScreen) >= 3 })
	rs := f.all(methodGetScreen)
	for i := 1; i < 3; i++ {
		if gap := rs[i].at.Sub(rs[i-1].at); gap < rustRetry-rustSlack {
			t.Errorf("request %d came after %s, want at least %s", i, gap, rustRetry)
		}
	}
	// On: no fourth request, while another two retries would have passed.
	time.Sleep(2*rustRetry + time.Second)
	if n := f.count(methodGetScreen); n != 3 {
		t.Fatalf("%d requests after the share was on", n)
	}
	// Each refusal asked who is in the call again.
	if n := f.count(methodSpeakersState); n < 3 {
		t.Errorf("a 105 must ask the speakers state again: %d asks", n)
	}
}

func TestRustDionRejoinsWhenKicked(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	api := rustServe(f)
	p := rustUp(t, f)

	f.send(methodYouKicked, nil)
	within(t, 40*time.Second, "the rejoin", func() bool { return f.count(methodSubscribe) >= 2 })
	subs := rustSubscribes(f)
	if subs[0] == "" || subs[1] == "" || subs[0] == subs[1] {
		t.Fatalf("session ids %q", subs)
	}
	if api.registered() != 2 || f.wssCount() != 2 {
		t.Fatalf("registered %d guests, connect/wss %d", api.registered(), f.wssCount())
	}
	f.mu.Lock()
	first, second := f.wss[0], f.wss[1]
	f.mu.Unlock()
	if first.auth != "Bearer tok1" || second.auth != "Bearer tok2" || first.session == second.session {
		t.Fatalf("second join %+v after %+v", second, first)
	}
	if second.session != subs[1] {
		t.Fatal("the second join subscribed under another session than it connected as")
	}
	rustWaitSecondJoin(t, p)
}

func TestRustDionRejoinsWhenTheMediaCloses(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	api := rustServe(f)
	p := rustUp(t, f)

	// The call ends the media on both ends and keeps the socket up: no
	// you_kicked, nothing on the socket at all.
	f.mu.Lock()
	pc := f.pcs[0]
	f.mu.Unlock()
	_ = pc.Close()
	within(t, 60*time.Second, "the rejoin", func() bool { return f.count(methodSubscribe) >= 2 })
	subs := rustSubscribes(f)
	if subs[0] == subs[1] {
		t.Fatalf("the rejoin kept the session id %q", subs[0])
	}
	if api.registered() != 2 {
		t.Fatalf("registered %d guests, want a fresh one for the rejoin", api.registered())
	}
	if f.count(methodYouKicked) != 0 {
		t.Fatal("the test sent a kick")
	}
	rustWaitSecondJoin(t, p)
}

func TestRustDionClosesWithoutSwitchOff(t *testing.T) {
	rustBin(t)
	f := newFakeDion(t)
	f.speakers = screenSpeakers
	rustServe(f)
	p := rustUp(t, f)

	p.stop(t)
	within(t, 10*time.Second, "the close frame", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.closeCodes) > 0
	})
	f.mu.Lock()
	codes := append([]int(nil), f.closeCodes...)
	f.mu.Unlock()
	if len(codes) != 1 || codes[0] != 1000 {
		t.Fatalf("close codes %v, want one normal closure", codes)
	}
	if n := f.count(methodScreenOff); n != 0 {
		t.Fatalf("%d screensharing_switch_off frames from a client that never shared", n)
	}
	if n := f.count(methodScreenOn); n != 0 {
		t.Fatalf("%d screensharing_switch_on frames from a client", n)
	}
}
