//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): T2 for the Kontur Talk
// carrier. The Rust client (olc-client, provider ktalk over datachannel) in a
// room behind the fake of the guest-session API (zz_front.go) as a child
// process, read against the Go engine at the pin in the same front, and
// carrying a tunnel to the pinned Go server (provider ktalkfake, the engine's
// own Talk provider on the fake):
//
//	OLCRTC_GATE_RUST_BIN=<olc-client> go test -tags olcrtc_interop ./internal/engine/ktalkfake -run '^TestRustKtalk' -v
//
//   - TestRustKtalkSendsTheEnginesRequests: the three guest calls and the
//     upgrade of the Rust client are the Go engine's;
//   - TestRustKtalkJoinsAndCarries: a 2 MiB pull and push through the
//     client's SOCKS, checked by SHA-256;
//   - TestRustKtalkAsksAgainForEveryRejoin: a token opens one upgrade, and
//     the client that was kicked asks for a new guest;
//   - TestRustKtalkGapReconnects: a frame the relay drops is a gap the
//     client reconnects for, and the next pull is whole;
//   - TestRustKtalkRefusedGuestsEndTheStart;
//   - TestRustKtalkLeavesWhenTheServerLeaves;
//   - TestRustKtalkCloseDuringRejoinLeavesNoGhost.
//
// Every name is made up; no Kontur Talk service is contacted. No line of the
// client's log may carry the space, the room, the conference, a token or the
// key, a JID or a stanza.

package ktalkfake

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	authKtalk "github.com/openlibrecommunity/olcrtc/internal/auth/ktalk"
	"github.com/openlibrecommunity/olcrtc/internal/engine"
	"github.com/openlibrecommunity/olcrtc/internal/engine/jitsi"
	"github.com/openlibrecommunity/olcrtc/internal/engine/jitsifake"
)

const (
	// rustBinEnv names the Rust client binary.
	rustBinEnv = "OLCRTC_GATE_RUST_BIN"
	// rustLifetime bounds every client process a test starts.
	rustLifetime = 4 * time.Minute
	// rustStopGrace is how long a stopped client has to say goodbye.
	rustStopGrace = 5 * time.Second
	// rustTraceEnv, set, logs every client's log whether or not its test failed.
	rustTraceEnv = "OLCRTC_GATE_RUST_TRACE"
	// listenMarker is what a client logs once its SOCKS port listens.
	listenMarker = "SOCKS5 server listening on "
	// linkedLine is what the Go server logs once it has joined its room.
	linkedLine = "Link connected"
	// gapLine is what a client logs for a frame that went missing.
	gapLine = "a frame went missing on the relay - starting over"
	// leftLine is the client's reason for a reconnect when the server left.
	leftLine = "jitsi reconnect requested: the peer left the room"
	// blobSize is what one pull and one push carry.
	blobSize = 2 << 20
)

// stanzaInLog is what a stanza of the join or a JID of the fake's domain
// looks like in a log.
var stanzaInLog = regexp.MustCompile(`<(iq|presence|message|open|auth|stream:|jingle|success|enabled|bind|body)[ >/:]|@meet\.jitsi|muc\.meet\.jitsi`)

// rustKey is the client's key: any 32 bytes, the Go server holds the same.
var rustKey = strings.Repeat("6b", 32)

var (
	buildOnce sync.Once
	buildDir  string
	buildBin  string
	buildErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		_ = os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

func within(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within %s: %s", d, what)
}

func rustBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv(rustBinEnv)
	if bin == "" {
		t.Skip(rustBinEnv + " (the olc-client binary) is not set")
	}
	return bin
}

// rustConfig is what the Rust client reads (olc-client's config.rs), as far
// as a Talk join sets it.
type rustConfig struct {
	URL          string            `json:"url"`
	Provider     string            `json:"provider"`
	Key          string            `json:"key"`
	Transport    string            `json:"transport"`
	DNS          string            `json:"dns"`
	Socks        string            `json:"socks"`
	DeviceID     string            `json:"device_id"`
	Debug        bool              `json:"debug"`
	IceLocalIP   string            `json:"ice_local_ip"`
	ProviderBase string            `json:"provider_base"`
	EngineExtra  map[string]string `json:"engine_extra"`
}

// rustRoomConfig joins the room of link as the gate's rust flavour does: the
// guest calls on the front's plain API, the WebSocket on its plain listener.
func rustRoomConfig(f *Front, link string) rustConfig {
	return rustConfig{
		URL: link, Provider: "ktalk", Key: rustKey, Transport: "datachannel",
		DNS: "127.0.0.1:53", Socks: "127.0.0.1:0", DeviceID: "client-1", Debug: true, IceLocalIP: "127.0.0.1",
		ProviderBase: f.Base(), EngineExtra: map[string]string{"ws_url": f.WSURL()},
	}
}

// rustProc is one run of the Rust client.
type rustProc struct {
	cmd     *exec.Cmd
	logPath string
	exited  chan struct{}
	cancel  context.CancelFunc
	stopped sync.Once
}

// startRust runs the client on cfg until the test ends. Its end is certain:
// the cleanup stops its process group and waits, Pdeathsig kills it with the
// test process, and its context carries rustLifetime. No line of its log may
// carry a secret of the front, the key, or one of secrets.
func startRust(t *testing.T, f *Front, cfg rustConfig, secrets ...string) *rustProc {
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
		if log == "" {
			t.Error("the rust client wrote no log line: its secret check checked nothing")
		}
		for _, secret := range append(append([]string{rustKey}, f.Secrets()...), secrets...) {
			if secret != "" && strings.Contains(log, secret) {
				t.Errorf("the rust client's log carries a secret of the join (%d bytes of it)", len(secret))
			}
		}
		if n := len(stanzaInLog.FindAllString(log, -1)); n != 0 {
			t.Errorf("%d places of the rust client's log look like a stanza or a JID", n)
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
	p.stopped.Do(func() {
		p.cancel()
		select {
		case <-p.exited:
		case <-time.After(rustStopGrace + 5*time.Second):
			_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
			t.Errorf("the rust client was still running %s after its stop", rustStopGrace+5*time.Second)
		}
	})
}

// log is the client's log so far.
func (p *rustProc) log() string {
	raw, _ := os.ReadFile(p.logPath)
	return string(raw)
}

func rustTail(log string, n int) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// socks waits for the client's SOCKS address.
func (p *rustProc) socks(t *testing.T) string {
	t.Helper()
	var addr string
	within(t, 90*time.Second, "the client's SOCKS port", func() bool {
		log := p.log()
		if i := strings.Index(log, listenMarker); i >= 0 {
			addr = strings.Fields(log[i+len(listenMarker):])[0]
			return true
		}
		select {
		case <-p.exited:
			t.Fatalf("the client ended before it listened:\n%s", rustTail(log, 30))
		default:
		}
		return false
	})
	return addr
}

// count is how many times the log holds sub.
func (p *rustProc) count(sub string) int { return strings.Count(p.log(), sub) }

// ---- the Go server ----

// moduleRoot is the engine checkout this package is in: three levels up.
func moduleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", "..", ".."))
}

// serverBinary builds cmd/olcrtc once, with the test hooks and the overlay's
// providers.
func serverBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		buildDir, buildErr = os.MkdirTemp("", "olc-ktalk-srv-")
		if buildErr != nil {
			return
		}
		buildBin = filepath.Join(buildDir, "olcrtc")
		cmd := exec.Command("go", "build", "-tags", "olcrtc_testhooks,olcrtc_interop", "-o", buildBin, "./cmd/olcrtc")
		cmd.Dir = moduleRoot(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("build server: %w\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return buildBin
}

// goServer is the pinned Go server in a room of the front.
type goServer struct {
	cancel context.CancelFunc
	cmd    *exec.Cmd
	exited chan struct{}
	log    string
	once   sync.Once
}

// startGoServer runs the Go server (provider ktalkfake) in the room link
// names, on key, and waits for its join. Its log is read in this test only:
// it is not scrubbed. Its end is certain: the cleanup stops it.
func startGoServer(t *testing.T, f *Front, link, key string) *goServer {
	t.Helper()
	binary := serverBinary(t)
	dir := t.TempDir()
	cfg := strings.Join([]string{
		"mode: srv", "auth: { provider: ktalkfake }",
		"room: { id: " + strconv.Quote(link) + " }",
		"crypto: { key: " + strconv.Quote(key) + " }",
		"net: { transport: datachannel, dns: \"127.0.0.1:53\" }",
		"udp: { enabled: true }", "debug: true",
	}, "\n") + "\n"
	cfgPath, logPath := filepath.Join(dir, "srv.yaml"), filepath.Join(dir, "srv.log")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), rustLifetime)
	cmd := exec.CommandContext(ctx, binary, cfgPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	env := []string{
		"OLCRTC_TEST_BRIDGE_DELAY=0s", "OLCRTC_TEST_ALLOW_PRIVATE_TARGETS=1",
		"OLCRTC_KTALKFAKE_API=" + f.Base(), "OLCRTC_KTALKFAKE_TLS=" + f.TLSBase(),
	}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "OLCRTC_TEST_") && !strings.HasPrefix(kv, "OLCRTC_KTALKFAKE_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	cmd.SysProcAttr = rustChildProc()
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	err = cmd.Start()
	_ = logFile.Close()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	s := &goServer{cancel: cancel, cmd: cmd, exited: make(chan struct{}), log: logPath}
	go func() {
		_ = cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(func() {
		s.stop()
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if t.Failed() || os.Getenv(rustTraceEnv) != "" {
			raw, _ := os.ReadFile(logPath)
			t.Logf("go server log, last lines:\n%s", rustTail(quietSCTP(string(raw)), 40))
		}
	})
	within(t, 90*time.Second, "the Go server's join", func() bool {
		raw, _ := os.ReadFile(logPath)
		if strings.Contains(string(raw), linkedLine) {
			return true
		}
		select {
		case <-s.exited:
			t.Fatalf("the Go server ended before it joined:\n%s", rustTail(string(raw), 20))
		default:
		}
		return false
	})
	return s
}

// kill ends the server as a crash does, with no goodbye on its control stream:
// its XMPP connection drops and the room tells the others it left.
func (s *goServer) kill() {
	_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	select {
	case <-s.exited:
	case <-time.After(15 * time.Second):
	}
}

// stop ends the server (SIGTERM, so it leaves its room) and waits for it.
func (s *goServer) stop() {
	s.once.Do(func() {
		s.cancel()
		select {
		case <-s.exited:
		case <-time.After(15 * time.Second):
		}
	})
}

// ---- the tunnel ----

// origin is a loopback HTTP origin: GET /blob is blobSize bytes, POST /sink
// answers the SHA-256 of what it was sent.
type origin struct {
	srv  *httptest.Server
	blob []byte
	sum  string
}

func startOrigin(t *testing.T) *origin {
	t.Helper()
	blob := make([]byte, blobSize)
	_, _ = mrand.New(mrand.NewSource(7)).Read(blob)
	sum := sha256.Sum256(blob)
	o := &origin{blob: blob, sum: hex.EncodeToString(sum[:])}
	mux := http.NewServeMux()
	mux.HandleFunc("/blob", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		_, _ = w.Write(blob)
	})
	mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		_, _ = fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(h.Sum(nil)))
	})
	o.srv = httptest.NewServer(mux)
	t.Cleanup(o.srv.Close)
	return o
}

// socksDial opens a connection to target through the SOCKS5 proxy at proxy
// (CONNECT, no authentication, an IPv4 address).
func socksDial(ctx context.Context, proxy, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) {
		_ = c.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var got [2]byte
	if _, err := io.ReadFull(c, got[:]); err != nil || got != [2]byte{5, 0} {
		return fail(fmt.Errorf("socks greeting: %v %v", got, err))
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return fail(err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fail(fmt.Errorf("socks target %q is no IPv4 address", target))
	}
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return fail(err)
	}
	if head[1] != 0 {
		return fail(fmt.Errorf("socks connect refused: %d", head[1]))
	}
	rest := 6
	if head[3] == 4 {
		rest = 18
	}
	if _, err := io.CopyN(io.Discard, c, int64(rest)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// client is an HTTP client whose connections go through the SOCKS proxy.
func (o *origin) client(proxy string, limit time.Duration) *http.Client {
	return &http.Client{
		Timeout: limit,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return socksDial(ctx, proxy, addr)
			},
		},
	}
}

// pull downloads the blob through the tunnel; the error says what broke.
func (o *origin) pull(proxy string, limit time.Duration) error {
	resp, err := o.client(proxy, limit).Get(o.srv.URL + "/blob")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil {
		return fmt.Errorf("pull ended after %d of %d bytes: %w", n, blobSize, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); n != blobSize || got != o.sum {
		return fmt.Errorf("pull: %d bytes, sha256 %s, want %d bytes", n, got[:8], blobSize)
	}
	return nil
}

// push uploads the blob through the tunnel.
func (o *origin) push(proxy string, limit time.Duration) error {
	resp, err := o.client(proxy, limit).Post(o.srv.URL+"/sink", "application/octet-stream", bytes.NewReader(o.blob))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return err
	}
	if want := fmt.Sprintf("%d %s", blobSize, o.sum); string(body) != want {
		return fmt.Errorf("push: the origin read %q", body)
	}
	return nil
}

// pullSoon pulls until a pull is whole or limit passes.
func (o *origin) pullSoon(t *testing.T, proxy string, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	var err error
	for time.Now().Before(deadline) {
		if err = o.pull(proxy, time.Until(deadline)); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("no whole pull within %s: %v", limit, err)
}

// ---- a room with its server and its client ----

// users are the JIDs' user parts the fake binds, in the order the tests
// start their members: the nick of each is the first 8 characters.
const (
	serverUser = "0123456789abcdef"
	clientUser = "fedcba9876543210"
)

// carrying is a front with the Go server and the Rust client in its room.
type carrying struct {
	front  *Front
	room   *jitsifake.Room
	origin *origin
	server *goServer
	client *rustProc
	socks  string
}

func newCarrying(t *testing.T, setup func(*Front)) *carrying {
	t.Helper()
	rustBin(t)
	f := startFront(t)
	if setup != nil {
		setup(f)
	}
	c := &carrying{front: f, room: f.Room(Room), origin: startOrigin(t)}
	f.Hub().FixJID(serverUser)
	c.server = startGoServer(t, f, Link, rustKey)
	f.Hub().FixJID(clientUser)
	c.client = startRust(t, f, rustRoomConfig(f, Link), serverUser, clientUser)
	c.socks = c.client.socks(t)
	return c
}

func TestRustKtalkSendsTheEnginesRequests(t *testing.T) {
	rustBin(t)
	f := startFront(t)

	// The Go engine's guest and join: the provider's three calls, then the
	// engine's upgrade on the signalling URL the provider built, aimed at the
	// fake's TLS address.
	creds, err := goGuest(f, Link)
	if err != nil {
		t.Fatal(err)
	}
	signal := strings.Replace(creds.Extra[authKtalk.CredentialKeySignal], "wss://"+Host, "wss://"+f.TLSBase(), 1)
	extra := map[string]string{
		authKtalk.CredentialKeyRoom: creds.Extra[authKtalk.CredentialKeyRoom], authKtalk.CredentialKeySignal: signal,
		authKtalk.CredentialKeyFrame: authKtalk.FrameSequenced,
	}
	f.Hub().FixJID(serverUser)
	goSession, err := jitsi.New(context.Background(), engine.Config{URL: creds.URL, Name: "olcrtc", Extra: extra})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = goSession.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := goSession.Connect(ctx); err != nil {
		t.Fatalf("the Go engine's join: %v", err)
	}
	within(t, 10*time.Second, "the Go engine's upgrade", func() bool { return f.Count(CallWebSocket) == 1 })
	goSaid := f.Requests()
	if len(goSaid) != 4 {
		t.Fatalf("the Go engine made %d requests, want the three calls and one upgrade", len(goSaid))
	}

	// The Rust client's.
	f.Hub().FixJID(clientUser)
	startRust(t, f, rustRoomConfig(f, Link), serverUser, clientUser)
	within(t, 60*time.Second, "the Rust client's upgrade", func() bool { return f.Count(CallWebSocket) == 2 })
	all := f.Requests()
	rustSaid := all[4:8]
	for i, call := range []Call{CallContext, CallSession, CallRoom, CallWebSocket} {
		if rustSaid[i].Call != call || goSaid[i].Call != call {
			t.Fatalf("request %d: the rust client made a %s, the Go engine a %s, want %s", i, rustSaid[i].Call, goSaid[i].Call, call)
		}
		want, got := shape(goSaid[i], f), shape(rustSaid[i], f)
		if got != want {
			t.Errorf("the rust client's %s call:\n%s\nthe Go engine's:\n%s", call, got, want)
		}
	}
	if rustSaid[3].Header.Get("Sec-WebSocket-Protocol") != "xmpp" || rustSaid[3].Status != http.StatusSwitchingProtocols {
		t.Errorf("the rust client's upgrade: protocol %q, answered %d", rustSaid[3].Header.Get("Sec-WebSocket-Protocol"), rustSaid[3].Status)
	}
}

// ignoredHeaders are what net/http or the handshake own, or what differs by
// design: the compared texts leave them out.
var ignoredHeaders = map[string]bool{
	"Content-Length": true, "Accept-Encoding": true, "Cookie": true, "Sec-Websocket-Key": true,
	// The Rust client sends one request per connection and says so; Go's
	// client keeps its connections and names no header. Deliberately not
	// compared.
	"Connection": true,
}

// shape is a request as it is compared: its line, its headers but the ones
// above (the cookie as present or not, the token as TOKEN), the body's keys.
func shape(r Request, f *Front) string {
	var b strings.Builder
	path := r.Path
	if strings.HasPrefix(path, PathRooms) {
		path = PathRooms + "<room>"
	}
	fmt.Fprintf(&b, "%s %s status=%d\n", r.Method, path, r.Status)
	if r.Call == CallWebSocket {
		keys := []string{}
		for k := range r.Query {
			keys = append(keys, k)
		}
		fmt.Fprintf(&b, "query keys %v conference-ok=%v\n", sortedStrings(keys), r.Query.Get("room") == Conference)
	}
	names := []string{}
	for k := range r.Header {
		names = append(names, k)
	}
	for _, k := range sortedStrings(names) {
		if ignoredHeaders[k] {
			continue
		}
		v := strings.Join(r.Header[k], ",")
		for _, tok := range f.Tokens() {
			v = strings.ReplaceAll(v, tok, "TOKEN")
		}
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	fmt.Fprintf(&b, "cookie=%v\n", r.Header.Get("Cookie") != "")
	if len(r.Body) > 0 {
		var body map[string]any
		if json.Unmarshal(r.Body, &body) == nil {
			keys := []string{}
			for k := range body {
				keys = append(keys, k)
			}
			fmt.Fprintf(&b, "body keys %v consent=%v\n", sortedStrings(keys), body["consentOnCreate"])
		}
	}
	return b.String()
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func TestRustKtalkJoinsAndCarries(t *testing.T) {
	c := newCarrying(t, nil)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if err := c.origin.push(c.socks, 90*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	st := c.room.State()
	if st.Joins != 2 || st.Hellos != 2 {
		t.Errorf("joins %d, hellos %d, want 2 each: the Go server and the client", st.Joins, st.Hellos)
	}
	for k := range st.Classes {
		if strings.HasPrefix(k, "answer-refused") {
			t.Errorf("the bridge refused a client's answer: %s", k)
		}
	}
	// Two guests, one each: the server's and the client's.
	if c.front.Count(CallContext) != 2 || c.front.Count(CallSession) != 2 || c.front.Count(CallRoom) != 2 || c.front.Count(CallWebSocket) != 2 {
		t.Errorf("calls: context %d, session %d, room %d, upgrades %d, want 2 each",
			c.front.Count(CallContext), c.front.Count(CallSession), c.front.Count(CallRoom), c.front.Count(CallWebSocket))
	}
	if n := c.client.count(gapLine); n != 0 {
		t.Errorf("the client's log holds the gap line %d times in a clean run", n)
	}
	t.Logf("relayed %d, dropped %d", st.Relayed, st.Dropped)
}

func TestRustKtalkAsksAgainForEveryRejoin(t *testing.T) {
	c := newCarrying(t, func(f *Front) { f.SingleUseTokens(true) })
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the kick: %v", err)
	}
	before := map[Call]int{
		CallContext: c.front.Count(CallContext), CallSession: c.front.Count(CallSession),
		CallRoom: c.front.Count(CallRoom), CallWebSocket: c.front.Count(CallWebSocket),
	}
	if !c.room.Kick(clientUser[:8]) {
		t.Fatalf("no member %q to kick: %v", clientUser[:8], c.room.Occupants())
	}
	within(t, 60*time.Second, "a new guest and a second upgrade", func() bool {
		return c.front.Count(CallWebSocket) > before[CallWebSocket]
	})
	for _, call := range []Call{CallContext, CallSession, CallRoom} {
		if got := c.front.Count(call); got != before[call]+1 {
			t.Errorf("%s calls: %d after the rejoin, want %d: a rejoin asks for a new guest", call, got, before[call]+1)
		}
	}
	tokens := map[string]bool{}
	upgrades := 0
	for _, r := range c.front.Requests() {
		if r.Call != CallWebSocket {
			continue
		}
		upgrades++
		if r.Status != http.StatusSwitchingProtocols {
			t.Errorf("an upgrade was answered %d: a spent token was offered again", r.Status)
		}
		tokens[r.Query.Get("sessionToken")] = true
	}
	if upgrades != 3 || len(tokens) != 3 {
		t.Errorf("%d upgrades with %d different tokens, want 3 and 3 (the server's, the client's, the client's second)", upgrades, len(tokens))
	}
	c.origin.pullSoon(t, c.socks, 60*time.Second)
}

func TestRustKtalkGapReconnects(t *testing.T) {
	c := newCarrying(t, nil)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the drop: %v", err)
	}
	if n := c.client.count(gapLine); n != 0 {
		t.Fatalf("the gap line is in the log before any drop: %d", n)
	}
	c.room.DropNextToClient()
	// The pull in flight ends broken or short; what matters is that the
	// client noticed and started over.
	_ = c.origin.pull(c.socks, 45*time.Second)
	within(t, 30*time.Second, "the gap line", func() bool { return c.client.count(gapLine) >= 1 })
	if st := c.room.State(); st.Dropped < 1 {
		t.Errorf("the room dropped %d frames: the drop did not take", st.Dropped)
	}
	c.origin.pullSoon(t, c.socks, 60*time.Second)
	if n := c.client.count(gapLine); n != 1 {
		t.Errorf("the gap line is in the client's log %d times, want once", n)
	}
}

func TestRustKtalkRefusedGuestsEndTheStart(t *testing.T) {
	rustBin(t)
	f := startFront(t)
	f.DenyAnonymous(true)
	p := startRust(t, f, rustRoomConfig(f, Link))
	select {
	case <-p.exited:
	case <-time.After(60 * time.Second):
		t.Fatal("the client is still running 60 s after a room that takes no guests")
	}
	log := p.log()
	if !strings.Contains(log, "ktalk: guests refused") {
		t.Errorf("the client's log does not say guests were refused:\n%s", rustTail(log, 20))
	}
	for _, name := range []string{"acme", "abcdefghijkl"} {
		if strings.Contains(log, name) {
			t.Errorf("the client's output names %q", name)
		}
	}
	if n := f.Count(CallWebSocket); n != 0 {
		t.Errorf("%d upgrades after a refusal", n)
	}
}

func TestRustKtalkLeavesWhenTheServerLeaves(t *testing.T) {
	c := newCarrying(t, nil)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the server leaves: %v", err)
	}
	// The client's presence watch counts a server's absence only for one it
	// has seen in the room at one of its polls (a second apart): the server
	// is in the room for three of them first.
	time.Sleep(3500 * time.Millisecond)
	// A server that stops without a goodbye on its control stream: the room
	// tells the client the occupant left. (A graceful stop ends the control
	// stream first, and the client's reason is then its own liveness.)
	c.server.kill()
	within(t, 4*time.Second, "the client's reason for a reconnect", func() bool { return c.client.count(leftLine) >= 1 })
	// A new server in the same room: the client takes it.
	c.front.Hub().FixJID("1111111122222222")
	_ = startGoServer(t, c.front, Link, rustKey)
	c.origin.pullSoon(t, c.socks, 15*time.Second)
}

func TestRustKtalkCloseDuringRejoinLeavesNoGhost(t *testing.T) {
	c := newCarrying(t, nil)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the kick: %v", err)
	}
	c.front.HoldSession(true)
	if !c.room.Kick(clientUser[:8]) {
		t.Fatalf("no member %q to kick: %v", clientUser[:8], c.room.Occupants())
	}
	within(t, 60*time.Second, "the rejoin's session call to wait at the front", func() bool { return c.front.Waiting() == 1 })
	joins := c.room.State().Joins
	c.client.stop(t)
	c.front.HoldSession(false)
	// The held call goes on and ends; nothing the client does after its stop
	// reaches the front.
	time.Sleep(1500 * time.Millisecond)
	settled := len(c.front.Requests())
	time.Sleep(3 * time.Second)
	if now := len(c.front.Requests()); now != settled {
		t.Errorf("%d requests reached the front after the client's stop", now-settled)
	}
	if got := c.room.State().Joins; got != joins {
		t.Errorf("the room has %d joins, had %d when the client was stopped: it joined again", got, joins)
	}
	for _, nick := range c.room.Occupants() {
		if nick == clientUser[:8] {
			t.Errorf("the room still holds the client's nick %q: a ghost", nick)
		}
	}
}

// quietSCTP is a log without the transport library's trace lines.
func quietSCTP(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, "[sctp]") && !strings.Contains(l, "[pc]") && !strings.Contains(l, "[ice]") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
