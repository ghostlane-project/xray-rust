//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): T2 for the Bitrix24
// carrier. The Rust client (olc-client, provider bitrix24 over datachannel) as
// a guest in the fake's call (zz_front.go), a child process, read against the
// Go engine at the pin in the same fake, and carrying a tunnel to the pinned
// Go server, which hosts the call (provider bitrix24fake, the engine's own
// Bitrix24 provider on the fake):
//
//	OLCRTC_GATE_RUST_BIN=<olc-client> go test -tags olcrtc_interop ./internal/engine/bitrix24fake -run '^TestRustBitrix24' -v
//
//   - TestRustBitrix24SendsTheEnginesRequests: the guest's page, register,
//     tryJoinCall and balancer calls are the Go engine's, and the upgrade is
//     the Go engine's too;
//   - TestRustBitrix24JoinsAndCarries: a 2 MiB pull and push through the
//     client's SOCKS, checked by SHA-256;
//   - TestRustBitrix24CarriesUDP: a datagram to a UDP echo and back through
//     the client's SOCKS, over the media server's lossy channel;
//   - TestRustBitrix24AsksAgainForEveryRejoin: a dropped socket is a new
//     register with the kept cookie, a new join and the same user;
//   - TestRustBitrix24WaitsForTheHost;
//   - TestRustBitrix24AGoneConferenceEndsTheStart;
//   - TestRustBitrix24TakesANewServer;
//   - TestRustBitrix24CloseDuringRejoinLeavesNoGhost.
//
// Every name is made up; no Bitrix24 service is contacted. No line of the
// client's log may carry the portal, the alias, the chat, the conference, a
// session id, a token, the join data, a participant id or the key.

package bitrix24fake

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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authBitrix24 "github.com/openlibrecommunity/olcrtc/internal/auth/bitrix24"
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
	// blobSize is what one pull and one push carry.
	blobSize = 2 << 20
	// firstIdentity and secondIdentity are the fake's first two guests.
	firstIdentity, secondIdentity = "7700771", "7700772"
)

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
// as a Bitrix24 join sets it.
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

// rustRoomConfig joins the fake's conference as the gate's rust flavour does:
// the calls on the plain listener, the WebSocket there too.
func rustRoomConfig(f *Front) rustConfig {
	return rustConfig{
		URL: "https://" + Portal + "/video/" + Alias, Provider: "bitrix24", Key: rustKey,
		Transport: "datachannel", DNS: "127.0.0.1:53", Socks: "127.0.0.1:0", DeviceID: "client-1",
		Debug: true, IceLocalIP: "127.0.0.1", ProviderBase: f.Base(),
		EngineExtra: map[string]string{"ws_url": f.WSURL()},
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
func startRust(t *testing.T, f *Front, cfg rustConfig) *rustProc {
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
		for _, secret := range append([]string{rustKey}, f.Secrets()...) {
			if secret != "" && strings.Contains(log, secret) {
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
		buildDir, buildErr = os.MkdirTemp("", "olc-bitrix24-srv-")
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

// startGoServer runs the Go server (provider bitrix24fake) as the host of the
// fake's call, on the key, and waits for its join. Its log is read in this
// test only: it is not scrubbed. Its end is certain: the cleanup stops it.
func startGoServer(t *testing.T, f *Front) *goServer {
	t.Helper()
	binary := serverBinary(t)
	dir := t.TempDir()
	cfg := strings.Join([]string{
		"mode: srv", "auth: { provider: bitrix24fake }",
		"room: { id: " + strconv.Quote(Link) + " }",
		"crypto: { key: " + strconv.Quote(rustKey) + " }",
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
		"OLCRTC_BITRIX24FAKE_API=" + f.Base(), "OLCRTC_BITRIX24FAKE_PAIR=" + f.PairFile(),
		"SSL_CERT_FILE=" + f.CertFile(),
	}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "OLCRTC_TEST_") && !strings.HasPrefix(kv, "OLCRTC_BITRIX24FAKE_") &&
			!strings.HasPrefix(kv, "SSL_CERT_FILE=") {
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

// ---- a call with its host and its client ----

// carrying is the fake with the Go server hosting and the Rust client in.
type carrying struct {
	front  *Front
	origin *origin
	server *goServer
	client *rustProc
	socks  string
}

func startFront(t *testing.T) *Front {
	t.Helper()
	f, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

func newCarrying(t *testing.T) *carrying {
	t.Helper()
	rustBin(t)
	f := startFront(t)
	c := &carrying{front: f, origin: startOrigin(t)}
	c.server = startGoServer(t, f)
	c.client = startRust(t, f, rustRoomConfig(f))
	c.socks = c.client.socks(t)
	return c
}

func counts(f *Front) map[Call]int {
	out := map[Call]int{}
	for _, r := range f.Requests() {
		out[r.Call]++
	}
	return out
}

// goGuest is the Go provider's guest path against the fake.
func goGuest(t *testing.T, f *Front) {
	t.Helper()
	client, err := Client(f.Base())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	creds, err := authBitrix24.NewWithClient(client).Issue(ctx, auth.Config{RoomURL: Link, Name: "olcrtc"})
	if err != nil {
		t.Fatalf("the Go engine's guest: %v", err)
	}
	if creds.URL != f.MediaURL() || creds.Token == "" {
		t.Fatal("the Go engine's guest got no media server and join data")
	}
}

// TestGoGuestAndHostPassTheFake holds the fake to the engine's own code: a
// fake the engine cannot pass proves nothing about the Rust client.
func TestGoGuestAndHostPassTheFake(t *testing.T) {
	f := startFront(t)
	_ = startGoServer(t, f)
	goGuest(t, f)
	want := map[Call]int{CallPage: 1, CallRegister: 1, CallJoinCall: 1, CallBalancer: 2, CallWebSocket: 1}
	got := counts(f)
	for call, n := range want {
		if got[call] != n {
			t.Errorf("%s calls: %d, want %d", call, got[call], n)
		}
	}
	if m := f.Members(); !slices.Equal(m, []string{HostIdentity}) {
		t.Errorf("members %v, want the host alone", m)
	}
}

func TestTheFakesClientReachesNoOtherHost(t *testing.T) {
	client, err := Client("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"https://other.bitrix24.ru/", "https://example.com/"} {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s was reached", url)
		}
	}
	if _, err := Client("https://" + Portal); err == nil {
		t.Error("a base that is not loopback was taken")
	}
}

// first is the first request of call from the request at after on.
func first(t *testing.T, requests []Request, call Call, after int) Request {
	t.Helper()
	for _, r := range requests[after:] {
		if r.Call == call {
			return r
		}
	}
	t.Fatalf("no %s call", call)
	return Request{}
}

func TestRustBitrix24SendsTheEnginesRequests(t *testing.T) {
	rustBin(t)
	f := startFront(t)
	// The Go engine's: the server's upgrade as the host, then a guest.
	_ = startGoServer(t, f)
	hostUpgrade := first(t, f.Requests(), CallWebSocket, 0)
	before := len(f.Requests())
	goGuest(t, f)
	goSaid := f.Requests()[before:]

	// The Rust client's.
	before = len(f.Requests())
	startRust(t, f, rustRoomConfig(f))
	within(t, 60*time.Second, "the Rust client's upgrade", func() bool { return f.Count(CallWebSocket) == 2 })
	rustSaid := f.Requests()[before:]
	order := []Call{CallPage, CallRegister, CallJoinCall, CallBalancer}
	if len(goSaid) != len(order) || len(rustSaid) != len(order)+1 {
		t.Fatalf("requests: the Go guest %d, the Rust client %d", len(goSaid), len(rustSaid))
	}
	for i, call := range order {
		if goSaid[i].Call != call || rustSaid[i].Call != call {
			t.Fatalf("request %d: the rust client made a %s, the Go engine a %s, want %s", i, rustSaid[i].Call, goSaid[i].Call, call)
		}
		if want, got := shape(goSaid[i]), shape(rustSaid[i]); got != want {
			t.Errorf("the rust client's %s call:\n%s\nthe Go engine's:\n%s", call, got, want)
		}
	}
	upgrade := rustSaid[len(order)]
	if want, got := shape(hostUpgrade), shape(upgrade); got != want {
		t.Errorf("the rust client's upgrade:\n%s\nthe Go engine's:\n%s", got, want)
	}
}

// ignoredHeaders are what net/http or the handshake own, or what differs by
// design: the compared texts leave them out.
var ignoredHeaders = map[string]bool{
	"Content-Length": true, "Accept-Encoding": true, "Cookie": true, "Sec-Websocket-Key": true,
	// The Rust client sends one request per connection and says so.
	"Connection": true,
}

// own are the fields whose value is each guest's own.
var own = map[string]bool{
	"name": true, "userToken": true, "callToken": true, "instanceId": true, "roomData": true,
}

// shape is a request as it is compared: its line, its headers but the ones
// above (the cookie as present or not), its query and its body, each guest's
// own values as present or not.
func shape(r Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s status=%d\n", r.Method, r.Path, r.Status)
	field := func(where, key, value string) {
		if own[key] && value != "" {
			value = "<own>"
		}
		fmt.Fprintf(&b, "%s %s=%s\n", where, key, value)
	}
	for _, key := range keys(r.Query) {
		field("query", key, strings.Join(r.Query[key], ","))
	}
	for _, key := range keys(r.Header) {
		if !ignoredHeaders[key] {
			fmt.Fprintf(&b, "%s: %s\n", key, strings.Join(r.Header[key], ","))
		}
	}
	fmt.Fprintf(&b, "cookie=%v\n", r.Header.Get("Cookie") != "")
	switch r.Call {
	case CallRegister, CallJoinCall:
		form, err := url.ParseQuery(string(r.Body))
		if err != nil {
			b.WriteString("body is no form\n")
		}
		for _, key := range keys(form) {
			field("form", key, strings.Join(form[key], ","))
		}
		// The order is the web client's.
		for _, pair := range strings.Split(string(r.Body), "&") {
			key, _, _ := strings.Cut(pair, "=")
			b.WriteString(key + ";")
		}
	case CallBalancer:
		var body map[string]any
		if json.Unmarshal(r.Body, &body) != nil {
			b.WriteString("body is no JSON\n")
		}
		for _, key := range keys(body) {
			field("body", key, fmt.Sprintf("%v", body[key]))
		}
		b.WriteString(regexp.MustCompile(`:("[^"]*"|[a-z0-9]+)`).ReplaceAllString(string(r.Body), ""))
	}
	return b.String()
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestRustBitrix24JoinsAndCarries(t *testing.T) {
	c := newCarrying(t)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if err := c.origin.push(c.socks, 90*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	if m := c.front.Members(); !slices.Equal(m, []string{HostIdentity, firstIdentity}) {
		t.Errorf("members %v, want the host and one guest", m)
	}
	want := map[Call]int{CallPage: 1, CallRegister: 1, CallJoinCall: 1, CallBalancer: 2, CallWebSocket: 2}
	got := counts(c.front)
	for call, n := range want {
		if got[call] != n {
			t.Errorf("%s calls: %d, want %d", call, got[call], n)
		}
	}
	if c.front.Relayed() == 0 {
		t.Error("the media server relayed nothing")
	}
}

// udpEcho is a loopback UDP server that sends every datagram back.
func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], from)
		}
	}()
	addr, _ := conn.LocalAddr().(*net.UDPAddr)
	return addr
}

// udpAssociate opens a SOCKS5 UDP association on proxy: the control
// connection, held until the test ends, and the socket that talks to the
// relay.
func udpAssociate(t *testing.T, proxy string) *net.UDPConn {
	t.Helper()
	control, err := net.DialTimeout("tcp", proxy, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(control, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("socks greeting: %v %v", greeting, err)
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil || reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("udp associate: %v %v", reply, err)
	}
	_ = control.SetDeadline(time.Time{})
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(reply[8])<<8 | int(reply[9])}
	if relay.IP.IsUnspecified() {
		relay.IP = net.IPv4(127, 0, 0, 1)
	}
	conn, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestRustBitrix24CarriesUDP(t *testing.T) {
	c := newCarrying(t)
	// A stream first: both ends have met.
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull: %v", err)
	}
	echo := udpEcho(t)
	conn := udpAssociate(t, c.socks)
	before := c.front.RelayedLossy()
	payload := bytes.Repeat([]byte("datagram"), 64)
	header := append([]byte{0, 0, 0, 1}, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))
	got := make([]byte, 2048)
	// A datagram may be lost: ask again until one comes back.
	var back []byte
	within(t, 30*time.Second, "the echo of a datagram", func() bool {
		if _, err := conn.Write(append(slices.Clone(header), payload...)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := conn.Read(got)
		if err != nil {
			return false
		}
		back = got[:n]
		return true
	})
	if !bytes.Equal(back, append(slices.Clone(header), payload...)) {
		t.Errorf("the echo is %d bytes, not the datagram with its header", len(back))
	}
	if after := c.front.RelayedLossy(); after < before+2 {
		t.Errorf("%d packets on the lossy channel after the exchange, %d before: not the datagram lane", after, before)
	}
}

func TestRustBitrix24AsksAgainForEveryRejoin(t *testing.T) {
	c := newCarrying(t)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the drop: %v", err)
	}
	before := counts(c.front)
	if !c.front.Drop(firstIdentity) {
		t.Fatalf("no guest to drop: %v", c.front.Members())
	}
	within(t, 60*time.Second, "a second join of the guest", func() bool { return c.front.Joins(firstIdentity) == 2 })
	c.origin.pullSoon(t, c.socks, 60*time.Second)
	got := counts(c.front)
	// The page is kept; the register, the call and the balancer are asked
	// again, the register with the cookie's hash, so the user is the same.
	want := map[Call]int{CallPage: 0, CallRegister: 1, CallJoinCall: 1, CallBalancer: 1, CallWebSocket: 1}
	for call, n := range want {
		if got[call]-before[call] != n {
			t.Errorf("%s calls of the rejoin: %d, want %d", call, got[call]-before[call], n)
		}
	}
	var hashes []string
	for _, r := range c.front.Requests() {
		if r.Call != CallRegister {
			continue
		}
		form, err := url.ParseQuery(string(r.Body))
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, form.Get("user_hash"))
	}
	if len(hashes) != 2 || hashes[0] != "" || hashes[1] == "" {
		t.Errorf("%d registers; the second carries the first's hash", len(hashes))
	}
	if n := c.front.Joins(secondIdentity); n != 0 {
		t.Errorf("the rejoin made another user: %d joins", n)
	}
}

func TestRustBitrix24WaitsForTheHost(t *testing.T) {
	rustBin(t)
	f := startFront(t)
	o := startOrigin(t)
	client := startRust(t, f, rustRoomConfig(f))
	within(t, 30*time.Second, "a second ask for the call", func() bool { return f.Count(CallJoinCall) >= 2 })
	if n := f.Count(CallBalancer); n != 0 {
		t.Fatalf("%d balancer calls with no host", n)
	}
	_ = startGoServer(t, f)
	socks := client.socks(t)
	o.pullSoon(t, socks, 60*time.Second)
	if n := f.Count(CallRegister); n != 1 {
		t.Errorf("%d registers while waiting for the host, want one", n)
	}
}

func TestRustBitrix24AGoneConferenceEndsTheStart(t *testing.T) {
	rustBin(t)
	f := startFront(t)
	f.Gone(true)
	p := startRust(t, f, rustRoomConfig(f))
	select {
	case <-p.exited:
	case <-time.After(60 * time.Second):
		t.Fatal("the client is still running 60 s after a conference that is gone")
	}
	log := p.log()
	if !strings.Contains(log, "bitrix24: conference gone") {
		t.Errorf("the client's log does not say the conference is gone:\n%s", rustTail(log, 20))
	}
	if n := f.Count(CallRegister) + f.Count(CallWebSocket); n != 0 {
		t.Errorf("%d requests after a gone conference", n)
	}
}

func TestRustBitrix24TakesANewServer(t *testing.T) {
	c := newCarrying(t)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the server goes: %v", err)
	}
	c.server.kill()
	within(t, 30*time.Second, "the host to be gone", func() bool {
		return !slices.Contains(c.front.Members(), HostIdentity)
	})
	_ = startGoServer(t, c.front)
	c.origin.pullSoon(t, c.socks, 90*time.Second)
}

func TestRustBitrix24CloseDuringRejoinLeavesNoGhost(t *testing.T) {
	c := newCarrying(t)
	if err := c.origin.pull(c.socks, 90*time.Second); err != nil {
		t.Fatalf("pull before the drop: %v", err)
	}
	c.front.HoldBalancer(true)
	if !c.front.Drop(firstIdentity) {
		t.Fatalf("no guest to drop: %v", c.front.Members())
	}
	within(t, 60*time.Second, "the rejoin's balancer call to wait", func() bool { return c.front.Waiting() == 1 })
	c.client.stop(t)
	c.front.HoldBalancer(false)
	// The held call goes on and ends; nothing the client does after its stop
	// reaches the fake.
	time.Sleep(1500 * time.Millisecond)
	settled := len(c.front.Requests())
	time.Sleep(3 * time.Second)
	if now := len(c.front.Requests()); now != settled {
		t.Errorf("%d requests reached the fake after the client's stop", now-settled)
	}
	if n := c.front.Joins(firstIdentity); n != 1 {
		t.Errorf("the guest joined %d times, want once: it joined again after its stop", n)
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
