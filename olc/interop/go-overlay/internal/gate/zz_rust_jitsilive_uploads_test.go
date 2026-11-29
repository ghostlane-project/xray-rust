// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork), LAB ONLY: it lives on
// the throwaway lab/jitsi-live-upload-* branches and never lands.
//
// TestGateRustJitsiLiveUploads: uploads in a loop through the lab's own
// docker-jitsi-meet, the Rust client and the Go client in turn, each in a
// fresh room with a fresh server, under the same netem on the clients'
// uplink (lab-netem.sh: the clients run in a cgroup whose sockets are marked,
// and the marked packets to the deployment's bridge go through netem). A
// round is one join: 5 MiB pushes one after another until the round's time is
// up or a push fails. A push that stalls is what the live runs saw when a
// record vanished at the bridge.
//
// Around each round it reads the videobridge's own counters (/metrics on the
// deployment's private port) and, before the client leaves, its debug state
// (/debug?full=true): what dcsctp delivered for each endpoint, what the
// bridge's message transport handled, and the queue drops.
//
//	-olcrtc.gate-uploads-plan  phases, comma separated: <delay>:<loss>:<length>[:<cpus>]
//	                           (lab-netem.sh set <delay> <loss> <cpus> before each;
//	                           <cpus> caps the videobridge's container, 0: none)

package gate

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The default plan is shaped like the live path: so little loss that the
// relay window fills (a hole then holds the whole window at the bridge), the
// same with the videobridge short of CPU (a busy bridge drains its queues
// slower), and loss in bursts (T3 timeouts).
var gateUploadsPlan = flag.String("olcrtc.gate-uploads-plan",
	"80ms:0.002%:7m,80ms:0.002%:7m:0.25,80ms:gemodel 0.01% 10% 100% 0%:7m",
	"TestGateRustJitsiLiveUploads: phases <delay>:<loss>:<length>[:<cpus>], comma separated")

const (
	// uploadsPushBytes is one push, S0's.
	uploadsPushBytes = 5 << 20
	// uploadsPushBudget bounds one push: a stalled one is a lost record.
	uploadsPushBudget = 45 * time.Second
	// uploadsRoundBudget is how long a join pushes.
	uploadsRoundBudget = 150 * time.Second
	// uploadsJVB is the deployment's private HTTP port (docker-jitsi-meet
	// publishes it on loopback).
	uploadsJVB = "http://127.0.0.1:8080"
)

type uploadsPhase struct {
	delay, loss, cpus string
	length            time.Duration
}

func parseUploadsPlan(s string) ([]uploadsPhase, error) {
	var out []uploadsPhase
	for _, part := range strings.Split(s, ",") {
		f := strings.Split(strings.TrimSpace(part), ":")
		if len(f) != 3 && len(f) != 4 {
			return nil, fmt.Errorf("phase %q: want <delay>:<loss>:<length>[:<cpus>]", part)
		}
		cpus := "0"
		if len(f) == 4 {
			cpus = f[3]
		}
		d, err := time.ParseDuration(f[2])
		if err != nil {
			return nil, fmt.Errorf("phase %q: %w", part, err)
		}
		out = append(out, uploadsPhase{delay: f[0], loss: f[1], cpus: cpus, length: d})
	}
	return out, nil
}

// uploadsTally is one flavour's count in one phase.
type uploadsTally struct {
	rounds, ok, failed, skipped int
	bytes                       int64
	took                        time.Duration
	jvbDrops                    float64
}

func TestGateRustJitsiLiveUploads(t *testing.T) {
	if *gateTargetName != targetJitsiLive {
		t.Skip("the uploads loop runs with -olcrtc.gate-target=jitsilive")
	}
	phases, err := parseUploadsPlan(*gateUploadsPlan)
	if err != nil {
		t.Fatal(err)
	}
	// The Rust client's SCTP state every 5 s (cwnd, T3 timeouts, fast
	// retransmits) is in its log only with the receive statistics on.
	t.Setenv(rxStatsEnv, "1")
	netem := os.Getenv("OLC_LAB_NETEM")
	if netem == "" || os.Getenv("OLC_LAB_WRAP") == "" {
		t.Fatal("OLC_LAB_NETEM and OLC_LAB_WRAP must be set (lab-netem.sh up writes them)")
	}
	host := strings.TrimSpace(*gateJitsiLiveHost)
	if err := onThisMachine(host, net.LookupIP); err != nil {
		t.Fatal(err)
	}
	root := moduleRoot(t)
	dir, err := resolveDir(root, *gateDir)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, targetJitsiLive+"-uploads")
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	capture := StartCapture()
	defer capture.Stop()
	local, err := NewLocalTarget(LocalOptions{
		ModuleRoot: root, WorkDir: t.TempDir(), JitsiHosts: []string{host},
		Providers: []string{providerJitsi}, Transports: []string{transportData}, DNS: defaultDNS,
		Origin: startOrigin(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	rust := rustClient{bin: *gateRustBin, start: startBudget, stop: stopBudget, logf: t.Logf,
		extra: func(cfg *rustConfig) {
			cfg.Provider = providerJitsi
			cfg.Debug = true
		}}
	var clients []Client
	for _, name := range splitList(*gateFlavours) {
		switch name {
		case rustFlavour:
			clients = append(clients, rust)
		case cliFlavour:
			inproc := goJitsiClient{cli: cliClient{start: startBudget, stop: stopBudget}}
			clients = append(clients, goBaseline(t, root, inproc,
				func(_ context.Context, ep Endpoint) (goJoin, error) {
					return goJoin{Provider: providerJitsi, RoomURL: ep.Room}, nil
				}))
		default:
			t.Fatalf("unknown flavour %q: rust or cli", name)
		}
	}
	origin := startLiveOrigin(t)
	secrets := []string{}
	tallies := map[string]*uploadsTally{}
	for pi, ph := range phases {
		out, err := exec.Command("bash", netem, "set", ph.delay, ph.loss, ph.cpus).CombinedOutput()
		if err != nil {
			t.Fatalf("netem %s %s %s: %v\n%s", ph.delay, ph.loss, ph.cpus, err, out)
		}
		t.Logf("uploads: phase %d: netem delay %s loss %s on the clients' uplink, bridge CPUs %s, %s\n%s",
			pi+1, ph.delay, ph.loss, ph.cpus, ph.length, out)
		end := time.Now().Add(ph.length)
		for round := 1; time.Now().Before(end); round++ {
			for _, c := range clients {
				key := fmt.Sprintf("phase %d (%s, %s, cpus %s) %s", pi+1, ph.delay, ph.loss, ph.cpus, c.Name())
				if tallies[key] == nil {
					tallies[key] = &uploadsTally{}
				}
				name := fmt.Sprintf("p%d-r%02d-%s", pi+1, round, c.Name())
				uploadsRound(t, local, c, origin, capture, filepath.Join(dir, name), name, &secrets, tallies[key])
			}
		}
	}
	keys := make([]string, 0, len(tallies))
	for k := range tallies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := tallies[k]
		rate := 0.0
		if v.took > 0 {
			rate = float64(v.bytes) / v.took.Seconds() / 1e6
		}
		t.Logf("uploads summary: %s: %d rounds, %d pushes whole, %d failed, %d records skipped at the server, "+
			"%.0f bridge queue drops, %.2f MB/s", k, v.rounds, v.ok, v.failed, v.skipped, v.jvbDrops, rate)
	}
}

// uploadsRound is one join: a fresh room and server, the client, pushes until
// the round's time is up or one fails, the bridge's state and counters.
func uploadsRound(t *testing.T, target Target, client Client, origin *liveOrigin, capture *Capture,
	dir, name string, secrets *[]string, tally *uploadsTally,
) {
	t.Helper()
	if err := os.MkdirAll(dir, artifactsPerm); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(runContext(t), uploadsRoundBudget+3*time.Minute)
	defer cancel()
	cell := capture.Begin()
	defer func() {
		if err := cell.WriteScrubbed(filepath.Join(dir, "client.log"), *secrets...); err != nil {
			t.Logf("%s: the client's log was not kept: %v", name, err)
		}
	}()
	ep, stop, err := target.Open(ctx, Pair{providerJitsi, transportData}, dir, OpenOptions{})
	if err != nil {
		t.Logf("uploads: %s: the server did not join: %v", name, err)
		return
	}
	*secrets = append(*secrets, ep.Secrets()...)
	srvLog := ep.ServerLog
	defer func() {
		stop()
		n := uploadsSkipped(filepath.Join(dir, serverLogName))
		if n < 0 {
			n = uploadsSkipped(srvLog)
		}
		tally.skipped += max(n, 0)
		t.Logf("uploads: %s: the server's lane: %d records skipped", name, n)
		uploadsTrimServerLog(filepath.Join(dir, serverLogName))
	}()
	before := jvbCounters()
	began := time.Now()
	tun, err := client.Start(ctx, ep)
	if err != nil {
		t.Logf("uploads: %s: the session did not come up: %v", name, err)
		return
	}
	tally.rounds++
	t.Logf("uploads: %s: session up in %s", name, time.Since(began).Round(time.Millisecond))
	dial, err := SocksDialer(tun.SocksAddr)
	if err != nil {
		tun.Stop()
		t.Fatal(err)
	}
	hc := HTTPClient(dial, uploadsPushBudget)
	end := time.Now().Add(uploadsRoundBudget)
	for push := 1; time.Now().Before(end); push++ {
		at := time.Now()
		pctx, pcancel := context.WithTimeout(ctx, uploadsPushBudget)
		got, err := uploadsPush(pctx, hc, origin.base+"/up", uploadsPushBytes)
		pcancel()
		took := time.Since(at)
		if err != nil {
			tally.failed++
			t.Logf("uploads: %s: push %d FAILED %s..%s (%s): %v", name, push,
				at.UTC().Format("15:04:05.000"), time.Now().UTC().Format("15:04:05.000"), took.Round(time.Millisecond), err)
			break
		}
		tally.ok++
		tally.bytes += got
		tally.took += took
		t.Logf("uploads: %s: push %d whole %s..%s (%s)", name, push,
			at.UTC().Format("15:04:05.000"), time.Now().UTC().Format("15:04:05.000"), took.Round(time.Millisecond))
	}
	hc.CloseIdleConnections()
	if body, err := jvbGet("/debug?full=true"); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "jvb-debug.json"), body, 0o600)
	} else {
		t.Logf("uploads: %s: the bridge's debug state: %v", name, err)
	}
	after := jvbCounters()
	for _, line := range jvbDelta(before, after) {
		t.Logf("uploads: %s: bridge counter %s", name, line)
		if strings.Contains(line, "endpoint_receive_message_queue_dropped_packets_total") {
			if f := strings.Fields(line); len(f) > 0 {
				if v, err := strconv.ParseFloat(strings.TrimPrefix(f[len(f)-1], "+"), 64); err == nil {
					tally.jvbDrops += v
				}
			}
		}
	}
	tun.Stop()
}

// uploadsPush POSTs size bytes and wants the origin's count of them back.
func uploadsPush(ctx context.Context, hc *http.Client, url string, size int64) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, io.LimitReader(&filler{}, size))
	if err != nil {
		return 0, err
	}
	req.ContentLength = size
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%w: %s", ErrHTTPStatus, resp.Status)
	}
	n, _, _ := strings.Cut(string(body), " ")
	got, err := strconv.ParseInt(n, 10, 64)
	if err != nil || got != size {
		return got, fmt.Errorf("the origin read %q, %d were sent", body, size)
	}
	return got, nil
}

// uploadsTrimServerLog leaves out the server's per-chunk SCTP lines (each
// DATA received, each SACK sent, each reassembly signal): at the lab's rates
// they are gigabytes, and what is read (retransmissions, timers, the lane) is
// in the rest.
func uploadsTrimServerLog(path string) {
	in, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = in.Close() }()
	tmp := path + ".trim"
	out, err := os.Create(tmp)
	if err != nil {
		return
	}
	w := bufio.NewWriterSize(out, 1<<20)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	left := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "[sctp] ") && (strings.Contains(line, "] DATA: tsn=") ||
			strings.Contains(line, "] sending SACK:") || strings.Contains(line, "reassemblyQueue readable") ||
			strings.Contains(line, "readNotifier.signal")) {
			left++
			continue
		}
		_, _ = w.WriteString(line)
		_ = w.WriteByte('\n')
	}
	_, _ = fmt.Fprintf(w, "(lab: %d per-chunk SCTP lines left out)\n", left)
	if w.Flush() != nil || out.Close() != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, path)
}

// uploadsSkipped is the last "N skipped" the server's lane logged, 0 when it
// logged none, -1 when the log cannot be read.
func uploadsSkipped(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer func() { _ = f.Close() }()
	last := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, "records out of order on this lane so far: ")
		if i < 0 {
			continue
		}
		rest := line[i+len("records out of order on this lane so far: "):]
		n, _, _ := strings.Cut(rest, " ")
		if v, err := strconv.Atoi(n); err == nil && v > last {
			last = v
		}
	}
	return last
}

func jvbGet(path string) ([]byte, error) {
	c := http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodGet, uploadsJVB+path, nil)
	if err != nil {
		return nil, err
	}
	// The bridge's /metrics throws on a request without Accept; /debug
	// answers JSON alone.
	accept := "application/json"
	if strings.HasPrefix(path, "/metrics") {
		accept = "text/plain"
	}
	req.Header.Set("Accept", accept)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s", ErrHTTPStatus, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

// jvbCounters is every sample of the bridge's /metrics whose name speaks of
// drops, queues, SCTP or data channels; nil when it cannot be read.
func jvbCounters() map[string]float64 {
	body, err := jvbGet("/metrics")
	if err != nil {
		return nil
	}
	out := map[string]float64{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		l := strings.ToLower(line)
		if !strings.Contains(l, "drop") && !strings.Contains(l, "queue") && !strings.Contains(l, "sctp") &&
			!strings.Contains(l, "data_channel") && !strings.Contains(l, "datachannel") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			continue
		}
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			continue
		}
		out[line[:i]] = v
	}
	return out
}

// jvbDelta is each counter that moved, "name +delta".
func jvbDelta(before, after map[string]float64) []string {
	if after == nil {
		return []string{"(no /metrics)"}
	}
	var out []string
	for k, v := range after {
		if d := v - before[k]; d != 0 {
			out = append(out, fmt.Sprintf("%s %+g", k, d))
		}
	}
	sort.Strings(out)
	return out
}
