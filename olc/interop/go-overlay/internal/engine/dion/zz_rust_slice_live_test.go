//go:build olcrtc_interop && linux

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork), lab branch only: T1's
// live slice. The Go server (ServerSide) publishes a VP8 "screen share" in a
// DION room, a Go control guest proves the room and the network, then the
// Rust slice (a str0m guest, olc/lab/dion-slice) joins the same room:
//
//	OLCRTC_GATE_DION_ROOMS=<list> OLC_DION_SLICE_BIN=<dion-slice> \
//	  go test -tags olcrtc_interop ./internal/engine/dion -run '^TestRustDionSliceLive$' -v
//
// It uses the SECOND room of the list and says nothing of any room: run it
// through dion-live.sh, whose scrub stands between it and a terminal.

package dion

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authdion "github.com/openlibrecommunity/olcrtc/internal/auth/dion"
	"github.com/openlibrecommunity/olcrtc/internal/engine"
	"github.com/openlibrecommunity/olcrtc/internal/logger"
)

const (
	sliceRoomsEnv   = "OLCRTC_GATE_DION_ROOMS"
	sliceBinEnv     = "OLC_DION_SLICE_BIN"
	sliceRoomVar    = "OLC_DION_SLICE_ROOM"
	slicePassWithin = 90 * time.Second
	sliceHold       = 60 * time.Second
	sliceWindow     = 10 * time.Second
	sliceWant       = 200
)

// rtpCounter keeps the arrival times of one remote track's packets.
type rtpCounter struct {
	mu    sync.Mutex
	first time.Time
	times []time.Time
}

func (c *rtpCounter) add() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.first.IsZero() {
		c.first = now
	}
	c.times = append(c.times, now)
}

// stats is the most packets in any window of d among those that arrived at or
// after since, and the last arrival.
func (c *rtpCounter) stats(since time.Time, d time.Duration) (best int, last time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var times []time.Time
	for _, t := range c.times {
		if !t.Before(since) {
			times = append(times, t)
		}
	}
	lo := 0
	for hi, t := range times {
		for t.Sub(times[lo]) > d {
			lo++
		}
		best = max(best, hi-lo+1)
	}
	if n := len(times); n > 0 {
		last = times[n-1]
	}
	return best, last
}

func (c *rtpCounter) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.times)
}

// sliceGuest joins room as a Go guest or server with a VP8 track of its own.
func sliceGuest(t *testing.T, room string, server bool, handler func(*webrtc.TrackRemote)) (engine.Session, *webrtc.TrackLocalStaticSample) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	creds, err := authdion.New().Issue(ctx, auth.Config{RoomURL: room, Name: "slice-go"})
	if err != nil {
		t.Fatalf("issue a guest: %v", err)
	}
	sess, err := New(context.Background(), engine.Config{
		URL: creds.URL, Token: creds.Token, Extra: creds.Extra, ServerSide: server,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	track, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, "video", "olcrtc")
	if err != nil {
		t.Fatal(err)
	}
	vc := sess.(engine.VideoTrackCapable)
	if err := vc.AddVideoTrack(track); err != nil {
		t.Fatal(err)
	}
	vc.SetVideoTrackHandler(func(tr *webrtc.TrackRemote, _ *webrtc.RTPReceiver) { handler(tr) })
	if err := sess.Connect(ctx); err != nil {
		t.Fatalf("connect (server=%v): %v", server, err)
	}
	return sess, track
}

// sliceWrite writes the engine test's VP8 sample every 40 ms until stop closes.
func sliceWrite(track *webrtc.TrackLocalStaticSample, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(40 * time.Millisecond):
			_ = track.WriteSample(media.Sample{
				Data:     []byte{0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01},
				Duration: 40 * time.Millisecond,
			})
		}
	}
}

// isSample reports whether a VP8 RTP payload (descriptor first, which an SFU may
// have extended) holds the 8-byte sample the lab writes.
func isSample(p []byte) bool {
	n := 1
	if len(p) > 1 && p[0]&0x80 != 0 {
		x := p[1]
		n++
		if x&0x80 != 0 {
			n++
			if len(p) > 2 && p[2]&0x80 != 0 {
				n++
			}
		}
		if x&0x40 != 0 {
			n++
		}
		if x&0x30 != 0 {
			n++
		}
	}
	want := []byte{0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01}
	return len(p) == n+len(want) && string(p[n:]) == string(want)
}

func drainTrack(tr *webrtc.TrackRemote, c *rtpCounter) {
	for {
		pkt, _, err := tr.ReadRTP()
		if err != nil {
			return
		}
		// Only the sample: no padding, no probing.
		if isSample(pkt.Payload) {
			c.add()
		}
	}
}

func TestRustDionSliceLive(t *testing.T) {
	list := strings.NewReplacer("\r", "", " ", "").Replace(os.Getenv(sliceRoomsEnv))
	bin := os.Getenv(sliceBinEnv)
	if list == "" || bin == "" {
		t.Skipf("set %s and %s", sliceRoomsEnv, sliceBinEnv)
	}
	var rooms []string
	for _, r := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' }) {
		if r != "" {
			rooms = append(rooms, r)
		}
	}
	if len(rooms) < 2 {
		t.Fatalf("the room list holds %d rooms, the slice needs the second", len(rooms))
	}
	room := rooms[1]
	if os.Getenv("DION_LIVE_VERBOSE") != "" {
		logger.SetVerbose(true)
	}

	// The Go server: publishes the "screen share"; every remote track it sees is counted.
	var mu sync.Mutex
	remote := map[webrtc.SSRC]*rtpCounter{}
	var order []webrtc.SSRC
	var serverSeen sync.Map // SSRC -> struct{}: seen before the child started
	var childStarted time.Time
	handler := func(tr *webrtc.TrackRemote) {
		t.Logf("go server: a remote track arrived (codec %s)", tr.Codec().MimeType)
		c := &rtpCounter{}
		mu.Lock()
		remote[tr.SSRC()] = c
		order = append(order, tr.SSRC())
		if childStarted.IsZero() {
			serverSeen.Store(tr.SSRC(), struct{}{})
		}
		mu.Unlock()
		drainTrack(tr, c)
	}
	_, serverTrack := sliceGuest(t, room, true, handler)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go sliceWrite(serverTrack, stop)
	t.Log("go server joined")

	// The Go control: a guest that must receive the server's share. A failure here voids the run.
	{
		c := &rtpCounter{}
		ctl, ctlTrack := sliceGuest(t, room, false, func(tr *webrtc.TrackRemote) { go drainTrack(tr, c) })
		ctlStop := make(chan struct{})
		go sliceWrite(ctlTrack, ctlStop)
		deadline := time.Now().Add(20 * time.Second)
		for c.total() < 50 && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		close(ctlStop)
		n := c.total()
		_ = ctl.Close()
		if n < 50 {
			t.Fatalf("VOID: the Go control received %d RTP packets of the share in 20 s (room or network, not a finding)", n)
		}
		t.Logf("go control received %d packets of the share", n)
		// Let the call drop the control's session before the child joins.
		time.Sleep(3 * time.Second)
	}

	// The Rust child.
	cmd := exec.Command(bin)
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, sliceRoomsEnv+"=") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, sliceRoomVar+"="+room)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	childStarted = time.Now()
	mu.Unlock()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the Rust child: %v", err)
	}
	exited := make(chan struct{})
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	go func() { _ = cmd.Wait(); close(exited) }()

	// What the child says: its counters, with the time of each growth.
	type rxState struct {
		ice        bool
		packets    int
		keyframes  int
		frameMax   int
		points     []time.Time // growth moments of rx packets
		samples    []int       // rx packets at each growth
		txPackets  int
		lastGrowth time.Time
	}
	var cs sync.Mutex
	var st rxState
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			t.Logf("child: %s", sc.Text())
		}
	}()
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			t.Logf("child says: %s", line)
			f := strings.Fields(strings.TrimPrefix(line, "slice: "))
			cs.Lock()
			switch {
			case strings.HasPrefix(line, "slice: ice connected"):
				st.ice = true
			case len(f) >= 3 && f[0] == "rx":
				p, _ := strconv.Atoi(strings.TrimPrefix(f[2], "packets="))
				k := 0
				if len(f) >= 4 {
					k, _ = strconv.Atoi(strings.TrimPrefix(f[3], "keyframes="))
				}
				if p > st.packets {
					st.lastGrowth = time.Now()
					st.points = append(st.points, st.lastGrowth)
					st.samples = append(st.samples, p)
				}
				st.packets, st.keyframes = p, k
			case len(f) >= 3 && f[0] == "tx":
				st.txPackets, _ = strconv.Atoi(strings.TrimPrefix(f[2], "packets="))
			case len(f) >= 2 && f[0] == "frame":
				st.frameMax, _ = strconv.Atoi(strings.TrimPrefix(f[1], "max="))
			}
			cs.Unlock()
		}
	}()

	// What the server heard from the child: the SFU may hand a guest's camera to
	// the server on a slot track it already had (the same SSRC as the control's),
	// so the packets count by arrival time after the child's start, on any track.
	childBest := func() (best int, last time.Time) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range order {
			b, l := remote[s].stats(childStarted, sliceWindow)
			best = max(best, b)
			if l.After(last) {
				last = l
			}
		}
		return best, last
	}
	tracksSeen := func() (before, after int) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range order {
			if _, ok := serverSeen.Load(s); ok {
				before++
			} else {
				after++
			}
		}
		return before, after
	}
	rxWindow := func() int { // most rx growth within any sliceWindow
		cs.Lock()
		defer cs.Unlock()
		best := 0
		lo := 0
		for hi := range st.points {
			for st.points[hi].Sub(st.points[lo]) > sliceWindow {
				lo++
			}
			best = max(best, st.samples[hi]-st.samples[lo])
		}
		return best
	}

	// (a)-(c) within 90 s of the child's start.
	var gotA, gotB, gotC bool
	deadline := childStarted.Add(slicePassWithin)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			t.Fatalf("FAIL: the child ended before (a)-(c) (a=%v b=%v c=%v)", gotA, gotB, gotC)
		default:
		}
		cs.Lock()
		gotA = st.ice
		kf := st.keyframes
		cs.Unlock()
		if best, _ := childBest(); best >= sliceWant {
			gotB = true
		}
		gotC = rxWindow() >= sliceWant && kf >= 1
		if gotA && gotB && gotC {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	cs.Lock()
	t.Logf("after the wait: a=%v b=%v c=%v (rx packets=%d keyframes=%d tx=%d frame max=%d)",
		gotA, gotB, gotC, st.packets, st.keyframes, st.txPackets, st.frameMax)
	cs.Unlock()
	best, _ := childBest()
	before, after := tracksSeen()
	t.Logf("go server: packets from the child, best 10 s window=%d; remote tracks seen before the child=%d, new since=%d", best, before, after)
	if !gotA || !gotB || !gotC {
		t.Fatalf("FAIL: (a)=%v (b)=%v (c)=%v within %s", gotA, gotB, gotC, slicePassWithin)
	}

	// (d): 60 s more, no 4 s gap on either direction.
	holdEnd := time.Now().Add(sliceHold)
	for time.Now().Before(holdEnd) {
		select {
		case <-exited:
			t.Fatal("FAIL (d): the child ended during the hold")
		default:
		}
		_, last := childBest()
		if gap := time.Since(last); gap > stallAfter {
			t.Fatalf("FAIL (d): the Go server heard nothing from the child for %s", gap.Round(time.Millisecond))
		}
		cs.Lock()
		gap := time.Since(st.lastGrowth)
		cs.Unlock()
		if gap > stallAfter+time.Second { // the child reports once a second
			t.Fatalf("FAIL (d): the child's rx counter stood still for %s", gap.Round(time.Millisecond))
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Log("PASS: (a) (b) (c) (d)")
}

// sanitized drops what is per-session or per-host from an SDP: ICE credentials,
// the fingerprint, candidates and the origin and connection lines.
func sanitized(sdp string) string {
	var out []string
	for _, l := range strings.Split(sdp, "\r\n") {
		switch {
		case strings.HasPrefix(l, "a=ice-"), strings.HasPrefix(l, "a=fingerprint"),
			strings.HasPrefix(l, "a=candidate"), strings.HasPrefix(l, "c="), strings.HasPrefix(l, "o="):
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// TestDionOfferDump prints the offer the Go engine makes (no room, no network):
// the reference the Rust slice's offer is held to.
func TestDionOfferDump(t *testing.T) {
	if os.Getenv(sliceBinEnv) == "" {
		t.Skip("dump only on a slice run")
	}
	s := &Session{cfg: engine.Config{}, past: map[string]bool{}}
	api, err := s.newAPI(newRxClock())
	if err != nil {
		t.Fatal(err)
	}
	p, err := buildPeer(api, nil)
	if err != nil {
		t.Fatal(err)
	}
	track, _ := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, "video", "olcrtc")
	if err := p.transceivers[cameraSendMid].Sender().ReplaceTrack(track); err != nil {
		t.Fatal(err)
	}
	env, descs, err := p.createOffer()
	if err != nil {
		t.Fatal(err)
	}
	var e sdpEnvelope
	if err := zipDecode(env, &e); err != nil {
		t.Fatal(err)
	}
	t.Logf("GO OFFER (%d descs):\n%s", len(descs), sanitized(e.SDP))
	_ = p.pc.Close()
}
