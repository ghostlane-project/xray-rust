// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).
//
// An overlay file (olc/interop in the xray-rust fork): the forwarding fake
// held to the Go engine at the pin, with no Rust client.
//
//   - TestServedFakeDionHooks: the engine in both roles (the serving side,
//     which shares its screen and pulls cameras, and a client, which pulls
//     the share and publishes a camera) in one room: each hears the other
//     through the fake, the room's state says so, and the call's refusals
//     are the ones the real call sends (no params, 105 until the share is
//     on, 104, 100);
//   - TestASlotNumbersWhatItForwardsContinuously: when the share moves to
//     another sharer the stream on the subscriber's slot keeps going: its
//     sequence numbers and timestamps continue (its SSRC is the sender's);
//   - TestServeFakeDion serves a hub to a process outside this package.

package dionfake

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	authdion "github.com/openlibrecommunity/olcrtc/internal/auth/dion"
	"github.com/openlibrecommunity/olcrtc/internal/engine"
	"github.com/openlibrecommunity/olcrtc/internal/engine/dion"
)

const (
	// serveEnv switches TestServeFakeDion on.
	serveEnv = "OLC_FAKE_DION_SERVE"
	// serveMarker opens the line that says where the fake listens, on stdout.
	serveMarker = "FAKE DION LISTENING ON "
	// serveRoomMarker opens the line that names the room's link.
	serveRoomMarker = "FAKE DION ROOM "
	// serveLifetime bounds the server when the parent never closes stdin.
	serveLifetime = 70 * time.Minute
)

// vp8Frame is a VP8 keyframe header the engine's own tests write.
var vp8Frame = []byte{0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01}

func within(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not within %s: %s", d, what)
}

// engineGuest is a Go engine in the room, publishing, and what it heard.
type engineGuest struct {
	session *dion.Session
	track   *webrtc.TrackLocalStaticSample
	heard   atomic.Int64
	asked   atomic.Int64
}

func joinEngine(t *testing.T, room *Room, name string, serverSide bool) *engineGuest {
	t.Helper()
	g := room.Guest(name)
	sess, err := dion.New(context.Background(), engine.Config{URL: g.URL, Token: g.Token, Extra: g.Extra, ServerSide: serverSide})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s, ok := sess.(*dion.Session)
	if !ok {
		t.Fatalf("New returned %T", sess)
	}
	t.Cleanup(func() { _ = s.Close() })
	track, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: s.VideoCodec(), ClockRate: 90000}, "video", "olcrtc")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddVideoTrack(track); err != nil {
		t.Fatal(err)
	}
	out := &engineGuest{session: s, track: track}
	s.SetVideoTrackHandler(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		for {
			if _, _, err := remote.ReadRTP(); err != nil {
				return
			}
			out.heard.Add(1)
		}
	})
	s.SetKeyframeRequestHandler(func() { out.asked.Add(1) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.Connect(ctx); err != nil {
		t.Fatalf("Connect as %s: %v", name, err)
	}
	return out
}

// publish writes VP8 samples until the test ends.
func (g *engineGuest) publish(t *testing.T) {
	t.Helper()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				_ = g.track.WriteSample(media.Sample{Data: vp8Frame, Duration: 20 * time.Millisecond})
			}
		}
	}()
}

func TestServedFakeDionHooks(t *testing.T) {
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	room := hub.Open()
	defer func() {
		if t.Failed() {
			t.Logf("the room: %+v", room.State())
		}
	}()

	// The serving side first, then a client: the client's first asks for the
	// share come before or after the share is on, and are asked again until
	// they are answered.
	server := joinEngine(t, room, "server", true)
	server.publish(t)
	client := joinEngine(t, room, "client", false)
	client.publish(t)

	within(t, 30*time.Second, "each engine hearing the other's video", func() bool {
		return server.heard.Load() > 0 && client.heard.Load() > 0
	})
	// A guest that starts to hear a publisher makes the room ask that
	// publisher for a keyframe.
	within(t, 15*time.Second, "the room's keyframe requests reaching both publishers", func() bool {
		return server.asked.Load() > 0 && client.asked.Load() > 0
	})
	st := room.State()
	if len(st.Joins) != 2 || len(st.Refused)+len(st.Strays) != 0 || st.Registered != 0 || st.SwitchOns < 1 {
		t.Errorf("state = %+v, want two joins, a share switched on and nothing refused or strayed", st)
	}
	for _, j := range st.Joins {
		if j.Slots != Lines || j.Heard == 0 {
			t.Errorf("join %+v, want %d lines and video heard", j, Lines)
		}
		switch j.Guest {
		case "server":
			if j.Share == 0 || j.Camera != 0 {
				t.Errorf("the serving side sent %d packets of share and %d of camera", j.Share, j.Camera)
			}
		case "client":
			if j.Camera == 0 || j.Share != 0 {
				t.Errorf("the client sent %d packets of camera and %d of share", j.Camera, j.Share)
			}
		}
	}

	// A guest that leaves: its slot frees, and a third client hears the
	// serving side as the first did.
	_ = client.session.Close()
	within(t, 10*time.Second, "the room dropping the guest that left", func() bool {
		room.mu.Lock()
		defer room.mu.Unlock()
		return len(room.members) == 1
	})
	third := joinEngine(t, room, "third", false)
	third.publish(t)
	within(t, 30*time.Second, "a third guest hearing the sharer", func() bool { return third.heard.Load() > 0 })
}

// rawGuest is a bare signalling socket of a guest: no media, the frames in
// and out as the web client sends them.
type rawGuest struct {
	t       *testing.T
	room    *Room
	conn    *websocket.Conn
	session string
	frames  chan map[string]json.RawMessage
}

func joinRaw(t *testing.T, room *Room, name string) *rawGuest {
	t.Helper()
	g := room.Guest(name)
	session := "s-" + name
	var body strings.Builder
	_ = json.NewEncoder(&body).Encode(map[string]string{"session_id": session})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		g.Extra["api"]+"/conference/v1/connect/wss", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	authdion.Headers(req.Header)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect/wss: %d %v", resp.StatusCode, err)
	}
	header := http.Header{}
	authdion.Headers(header)
	conn, _, err := websocket.DefaultDialer.Dial(out.URL+"&socket_version=2.0", header)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	r := &rawGuest{t: t, room: room, conn: conn, session: session, frames: make(chan map[string]json.RawMessage, 64)}
	go func() {
		for {
			var f map[string]json.RawMessage
			if conn.ReadJSON(&f) != nil {
				close(r.frames)
				return
			}
			r.frames <- f
		}
	}()
	r.expect(methodConnected)
	r.send(methodSubscribe, map[string]any{"event_id": room.eventID, "conf_user_session_id": session})
	r.expect(methodYouJoined)
	return r
}

func (r *rawGuest) send(method string, params any) {
	r.t.Helper()
	if err := r.conn.WriteJSON(map[string]any{"jsonrpc": "2.0", "method": method, "params": params}); err != nil {
		r.t.Fatal(err)
	}
}

// expect waits for a frame of a method and returns it.
func (r *rawGuest) expect(method string) map[string]json.RawMessage {
	r.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f, ok := <-r.frames:
			if !ok {
				r.t.Fatalf("the socket closed while waiting for %s", method)
			}
			var got string
			_ = json.Unmarshal(f["method"], &got)
			if got == method {
				return f
			}
		case <-deadline:
			r.t.Fatalf("no %s within 10s", method)
		}
	}
}

// refusal checks a frame is a refusal with the code and no params.
func refusal(t *testing.T, f map[string]json.RawMessage, code int) {
	t.Helper()
	if _, has := f["params"]; has {
		t.Errorf("a refusal carries params: %s", f["params"])
	}
	var e struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(f["error"], &e)
	if e.Code != code {
		t.Errorf("refused with %d, want %d (%s)", e.Code, code, f["error"])
	}
}

// The call's refusals are the real call's: none carries params.
func TestTheRoomRefusesAsTheCallDoes(t *testing.T) {
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	room := hub.Open()
	a, b := joinRaw(t, room, "a"), joinRaw(t, room, "b")
	// A guest not in the room.
	a.send(methodGetScreen, map[string]string{"session_id": "s-nobody", "transceiver_id": ScreenMid})
	refusal(t, a.expect(methodScreenRsp), codeSpeakerNotFound)
	a.send(methodGetVideo, map[string]string{"session_id": "s-nobody", "transceiver_id": "1"})
	refusal(t, a.expect(methodVideoRsp), codeSpeakerNotFound)
	// A guest whose share is not on.
	a.send(methodGetScreen, map[string]string{"session_id": b.session, "transceiver_id": ScreenMid})
	refusal(t, a.expect(methodScreenRsp), codeNotSwitchedOn)
	// A line the guest never offered: no offer was made, so no line.
	a.send(methodGetVideo, map[string]string{"session_id": b.session, "transceiver_id": "1"})
	refusal(t, a.expect(methodVideoRsp), codeMediaError)
	// The share on: the answer has the real call's name, the others are told,
	// and the speakers state names the sharer.
	b.send(methodScreenOn, map[string]any{})
	b.expect(methodSwitchOnRsp)
	on := a.expect(methodSwitchedOn)
	if !strings.Contains(string(on["params"]), b.session) {
		t.Errorf("switched_on names %s", on["params"])
	}
	a.send(methodSpeakersState, map[string]any{})
	state := a.expect(methodSpeakersRsp)
	var enc string
	_ = json.Unmarshal(state["params"], &enc)
	var body struct {
		Speakers      []map[string]any `json:"speakers"`
		Screensharing map[string]any   `json:"screensharing"`
	}
	if err := zipDecode(enc, &body); err != nil || len(body.Speakers) != 2 || body.Screensharing["session_id"] != b.session {
		t.Errorf("speakers state %+v (%v)", body, err)
	}
	// The camera's state change is told to the others.
	b.send(methodCamState, map[string]any{"state": true})
	changed := a.expect(methodCamChanged)
	if !strings.Contains(string(changed["params"]), `"cam_state":true`) {
		t.Errorf("cam state changed names %s", changed["params"])
	}
	// The share off: told, and not in the speakers state.
	b.send(methodScreenOff, map[string]any{})
	off := a.expect(methodSwitchedOff)
	if !strings.Contains(string(off["params"]), b.session) {
		t.Errorf("switched_off names %s", off["params"])
	}
	a.send(methodSpeakersState, map[string]any{})
	_ = json.Unmarshal(a.expect(methodSpeakersRsp)["params"], &enc)
	body.Screensharing = nil
	if err := zipDecode(enc, &body); err != nil || body.Screensharing != nil {
		t.Errorf("speakers state after the share went off: %+v (%v)", body, err)
	}
	st := room.State()
	if st.ScreenAsks != 2 || st.ScreenRefused != 2 || st.VideoAsks != 2 || st.VideoRefused != 2 || len(st.Strays) != 0 {
		t.Errorf("state = %+v", st)
	}
	room.Close()
}

// When a slot's publisher changes, what the slot sends continues: the same
// stream (the sender's SSRC, which pion writes) with the next sequence
// number and a timestamp a frame later. The sequence numbers wrap.
func TestASlotNumbersWhatItForwardsContinuously(t *testing.T) {
	s := &slot{}
	pkt := func(ssrc uint32, seq uint16, ts uint32) *rtp.Packet {
		return &rtp.Packet{Header: rtp.Header{Version: 2, SSRC: ssrc, SequenceNumber: seq, Timestamp: ts}}
	}
	var seqs []uint16
	var stamps []uint32
	for i := range 5 {
		out := s.renumber(pkt(0xAAAA, uint16(65533+i), uint32(1000+i*3000)))
		seqs, stamps = append(seqs, out.SequenceNumber), append(stamps, out.Timestamp)
	}
	// Another server takes the share over: its own numbers, far away.
	for i := range 5 {
		out := s.renumber(pkt(0xBBBB, uint16(40000+i), uint32(900000+i*3000)))
		seqs, stamps = append(seqs, out.SequenceNumber), append(stamps, out.Timestamp)
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			t.Errorf("sequence numbers %v: %d follows %d", seqs, seqs[i], seqs[i-1])
		}
		if stamps[i] <= stamps[i-1] || stamps[i]-stamps[i-1] > 3000 {
			t.Errorf("timestamps %v: %d follows %d", stamps, stamps[i], stamps[i-1])
		}
	}
	if out := s.renumber(&rtp.Packet{Header: rtp.Header{Extension: true, ExtensionProfile: 1, SSRC: 0xBBBB}}); out.Extension {
		t.Error("a forwarded packet keeps its publisher's extensions")
	}
}

// TestServeFakeDion serves one hub and one room to a process outside this
// package until its stdin closes (the parent's end) or serveLifetime. The
// line serveMarker opens, on stdout, says where the API listens; the line
// serveRoomMarker opens names the room's link (the real form, with the
// hub's address as the API base).
func TestServeFakeDion(t *testing.T) {
	if os.Getenv(serveEnv) != "1" {
		t.Skip(serveEnv + "=1 runs the fake call's server (the gate's dionfake target starts it)")
	}
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	room := hub.Open()
	fmt.Printf("%s%s\n", serveMarker, hub.Base())
	fmt.Printf("%s%s\n", serveRoomMarker, room.Link())
	stdin := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdin)
	}()
	select {
	case <-stdin:
	case <-time.After(serveLifetime):
		t.Errorf("served for %s without the parent closing stdin", serveLifetime)
	}
}

// beats counts the heartbeats a guest is sent in the next `d`, and lists
// the methods of everything else it was sent.
func (r *rawGuest) beats(d time.Duration) (n int, others []string) {
	r.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case f, ok := <-r.frames:
			if !ok {
				r.t.Fatal("the socket closed")
			}
			var got string
			_ = json.Unmarshal(f["method"], &got)
			if got == methodHeartbeat {
				n++
			} else {
				others = append(others, got)
			}
		case <-deadline:
			return n, others
		}
	}
}

// The hub says on a quiet socket what the real call says in a live trace: a
// heartbeat to every joined session at the hub's period, an answer to each
// pc_ice_stat, and no answer to client_stat_zip.
func TestTheHubSaysOnAQuietSocketWhatTheRealCallSays(t *testing.T) {
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	if got := time.Duration(hub.beat.Load()); got != HeartbeatEvery || HeartbeatEvery != 5*time.Second {
		t.Errorf("the default heartbeat is %s, want 5s", got)
	}
	hub.SetHeartbeat(50 * time.Millisecond)
	room := hub.Open()
	a := joinRaw(t, room, "a")
	b := joinRaw(t, room, "b")

	// Each guest is sent a heartbeat of its own, again and again.
	for _, g := range []*rawGuest{a, b} {
		g.expect(methodHeartbeat)
		g.expect(methodHeartbeat)
		g.expect(methodHeartbeat)
	}

	// pc_ice_stat is answered once per request; client_stat_zip never.
	a.send(methodPCIceStat, map[string]any{})
	a.send(methodPCIceStat, map[string]any{})
	a.send(methodClientStat, map[string]any{})
	a.send(methodClientStat, map[string]any{})
	_, others := a.beats(600 * time.Millisecond)
	answers := 0
	for _, m := range others {
		switch m {
		case methodPCIceStatRsp:
			answers++
		case methodConnected, methodYouJoined:
		default:
			t.Errorf("the hub sent %q to a guest that sent two stat reports", m)
		}
	}
	if answers != 2 {
		t.Errorf("%d answers to 2 pc_ice_stat, want 2", answers)
	}
	member := room.member(a.session)
	member.mu.Lock()
	stats := member.stats
	member.mu.Unlock()
	if stats != 2 {
		t.Errorf("the room counted %d client_stat reports, want 2", stats)
	}
	if st := room.State(); len(st.Strays) != 0 || len(st.Refused) != 0 {
		t.Errorf("state = %+v", st)
	}
	room.Close()
}

// A hub with its heartbeat off says nothing on a quiet socket: the case the
// client's idle rule is held to.
func TestAHubWithoutAHeartbeatSaysNothing(t *testing.T) {
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	hub.SetHeartbeat(0)
	room := hub.Open()
	a := joinRaw(t, room, "a")
	a.send(methodClientStat, map[string]any{})
	n, others := a.beats(500 * time.Millisecond)
	if n != 0 || len(others) != 0 {
		t.Errorf("a quiet hub sent %d heartbeats and %q", n, others)
	}
	room.Close()
}
