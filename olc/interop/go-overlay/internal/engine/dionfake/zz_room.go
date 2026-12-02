// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

// Package dionfake is an overlay package (olc/interop in the xray-rust
// fork): a fake of DION's call that forwards. The engine's own fake
// (internal/engine/dion, dion_test.go) answers one guest and relays one
// track by hand; this one keeps rooms, answers every guest of a room with a
// real pion peer connection, and does what the service does between two
// guests of the engine's roles: a guest's camera (mid 12) is written into
// the slot (a receive line) of the guest that asks for it with
// get_video_from_user, and a sharer's screen share (mid 13) into the mid 14
// of each guest that asks for it with get_screensharing_from_user. With it
// the Go server at the pin (engine dion, the sharing side) and a client
// meet in one room on loopback, and the gate's scenarios run over the
// carrier with no DION service anywhere (internal/gate, TestGateRustDionFake).
//
// What it keeps of the service, as the engine's fake and the live traces
// of the Go engine record them:
//
//   - the API: GET events/slug/<slug>, POST users/register/guest and POST
//     connect/wss (a bearer token of a registered guest, the call's socket
//     in the answer), each with the web client's identity;
//   - the socket: the connected notice, you_joined, the offer answered by a
//     pion peer, the candidates, the speakers state (the sharer in its
//     screensharing object while a share is on), the stats taken;
//   - a refusal of a subscription request carries no params (no session id,
//     no slot): 105 the screen share is not switched on, 104 "Media error"
//     (the camera or the line is not there), 100 "Speaker not found";
//   - the answer to screensharing_switch_on is
//     server:response:your_screensharing_switch_on, as the real call names
//     it. The pinned Go engine decodes another name and ignores this one: it
//     goes on asking through the speakers state, which names the sharer;
//   - server:screensharing_switched_on, server:screensharing_switched_off
//     {session_id} and server:speaker_cam_state_changed {session_id,
//     cam_state} go to the other guests;
//   - when a share moves to another server the stream on a subscriber's slot
//     keeps its SSRC and its sequence numbers continue (every slot numbers
//     what it forwards itself).
//
// What it does not keep: audio, the service's quality control, its TLS, the
// SSRC rules of simulcast. A forwarded packet loses its header extensions
// (the publisher's mid means nothing to another guest).
package dionfake

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

// Lines is how many video lines a guest offers to receive on: the nine of
// the cameras (mids 0 to 8) and mids 14 to 16, the share's and two more.
const Lines = 12

const (
	// ScreenMid is the line a guest receives a share on.
	ScreenMid = "14"
	// cameraMid and shareMid are the lines a guest publishes on.
	cameraMid = "12"
	shareMid  = "13"

	// maxBody bounds an API body and an unzipped frame.
	maxBody = 8 << 20
	// webOrigin is the origin the web client claims.
	webOrigin = "https://dion.vc"

	// frameTicks is one frame of a 30 fps stream in the video clock.
	frameTicks = 3000

	// Codes of a refused subscription, as the real call answers.
	codeSpeakerNotFound = 100
	codeMediaError      = 104
	codeNotSwitchedOn   = 105

	// The frames, as the web client speaks them.
	methodConnected   = "server:notify:main:connected"
	methodYouJoined   = "server:you_joined"
	methodSDPAnswer   = "server:sdp_answer"
	methodSpeakerJoin = "server:speaker_joined"
	methodSpeakerLeft = "server:speaker_disconnected"
	methodSpeakersRsp = "server:response:conf_speakers_state_zip"
	methodVideoRsp    = "server:response:get_video_from_user"
	methodScreenRsp   = "server:response:get_screensharing_from_user"
	// methodSwitchOnRsp is what the real call answers the switch-on with.
	// The Go engine decodes server:response:screensharing_switch_on, a name
	// the real call never sends: a fix is landing in the engine. The pinned
	// engine ignores this one and learns the share is on from the speakers
	// state, which is enough.
	methodSwitchOnRsp = "server:response:your_screensharing_switch_on"
	// What the real call says on a quiet socket, from a live trace (a quiet
	// 60 s cell and three joins): a heartbeat every 5 s to every joined
	// session (the longest gap between incoming frames was 5 s), an answer
	// to each pc_ice_stat, and no answer to client_stat_zip, ever. Both
	// engines read the socket under a 60 s idle limit; it is the heartbeat
	// that keeps a quiet room's socket from being dropped, so a hub
	// without one (SetHeartbeat(0)) shows the rule at work.
	methodHeartbeat    = "server:notify:main:heartbeat"
	methodPCIceStatRsp = "server:response:pc_ice_stat"
	methodSwitchedOn   = "server:screensharing_switched_on"
	methodSwitchedOff  = "server:screensharing_switched_off"
	methodCamChanged   = "server:speaker_cam_state_changed"

	methodSubscribe     = "client:main:request:subscribe:conference"
	methodSDPOffer      = "client:request:media:sdp_offer"
	methodCandidates    = "client:request:send_ice_candidates_zip"
	methodPCIceStat     = "client:request:pc_ice_stat"
	methodClientStat    = "client:request:client_stat_zip"
	methodSpeakersState = "client:request:conf_speakers_state_zip"
	methodGetVideo      = "client:request:get_video_from_user"
	methodGetScreen     = "client:request:get_screensharing_from_user"
	methodCamState      = "client:request:cam_state_change"
	methodScreenOn      = "client:request:screensharing_switch_on"
	methodScreenQuality = "client:request:screensharing_quality_change"
	methodScreenOff     = "client:request:screensharing_switch_off"
)

// HeartbeatEvery is the real call's heartbeat period.
const HeartbeatEvery = 5 * time.Second

// Guest is what a provider would hand an engine for one guest of a room: the
// engine's direct credentials (URL, Token, Extra).
type Guest struct {
	// URL is the call's link, https://dion.vc/event/<slug>.
	URL string
	// Token is the guest's access token.
	Token string
	// Extra is the credentials' extra: event_id, slug and api.
	Extra map[string]string
	// Secrets is everything of the guest no log may carry.
	Secrets []string
}

// Joined is one join the room took: one signalling socket that subscribed.
type Joined struct {
	// Guest is the name the guest registered under.
	Guest string `json:"guest"`
	// Camera and Share are how many video packets the guest sent on mid 12
	// and on mid 13.
	Camera int64 `json:"camera"`
	Share  int64 `json:"share"`
	// Heard is how many were written into the guest's slots.
	Heard int64 `json:"heard"`
	// Slots is how many receive lines of video the guest offered.
	Slots int `json:"slots"`
	// Stats counts the client_stat reports the guest sent.
	Stats int `json:"stats"`
}

// State is what a room saw.
type State struct {
	Joins []Joined `json:"joins"`
	// Refused are the calls the room turned away that no engine's request
	// is expected to draw: a socket for a token it never registered, an
	// offer pion refused, a subscription made before the offer.
	Refused []string `json:"refused"`
	// Lookups and Registered count the API calls of the event and the guests.
	Lookups, Registered int
	// ScreenAsks and ScreenRefused count the get_screensharing_from_user
	// requests and the ones answered with a refusal (105 before the share
	// is on is how the call behaves); VideoAsks and VideoRefused the same of
	// get_video_from_user.
	ScreenAsks, ScreenRefused, VideoAsks, VideoRefused int
	// SwitchOns counts the screensharing_switch_on requests.
	SwitchOns int
	// Keyframes is how many keyframe requests went back to a publisher.
	Keyframes int64 `json:"keyframes"`
	// Strays are requests the web client never makes: a request that lacks
	// its identity, a path it never asks for, a frame the call has no
	// method for.
	Strays []string `json:"strays"`
}

// kind is what a slot is filled with.
type kind int

const (
	camera kind = iota
	share
)

// slot is one receive line of a guest and who fills it.
type slot struct {
	mid   string
	track *webrtc.TrackLocalStaticRTP

	mu   sync.Mutex
	from *member
	what kind
	// srcSSRC is the SSRC of the stream last written; seqDelta and tsDelta
	// make a new stream's numbers continue the old one's.
	srcSSRC           uint32
	seqDelta, tsDelta uint32
	lastSeq           uint16
	lastTS            uint32
	any               bool
}

// renumber is the packet as the slot sends it: its own sequence numbers and
// timestamps, so that a new publisher's stream follows the last packet sent
// (a frame later) instead of jumping to the publisher's own numbers. The
// SSRC is the sender's, one whoever fills the slot (pion writes it).
func (s *slot) renumber(pkt *rtp.Packet) *rtp.Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := *pkt
	out.Header = pkt.Header.Clone()
	// The publisher's extensions are its own session's.
	out.Extension, out.ExtensionProfile, out.Extensions = false, 0, nil
	if !s.any || pkt.SSRC != s.srcSSRC {
		s.srcSSRC = pkt.SSRC
		if s.any {
			s.seqDelta = uint32(s.lastSeq) + 1 - uint32(pkt.SequenceNumber)
			s.tsDelta = s.lastTS + frameTicks - pkt.Timestamp
		}
	}
	out.SequenceNumber = uint16(uint32(pkt.SequenceNumber) + s.seqDelta) //nolint:gosec // wraps
	out.Timestamp = pkt.Timestamp + s.tsDelta
	s.lastSeq, s.lastTS, s.any = out.SequenceNumber, out.Timestamp, true
	return &out
}

// write forwards one packet of the publisher into the slot.
func (s *slot) write(pkt *rtp.Packet) error {
	return s.track.WriteRTP(s.renumber(pkt))
}

// member is one join: a socket that subscribed, and its peer connection.
type member struct {
	room    *Room
	name    string
	session string
	user    string
	conn    *websocket.Conn
	wmu     sync.Mutex
	// stop ends the member's heartbeat with its socket.
	stop chan struct{}

	mu       sync.Mutex
	pc       *webrtc.PeerConnection
	slots    map[string]*slot
	camTrack *webrtc.TrackRemote
	shTrack  *webrtc.TrackRemote
	camState bool
	sharing  bool
	// shareSeq orders the shares: the latest on is the sharer.
	shareSeq int64
	gone     bool
	stats    int

	camPackets, shPackets, heard atomic.Int64
}

// Room is one event of the hub.
type Room struct {
	hub     *Hub
	slug    string
	eventID string

	mu      sync.Mutex
	members []*member
	joined  []*member
	closed  bool

	refused []string
	strays  []string

	lookups, registered                                int
	screenAsks, screenRefused, videoAsks, videoRefused int
	switchOns                                          int
	shareTick                                          int64

	keyframes atomic.Int64
}

// seat is a registered guest.
type seat struct {
	room  *Room
	name  string
	token string
}

// Hub is the fake service: one HTTP listener (the API and the signalling
// sockets) on loopback, and the rooms behind it.
type Hub struct {
	ln  net.Listener
	srv *http.Server

	mu     sync.Mutex
	rooms  map[string]*Room // by slug
	seats  map[string]*seat // by token
	socket map[string]*pending

	// beat is the heartbeat period in nanoseconds, 0 for none.
	beat atomic.Int64
}

// pending is a socket address connect/wss handed out.
type pending struct {
	seat    *seat
	session string
}

// Start listens on loopback.
func Start() (*Hub, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("dionfake: listen: %w", err)
	}
	h := &Hub{ln: ln, rooms: map[string]*Room{}, seats: map[string]*seat{}, socket: map[string]*pending{}}
	h.beat.Store(int64(HeartbeatEvery))
	h.srv = &http.Server{Handler: http.HandlerFunc(h.serve), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h.srv.Serve(ln) }()
	return h, nil
}

// SetHeartbeat sets the period of the heartbeat every joined session is sent
// (the real call's is [HeartbeatEvery]); 0 switches it off. It applies to
// the sessions that join after it.
func (h *Hub) SetHeartbeat(d time.Duration) { h.beat.Store(int64(d)) }

// Base is the hub's http://host:port: the API's base, and the address of the
// sockets.
func (h *Hub) Base() string { return "http://" + h.ln.Addr().String() }

// Close ends every room and the listener.
func (h *Hub) Close() {
	h.mu.Lock()
	rooms := make([]*Room, 0, len(h.rooms))
	for _, r := range h.rooms {
		rooms = append(rooms, r)
	}
	h.mu.Unlock()
	for _, r := range rooms {
		r.Close()
	}
	_ = h.srv.Close()
}

func randomHex(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return hex.EncodeToString(raw)
}

// randomWord is n lower-case letters.
func randomWord(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	for i, b := range raw {
		raw[i] = 'a' + b%26
	}
	return string(raw)
}

// Open makes a fresh room.
func (h *Hub) Open() *Room {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := &Room{hub: h, slug: randomWord(3) + "-" + randomWord(3) + "-" + randomWord(3), eventID: "ev-" + randomHex(8)}
	h.rooms[r.slug] = r
	return r
}

// Link is the call's link as a user holds it.
func (r *Room) Link() string { return webOrigin + "/event/" + r.slug }

// ProviderLink is the room as the fake provider of the engine's overlay
// reads it (internal/engine/builtin, zz_dionfake.go): the hub's address, so a
// server built with the olcrtc_interop tag finds the fake's API in it.
func (r *Room) ProviderLink() string { return r.hub.Base() + "/event/" + r.slug }

// Slug is the call's slug.
func (r *Room) Slug() string { return r.slug }

// Guest registers a guest of the room under name, as the API's guest call
// would, and gives the credentials the engine joins with directly.
func (r *Room) Guest(name string) Guest {
	token := "tok-" + randomHex(16)
	r.hub.mu.Lock()
	r.hub.seats[token] = &seat{room: r, name: name, token: token}
	r.hub.mu.Unlock()
	return Guest{
		URL: r.Link(), Token: token,
		Extra:   map[string]string{"event_id": r.eventID, "slug": r.slug, "api": r.hub.Base()},
		Secrets: []string{r.slug, r.eventID, token},
	}
}

// State is what the room saw so far.
func (r *Room) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := State{
		Refused: append([]string{}, r.refused...), Strays: append([]string{}, r.strays...),
		Lookups: r.lookups, Registered: r.registered, Keyframes: r.keyframes.Load(),
		ScreenAsks: r.screenAsks, ScreenRefused: r.screenRefused, VideoAsks: r.videoAsks,
		VideoRefused: r.videoRefused, SwitchOns: r.switchOns,
		Joins: make([]Joined, 0, len(r.joined)),
	}
	for _, m := range r.joined {
		m.mu.Lock()
		slots, stats := len(m.slots), m.stats
		m.mu.Unlock()
		st.Joins = append(st.Joins, Joined{
			Guest: m.name, Camera: m.camPackets.Load(), Share: m.shPackets.Load(), Heard: m.heard.Load(),
			Slots: slots, Stats: stats,
		})
	}
	return st
}

// Close ends the room: its sockets and peer connections close and its joins
// are refused from here on.
func (r *Room) Close() {
	r.mu.Lock()
	r.closed = true
	members := append([]*member(nil), r.members...)
	r.members = nil
	r.mu.Unlock()
	for _, m := range members {
		m.close()
	}
	r.hub.mu.Lock()
	delete(r.hub.rooms, r.slug)
	r.hub.mu.Unlock()
}

// CloseMedia closes every guest's peer connection and leaves the sockets
// up: the call ending the media on both ends, which is how DION's call most
// often ends one.
func (r *Room) CloseMedia() {
	r.mu.Lock()
	members := append([]*member(nil), r.members...)
	r.mu.Unlock()
	for _, m := range members {
		m.mu.Lock()
		pc := m.pc
		m.mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	}
}

// Kick sends you_kicked to every guest.
func (r *Room) Kick() {
	r.mu.Lock()
	members := append([]*member(nil), r.members...)
	r.mu.Unlock()
	for _, m := range members {
		m.push("server:you_kicked", nil)
	}
}

func (r *Room) refuse(why string) {
	r.mu.Lock()
	r.refused = append(r.refused, why)
	r.mu.Unlock()
}

func (r *Room) stray(why string) {
	r.mu.Lock()
	r.strays = append(r.strays, why)
	r.mu.Unlock()
}

// identity says whether a request carries what the web client's does.
func identity(req *http.Request) bool {
	return strings.Contains(req.Header.Get("User-Agent"), "Chrome/") && req.Header.Get("Origin") == webOrigin
}

func (h *Hub) serve(w http.ResponseWriter, req *http.Request) {
	path := req.URL.Path
	switch {
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/conference/v1/events/slug/"):
		slug, _ := url.PathUnescape(strings.TrimPrefix(path, "/conference/v1/events/slug/"))
		h.mu.Lock()
		r := h.rooms[slug]
		h.mu.Unlock()
		if r == nil {
			http.Error(w, `{"error":"no such event"}`, http.StatusNotFound)
			return
		}
		r.mu.Lock()
		r.lookups++
		r.mu.Unlock()
		if !identity(req) {
			r.stray("a lookup without the web client's identity")
		}
		writeJSON(w, map[string]string{"id": r.eventID, "slug": r.slug})
	case req.Method == http.MethodPost && path == "/platform/v1/users/register/guest":
		var body struct {
			EventID string `json:"event_id"`
			Name    string `json:"name"`
		}
		if json.NewDecoder(io.LimitReader(req.Body, maxBody)).Decode(&body) != nil {
			http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
			return
		}
		r := h.roomOfEvent(body.EventID)
		if r == nil {
			http.Error(w, `{"error":"no such event"}`, http.StatusNotFound)
			return
		}
		name := body.Name
		if name == "" {
			name = "Guest"
		}
		g := r.Guest(name)
		r.mu.Lock()
		r.registered++
		r.mu.Unlock()
		if !identity(req) {
			r.stray("a registration without the web client's identity")
		}
		writeJSON(w, map[string]string{"access_token": g.Token})
	case req.Method == http.MethodPost && path == "/conference/v1/connect/wss":
		token, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		h.mu.Lock()
		s := h.seats[token]
		h.mu.Unlock()
		if !ok || s == nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			SessionID string `json:"session_id"`
		}
		_ = json.NewDecoder(io.LimitReader(req.Body, maxBody)).Decode(&body)
		s.room.mu.Lock()
		closed := s.room.closed
		s.room.mu.Unlock()
		if closed {
			http.Error(w, `{"error":"the call is over"}`, http.StatusNotFound)
			return
		}
		if body.SessionID == "" || !identity(req) || req.Header.Get("Content-Type") != "application/json" {
			s.room.stray("a connect/wss that is not the web client's")
		}
		id := randomHex(12)
		h.mu.Lock()
		h.socket[id] = &pending{seat: s, session: body.SessionID}
		h.mu.Unlock()
		writeJSON(w, map[string]string{"url": "ws" + strings.TrimPrefix(h.Base(), "http") + "/ws?token=" + id})
	case path == "/ws":
		id := req.URL.Query().Get("token")
		h.mu.Lock()
		p := h.socket[id]
		delete(h.socket, id)
		h.mu.Unlock()
		if p == nil {
			http.Error(w, "no such socket", http.StatusNotFound)
			return
		}
		if !identity(req) {
			p.seat.room.stray("a socket without the web client's identity")
		}
		if !strings.Contains(req.URL.RawQuery, "socket_version=2.0") {
			p.seat.room.stray("a socket that names no socket_version")
		}
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		c, err := up.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		p.seat.room.serveSocket(c, p)
	default:
		h.mu.Lock()
		for _, r := range h.rooms {
			r.stray(req.Method + " of a path the web client never asks for")
		}
		h.mu.Unlock()
		http.NotFound(w, req)
	}
}

func (h *Hub) roomOfEvent(id string) *Room {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.rooms {
		if r.eventID == id {
			return r
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// zipEncode is DION's body format: JSON, gzip, standard base64.
func zipEncode(v any) string {
	plain, _ := json.Marshal(v)
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	_, _ = gz.Write(plain)
	_ = gz.Close()
	return base64.StdEncoding.EncodeToString(packed.Bytes())
}

// zipDecode reverses zipEncode into out.
func zipDecode(s string, out any) error {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("dionfake: base64: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("dionfake: gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	plain, err := io.ReadAll(io.LimitReader(gz, maxBody))
	if err != nil {
		return fmt.Errorf("dionfake: read: %w", err)
	}
	if err := json.Unmarshal(plain, out); err != nil {
		return fmt.Errorf("dionfake: unmarshal: %w", err)
	}
	return nil
}

// heartbeat is the call's notice every period to a joined session, until its
// socket ends.
func (m *member) heartbeat(every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-tick.C:
			m.push(methodHeartbeat, nil)
		}
	}
}

// push is a server frame to the member.
func (m *member) push(method string, params any) {
	m.send(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

// refuse is a server frame that carries an error and no params.
func (m *member) refuse(method string, code int, message string) {
	m.send(map[string]any{"jsonrpc": "2.0", "method": method, "error": map[string]any{"code": code, "message": message}})
}

func (m *member) send(frame map[string]any) {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = m.conn.WriteJSON(frame)
}

func (m *member) close() {
	m.mu.Lock()
	pc := m.pc
	m.mu.Unlock()
	_ = m.conn.Close()
	if pc != nil {
		_ = pc.Close()
	}
}

// speaker is a member as the speakers state lists it.
func (m *member) speaker() map[string]any {
	m.mu.Lock()
	cam := m.camState
	m.mu.Unlock()
	return map[string]any{"session_id": m.session, "user_id": m.user, "name": m.name, "cam_state": cam, "is_guest": true}
}

// serveSocket is one guest's signalling socket, to its end.
func (r *Room) serveSocket(c *websocket.Conn, p *pending) {
	m := &member{room: r, name: p.seat.name, session: p.session, user: "u-" + p.session, conn: c, slots: map[string]*slot{}, stop: make(chan struct{})}
	defer close(m.stop)
	defer r.leave(m)
	m.push(methodConnected, nil)
	for {
		var f struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := c.ReadJSON(&f); err != nil {
			return
		}
		r.take(m, f.Method, f.Params)
	}
}

// take answers one frame of a guest.
func (r *Room) take(m *member, method string, params json.RawMessage) {
	switch method {
	case methodSubscribe:
		var p struct {
			Session string `json:"conf_user_session_id"`
			Event   string `json:"event_id"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Session != m.session || p.Event != r.eventID {
			r.refuse("a subscribe under another session or event than the socket was made for")
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			m.close()
			return
		}
		others := append([]*member(nil), r.members...)
		r.members = append(r.members, m)
		r.joined = append(r.joined, m)
		r.mu.Unlock()
		m.push(methodYouJoined, map[string]any{"ice_servers": []any{}})
		if every := time.Duration(r.hub.beat.Load()); every > 0 {
			go m.heartbeat(every)
		}
		for _, o := range others {
			o.push(methodSpeakerJoin, map[string]any{
				"session_id": m.session, "user_id": m.user, "name": m.name, "cam_state": false,
			})
		}
	case methodSDPOffer:
		r.answer(m, params)
	case methodCandidates:
		m.addCandidates(params)
	case methodPCIceStat:
		m.push(methodPCIceStatRsp, map[string]any{})
	case methodClientStat:
		// Counted, and never answered: the real call does not.
		m.mu.Lock()
		m.stats++
		m.mu.Unlock()
	case methodCamState:
		var p struct {
			State bool `json:"state"`
		}
		_ = json.Unmarshal(params, &p)
		m.mu.Lock()
		m.camState = p.State
		m.mu.Unlock()
		r.broadcast(m, methodCamChanged, map[string]any{"session_id": m.session, "cam_state": p.State})
	case methodSpeakersState:
		m.push(methodSpeakersRsp, zipEncode(r.speakersState()))
	case methodScreenOn:
		r.mu.Lock()
		r.switchOns++
		r.shareTick++
		tick := r.shareTick
		r.mu.Unlock()
		m.mu.Lock()
		m.sharing, m.shareSeq = true, tick
		m.mu.Unlock()
		m.push(methodSwitchOnRsp, map[string]any{})
		r.broadcast(m, methodSwitchedOn, map[string]any{"session_id": m.session, "user_id": m.user, "name": m.name})
	case methodScreenQuality:
	case methodScreenOff:
		r.shareOff(m)
	case methodGetScreen:
		r.subscribeScreen(m, params)
	case methodGetVideo:
		r.subscribeCamera(m, params)
	default:
		r.stray("a frame the call has no method for")
	}
}

// broadcast sends a frame to every guest but from.
func (r *Room) broadcast(from *member, method string, params any) {
	r.mu.Lock()
	others := append([]*member(nil), r.members...)
	r.mu.Unlock()
	for _, o := range others {
		if o != from {
			o.push(method, params)
		}
	}
}

// speakersState is the call's answer to who is in it: every guest, and the
// latest guest whose share is on as the sharer.
func (r *Room) speakersState() map[string]any {
	r.mu.Lock()
	members := append([]*member(nil), r.members...)
	r.mu.Unlock()
	list := make([]map[string]any, 0, len(members))
	var sharer *member
	var latest int64
	for _, m := range members {
		list = append(list, m.speaker())
		m.mu.Lock()
		if m.sharing && m.shareSeq > latest {
			sharer, latest = m, m.shareSeq
		}
		m.mu.Unlock()
	}
	out := map[string]any{"speakers": list}
	if sharer != nil {
		out["screensharing"] = map[string]any{"session_id": sharer.session, "user_id": sharer.user, "name": sharer.name}
	}
	return out
}

// member is the guest of a session id, nil when none is in the room.
func (r *Room) member(session string) *member {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.members {
		if m.session == session {
			return m
		}
	}
	return nil
}

// shareOff ends a guest's share: nothing is forwarded from it any more.
func (r *Room) shareOff(m *member) {
	m.mu.Lock()
	was := m.sharing
	m.sharing = false
	m.mu.Unlock()
	r.unsubscribe(m, share)
	if was {
		r.broadcast(m, methodSwitchedOff, map[string]any{"session_id": m.session})
	}
}

// unsubscribe frees every slot of the room that p fills with what.
func (r *Room) unsubscribe(p *member, what kind) {
	r.mu.Lock()
	members := append([]*member(nil), r.members...)
	r.mu.Unlock()
	for _, q := range members {
		q.mu.Lock()
		for _, s := range q.slots {
			s.mu.Lock()
			if s.from == p && s.what == what {
				s.from = nil
			}
			s.mu.Unlock()
		}
		q.mu.Unlock()
	}
}

// leave takes a guest whose socket ended out of the room.
func (r *Room) leave(m *member) {
	m.mu.Lock()
	m.gone = true
	pc := m.pc
	wasSharing := m.sharing
	m.sharing = false
	m.mu.Unlock()
	r.mu.Lock()
	for i, q := range r.members {
		if q == m {
			r.members = append(r.members[:i], r.members[i+1:]...)
			break
		}
	}
	r.mu.Unlock()
	_ = m.conn.Close()
	if pc != nil {
		_ = pc.Close()
	}
	r.unsubscribe(m, share)
	r.unsubscribe(m, camera)
	r.broadcast(m, methodSpeakerLeft, map[string]any{"session_id": m.session})
	if wasSharing {
		r.broadcast(m, methodSwitchedOff, map[string]any{"session_id": m.session})
	}
}

// sessionOf reads the session a subscription names.
func sessionOf(params json.RawMessage) (session, mid string) {
	var p struct {
		Session string `json:"session_id"`
		Mid     string `json:"transceiver_id"`
	}
	_ = json.Unmarshal(params, &p)
	return p.Session, p.Mid
}

// subscribeScreen is get_screensharing_from_user: the sharer's screen into
// the guest's mid 14.
func (r *Room) subscribeScreen(m *member, params json.RawMessage) {
	session, mid := sessionOf(params)
	r.mu.Lock()
	r.screenAsks++
	r.mu.Unlock()
	refuse := func(code int, message string) {
		r.mu.Lock()
		r.screenRefused++
		r.mu.Unlock()
		m.refuse(methodScreenRsp, code, message)
	}
	sharer := r.member(session)
	if sharer == nil {
		refuse(codeSpeakerNotFound, "Speaker not found")
		return
	}
	sharer.mu.Lock()
	on := sharer.sharing
	sharer.mu.Unlock()
	if !on {
		refuse(codeNotSwitchedOn, "Screen sharing not switched on")
		return
	}
	m.mu.Lock()
	s := m.slots[mid]
	m.mu.Unlock()
	if s == nil {
		refuse(codeMediaError, "Media error")
		return
	}
	s.mu.Lock()
	s.from, s.what = sharer, share
	s.mu.Unlock()
	sharer.keyframe(share)
	m.push(methodScreenRsp, map[string]any{"session_id": session, "transceiver_id": mid})
}

// subscribeCamera is get_video_from_user: the guest's camera into one of the
// asking guest's slots.
func (r *Room) subscribeCamera(m *member, params json.RawMessage) {
	session, mid := sessionOf(params)
	r.mu.Lock()
	r.videoAsks++
	r.mu.Unlock()
	refuse := func(code int, message string) {
		r.mu.Lock()
		r.videoRefused++
		r.mu.Unlock()
		m.refuse(methodVideoRsp, code, message)
	}
	target := r.member(session)
	if target == nil {
		refuse(codeSpeakerNotFound, "Speaker not found")
		return
	}
	m.mu.Lock()
	s := m.slots[mid]
	m.mu.Unlock()
	// A line the guest did not offer to receive on is a media error. A
	// camera that has sent nothing yet is subscribed all the same: its
	// packets are forwarded as they come.
	if s == nil {
		refuse(codeMediaError, "Media error")
		return
	}
	s.mu.Lock()
	s.from, s.what = target, camera
	s.mu.Unlock()
	target.keyframe(camera)
	m.push(methodVideoRsp, map[string]any{"session_id": session, "transceiver_id": mid})
}

// answer takes a guest's offer with a pion peer connection and answers it.
func (r *Room) answer(m *member, params json.RawMessage) {
	var p struct {
		Offer string `json:"offer"`
	}
	var env struct {
		SDP string `json:"sdp"`
	}
	if json.Unmarshal(params, &p) != nil || zipDecode(p.Offer, &env) != nil {
		r.refuse("an offer that does not decode")
		return
	}
	me := &webrtc.MediaEngine{}
	ir := &interceptor.Registry{}
	if err := errors.Join(me.RegisterDefaultCodecs(), webrtc.RegisterDefaultInterceptors(me, ir)); err != nil {
		r.refuse("media engine: " + err.Error())
		return
	}
	se := webrtc.SettingEngine{}
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetIncludeLoopbackCandidate(true)
	se.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	pc, err := webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithInterceptorRegistry(ir), webrtc.WithSettingEngine(se)).
		NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		r.refuse("peer connection: " + err.Error())
		return
	}
	pc.OnTrack(func(track *webrtc.TrackRemote, recv *webrtc.RTPReceiver) {
		if track.Kind() != webrtc.RTPCodecTypeVideo {
			return
		}
		for _, tr := range pc.GetTransceivers() {
			if tr.Receiver() != recv {
				continue
			}
			switch tr.Mid() {
			case cameraMid:
				m.publish(track, camera)
			case shareMid:
				m.publish(track, share)
			}
		}
	})
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: env.SDP}); err != nil {
		_ = pc.Close()
		r.refuse("offer refused: " + err.Error())
		return
	}
	// A track on every video line the guest receives on: the slots the
	// room's publishers are written into.
	for _, tr := range pc.GetTransceivers() {
		if tr.Kind() != webrtc.RTPCodecTypeVideo || tr.Direction() != webrtc.RTPTransceiverDirectionSendonly {
			continue
		}
		mid := tr.Mid()
		track, terr := webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, "relay-video-"+mid, "relay-"+mid)
		if terr != nil {
			continue
		}
		sender, serr := webrtc.NewAPI(webrtc.WithMediaEngine(me)).NewRTPSender(track, tr.Receiver().Transport())
		if serr != nil || tr.SetSender(sender, track) != nil {
			continue
		}
		s := &slot{mid: mid, track: track}
		m.mu.Lock()
		m.slots[mid] = s
		m.mu.Unlock()
		go m.feedback(s, sender)
	}
	ans, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		r.refuse("answer: " + err.Error())
		return
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(ans); err != nil {
		_ = pc.Close()
		r.refuse("local description: " + err.Error())
		return
	}
	<-gathered
	m.mu.Lock()
	m.pc = pc
	gone := m.gone
	m.mu.Unlock()
	if gone {
		_ = pc.Close()
		return
	}
	m.push(methodSDPAnswer, map[string]any{"answer": zipEncode(map[string]string{"type": "answer", "sdp": pc.LocalDescription().SDP})})
}

// addCandidates takes the guest's candidates into its peer connection.
func (m *member) addCandidates(params json.RawMessage) {
	m.mu.Lock()
	pc := m.pc
	m.mu.Unlock()
	var enc string
	var body struct {
		Candidates []string `json:"candidates"`
	}
	if pc == nil || json.Unmarshal(params, &enc) != nil || zipDecode(enc, &body) != nil {
		return
	}
	for _, c := range body.Candidates {
		plain, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			continue
		}
		var init webrtc.ICECandidateInit
		if json.Unmarshal(plain, &init) == nil {
			_ = pc.AddICECandidate(init)
		}
	}
}

// publish reads the guest's published video to its end and writes every
// packet into the slot of each guest that asked for it.
func (m *member) publish(track *webrtc.TrackRemote, what kind) {
	m.mu.Lock()
	if what == camera {
		m.camTrack = track
	} else {
		m.shTrack = track
	}
	m.mu.Unlock()
	// Whoever subscribed before the first packet needs a picture to start
	// from.
	m.keyframe(what)
	counter := &m.camPackets
	if what == share {
		counter = &m.shPackets
	}
	for {
		pkt, _, err := track.ReadRTP()
		if err != nil {
			return
		}
		counter.Add(1)
		m.room.mu.Lock()
		others := append([]*member(nil), m.room.members...)
		m.room.mu.Unlock()
		for _, q := range others {
			if q == m {
				continue
			}
			q.mu.Lock()
			slots := make([]*slot, 0, len(q.slots))
			for _, s := range q.slots {
				slots = append(slots, s)
			}
			q.mu.Unlock()
			for _, s := range slots {
				s.mu.Lock()
				fills := s.from == m && s.what == what
				s.mu.Unlock()
				if fills && s.write(pkt) == nil {
					q.heard.Add(1)
				}
			}
		}
	}
}

// keyframe asks the guest for a keyframe of what it publishes.
func (m *member) keyframe(what kind) {
	m.mu.Lock()
	track, pc := m.camTrack, m.pc
	if what == share {
		track = m.shTrack
	}
	m.mu.Unlock()
	if track == nil || pc == nil {
		return
	}
	if pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(track.SSRC())}}) == nil {
		m.room.keyframes.Add(1)
	}
}

// feedback passes the keyframe requests a guest sends about a slot back to
// the publisher that fills it.
func (m *member) feedback(s *slot, sender *webrtc.RTPSender) {
	for {
		pkts, _, err := sender.ReadRTCP()
		if err != nil {
			return
		}
		asked := false
		for _, pkt := range pkts {
			switch pkt.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				asked = true
			}
		}
		if !asked {
			continue
		}
		s.mu.Lock()
		from, what := s.from, s.what
		s.mu.Unlock()
		if from != nil {
			from.keyframe(what)
		}
	}
}
