//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.

// Package telemostfake is an overlay package (olc/interop in the xray-rust
// fork): a fake of Telemost's SFU that forwards. It keeps rooms, gives each
// guest the two peer connections the Goolom engine speaks to (the call's
// offer of video slots, the guest's offer of its own track), and writes a
// guest's published VP8 into one slot of every other guest of the room. It
// forwards as the real relay does (Forwarder) and sends a PLI when a track
// begins and when somebody comes to watch it. With it the Go server (engine
// goolom, the overlay's telemostfake provider) and a client meet in one room
// on loopback with no Yandex service anywhere.
//
// It keeps of the service: the connection API with the web client's
// identity, the signalling socket (hello, serverHello, the offers and
// answers, setSlots, candidates, pings, acks, leave, the conference's end).
// It does not keep: audio, renegotiation, the service's quality control, its
// TLS, its telemetry.
package telemostfake

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

const (
	// Slots is how many remote videos a guest can be sent.
	Slots = 8

	webOrigin = "https://telemost.yandex.ru"
	roomPath  = webOrigin + "/j/"
	writeWait = 10 * time.Second
	// noSTUN is a STUN server nothing answers, on loopback.
	noSTUN = "stun:127.0.0.1:9"
)

// Guest is what the provider would hand an engine for one guest: the
// engine's direct credentials.
type Guest struct {
	URL, Token string
	Extra      map[string]string
	// Secrets are the values no log may carry.
	Secrets []string
}

// Joined is one guest that said hello, as the room saw it.
type Joined struct {
	Name string
	// The published track, as the relay took it.
	Frames, Keyframes, Forwarded, ForwardedKeyframes int
	// Heard is how many packets this guest was sent.
	Heard int
	// Left is that it said leave.
	Left bool
}

// State is what a room saw.
type State struct {
	Joins []Joined
	// Lookups is how many times the connection data was asked for, PLIs how
	// many keyframe requests were sent to publishers.
	Lookups, PLIs int
	// Strays are requests the web client never makes; Refused is what the
	// call could not take.
	Strays, Refused []string
}

// Room is one conference of the hub.
type Room struct {
	hub *Hub
	id  string

	// All below are the hub's mu's.
	members       []*member
	joined        []*member
	strays        []string
	refused       []string
	lookups, plis int
	closed        bool
}

type seat struct {
	room        *Room
	name        string
	peer        string
	credentials string
}

// Hub is the fake service: one loopback listener for the API and the
// sockets, and the rooms behind it.
type Hub struct {
	ln  net.Listener
	srv *http.Server

	mu    sync.Mutex
	rooms map[string]*Room
	seats map[string]*seat // by peer id
}

type member struct {
	room *Room
	seat *seat
	conn *websocket.Conn
	wmu  sync.Mutex

	// The hub's mu's from here.
	sub, pub       *webrtc.PeerConnection
	slots          []*slot
	subICE, pubICE []webrtc.ICECandidateInit
	subReady       bool
	track          *webrtc.TrackRemote
	forward        Forwarder
	heard          int
	left           bool
}

type slot struct {
	track *webrtc.TrackLocalStaticRTP
	// from fills it; seq and the offsets number what it is sent.
	from *member
	seq  uint16
}

// Start listens on loopback.
func Start() (*Hub, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("telemostfake: listen: %w", err)
	}
	h := &Hub{ln: ln, rooms: map[string]*Room{}, seats: map[string]*seat{}}
	h.srv = &http.Server{Handler: http.HandlerFunc(h.serve), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h.srv.Serve(ln) }()
	return h, nil
}

// Base is the API's http://host:port.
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

func random(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return hex.EncodeToString(raw)
}

// Open makes a fresh room.
func (h *Hub) Open() *Room {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := &Room{hub: h, id: random(7)}
	h.rooms[r.id] = r
	return r
}

// ID is the room's bare id, Link its link as a user holds it, ProviderLink
// the room as the overlay's provider reads it.
func (r *Room) ID() string           { return r.id }
func (r *Room) Link() string         { return roomPath + r.id }
func (r *Room) ProviderLink() string { return r.hub.Base() + "/j/" + r.id }

func (h *Hub) socket() string { return "ws://" + h.ln.Addr().String() + "/ws" }

func (h *Hub) seat(r *Room, name string) *seat {
	s := &seat{room: r, name: name, peer: "peer-" + random(8), credentials: "cred-" + random(16)}
	h.seats[s.peer] = s
	return s
}

// Guest makes a guest of the room with direct credentials.
func (r *Room) Guest(name string) Guest {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	s := r.hub.seat(r, name)
	return Guest{
		URL: r.hub.socket(), Token: s.peer,
		Extra:   map[string]string{"roomID": "room-" + r.id, "credentials": s.credentials, "roomURL": r.Link()},
		Secrets: []string{r.id, s.peer, s.credentials},
	}
}

// State is what the room saw so far.
func (r *Room) State() State {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	st := State{
		Lookups: r.lookups, PLIs: r.plis,
		Strays: append([]string{}, r.strays...), Refused: append([]string{}, r.refused...),
	}
	for _, m := range r.joined {
		f := m.forward
		st.Joins = append(st.Joins, Joined{
			Name: m.seat.name, Frames: f.Frames, Keyframes: f.Keyframes,
			Forwarded: f.Forwarded, ForwardedKeyframes: f.ForwardedKeyframes,
			Heard: m.heard, Left: m.left,
		})
	}
	return st
}

// Close ends the room: every socket and peer connection.
func (r *Room) Close() {
	r.hub.mu.Lock()
	r.closed = true
	members := append([]*member(nil), r.members...)
	r.hub.mu.Unlock()
	for _, m := range members {
		m.close()
	}
}

// Drop closes the sockets of the guests named name, as a lost network would.
func (r *Room) Drop(name string) {
	for _, m := range r.named(name) {
		_ = m.conn.Close()
	}
}

// End tells every guest the conference is over.
func (r *Room) End() {
	for _, m := range r.named("") {
		m.send(map[string]any{"uid": random(8), "conferenceState": map[string]any{"state": "ENDED"}})
	}
}

func (r *Room) named(name string) []*member {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	var out []*member
	for _, m := range r.members {
		if name == "" || m.seat.name == name {
			out = append(out, m)
		}
	}
	return out
}

func (h *Hub) serve(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/ws" {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		h.socketLoop(conn)
		return
	}
	h.connection(w, req)
}

// connection is GET /conferences/<room link, escaped>/connection.
func (h *Hub) connection(w http.ResponseWriter, req *http.Request) {
	rest, ok := strings.CutPrefix(req.URL.EscapedPath(), "/conferences/")
	escaped, ok2 := strings.CutSuffix(rest, "/connection")
	link, err := url.QueryUnescape(escaped)
	id, ok3 := strings.CutPrefix(link, roomPath)
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if !ok || !ok2 || !ok3 || err != nil || r == nil || req.Method != http.MethodGet {
		http.Error(w, "no such conference", http.StatusNotFound)
		return
	}
	r.lookups++
	for _, name := range []string{"Client-Instance-Id", "Idempotency-Key", "X-Telemost-Client-Version", "User-Agent"} {
		if req.Header.Get(name) == "" {
			r.strays = append(r.strays, "a lookup without "+name)
		}
	}
	if req.Header.Get("Origin") != webOrigin || req.Header.Get("Referer") != webOrigin+"/" {
		r.strays = append(r.strays, "a lookup from another origin")
	}
	if req.URL.Query().Get("next_gen_media_platform_allowed") != "true" || req.URL.Query().Get("display_name") == "" {
		r.strays = append(r.strays, "a lookup without its query")
	}
	s := h.seat(r, req.URL.Query().Get("display_name"))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"room_id": "room-" + r.id, "peer_id": s.peer, "credentials": s.credentials,
		"client_configuration": map[string]any{"media_server_url": h.socket()},
	})
}

type frame struct {
	UID   string `json:"uid"`
	Hello *struct {
		Peer        string `json:"participantId"`
		Room        string `json:"roomId"`
		Credentials string `json:"credentials"`
		Service     string `json:"serviceName"`
		Meta        struct {
			Name string `json:"name"`
		} `json:"participantMeta"`
	} `json:"hello"`
	Ack    json.RawMessage `json:"ack"`
	Ping   json.RawMessage `json:"ping"`
	Pong   json.RawMessage `json:"pong"`
	Leave  json.RawMessage `json:"leave"`
	Slots  json.RawMessage `json:"setSlots"`
	Answer *struct {
		SDP string `json:"sdp"`
	} `json:"subscriberSdpAnswer"`
	Offer *struct {
		SDP string `json:"sdp"`
	} `json:"publisherSdpOffer"`
	Candidate *struct {
		Candidate string `json:"candidate"`
		Mid       string `json:"sdpMid"`
		Line      uint16 `json:"sdpMlineIndex"`
		Target    string `json:"target"`
	} `json:"webrtcIceCandidate"`
}

func (m *member) send(v any) {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(writeWait))
	_ = m.conn.WriteJSON(v)
}

func (m *member) ack(uid string) {
	m.send(map[string]any{"uid": uid, "ack": map[string]any{"status": map[string]any{"code": "OK"}}})
}

func (h *Hub) socketLoop(conn *websocket.Conn) {
	conn.SetReadLimit(1 << 20)
	var m *member
	defer func() {
		_ = conn.Close()
		if m != nil {
			m.close()
		}
	}()
	for {
		var f frame
		if err := conn.ReadJSON(&f); err != nil {
			return
		}
		if m == nil {
			if m = h.hello(conn, f); m == nil {
				return
			}
			continue
		}
		switch {
		case f.Answer != nil:
			m.answered(f.Answer.SDP)
			m.ack(f.UID)
		case f.Offer != nil:
			m.offered(f.UID, f.Offer.SDP)
		case f.Candidate != nil:
			m.candidate(f.Candidate.Target, webrtc.ICECandidateInit{
				Candidate: f.Candidate.Candidate, SDPMid: &f.Candidate.Mid, SDPMLineIndex: &f.Candidate.Line,
			})
		case f.Ping != nil:
			m.send(map[string]any{"uid": f.UID, "pong": map[string]any{}})
		case f.Slots != nil:
			m.ack(f.UID)
		case f.Leave != nil:
			h.mu.Lock()
			m.left = true
			h.mu.Unlock()
			m.ack(f.UID)
			return
		case f.Ack != nil, f.Pong != nil:
		default:
			m.room.stray("a frame the call has no method for")
		}
	}
}

func (r *Room) stray(why string) {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	r.strays = append(r.strays, why)
}

func (r *Room) refuse(why string) {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	r.refused = append(r.refused, why)
}

// hello takes a guest into its room and sends it the call's offer.
func (h *Hub) hello(conn *websocket.Conn, f frame) *member {
	if f.Hello == nil {
		return nil
	}
	h.mu.Lock()
	s := h.seats[f.Hello.Peer]
	ok := s != nil && !s.room.closed && f.Hello.Credentials == s.credentials &&
		f.Hello.Room == "room-"+s.room.id && f.Hello.Service == "telemost"
	h.mu.Unlock()
	if !ok {
		return nil
	}
	if f.Hello.Meta.Name != "" && s.name == "" {
		s.name = f.Hello.Meta.Name
	}
	m := &member{room: s.room, seat: s, conn: conn}
	m.ack(f.UID)
	// A server list of the call's own replaces the engine's built-in one,
	// which names a Yandex STUN server: no test may reach it.
	m.send(map[string]any{"uid": random(8), "serverHello": map[string]any{
		"rtcConfiguration": map[string]any{"iceServers": []any{map[string]any{"urls": []string{noSTUN}}}},
	}})
	sdp, err := m.subscriber()
	if err != nil {
		s.room.refuse("subscriber: " + err.Error())
		return nil
	}
	h.mu.Lock()
	s.room.members = append(s.room.members, m)
	s.room.joined = append(s.room.joined, m)
	h.mu.Unlock()
	m.send(map[string]any{"uid": random(8), "subscriberSdpOffer": map[string]any{"pcSeq": 1, "sdp": sdp}})
	return m
}

func newPeer() (*webrtc.PeerConnection, error) {
	media := &webrtc.MediaEngine{}
	registry := &interceptor.Registry{}
	if err := errors.Join(media.RegisterDefaultCodecs(), webrtc.RegisterDefaultInterceptors(media, registry)); err != nil {
		return nil, fmt.Errorf("media engine: %w", err)
	}
	settings := webrtc.SettingEngine{}
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	settings.SetIncludeLoopbackCandidate(true)
	api := webrtc.NewAPI(webrtc.WithMediaEngine(media), webrtc.WithInterceptorRegistry(registry),
		webrtc.WithSettingEngine(settings))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return nil, fmt.Errorf("peer connection: %w", err)
	}
	return pc, nil
}

// subscriber makes the connection the guest receives on: a video track a
// slot, and the offer with its candidates in it.
func (m *member) subscriber() (string, error) {
	pc, err := newPeer()
	if err != nil {
		return "", err
	}
	var slots []*slot
	for i := range Slots {
		track, terr := webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
			fmt.Sprintf("slot-%d", i), fmt.Sprintf("slot-%d", i))
		if terr != nil {
			return "", fmt.Errorf("track: %w", terr)
		}
		sender, serr := pc.AddTrack(track)
		if serr != nil {
			return "", fmt.Errorf("add track: %w", serr)
		}
		s := &slot{track: track}
		slots = append(slots, s)
		go m.feedback(s, sender)
	}
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		if state != webrtc.PeerConnectionStateConnected {
			return
		}
		m.room.hub.mu.Lock()
		m.subReady = true
		others := append([]*member(nil), m.room.members...)
		m.room.hub.mu.Unlock()
		// Somebody has come to watch.
		for _, o := range others {
			if o != m {
				o.pli()
			}
		}
	})
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		return "", fmt.Errorf("offer: %w", err)
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		return "", fmt.Errorf("local offer: %w", err)
	}
	<-gathered
	m.room.hub.mu.Lock()
	m.sub, m.slots = pc, slots
	m.room.hub.mu.Unlock()
	return pc.LocalDescription().SDP, nil
}

func (m *member) answered(sdp string) {
	m.room.hub.mu.Lock()
	pc := m.sub
	m.room.hub.mu.Unlock()
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: sdp}); err != nil {
		m.room.refuse("subscriber answer: " + err.Error())
		return
	}
	m.room.hub.mu.Lock()
	held := m.subICE
	m.subICE = nil
	m.room.hub.mu.Unlock()
	for _, c := range held {
		_ = pc.AddICECandidate(c)
	}
}

// offered answers the guest's offer of its own track.
func (m *member) offered(uid, sdp string) {
	pc, err := newPeer()
	if err != nil {
		m.room.refuse(err.Error())
		return
	}
	pc.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		if track.Kind() == webrtc.RTPCodecTypeVideo {
			m.publish(track)
		}
	})
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: sdp}); err != nil {
		_ = pc.Close()
		m.room.refuse("publisher offer: " + err.Error())
		return
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		m.room.refuse("answer: " + err.Error())
		return
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = pc.Close()
		m.room.refuse("local answer: " + err.Error())
		return
	}
	<-gathered
	m.room.hub.mu.Lock()
	m.pub = pc
	held := m.pubICE
	m.pubICE = nil
	m.room.hub.mu.Unlock()
	for _, c := range held {
		_ = pc.AddICECandidate(c)
	}
	m.send(map[string]any{"uid": random(8), "publisherSdpAnswer": map[string]any{"pcSeq": 1, "sdp": pc.LocalDescription().SDP}})
	m.ack(uid)
}

// candidate takes a guest's candidate, or holds it until the connection has
// the guest's description.
func (m *member) candidate(target string, c webrtc.ICECandidateInit) {
	m.room.hub.mu.Lock()
	var pc *webrtc.PeerConnection
	switch {
	case target == "SUBSCRIBER" && m.sub != nil && m.sub.RemoteDescription() != nil:
		pc = m.sub
	case target == "SUBSCRIBER":
		m.subICE = append(m.subICE, c)
	case target == "PUBLISHER" && m.pub != nil:
		pc = m.pub
	case target == "PUBLISHER":
		m.pubICE = append(m.pubICE, c)
	default:
		m.room.strays = append(m.room.strays, "a candidate for no connection")
	}
	m.room.hub.mu.Unlock()
	if pc != nil {
		_ = pc.AddICECandidate(c)
	}
}

// publish reads the guest's track to its end and writes what the relay
// forwards of it into a slot of every other guest.
func (m *member) publish(track *webrtc.TrackRemote) {
	m.room.hub.mu.Lock()
	m.track = track
	m.room.hub.mu.Unlock()
	first := true
	for {
		pkt, _, err := track.ReadRTP()
		if err != nil {
			return
		}
		m.relay(pkt)
		if first {
			// A track has begun.
			first = false
			m.pli()
		}
	}
}

func (m *member) relay(pkt *rtp.Packet) {
	type out struct {
		to    *member
		track *webrtc.TrackLocalStaticRTP
		seq   uint16
	}
	var outs []out
	h := m.room.hub
	h.mu.Lock()
	if m.forward.Packet(pkt.Payload, pkt.Marker, time.Now()) {
		for _, q := range m.room.members {
			if q == m || !q.subReady {
				continue
			}
			if s := q.slotFor(m); s != nil {
				s.seq++
				outs = append(outs, out{q, s.track, s.seq})
			}
		}
	}
	h.mu.Unlock()
	for _, o := range outs {
		copied := *pkt
		copied.Header = pkt.Header.Clone()
		// The publisher's extensions are its own session's.
		copied.Extension, copied.ExtensionProfile, copied.Extensions = false, 0, nil
		copied.SequenceNumber = o.seq
		if o.track.WriteRTP(&copied) == nil {
			h.mu.Lock()
			o.to.heard++
			h.mu.Unlock()
		}
	}
}

// slotFor is the slot that carries from to m, a free one the first time.
// The hub's mu is held.
func (m *member) slotFor(from *member) *slot {
	var free *slot
	for _, s := range m.slots {
		if s.from == from {
			return s
		}
		if s.from == nil && free == nil {
			free = s
		}
	}
	if free != nil {
		free.from = from
	}
	return free
}

// pli asks the guest for a keyframe of what it publishes.
func (m *member) pli() {
	m.room.hub.mu.Lock()
	track, pc := m.track, m.pub
	m.room.hub.mu.Unlock()
	if track == nil || pc == nil {
		return
	}
	if pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(track.SSRC())}}) == nil {
		m.room.hub.mu.Lock()
		m.room.plis++
		m.room.hub.mu.Unlock()
	}
}

// feedback passes a guest's keyframe requests about a slot to the publisher
// that fills it.
func (m *member) feedback(s *slot, sender *webrtc.RTPSender) {
	for {
		packets, _, err := sender.ReadRTCP()
		if err != nil {
			return
		}
		for _, p := range packets {
			switch p.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				m.room.hub.mu.Lock()
				from := s.from
				m.room.hub.mu.Unlock()
				if from != nil {
					from.pli()
				}
			}
		}
	}
}

// close takes the guest out of its room and ends its connections.
func (m *member) close() {
	h := m.room.hub
	h.mu.Lock()
	for i, q := range m.room.members {
		if q == m {
			m.room.members = append(m.room.members[:i], m.room.members[i+1:]...)
			break
		}
	}
	for _, q := range m.room.members {
		for _, s := range q.slots {
			if s.from == m {
				s.from = nil
			}
		}
	}
	sub, pub := m.sub, m.pub
	h.mu.Unlock()
	_ = m.conn.Close()
	if sub != nil {
		_ = sub.Close()
	}
	if pub != nil {
		_ = pub.Close()
	}
}
