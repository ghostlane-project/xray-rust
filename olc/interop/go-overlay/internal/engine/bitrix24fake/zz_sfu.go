// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the fake's media
// server, after the one in the Go engine's own tests
// (internal/engine/bitrix24/fakesfu_test.go): the frames of its codec, pion
// peer connections, and data packets relayed between members by destination,
// stamped as LiveKit 1.5.3 stamps them.

package bitrix24fake

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
	"github.com/livekit/protocol/livekit"
	"github.com/pion/webrtc/v4"
	"google.golang.org/protobuf/proto"

	"github.com/openlibrecommunity/olcrtc/internal/engine/lkdata"
)

// api gathers on every IPv4 address, loopback included: the Go server offers
// its interface's address and the Rust client under test loopback.
func api() *webrtc.API {
	settings := webrtc.SettingEngine{}
	settings.SetIncludeLoopbackCandidate(true)
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	return webrtc.NewAPI(webrtc.WithSettingEngine(settings))
}

type sfu struct {
	mu      sync.Mutex
	conns   []*member
	seq     map[string]int
	tickets int
	relayed int
	lossy   int
	hidden  []string
}

type member struct {
	sfu           *sfu
	ws            *websocket.Conn
	writeMu       sync.Mutex
	identity, sid string

	mu               sync.Mutex
	pub, sub         *webrtc.PeerConnection
	subRel, subLossy *webrtc.DataChannel
	pubWait, subWait []webrtc.ICECandidateInit
	gone             bool
}

func newSFU() *sfu { return &sfu{seq: map[string]int{}} }

// ticket is the join data of one balancer join: it names the identity.
func (s *sfu) ticket(identity string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tickets++
	data := token("made-room-data") + "." + identity + "." + strconv.Itoa(s.tickets)
	s.hidden = append(s.hidden, data)
	return data
}

func (s *sfu) secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.hidden)
}

func (s *sfu) live() []*member {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*member
	for _, c := range s.conns {
		if !c.isGone() {
			out = append(out, c)
		}
	}
	return out
}

func (s *sfu) members() []string {
	var out []string
	for _, c := range s.live() {
		out = append(out, c.identity)
	}
	return out
}

func (s *sfu) joins(identity string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq[identity]
}

func (s *sfu) relayedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.relayed
}

func (s *sfu) lossyCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lossy
}

func (s *sfu) drop(identity string) bool {
	for _, c := range s.live() {
		if c.identity == identity {
			c.close()
			return true
		}
	}
	return false
}

func (s *sfu) shutdown() {
	for _, c := range s.live() {
		c.close()
	}
}

func (s *sfu) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	data := r.URL.Query().Get("roomData")
	known := slices.Contains(s.hidden, data)
	s.mu.Unlock()
	if !known {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	parts := strings.Split(data, ".")
	c, old, others := s.admit(ws, parts[1])
	if old != nil {
		old.send(map[string]any{"leave": map[string]any{
			"reason": "SIGNALING_SESSION_REPLACED", "canReconnect": false}})
		old.close()
	}
	c.welcome(others)
	for _, other := range others {
		other.send(map[string]any{"participantJoined": map[string]any{
			"participant": map[string]any{"userId": c.identity, "sid": c.sid}}})
	}
	c.offerSubscriber()
	c.read()
}

func (s *sfu) admit(ws *websocket.Conn, identity string) (c, old *member, others []*member) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq[identity]++
	sid := token("PA")
	s.hidden = append(s.hidden, sid)
	c = &member{sfu: s, ws: ws, identity: identity, sid: sid}
	for _, other := range s.conns {
		switch {
		case other.isGone():
		case other.identity == identity:
			old = other
		default:
			others = append(others, other)
		}
	}
	s.conns = append(s.conns, c)
	return c, old, others
}

func (c *member) welcome(others []*member) {
	list := make([]lkdata.Participant, 0, len(others))
	for _, o := range others {
		list = append(list, lkdata.Participant{SID: o.sid, Identity: o.identity, State: "ACTIVE"})
	}
	c.send(map[string]any{"joinResponse": map[string]any{}})
	c.send(map[string]any{"join": map[string]any{
		"participant":       map[string]any{"identity": c.identity, "sid": c.sid},
		"otherParticipants": list, "iceServers": []any{}, "pingInterval": 5, "pingTimeout": 15,
	}})
}

func (c *member) send(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.WriteMessage(websocket.TextMessage, raw)
}

func (c *member) isGone() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gone
}

// close ends the member once, and tells the others it left.
func (c *member) close() {
	c.mu.Lock()
	was := c.gone
	c.gone = true
	pub, sub := c.pub, c.sub
	c.mu.Unlock()
	if was {
		return
	}
	_ = c.ws.Close()
	for _, pc := range []*webrtc.PeerConnection{pub, sub} {
		if pc != nil {
			_ = pc.Close()
		}
	}
	for _, other := range c.sfu.live() {
		if other.identity != c.identity {
			other.send(map[string]any{"participantLeft": map[string]any{"userId": c.identity, "sid": c.sid}})
		}
	}
}

// peer is one server side peer connection trickling under target; the
// publisher's frames carry none.
func (c *member) peer(target string) *webrtc.PeerConnection {
	pc, err := api().NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return nil
	}
	pc.OnICECandidate(func(cand *webrtc.ICECandidate) {
		if cand == nil {
			return
		}
		raw, err := json.Marshal(cand.ToJSON())
		if err != nil {
			return
		}
		body := map[string]any{"candidateInit": string(raw)}
		if target != "" {
			body["target"] = target
		}
		c.send(map[string]any{"trickle": body})
	})
	return pc
}

func (c *member) offerSubscriber() {
	pc := c.peer("SUBSCRIBER")
	if pc == nil {
		return
	}
	rel, err := pc.CreateDataChannel(lkdata.LabelReliable, nil)
	if err != nil {
		return
	}
	lossy, err := pc.CreateDataChannel(lkdata.LabelLossy, nil)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.sub, c.subRel, c.subLossy = pc, rel, lossy
	c.mu.Unlock()
	offer, err := pc.CreateOffer(nil)
	if err != nil || pc.SetLocalDescription(offer) != nil {
		return
	}
	c.send(map[string]any{"offer": map[string]any{"type": "offer", "sdp": offer.SDP}})
}

type sdpBody struct {
	SDP string `json:"sdp"`
}

//nolint:tagliatelle // the service's camelCase wire names
type frameIn struct {
	Offer   *sdpBody `json:"offer"`
	Answer  *sdpBody `json:"answer"`
	Trickle *struct {
		CandidateInit string `json:"candidateInit"`
		Target        string `json:"target"`
	} `json:"trickle"`
	Ping *struct {
		Timestamp int64 `json:"timestamp"`
	} `json:"pingReq"`
}

func (c *member) read() {
	defer c.close()
	for {
		_, raw, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		var in frameIn
		if json.Unmarshal(raw, &in) != nil {
			continue
		}
		switch {
		case in.Offer != nil:
			c.answerPublisher(in.Offer.SDP)
		case in.Answer != nil:
			c.takeAnswer(in.Answer.SDP)
		case in.Trickle != nil:
			c.takeCandidate(in.Trickle.CandidateInit, in.Trickle.Target)
		case in.Ping != nil:
			stamp := strconv.FormatInt(in.Ping.Timestamp, 10)
			c.send(map[string]any{"pongResp": map[string]any{"timestamp": stamp, "lastPingTimestamp": stamp}})
		}
	}
}

func (c *member) answerPublisher(sdp string) {
	pc := c.peer("")
	if pc == nil {
		return
	}
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		dc.OnMessage(func(msg webrtc.DataChannelMessage) { c.sfu.forward(c, msg.Data) })
	})
	c.mu.Lock()
	c.pub = pc
	c.mu.Unlock()
	if pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: sdp}) != nil {
		return
	}
	for _, cand := range c.pubWait {
		_ = pc.AddICECandidate(cand)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil || pc.SetLocalDescription(answer) != nil {
		return
	}
	c.send(map[string]any{"answer": map[string]any{"type": "answer", "sdp": answer.SDP}})
}

func (c *member) takeAnswer(sdp string) {
	if c.sub == nil || c.sub.SetRemoteDescription(
		webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: sdp}) != nil {
		return
	}
	for _, cand := range c.subWait {
		_ = c.sub.AddICECandidate(cand)
	}
}

func (c *member) takeCandidate(init, target string) {
	var cand webrtc.ICECandidateInit
	if json.Unmarshal([]byte(init), &cand) != nil {
		return
	}
	pc, wait := c.pub, &c.pubWait
	if target == "SUBSCRIBER" {
		pc, wait = c.sub, &c.subWait
	}
	if pc == nil || pc.RemoteDescription() == nil {
		*wait = append(*wait, cand)
		return
	}
	_ = pc.AddICECandidate(cand)
}

// forward relays one packet to its destinations, or to all others.
func (s *sfu) forward(from *member, frame []byte) {
	var packet livekit.DataPacket
	if proto.Unmarshal(frame, &packet) != nil {
		return
	}
	user := packet.GetUser()
	if user == nil {
		return
	}
	user.ParticipantIdentity = from.identity //nolint:staticcheck // 1.5.3 wire
	user.ParticipantSid = from.sid           //nolint:staticcheck // 1.5.3 wire
	packet.ParticipantIdentity = from.identity
	dest := user.GetDestinationIdentities() //nolint:staticcheck // 1.5.3 wire
	out, err := proto.Marshal(&packet)
	if err != nil {
		return
	}
	lossy := packet.GetKind() == livekit.DataPacket_LOSSY //nolint:staticcheck // 1.5.3 wire
	for _, c := range s.live() {
		if c == from || (len(dest) > 0 && !slices.Contains(dest, c.identity)) {
			continue
		}
		c.mu.Lock()
		dc := c.subRel
		if lossy {
			dc = c.subLossy
		}
		c.mu.Unlock()
		if dc != nil && dc.ReadyState() == webrtc.DataChannelStateOpen {
			if dc.Send(out) == nil {
				s.mu.Lock()
				s.relayed++
				if lossy {
					s.lossy++
				}
				s.mu.Unlock()
			}
		}
	}
}
