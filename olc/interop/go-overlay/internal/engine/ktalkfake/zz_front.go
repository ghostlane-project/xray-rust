// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): a fake of Kontur Talk's
// guest-session API in front of the fake Jitsi Meet room
// (internal/engine/jitsifake). A Talk space is a stock Jitsi stack behind
// three calls that make a guest and a WebSocket that asks for the guest's
// session token; this is those, answered as the service answers them, on the
// hub's own two listeners (plain HTTP for the Rust client, TLS for the Go
// engine):
//
//   - GET /api/context: 200 and a cookie;
//   - POST /api/authorize/session: the body's keys and the secret's shape are
//     checked, and so is the cookie; a fresh `tok-...` token per call;
//   - GET /api/rooms/<room>: `Authorization: Session <a token it issued>`;
//     the conference id and allowAnonymous;
//   - /jitsi/xmpp-websocket: `sessionToken` must be a token it issued; the
//     conference id in `room` is mapped to the hub's room and the hub serves
//     the XMPP WebSocket.
//
// The switches a test turns: SingleUseTokens, Status, DenyAnonymous and
// HoldSession. Every request is kept as it was sent. All names are made up
// (the space acme, the room abcdefghijkl); no Kontur Talk service is
// contacted.

package ktalkfake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/openlibrecommunity/olcrtc/internal/engine/jitsifake"
)

const (
	// Space is the made-up space's name, Host its host.
	Space = "acme"
	Host  = Space + ".ktalk.ru"
	// Room is the made-up room; Link its link; Conference its conference id.
	Room       = "abcdefghijkl"
	Link       = "https://" + Host + "/" + Room
	Conference = Room + "_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// SignalPath is the signalling WebSocket's path.
	SignalPath = "/jitsi/xmpp-websocket"

	// The calls, in the order a guest makes them.
	PathContext = "/api/context"
	PathSession = "/api/authorize/session"
	PathRooms   = "/api/rooms/"

	// cookieName is the cookie the context call sets.
	cookieName = "sid"
	// bodyMax bounds a request body the fake reads.
	bodyMax = 1 << 16
)

// Call names one of the front's requests, for Status and the log.
type Call string

// The front's requests.
const (
	CallContext   Call = "context"
	CallSession   Call = "session"
	CallRoom      Call = "room"
	CallWebSocket Call = "websocket"
)

var (
	secretRE = regexp.MustCompile(`^[A-Za-z0-9]{15}$`)
	roomRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{3,64}$`)
)

// ConferenceOf is the conference id the fake gives a room: the made-up one
// for the made-up room, else the room, an underscore and the hex of the
// room's SHA-256 (the shape of a real one).
func ConferenceOf(room string) string {
	if room == Room {
		return Conference
	}
	sum := sha256.Sum256([]byte(room))
	return room + "_" + hex.EncodeToString(sum[:])
}

// roomOf is the room a conference id was made for: the id without its last
// 65 characters; "" for an id that is none of the fake's.
func roomOf(conference string) string {
	const tail = 1 + 64
	if len(conference) <= tail || conference[len(conference)-tail] != '_' {
		return ""
	}
	room := conference[:len(conference)-tail]
	if ConferenceOf(room) != conference {
		return ""
	}
	return room
}

// Request is one request the front received, as it was sent.
type Request struct {
	Call   Call
	Method string
	// Path is the request line's path; the query of the WebSocket's is Query.
	Path   string
	Query  url.Values
	Header http.Header
	// Host is the Host header the request named.
	Host string
	// Body is the call's JSON body, if it had one.
	Body []byte
	// Status is what the front answered.
	Status int
}

// Front is the fake service.
type Front struct {
	hub *jitsifake.Hub

	mu       sync.Mutex
	log      []Request
	contexts int
	cookies  map[string]bool
	tokens   []string
	used     map[string]int
	single   bool
	deny     bool
	hold     bool
	waiting  int
	release  chan struct{}
	status   map[Call]int
	// hubRooms is the hub's room of each room name a request named.
	hubRooms map[string]*jitsifake.Room
}

// NewFront serves the guest-session API on hub's listeners.
func NewFront(hub *jitsifake.Hub) *Front {
	f := &Front{
		hub: hub, cookies: map[string]bool{}, used: map[string]int{}, status: map[Call]int{},
		release: make(chan struct{}), hubRooms: map[string]*jitsifake.Room{},
	}
	hub.Handle(PathContext, http.HandlerFunc(f.serveContext))
	hub.Handle(PathSession, http.HandlerFunc(f.serveSession))
	hub.Handle(PathRooms, http.HandlerFunc(f.serveRoom))
	hub.Handle(SignalPath, http.HandlerFunc(f.serveSignal))
	return f
}

// Hub is the room's hub.
func (f *Front) Hub() *jitsifake.Hub { return f.hub }

// Base is the plain API origin: the Rust client's provider_base, and the
// Go provider's apiBase.
func (f *Front) Base() string { return f.hub.Base() }

// WSURL is the plain signalling WebSocket URL without its query: the Rust
// client's engine_extra ws_url.
func (f *Front) WSURL() string { return "ws" + strings.TrimPrefix(f.hub.Base(), "http") + SignalPath }

// TLSBase is the TLS origin's authority: what the Go engine dials, trusting
// the hub's certificate by SSL_CERT_FILE.
func (f *Front) TLSBase() string { return f.hub.Host() }

// Room is the hub's room of the room name, made on the first ask: the room
// every guest who names that room's conference is put in. The hub's room is
// named by the conference id, as the guest's own presence names it (the MUC
// room of a Talk space is the conference).
func (f *Front) Room(room string) *jitsifake.Room {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hubRoomLocked(room)
}

func (f *Front) hubRoomLocked(room string) *jitsifake.Room {
	r, ok := f.hubRooms[room]
	if !ok {
		r = f.hub.Named(ConferenceOf(room))
		f.hubRooms[room] = r
	}
	return r
}

// SingleUseTokens makes a token open one WebSocket only: the next upgrade
// with it is refused, as a service whose session token is spent.
func (f *Front) SingleUseTokens(on bool) {
	f.mu.Lock()
	f.single = on
	f.mu.Unlock()
}

// Status makes the call answer with code (0: as it does). A code other than
// 200 is answered with an empty body.
func (f *Front) Status(call Call, code int) {
	f.mu.Lock()
	f.status[call] = code
	f.mu.Unlock()
}

// DenyAnonymous makes the room lookup say the room takes no guests.
func (f *Front) DenyAnonymous(on bool) {
	f.mu.Lock()
	f.deny = on
	f.mu.Unlock()
}

// HoldSession makes the session call wait, once it has been read, until
// HoldSession(false) (or the test ends); the calls already waiting go on then.
func (f *Front) HoldSession(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if on == f.hold {
		return
	}
	f.hold = on
	if on {
		f.release = make(chan struct{})
		return
	}
	close(f.release)
}

// Waiting is how many session calls wait at the front, held.
func (f *Front) Waiting() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waiting
}

// Requests is every request so far, in the order they were received.
func (f *Front) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.log...)
}

// Count is how many requests of call there were.
func (f *Front) Count(call Call) int {
	n := 0
	for _, r := range f.Requests() {
		if r.Call == call {
			n++
		}
	}
	return n
}

// Tokens is the tokens issued so far, in order.
func (f *Front) Tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tokens...)
}

// Secrets is every value of the front that a client's log must not carry:
// the space, its host and label, the room, the conference and every token
// issued, as plain text and the escaped signalling query.
func (f *Front) Secrets() []string {
	out := []string{Space, Host, Room, Conference}
	for _, t := range f.Tokens() {
		out = append(out, t, "sessionToken="+t)
	}
	sort.Strings(out)
	return out
}

func (f *Front) record(call Call, r *http.Request, body []byte, status int) {
	f.mu.Lock()
	f.log = append(f.log, Request{
		Call: call, Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Header: r.Header.Clone(),
		Host: r.Host, Body: body, Status: status,
	})
	f.mu.Unlock()
}

// forced is the status a test set for call, 0 for none.
func (f *Front) forced(call Call) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status[call]
}

// reply writes status and body and keeps the request.
func (f *Front) reply(w http.ResponseWriter, r *http.Request, call Call, in []byte, status int, body any) {
	if code := f.forced(call); code != 0 {
		status, body = code, nil
	}
	f.record(call, r, in, status)
	if status != http.StatusOK || body == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func (f *Front) serveContext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.reply(w, r, CallContext, nil, http.StatusMethodNotAllowed, nil)
		return
	}
	f.mu.Lock()
	f.contexts++
	cookie := hex.EncodeToString([]byte{byte(f.contexts >> 8), byte(f.contexts)}) + randomHex(8)
	f.cookies[cookie] = true
	f.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: cookie, Path: "/", HttpOnly: true})
	f.reply(w, r, CallContext, nil, http.StatusOK, map[string]any{})
}

// hasCookie says the request carries a cookie a context call set.
func (f *Front) hasCookie(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cookies[c.Value]
}

func (f *Front) serveSession(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, bodyMax))
	if r.Method != http.MethodPost || !f.hasCookie(r) || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		f.reply(w, r, CallSession, raw, http.StatusBadRequest, nil)
		return
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || len(body) != 3 {
		f.reply(w, r, CallSession, raw, http.StatusBadRequest, nil)
		return
	}
	var secret, name string
	var consent bool
	if json.Unmarshal(body["anonymousSecret"], &secret) != nil || !secretRE.MatchString(secret) ||
		json.Unmarshal(body["name"], &name) != nil || name == "" ||
		json.Unmarshal(body["consentOnCreate"], &consent) != nil || !consent {
		f.reply(w, r, CallSession, raw, http.StatusBadRequest, nil)
		return
	}
	f.mu.Lock()
	hold, release := f.hold, f.release
	f.mu.Unlock()
	if hold {
		f.mu.Lock()
		f.waiting++
		f.mu.Unlock()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		f.mu.Lock()
		f.waiting--
		f.mu.Unlock()
		if r.Context().Err() != nil {
			return
		}
	}
	token := "tok-" + randomHex(8)
	f.mu.Lock()
	f.tokens = append(f.tokens, token)
	f.mu.Unlock()
	f.reply(w, r, CallSession, raw, http.StatusOK, map[string]string{"token": token})
}

// issued says token was handed out by the session call.
func (f *Front) issued(token string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t == token {
			return true
		}
	}
	return false
}

func (f *Front) serveRoom(w http.ResponseWriter, r *http.Request) {
	room := strings.TrimPrefix(r.URL.Path, PathRooms)
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Session ")
	if r.Method != http.MethodGet || !ok || !f.issued(token) {
		f.reply(w, r, CallRoom, nil, http.StatusUnauthorized, nil)
		return
	}
	if !roomRE.MatchString(room) {
		f.reply(w, r, CallRoom, nil, http.StatusNotFound, nil)
		return
	}
	f.mu.Lock()
	deny := f.deny
	f.mu.Unlock()
	f.reply(w, r, CallRoom, nil, http.StatusOK, map[string]any{
		"allowAnonymous": !deny, "conferenceId": ConferenceOf(room),
	})
}

func (f *Front) serveSignal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	token := q.Get("sessionToken")
	conference := q.Get("room")
	room := roomOf(conference)
	f.mu.Lock()
	known := false
	for _, t := range f.tokens {
		known = known || t == token
	}
	spent := f.single && f.used[token] > 0
	if known && !spent {
		f.used[token]++
	}
	f.mu.Unlock()
	switch {
	case f.forced(CallWebSocket) != 0:
		f.record(CallWebSocket, r, nil, f.forced(CallWebSocket))
		w.WriteHeader(f.forced(CallWebSocket))
	case !known || spent:
		f.record(CallWebSocket, r, nil, http.StatusUnauthorized)
		w.WriteHeader(http.StatusUnauthorized)
	case room == "":
		f.record(CallWebSocket, r, nil, http.StatusNotFound)
		w.WriteHeader(http.StatusNotFound)
	default:
		f.record(CallWebSocket, r, nil, http.StatusSwitchingProtocols)
		hubRoom := f.Room(room)
		// The hub's room is named by the conference id; the token stays out
		// of the query the hub records.
		r2 := r.Clone(r.Context())
		r2.URL.RawQuery = url.Values{"room": {hubRoom.Name()}}.Encode()
		f.hub.ServeWebSocket(w, r2)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
