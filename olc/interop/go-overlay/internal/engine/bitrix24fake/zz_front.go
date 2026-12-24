// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): a fake of what a
// Bitrix24 conference asks of the service, on loopback:
//
//   - the portal's three guest calls: GET /video/<alias> (404 once the
//     conference is gone), POST /rest/call.user.register.json (a user token,
//     and the BITRIX_CALL_HASH cookie that brings the same user back) and
//     POST .../ajax.php?action=call.Call.tryJoinCall (no call to join until a
//     host is in it);
//   - the load balancer: POST /v2/join, the media server's address and the
//     join data; mustCreate=true makes the host;
//   - the media server: the LiveKit JSON signalling over a WebSocket, a
//     publisher and a subscriber peer connection per member, and data packets
//     relayed by destination (zz_sfu.go).
//
// The calls and the plain WebSocket are on one plain HTTP listener (the Rust
// client's provider_base and engine_extra ws_url); the same handlers are on a
// TLS listener, which the balancer names and the Go engine dials, trusting
// CertFile by SSL_CERT_FILE. Every request is kept as it was sent. All names
// are made up; no Bitrix24 service is contacted.

// Package bitrix24fake is that fake.
package bitrix24fake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The made-up conference.
const (
	Portal       = "acme.bitrix24.ru"
	Alias        = "abcd1234"
	Link         = Portal + "/" + Alias
	ChatID       = "7700770"
	ConferenceID = "8800880"
	SessID       = "0123456789abcdef0123456789abcdef"
	HostIdentity = "7700770"

	PathPage     = "/video/" + Alias
	PathRegister = "/rest/call.user.register.json"
	PathAjax     = "/bitrix/services/main/ajax.php"
	PathJoin     = "/v2/join"
	SignalPath   = "/rtc"

	balancerHost = "slb.bitrix24.tech"
	hashCookie   = "BITRIX_CALL_HASH"
	firstGuest   = 7700771
)

// The made-up pair a host's file holds (zz_front.go's PairFile).
const (
	HostCallToken = "made.host.call"
	HostUserToken = "made.host.user"
)

// Call names one kind of request.
type Call string

// The kinds.
const (
	CallPage      Call = "conference page"
	CallRegister  Call = "register"
	CallJoinCall  Call = "tryJoinCall"
	CallBalancer  Call = "balancer"
	CallWebSocket Call = "websocket"
)

// Request is one request as it came.
type Request struct {
	Call   Call
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   []byte
	Status int
}

// Front is the fake service.
type Front struct {
	sfu *sfu

	plain, secure   net.Listener
	srv             *http.Server
	certFile, pairs string
	dir             string

	mu       sync.Mutex
	requests []*Request
	secrets  []string
	// users is the identity behind a user token, hashes the identity a
	// cookie brings back.
	users, hashes map[string]string
	guests        int
	gone          bool
	hold          bool
	waiting       int
	release       chan struct{}
}

// Start serves the fake on two loopback ports.
func Start() (*Front, error) {
	dir, err := os.MkdirTemp("", "bitrix24fake")
	if err != nil {
		return nil, err
	}
	f := &Front{
		sfu: newSFU(), dir: dir, users: map[string]string{HostUserToken: HostIdentity},
		hashes: map[string]string{}, release: make(chan struct{}),
		secrets: []string{
			Portal, "acme", Alias, ChatID, ConferenceID, SessID, HostCallToken, HostUserToken,
		},
	}
	cert, err := f.certificate()
	if err != nil {
		f.Close()
		return nil, err
	}
	f.pairs = filepath.Join(dir, "pair.json")
	pair := fmt.Sprintf(`{"call_token":%q,"user_token":%q,"reuse_secs":0}`, HostCallToken, HostUserToken)
	if err := os.WriteFile(f.pairs, []byte(pair), 0o600); err != nil {
		f.Close()
		return nil, err
	}
	if f.plain, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
		f.Close()
		return nil, err
	}
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		f.Close()
		return nil, err
	}
	f.secure = tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	f.srv = &http.Server{
		Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: 5 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = f.srv.Serve(f.plain) }()
	go func() { _ = f.srv.Serve(f.secure) }()
	return f, nil
}

// certificate makes the TLS listener's certificate and writes it to certFile.
func (f *Front) certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bitrix24fake"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	f.certFile = filepath.Join(f.dir, "ca.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(f.certFile, body, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Close ends every member and the listeners.
func (f *Front) Close() {
	f.HoldBalancer(false)
	f.sfu.shutdown()
	if f.srv != nil {
		_ = f.srv.Close()
	}
	_ = os.RemoveAll(f.dir)
}

// Base is the plain origin of the portal and the balancer.
func (f *Front) Base() string { return "http://" + f.plain.Addr().String() }

// WSURL is the plain signalling address without its query.
func (f *Front) WSURL() string { return "ws://" + f.plain.Addr().String() + SignalPath }

// MediaURL is the media server the balancer names: the TLS listener.
func (f *Front) MediaURL() string { return "wss://" + f.secure.Addr().String() + SignalPath }

// CertFile is the TLS listener's certificate, for SSL_CERT_FILE.
func (f *Front) CertFile() string { return f.certFile }

// PairFile is a host's token pair, as auth.pair_file reads one.
func (f *Front) PairFile() string { return f.pairs }

// Requests is every request so far.
func (f *Front) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Request, 0, len(f.requests))
	for _, r := range f.requests {
		out = append(out, *r)
	}
	return out
}

// Count is how many requests of call came.
func (f *Front) Count(call Call) int {
	n := 0
	for _, r := range f.Requests() {
		if r.Call == call {
			n++
		}
	}
	return n
}

// Secrets is every value of the fake no client's log may say.
func (f *Front) Secrets() []string {
	f.mu.Lock()
	out := slices.Clone(f.secrets)
	f.mu.Unlock()
	return append(out, f.sfu.secrets()...)
}

// Gone makes the conference's page answer 404.
func (f *Front) Gone(on bool) {
	f.mu.Lock()
	f.gone = on
	f.mu.Unlock()
}

// HoldBalancer makes a guest's balancer call wait, once read, until
// HoldBalancer(false).
func (f *Front) HoldBalancer(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if on == f.hold {
		return
	}
	f.hold = on
	if !on {
		close(f.release)
		f.release = make(chan struct{})
	}
}

// Waiting is how many balancer calls are held.
func (f *Front) Waiting() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waiting
}

// Members is the identities in the call now, in the order they came.
func (f *Front) Members() []string { return f.sfu.members() }

// Joins is how many connections identity has made.
func (f *Front) Joins(identity string) int { return f.sfu.joins(identity) }

// Drop closes identity's signalling socket, as a media server that restarts.
func (f *Front) Drop(identity string) bool { return f.sfu.drop(identity) }

// Relayed is how many data packets the media server has passed on.
func (f *Front) Relayed() int { return f.sfu.relayedCount() }

// RelayedLossy is how many of them went on the lossy channel: the datagram
// lane.
func (f *Front) RelayedLossy() int { return f.sfu.lossyCount() }

func token(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func callOf(r *http.Request) (Call, bool) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == PathPage:
		return CallPage, true
	case r.Method == http.MethodPost && r.URL.Path == PathRegister:
		return CallRegister, true
	case r.Method == http.MethodPost && r.URL.Path == PathAjax:
		return CallJoinCall, true
	case r.Method == http.MethodPost && r.URL.Path == PathJoin:
		return CallBalancer, true
	case r.Method == http.MethodGet && r.URL.Path == SignalPath:
		return CallWebSocket, true
	}
	return "", false
}

func (f *Front) serve(w http.ResponseWriter, r *http.Request) {
	call, ok := callOf(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var body []byte
	if call != CallWebSocket {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
	}
	record := &Request{
		Call: call, Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(),
		Header: r.Header.Clone(), Body: body, Status: http.StatusOK,
	}
	f.mu.Lock()
	f.requests = append(f.requests, record)
	f.mu.Unlock()
	answer := func(status int, value any) {
		f.mu.Lock()
		record.Status = status
		f.mu.Unlock()
		w.WriteHeader(status)
		if value != nil {
			_ = json.NewEncoder(w).Encode(value)
		}
	}
	switch call {
	case CallPage:
		f.page(w, answer)
	case CallRegister:
		f.register(w, body, answer)
	case CallJoinCall:
		f.joinCall(r, body, answer)
	case CallBalancer:
		f.balancer(r, body, answer)
	case CallWebSocket:
		f.mu.Lock()
		record.Status = http.StatusSwitchingProtocols
		f.mu.Unlock()
		f.sfu.serve(w, r)
	}
}

type answerFunc func(status int, value any)

func (f *Front) page(w http.ResponseWriter, answer answerFunc) {
	f.mu.Lock()
	gone := f.gone
	f.mu.Unlock()
	if gone {
		answer(http.StatusNotFound, nil)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	answer(http.StatusOK, nil)
	_, _ = fmt.Fprintf(w, "<!DOCTYPE html><script>BX.message({bitrix_sessid: '%s'});\n"+
		"new BX.Call.Conference({conferenceId: '%s', chatId: '%s', alias: '%s'});</script>\n",
		SessID, ConferenceID, ChatID, Alias)
}

// register makes a guest, or the same one again for a hash it gave.
func (f *Front) register(w http.ResponseWriter, body []byte, answer answerFunc) {
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("videoconf_id") != ConferenceID || form.Get("call_chat_id") != ChatID ||
		form.Get("alias") != Alias || form.Get("name") == "" {
		answer(http.StatusBadRequest, nil)
		return
	}
	user, hash := token("made.user")+".sig", token("hash")
	f.mu.Lock()
	identity, known := f.hashes[form.Get("user_hash")]
	if known {
		hash = form.Get("user_hash")
	} else {
		identity = strconv.Itoa(firstGuest + f.guests)
		f.guests++
		f.hashes[hash] = identity
	}
	f.users[user] = identity
	f.secrets = append(f.secrets, user, hash, identity)
	f.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: hashCookie, Value: hash, Path: "/"})
	answer(http.StatusOK, map[string]any{"result": map[string]any{"userToken": user}})
}

func (f *Front) joinCall(r *http.Request, body []byte, answer answerFunc) {
	form, err := url.ParseQuery(string(body))
	if err != nil || r.URL.Query().Get("action") != "call.Call.tryJoinCall" ||
		r.Header.Get("X-Bitrix-Csrf-Token") != SessID || form.Get("sessid") != SessID ||
		form.Get("entityId") != "chat"+ChatID {
		answer(http.StatusBadRequest, nil)
		return
	}
	if !slices.Contains(f.sfu.members(), HostIdentity) {
		answer(http.StatusOK, map[string]any{"status": "success", "data": map[string]any{"success": false}})
		return
	}
	call := token("made.call") + ".sig"
	f.mu.Lock()
	f.secrets = append(f.secrets, call)
	f.mu.Unlock()
	answer(http.StatusOK, map[string]any{"status": "success", "data": map[string]any{
		"success": true, "call": map[string]any{"UUID": "made-up-call-uuid"}, "callToken": call,
	}})
}

func (f *Front) balancer(r *http.Request, body []byte, answer answerFunc) {
	var join struct {
		UserToken string `json:"userToken"` //nolint:tagliatelle // the service's own field names
	}
	err := json.Unmarshal(body, &join)
	host := r.URL.Query().Get("mustCreate") == "true"
	f.mu.Lock()
	identity, known := f.users[join.UserToken]
	var release chan struct{}
	if f.hold && !host {
		release = f.release
		f.waiting++
	}
	f.mu.Unlock()
	if release != nil {
		<-release
		f.mu.Lock()
		f.waiting--
		f.mu.Unlock()
	}
	if err != nil || !known || host != (identity == HostIdentity) {
		answer(http.StatusForbidden, nil)
		return
	}
	data := f.sfu.ticket(identity)
	answer(http.StatusOK, map[string]any{"result": map[string]any{
		"roomData": data, "mediaServerUrl": f.MediaURL(),
	}})
}

// errForeignHost is a request to a host that is not the fake's to answer.
var errForeignHost = errors.New("bitrix24fake: a request to a host that is not the made-up service")

type rewrite struct{ base *url.URL }

// RoundTrip sends the portal's and the balancer's requests to the fake and
// refuses every other, so a test cannot reach the real service.
func (t rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != Portal && req.URL.Host != balancerHost {
		return nil, errForeignHost
	}
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host, out.Host = t.base.Scheme, t.base.Host, ""
	return http.DefaultTransport.RoundTrip(out) //nolint:wrapcheck // a transport hands errors on
}

// Client is the HTTP client the Go provider reaches the fake with.
func Client(base string) (*http.Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || !strings.HasPrefix(u.Host, "127.0.0.1:") {
		return nil, fmt.Errorf("bitrix24fake: %q is no loopback base", base)
	}
	return &http.Client{Transport: rewrite{base: u}}, nil
}
