//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// Golden vectors for the Rust port (olc/olc-dion in the xray-rust fork) of the
// DION engine. An overlay file: regen.sh copies it into a clean checkout of
// the pin. Nothing here reaches the service.

package dion

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/openlibrecommunity/olcrtc/internal/protect"
	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

const zzGenerator = "internal/engine/dion/zz_vectors_test.go"

type zzConstants struct {
	JoinWaitMS         int64  `json:"join_wait_ms"`
	AnswerWaitMS       int64  `json:"answer_wait_ms"`
	ICEWaitMS          int64  `json:"ice_wait_ms"`
	SpeakersAfterICEMS int64  `json:"speakers_after_ice_ms"`
	StatFirstMS        int64  `json:"stat_first_ms"`
	StatEveryMS        int64  `json:"stat_every_ms"`
	ScreenRetryMS      int64  `json:"screen_retry_ms"`
	StallAfterMS       int64  `json:"stall_after_ms"`
	StaleExpiryMS      int64  `json:"stale_expiry_ms"`
	ConnectedWaitMS    int64  `json:"connected_wait_ms"`
	ReadIdleMS         int64  `json:"read_idle_ms"`
	HandshakeWaitMS    int64  `json:"handshake_wait_ms"`
	WriteWaitMS        int64  `json:"write_wait_ms"`
	CloseFrameWaitMS   int64  `json:"close_frame_wait_ms"`
	LeaveWaitMS        int64  `json:"leave_wait_ms"`
	MaxReconnects      int    `json:"max_reconnects"`
	VideoPT            int    `json:"video_pt"`
	AudioPT            int    `json:"audio_pt"`
	BodyLimit          int    `json:"body_limit"`
	ZipLimit           int    `json:"zip_limit"`
	ErrorLimit         int    `json:"error_limit"`
	EventsBuffer       int    `json:"events_buffer"`
	ProductVersion     string `json:"product_version"`
	SubscriptionVer    string `json:"subscription_version"`
}

func TestZZVectors(t *testing.T) {
	zzConstantsFile(t)
	zzZip(t)
	zzClientFrames(t)
	zzServerFrames(t)
	zzWSSRequests(t)
	zzWSSRefusals(t)
	zzOffer(t)
}

func zzConstantsFile(t *testing.T) {
	t.Helper()
	zzvectors.WriteEngine(t, "dion/constants.json", zzGenerator,
		[]string{
			"internal/engine/dion/dion.go:51-79 (the limits, the payload types and the waits)",
			"internal/engine/dion/signal.go:56-82 (the versions, the buffer and the signalling waits)",
			"internal/engine/dion/zip.go:15 (the decoded body's bound)",
		},
		zzConstants{
			JoinWaitMS:         joinWait.Milliseconds(),
			AnswerWaitMS:       answerWait.Milliseconds(),
			ICEWaitMS:          iceWait.Milliseconds(),
			SpeakersAfterICEMS: speakersAfterICE.Milliseconds(),
			StatFirstMS:        statFirst.Milliseconds(),
			StatEveryMS:        statEvery.Milliseconds(),
			ScreenRetryMS:      screenRetry.Milliseconds(),
			StallAfterMS:       stallAfter.Milliseconds(),
			StaleExpiryMS:      staleExpiry.Milliseconds(),
			ConnectedWaitMS:    connectedWait.Milliseconds(),
			ReadIdleMS:         readIdle.Milliseconds(),
			HandshakeWaitMS:    handshakeWait.Milliseconds(),
			WriteWaitMS:        writeWait.Milliseconds(),
			CloseFrameWaitMS:   closeFrameWait.Milliseconds(),
			LeaveWaitMS:        leaveWait.Milliseconds(),
			MaxReconnects:      maxReconnects,
			VideoPT:            videoPayloadType,
			AudioPT:            audioPayloadType,
			BodyLimit:          bodyLimit,
			ZipLimit:           maxZipBody,
			ErrorLimit:         errorLimit,
			EventsBuffer:       eventsBuffer,
			ProductVersion:     productVersion,
			SubscriptionVer:    subscriptionVersion,
		})
}

// ---- zip.json

type zzZipCase struct {
	Name string `json:"name"`
	JSON string `json:"json"`
	Zip  string `json:"zip"`
}

func zzZip(t *testing.T) {
	t.Helper()
	values := []struct {
		name string
		v    any
	}{
		{"an empty object", map[string]any{}},
		{"a small object", map[string]any{"a": []any{"x", "y"}, "n": 3.0}},
		{"a session list", []map[string]string{{"name": "n", "session_id": "s1"}}},
		{"text with markup characters", map[string]string{"sdp": "v=0 <&>"}},
		{"a long repeated text", map[string]string{"sdp": strings.Repeat("a=rtcp-mux\r\n", 200)}},
	}
	cases := make([]zzZipCase, 0, len(values)+1)
	for _, c := range values {
		enc, err := zipEncode(c.v)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var back any
		if err := zipDecode(enc, &back); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		plain, err := json.Marshal(back)
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, zzZipCase{Name: c.name, JSON: string(plain), Zip: enc})
	}
	cases = append(cases, zzZipCase{Name: "their sample", JSON: `[{"name":"n","session_id":"s1"}]`, Zip: theirSample})
	var sample any
	if err := zipDecode(theirSample, &sample); err != nil {
		t.Fatal(err)
	}
	zzvectors.WriteEngine(t, "dion/zip.json", zzGenerator,
		[]string{"internal/engine/dion/zip.go:1-53 (zipEncode, zipDecode)", "internal/engine/dion/signal_test.go:15 (their sample)"},
		struct {
			Note  string      `json:"note"`
			Cases []zzZipCase `json:"cases"`
		}{
			"zip is the gzip of the JSON, then standard base64. json is the decoded body compacted by Go's json.Marshal; " +
				"the compressed bytes are Go's and a port need not reproduce them, only decode them and write a body Go decodes.",
			cases,
		})
}

// ---- frames_client.json

// zzUnzip writes a zip-valued JSON field decoded, as {"zip": <json>}.
func zzUnzip(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("a frame that is not JSON: %v", err)
	}
	unz := func(v any) any {
		s, ok := v.(string)
		if !ok {
			return v
		}
		var body any
		if err := zipDecode(s, &body); err != nil {
			t.Fatalf("a zip field that does not decode: %v", err)
		}
		return map[string]any{"zip": body}
	}
	switch p := f["params"].(type) {
	case string:
		f["params"] = unz(p)
	case map[string]any:
		for _, key := range []string{"offer", "answer"} {
			if _, ok := p[key]; ok {
				p[key] = unz(p[key])
			}
		}
	}
	return f
}

type zzClientFrame struct {
	Name  string         `json:"name"`
	Frame map[string]any `json:"frame"`
}

// zzDialReading dials a fake that reads text frames into the returned
// channel and returns the dialled signal.
func zzDialReading(t *testing.T) (*signal, <-chan string) {
	t.Helper()
	frames := make(chan string, 32)
	url := fake(t, func(c *websocket.Conn, _ *http.Request) {
		notice(c)
		for {
			_, raw, err := c.ReadMessage()
			if err != nil {
				return
			}
			frames <- string(raw)
		}
	})
	s, err := dialSignal(context.Background(), url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.close() })
	return s, frames
}

func zzStatReport() clientStatReport {
	var r clientStatReport
	r.ReportTimeUnixMS = 1700000000000
	r.Connection = clientStatConnection{BytesReceived: 123456, BytesSent: 7890, CurrentRTT: 0.042}
	r.Audio.In = clientStatAudioIn{BytesReceived: 1000, Codec: "opus", IsEnabled: true, JitterBufferDelay: 1.5,
		JitterBufferEmittedCount: 20, Jitter: 0.001, Mid: 9, PacketsLost: 1, PacketsReceived: 50}
	r.Video.In = []clientStatVideoIn{{BytesReceived: 5000, Codec: "VP8", IsEnabled: true, JitterBufferDelay: 0.5,
		JitterBufferEmittedCount: 10, Jitter: 0.002, Mid: 14, PacketsLost: 0, PacketsReceived: 90, Framerate: 25,
		Resolution: clientStatResolution{Height: 720, Width: 1280}, Rid: "", SessionID: "s-server"}}
	out := clientStatVideoOut{Mid: 12, BytesSent: 4000, Codec: "VP8", IsEnabled: true, PacketsSent: 60,
		RemoteStats:   clientStatRemote{Jitter: 0.003, FractionPacketsLost: 0.25, PacketsLost: 2, RTT: 0.04},
		TargetBitrate: 1500000, Framerate: 25, Resolution: clientStatResolution{Height: 360, Width: 640},
		Rid: "", SessionID: "s-0001", ScalabilityMode: "L1T1"}
	r.Video.OutV2 = []clientStatVideoOut{out}
	r.Video.Out = out
	return r
}

func zzClientFrames(t *testing.T) {
	t.Helper()
	s, frames := zzDialReading(t)
	cand := []iceCandidate{{Candidate: "candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host"}}
	mid, line := "0", uint16(0)
	cand[0].SDPMid, cand[0].SDPMLineIndex = &mid, &line
	transceivers := []transceiverDesc{
		{TransceiverID: "0", Direction: dirRecvOnly, Ctype: ctypeVideo},
		{TransceiverID: "12", SessionID: "s-0001", Direction: dirSendOnly, Ctype: ctypeVideo},
	}
	channels := []dataChannelDesc{{ID: 0, Label: "vad"}, {ID: 4, Label: "media_messages"}}
	envelope, err := zipEncode(sdpEnvelope{Type: "offer", SDP: "v=0\r\na=x <&>\r\n"})
	if err != nil {
		t.Fatal(err)
	}
	report := zzStatReport()
	steps := []struct {
		name string
		do   func() error
	}{
		{"subscribe_conference", func() error { return s.subscribe("ev-0001", "s-0001") }},
		{"sdp_offer", func() error { return s.sendOffer(envelope, transceivers, channels) }},
		{"ice_candidates", func() error { return s.sendCandidates(cand) }},
		{"pc_ice_stat", s.pcIceStat},
		{"client_stat", func() error { return s.clientStat(report) }},
		{"speakers_state", s.speakersState},
		{"get_screensharing", func() error { return s.getScreenShareFrom("s-0001", "u-0001", "14") }},
		{"cam_state_change", s.camOn},
	}
	out := make([]zzClientFrame, 0, len(steps))
	for _, st := range steps {
		if err := st.do(); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		select {
		case raw := <-frames:
			out = append(out, zzClientFrame{Name: st.name, Frame: zzUnzip(t, []byte(raw))})
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the fake saw no frame", st.name)
		}
	}
	zzvectors.WriteEngine(t, "dion/frames_client.json", zzGenerator,
		[]string{"internal/engine/dion/signal.go:343-460 (the client frames)", "internal/engine/dion/signal.go:462-553 (the stat report)"},
		struct {
			Note   string           `json:"note"`
			Event  string           `json:"event_id"`
			Report clientStatReport `json:"report"`
			Frames []zzClientFrame  `json:"frames"`
		}{
			"Every client frame the engine sends, as the socket read it, for event ev-0001, session s-0001, user u-0001 and " +
				"one host candidate. A zip-valued field is written decoded, as {\"zip\": <json>}. sdp_offer is sent with the " +
				"two descriptors and two channels named here (the offer's own vector is offer.json); report is the stat " +
				"report client_stat was given. The candidate's base64 text is inside candidates.",
			"ev-0001", report, out,
		})
}

// ---- frames_server.json

// zzRealize turns {"zip": v} markers into zip strings, as the call sends them.
func zzRealize(t *testing.T, v any) any {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		if z, ok := x["zip"]; ok && len(x) == 1 {
			enc, err := zipEncode(z)
			if err != nil {
				t.Fatal(err)
			}
			return enc
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = zzRealize(t, e)
		}
		return out
	}
	return v
}

type zzServerCase struct {
	Name string `json:"name"`
	// Frame is the frame as an object; Text is a frame that is no JSON object.
	Frame map[string]any `json:"frame,omitempty"`
	Text  string         `json:"text,omitempty"`
	Event map[string]any `json:"event"`
}

var zzKnownMethods = map[string]bool{
	methodYouJoined: true, methodSDPAnswer: true, methodSpeakerJoin: true, methodSpeakerLeft: true,
	methodSpeakersRsp: true, methodScreenRsp: true, methodYouKicked: true,
}

// zzEvent says what decodeFrame made of a frame in the words the port uses.
func zzEvent(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var f frame
	if json.Unmarshal(raw, &f) != nil {
		return map[string]any{"kind": "dropped"}
	}
	ev := decodeFrame(f)
	switch e := ev.(type) {
	case youJoined:
		servers := make([]map[string]any, 0, len(e.ICE))
		for _, s := range e.ICE {
			servers = append(servers, map[string]any{"urls": s.URLs, "username": s.Username, "credential": s.Credential})
		}
		return map[string]any{"kind": "you_joined", "ice_servers": servers}
	case sdpAnswer:
		return map[string]any{"kind": "sdp_answer", "sdp": e.SDP}
	case speakerJoined:
		return map[string]any{"kind": "speaker_joined", "session_id": e.SessionID, "user_id": e.UserID}
	case speakerLeft:
		return map[string]any{"kind": "speaker_disconnected", "session_id": e.SessionID}
	case speakers:
		var sharer any
		if e.Sharer != nil {
			sharer = map[string]any{"session_id": e.Sharer.SessionID, "user_id": e.Sharer.UserID}
		}
		return map[string]any{"kind": "speakers", "sharer": sharer}
	case subscribeResult:
		if e.RPC != methodScreenRsp {
			t.Fatalf("a result of %s", e.RPC)
		}
		var rpcErr any
		if f.Error != nil {
			rpcErr = map[string]any{"code": e.Code, "message": e.Msg}
		}
		return map[string]any{"kind": "screen_share", "error": rpcErr}
	case kicked:
		return map[string]any{"kind": "you_kicked"}
	case nil:
		switch {
		case f.Method == methodConnected:
			return map[string]any{"kind": "connected"}
		case zzKnownMethods[f.Method]:
			return map[string]any{"kind": "dropped"}
		}
		return map[string]any{"kind": "other"}
	}
	t.Fatalf("an event the generator does not know: %T", ev)
	return nil
}

func zzServerFrames(t *testing.T) {
	t.Helper()
	zip := func(v any) map[string]any { return map[string]any{"zip": v} }
	frame := func(method string, params any) map[string]any {
		f := map[string]any{"jsonrpc": "2.0", "method": method}
		if params != nil {
			f["params"] = params
		}
		return f
	}
	speakerBody := func(sharer any) map[string]any {
		return map[string]any{
			"speakers":      []map[string]any{{"session_id": "s1", "user_id": "u1", "name": "n1", "cam_state": true, "is_guest": true}},
			"screensharing": sharer,
		}
	}
	withError := func(f map[string]any, code int, msg string) map[string]any {
		f["error"] = map[string]any{"code": code, "message": msg}
		return f
	}
	shareReply := map[string]any{"session_id": "s2", "transceiver_id": "14"}
	list := []zzServerCase{
		{Name: "the connected notice", Frame: frame(methodConnected, nil)},
		{Name: "a heartbeat", Frame: frame("server:notify:main:heartbeat", nil)},
		{Name: "an unknown method", Frame: frame("server:something:else", map[string]any{})},
		{Name: "no method", Frame: map[string]any{"jsonrpc": "2.0", "params": map[string]any{}}},
		{Name: "you_joined with one server", Frame: frame(methodYouJoined, map[string]any{"ice_servers": []map[string]any{
			{"urls": []string{"turn:x:3478"}, "username": "u", "credential": "c"}}})},
		{Name: "you_joined with none", Frame: frame(methodYouJoined, map[string]any{"ice_servers": []any{}})},
		{Name: "you_joined with two servers", Frame: frame(methodYouJoined, map[string]any{"ice_servers": []map[string]any{
			{"urls": []string{"stun:a:3478"}, "username": "", "credential": ""},
			{"urls": []string{"turn:b:3478", "turns:b:5349"}, "username": "u2", "credential": "c2"}}})},
		{Name: "you_joined with params that are no object", Frame: frame(methodYouJoined, "x")},
		{Name: "sdp_answer", Frame: frame(methodSDPAnswer, map[string]any{"answer": zip(map[string]string{"type": "answer", "sdp": "v=0"})})},
		{Name: "sdp_answer with an answer that is no zip", Frame: frame(methodSDPAnswer, map[string]any{"answer": "not base64!"})},
		{Name: "speaker_joined", Frame: frame(methodSpeakerJoin, map[string]any{"session_id": "s3", "user_id": "u3", "name": "n3", "cam_state": true})},
		{Name: "speaker_joined with params that are no object", Frame: frame(methodSpeakerJoin, "x")},
		{Name: "speaker_disconnected", Frame: frame(methodSpeakerLeft, map[string]any{"session_id": "s3"})},
		{Name: "speakers with a sharer", Frame: frame(methodSpeakersRsp, zip(speakerBody(map[string]any{"session_id": "s2", "user_id": "u2", "name": "n2"})))},
		{Name: "speakers with an empty sharer", Frame: frame(methodSpeakersRsp, zip(speakerBody(map[string]any{})))},
		{Name: "speakers with a null sharer", Frame: frame(methodSpeakersRsp, zip(speakerBody(nil)))},
		{Name: "speakers with no sharer key", Frame: frame(methodSpeakersRsp, zip(map[string]any{"speakers": []any{}}))},
		{Name: "speakers with a sharer that has no user", Frame: frame(methodSpeakersRsp, zip(speakerBody(map[string]any{"session_id": "s4"})))},
		{Name: "speakers whose params are no string", Frame: frame(methodSpeakersRsp, map[string]any{})},
		{Name: "speakers whose zip is no JSON", Frame: frame(methodSpeakersRsp, "bm90IGpzb24=")},
		{Name: "the screen share answered", Frame: frame(methodScreenRsp, shareReply)},
		{Name: "the screen share refused with 105", Frame: withError(frame(methodScreenRsp, shareReply), 105, "Screen sharing not switched on")},
		{Name: "the screen share refused with no params", Frame: withError(frame(methodScreenRsp, nil), 500, "")},
		{Name: "the screen share with a null error", Frame: func() map[string]any {
			f := frame(methodScreenRsp, shareReply)
			f["error"] = nil
			return f
		}()},
		{Name: "you_kicked", Frame: frame(methodYouKicked, nil)},
		{Name: "a frame that is no JSON", Text: "not json"},
		{Name: "a frame that is a JSON array", Text: "[1,2]"},
		{Name: "a frame that is a JSON string", Text: `"x"`},
	}
	for i := range list {
		c := &list[i]
		var raw []byte
		if c.Text != "" {
			raw = []byte(c.Text)
		} else {
			real, err := json.Marshal(zzRealize(t, c.Frame))
			if err != nil {
				t.Fatal(err)
			}
			raw = real
		}
		c.Event = zzEvent(t, raw)
	}
	zzvectors.WriteEngine(t, "dion/frames_server.json", zzGenerator,
		[]string{
			"internal/engine/dion/signal.go:236-340 (decodeFrame, decodeSpeakers)",
			"internal/engine/dion/signal_test.go:98-171 (the frames the engine's fake sends)",
			"internal/engine/dion/dion_test.go:146-168 (the fake's pushes and its error frames)",
		},
		struct {
			Note  string         `json:"note"`
			Cases []zzServerCase `json:"cases"`
		}{
			"Server frames and the event decodeFrame makes of each, in the port's words: kind other is a frame decodeFrame " +
				"ignores (an unknown method), dropped a frame it refuses (not JSON, or a known method whose params do not " +
				"decode), connected the notice dialSignal reads itself. A zip-valued field is written decoded, as {\"zip\": <json>}; " +
				"the frame sent is the zip string. The video and switch-on answers are for the server role and are not here.",
			list,
		})
}

// ---- requests_wss.json

type zzWSSFlow struct {
	Flow     string                 `json:"flow"`
	URL      string                 `json:"url"`
	Requests []zzvectors.WireRecord `json:"requests"`
}

var zzWSSRequestID = regexp.MustCompile(`(?i)^(x-request-id: )[0-9a-f-]{36}$`)

func zzWSSServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func zzConnectWSS(t *testing.T, api, token, session string) (string, error) {
	t.Helper()
	client := protect.NewHTTPClient()
	defer client.CloseIdleConnections()
	return (&Session{}).connectWSS(context.Background(), client, api, token, session)
}

func zzWSSRequest(t *testing.T) zzWSSFlow {
	t.Helper()
	srv := zzWSSServer(t, 200, `{"url":"wss://signal.example/ws?token=x"}`)
	wire := zzvectors.NewWire(t, srv.URL)
	url, err := zzConnectWSS(t, wire.URL(), "tok-1", "s-0001")
	if err != nil {
		t.Fatal(err)
	}
	mask := func(s string) string {
		s = strings.ReplaceAll(s, wire.Host(), "<api>")
		return zzWSSRequestID.ReplaceAllString(s, "${1}<uuid4>")
	}
	reqs := zzvectors.Number(zzvectors.WireRecords("connect_wss", "api", wire.Take(), mask))
	if len(reqs) != 1 || reqs[0].Proto != "HTTP/1.1" {
		t.Fatalf("connect/wss: %+v", reqs)
	}
	return zzWSSFlow{Flow: "connect_wss", URL: url, Requests: reqs}
}

type zzHandshake struct {
	Flow string `json:"flow"`
	// Dialled is the URL the engine was given, with <ws> for the listener.
	Dialled string `json:"dialled"`
	Line    string `json:"line"`
	// Headers are the header lines as a set, sorted bytewise: gorilla writes
	// them in map order.
	Headers []string `json:"headers"`
}

func zzHandshakeOf(t *testing.T, flow, suffix string) zzHandshake {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	type head struct {
		line    string
		headers []string
	}
	got := make(chan head, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		in := bufio.NewReader(conn)
		var h head
		for i := 0; ; i++ {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSuffix(line, "\r\n")
			if line == "" {
				break
			}
			if i == 0 {
				h.line = line
			} else {
				h.headers = append(h.headers, line)
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		got <- h
	}()
	host := ln.Addr().String()
	if _, err := dialSignal(context.Background(), "ws://"+host+suffix, nil); err == nil {
		t.Fatal("a refused handshake dialled")
	}
	var h head
	select {
	case h = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("no handshake")
	}
	key := regexp.MustCompile(`(?i)^(sec-websocket-key: ).+$`)
	headers := make([]string, 0, len(h.headers))
	for _, line := range h.headers {
		line = strings.ReplaceAll(line, host, "<ws>")
		line = key.ReplaceAllString(line, "${1}<key>")
		line = zzWSSRequestID.ReplaceAllString(line, "${1}<uuid4>")
		headers = append(headers, line)
	}
	sort.Strings(headers)
	return zzHandshake{Flow: flow, Dialled: "ws://<ws>" + suffix, Line: strings.ReplaceAll(h.line, host, "<ws>"), Headers: headers}
}

func zzWSSRequests(t *testing.T) {
	t.Helper()
	flow := zzWSSRequest(t)
	handshakes := []zzHandshake{
		zzHandshakeOf(t, "handshake_with_a_query", "/ws?token=t"),
		zzHandshakeOf(t, "handshake_without_a_query", "/ws"),
		zzHandshakeOf(t, "handshake_with_its_version", "/ws?token=t&socket_version=2.0"),
	}
	zzvectors.WriteEngine(t, "dion/requests_wss.json", zzGenerator,
		[]string{
			"internal/engine/dion/dion.go:171-203 (connectWSS)",
			"internal/engine/dion/signal.go:155-190 (dialSignal)",
			"internal/protect/protect.go:93-113, 219-229 (the HTTP client, the WebSocket dialer)",
		},
		struct {
			Note       string            `json:"note"`
			Masked     map[string]string `json:"masked"`
			ConnectWSS zzWSSFlow         `json:"connect_wss"`
			Handshakes []zzHandshake     `json:"handshakes"`
		}{
			"connect_wss is the connect/wss call as Go's net/http wrote it on a plain-HTTP loopback connection (header lines " +
				"in wire order, HTTP/1.1; over TLS the client offers h2 too). handshakes are the lines gorilla wrote to a " +
				"plain socket that then refused the upgrade: the request line, and the header lines as a sorted set.",
			map[string]string{
				"<api>":   "the listener's host:port (the Host header)",
				"<ws>":    "the listener's host:port",
				"<key>":   "Sec-WebSocket-Key, 16 random bytes in base64",
				"<uuid4>": "a random version-4 uuid, new on every request",
			},
			flow, handshakes,
		})
}

// ---- refusal_wss.json

type zzWSSRefusal struct {
	Name   string `json:"name"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	// Error is connectWSS's error text, empty when it gave the URL.
	Error string `json:"error"`
}

func zzWSSRefusals(t *testing.T) {
	t.Helper()
	list := []zzWSSRefusal{
		{Name: "403 with a short body", Status: 403, Body: "x"},
		{Name: "401 with no body", Status: 401},
		{Name: "500 with spaces around the body", Status: 500, Body: "  \n busy \t\n"},
		{Name: "403 with a token in the body", Status: 403, Body: `{"code":403,"access_token":"secret-tok"}`},
		{Name: "403 with a bearer in the body", Status: 403, Body: "Bearer abc.def-ghi_jkl== nope"},
		{Name: "403 with a body past the limit", Status: 403, Body: strings.Repeat("a", 600)},
		{Name: "201 is not a success", Status: 201, Body: `{"url":"wss://signal.example/ws"}`},
		{Name: "200 with no url", Status: 200, Body: `{}`},
		{Name: "200 with an empty url", Status: 200, Body: `{"url":""}`},
		{Name: "200 with a null url", Status: 200, Body: `{"url":null}`},
		{Name: "200 with a url", Status: 200, Body: `{"url":"wss://signal.example/ws?token=x"}`},
	}
	for i := range list {
		c := &list[i]
		srv := zzWSSServer(t, c.Status, c.Body)
		url, err := zzConnectWSS(t, srv.URL, "tok-1", "s-0001")
		if err != nil {
			c.Error = err.Error()
		} else if url == "" {
			t.Fatalf("%s: no URL and no error", c.Name)
		}
	}
	zzvectors.WriteEngine(t, "dion/refusal_wss.json", zzGenerator,
		[]string{"internal/engine/dion/dion.go:171-203 (connectWSS)", "internal/protect/protect.go:231-248 (StatusError, redactSensitive)"},
		list)
}
