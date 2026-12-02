//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// Golden vectors for the Rust port (olc/olc-dion in the xray-rust fork) of the
// DION auth provider. An overlay file: regen.sh copies it into a clean
// checkout of the pin. It calls the provider's own functions against its own
// API fake (dion_test.go); nothing here reaches the service.

package dion

import (
	"context"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

const zzGenerator = "internal/auth/dion/zz_vectors_test.go"

type zzRoomCase struct {
	Name  string `json:"name"`
	Input string `json:"input"`
	// Slug is ParseRoom's answer, empty when it found none.
	Slug string `json:"slug"`
}

func zzParseRoom(t *testing.T) {
	t.Helper()
	inputs := []struct{ name, in string }{
		{"a bare slug", "abc-def-ghi"},
		{"spaces around a slug", "  abc-def-ghi  "},
		{"a line end around a slug", "\tabc-def-ghi\n"},
		{"the link", "https://dion.vc/event/abc-def-ghi"},
		{"the link with a query", "https://dion.vc/event/abc-def-ghi?showWeb=true"},
		{"the link with a trailing slash", "https://dion.vc/event/abc-def-ghi/"},
		{"the link with a slash and a query", "https://dion.vc/event/abc-def-ghi/?x=1"},
		{"the link with a fragment", "https://dion.vc/event/abc-def-ghi#top"},
		{"the link with an empty query", "https://dion.vc/event/abc-def-ghi?"},
		{"the link with spaces around it", "  https://dion.vc/event/abc-def-ghi \n"},
		{"the dion scheme", "dion://abc-def-ghi"},
		{"the dion scheme with a slash", "dion://abc-def-ghi/"},
		{"the dion scheme with a path", "dion://abc-def-ghi/more"},
		{"the dion scheme with a query", "dion://abc-def-ghi?x=1"},
		{"the dion scheme in capitals", "DION://abc-def-ghi"},
		{"the https scheme in capitals", "HTTPS://dion.vc/event/abc-def-ghi"},
		{"a userinfo before the dion slug", "dion://user@abc-def-ghi"},
		{"a userinfo before the host", "https://user:pw@dion.vc/event/abc-def-ghi"},
		{"a bad userinfo", "https://us er@dion.vc/event/abc-def-ghi"},
		{"a bad escape in a userinfo", "https://u%zz@dion.vc/event/abc-def-ghi"},
		{"an escaped dash in the path", "https://dion.vc/event/abc%2Ddef-ghi"},
		{"an escaped slash in the path", "https://dion.vc/event/abc%2Fdef"},
		{"a bad escape in the path", "https://dion.vc/event/abc-def-ghi%zz"},
		{"a bad escape in the dion path", "dion://abc-def-ghi/%zz"},
		{"a bad escape in the fragment", "https://dion.vc/event/abc-def-ghi#%zz"},
		{"a control byte in the fragment", "https://dion.vc/event/abc-def-ghi#\x01"},
		{"a control byte in the path", "https://dion.vc/event/abc\x01def"},
		{"underscore and capitals", "Abc_Def-9"},
		{"the empty string", ""},
		{"only spaces", "   "},
		{"another host", "https://example.com/x"},
		{"another host with the event path", "https://example.com/event/abc-def-ghi"},
		{"a subdomain of the host", "https://www.dion.vc/event/abc-def-ghi"},
		{"the host in capitals", "https://DION.vc/event/abc-def-ghi"},
		{"the host with a port", "https://dion.vc:443/event/abc-def-ghi"},
		{"the host with an empty port", "https://dion.vc:/event/abc-def-ghi"},
		{"plain http", "http://dion.vc/event/abc-def-ghi"},
		{"no slug after the event path", "https://dion.vc/event/"},
		{"no event path", "https://dion.vc/abc-def-ghi"},
		{"no path", "https://dion.vc"},
		{"no host", "https:///event/abc-def-ghi"},
		{"an event path without its first slash", "https://dion.vc/events/abc-def-ghi"},
		{"two trailing slashes", "https://dion.vc/event/abc-def-ghi//"},
		{"a slash inside", "https://dion.vc/event/abc/def"},
		{"the dion scheme without a slug", "dion://"},
		{"the dion scheme with a port", "dion://abc-def-ghi:80"},
		{"the dion scheme with one slash", "dion:/abc-def-ghi"},
		{"the dion scheme opaque", "dion:abc://x"},
		{"the dion scheme with an escape in the host", "dion://%61bc"},
		{"another scheme", "ftp://abc-def-ghi"},
		{"a scheme with a bad character", "ab c://abc-def-ghi"},
		{"a scheme that starts with a digit", "1dion://abc-def-ghi"},
		{"a space inside", "abc def"},
		{"a slash inside a bare slug", "abc/def"},
		{"a dot inside", "abc.def"},
		{"a non-ASCII letter", "abc-dé-ghi"},
		{"a non-ASCII digit", "abc-٣-ghi"},
		{"a colon", "abc:def"},
		{"a query on a bare slug", "abc-def-ghi?x=1"},
		{"a control byte in a bare slug", "abc\x00def"},
	}
	cases := make([]zzRoomCase, 0, len(inputs))
	for _, in := range inputs {
		cases = append(cases, zzRoomCase{Name: in.name, Input: in.in, Slug: ParseRoom(in.in)})
	}
	zzvectors.WriteEngine(t, "dion/parse_room.json", zzGenerator,
		[]string{"internal/auth/dion/dion.go:77-113 (ParseRoom, validSlug)"}, cases)
}

func zzIdentity(t *testing.T) {
	t.Helper()
	pairs := make([][2]string, 0, len(identity))
	pairs = append(pairs, identity...)
	zzvectors.WriteEngine(t, "dion/identity.json", zzGenerator,
		[]string{"internal/auth/dion/identity.go:12-52 (the web client's identity)"},
		struct {
			WebOrigin string      `json:"web_origin"`
			APIBase   string      `json:"api_base"`
			UserAgent string      `json:"user_agent"`
			Identity  [][2]string `json:"identity"`
		}{webOrigin, apiBase, userAgent, pairs})
}

type zzFlow struct {
	Flow  string `json:"flow"`
	Room  string `json:"room"`
	Name  string `json:"name"`
	Error string `json:"error"`
	// Credentials is empty when Issue refused.
	Credentials *zzCredentials         `json:"credentials"`
	Requests    []zzvectors.WireRecord `json:"requests"`
}

type zzCredentials struct {
	URL   string            `json:"url"`
	Token string            `json:"token"`
	Extra map[string]string `json:"extra"`
}

const (
	zzLookupOK   = `{"id":"ev-0001","slug":"abc-def-ghi"}`
	zzRegisterOK = `{"access_token":"tok-1"}`
)

var zzRequestID = regexp.MustCompile(`(?i)^(x-request-id: )[0-9a-f-]{36}$`)

// zzMask names the API's loopback address and the random request id.
func zzMask(wire *zzvectors.Wire) func(string) string {
	return func(s string) string {
		s = strings.ReplaceAll(s, wire.Host(), "<api>")
		return zzRequestID.ReplaceAllString(s, "${1}<uuid4>")
	}
}

func zzRun(t *testing.T, flow, room, name string, setup func(*fake)) zzFlow {
	t.Helper()
	f, srv := zzSetup(t)
	if setup != nil {
		setup(f)
	}
	wire := zzvectors.NewWire(t, srv.URL)
	mask := zzMask(wire)
	out := zzFlow{Flow: flow, Room: room, Name: name}
	creds, err := Provider{api: wire.URL()}.Issue(context.Background(), auth.Config{RoomURL: room, Name: name})
	if err != nil {
		out.Error = err.Error()
	} else {
		extra := map[string]string{}
		for k, v := range creds.Extra {
			extra[k] = strings.ReplaceAll(v, wire.URL(), "<api-url>")
		}
		out.Credentials = &zzCredentials{URL: creds.URL, Token: creds.Token, Extra: extra}
	}
	out.Requests = zzvectors.Number(zzvectors.WireRecords(flow, "api", wire.Take(), mask))
	for _, r := range out.Requests {
		if r.Proto != "HTTP/1.1" {
			t.Fatalf("%s: %s %s over %s", flow, r.Method, r.Target, r.Proto)
		}
	}
	return out
}

func zzSetup(t *testing.T) (*fake, *httptest.Server) {
	t.Helper()
	f, srv := setup(t)
	f.lookup = reply(200, zzLookupOK)
	f.register = reply(201, zzRegisterOK)
	return f, srv
}

func zzRequests(t *testing.T) {
	t.Helper()
	flows := []zzFlow{
		zzRun(t, "issue", "abc-def-ghi", "n", nil),
		zzRun(t, "issue_nameless", "https://dion.vc/event/abc-def-ghi?showWeb=true", "", nil),
	}
	for _, f := range flows {
		if f.Credentials == nil || len(f.Requests) != 2 {
			t.Fatalf("%s: error %q, %d requests", f.Flow, f.Error, len(f.Requests))
		}
	}
	zzvectors.WriteEngine(t, "dion/requests_api.json", zzGenerator,
		[]string{
			"internal/auth/dion/api.go:44-85 (call: the headers the code sets)",
			"internal/auth/dion/dion.go:41-72 (Issue: the calls and their order)",
			"internal/auth/dion/dion_test.go:48-85 (the API fake)",
			"internal/protect/protect.go:93-113 (the HTTP client)",
		},
		struct {
			Note   string            `json:"note"`
			Masked map[string]string `json:"masked"`
			Flows  []zzFlow          `json:"flows"`
		}{
			"Every request of Provider.Issue as Go's net/http wrote it on a plain-HTTP loopback connection, " +
				"read by a TCP listener in front of the API fake: header lines in wire order, HTTP/1.1. " +
				"Over TLS the client offers h2 too, and h2 keeps no header order between requests; that wire is not here.",
			map[string]string{
				"<api>":     "the listener's host:port (the Host header)",
				"<api-url>": "the listener's http:// URL (Extra's api)",
				"<uuid4>":   "a random version-4 uuid, new on every request",
			},
			flows,
		})
}

type zzReply struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

type zzRefusal struct {
	Name     string  `json:"name"`
	Room     string  `json:"room"`
	Lookup   zzReply `json:"lookup"`
	Register zzReply `json:"register"`
	// Error is Issue's error text, empty when it issued Credentials.
	Error string `json:"error"`
}

func zzRefusals(t *testing.T) {
	t.Helper()
	okLookup := zzReply{200, zzLookupOK}
	okRegister := zzReply{201, zzRegisterOK}
	list := []zzRefusal{
		{Name: "the lookup answers 404", Lookup: zzReply{404, `{"code":404}`}},
		{Name: "the register answers 401", Register: zzReply{401, `{"message":"browser not supported"}`}},
		{Name: "the register answers 500", Register: zzReply{500, "x"}},
		{Name: "the register answers 403 with no body", Register: zzReply{403, ""}},
		{Name: "the lookup answers 500", Lookup: zzReply{500, "down"}},
		{Name: "a refusal that holds a token", Register: zzReply{403, `{"code":403,"access_token":"secret-tok"}`}},
		{Name: "a refusal that holds a bearer", Register: zzReply{401, "Bearer abc.def-ghi_jkl== nope"}},
		{Name: "a refusal that holds a room token and a credentials field",
			Register: zzReply{401, `room-token = "r1", Credentials: c2, token:t3 }`}},
		{Name: "a refusal that holds an access token field in capitals",
			Register: zzReply{401, `{"ACCESS_TOKEN" : "k9", "Token"="m", "tokens": "n"}`}},
		{Name: "a refusal with spaces around it", Register: zzReply{400, "  \n busy \t\n"}},
		{Name: "a refusal longer than the limit", Register: zzReply{400, strings.Repeat("a", 600)}},
		{Name: "a refusal cut inside a token", Register: zzReply{400, strings.Repeat("a", 500) + ` token: abcdefghij`}},
		{Name: "the lookup finds no event id", Lookup: zzReply{200, `{"slug":"abc-def-ghi"}`}},
		{Name: "the lookup answers null", Lookup: zzReply{200, `null`}},
		{Name: "the register gives no token", Register: zzReply{201, `{}`}},
		{Name: "the register answers 200", Register: zzReply{200, zzRegisterOK}},
		{Name: "the register answers 200 with trailing words", Register: zzReply{200, zzRegisterOK + " trailing"}},
	}
	for i := range list {
		r := &list[i]
		r.Room = "abc-def-ghi"
		if r.Lookup.Status == 0 {
			r.Lookup = okLookup
		}
		if r.Register.Status == 0 {
			r.Register = okRegister
		}
		lookup, register := r.Lookup, r.Register
		f := zzRun(t, r.Name, r.Room, "n", func(f *fake) {
			f.lookup = reply(lookup.Status, lookup.Body)
			f.register = reply(register.Status, register.Body)
		})
		r.Error = f.Error
		issued := f.Credentials != nil
		if issued != strings.Contains(r.Name, "answers 200") {
			t.Fatalf("%s: issued=%v error=%q", r.Name, issued, r.Error)
		}
	}
	// A room that parses to nothing sends nothing.
	f := zzRun(t, "no room", "https://example.com/x", "n", nil)
	if f.Credentials != nil || len(f.Requests) != 0 {
		t.Fatalf("no room: %+v", f)
	}
	list = append(list, zzRefusal{Name: "no room", Room: "https://example.com/x", Lookup: okLookup, Register: okRegister, Error: f.Error})
	zzvectors.WriteEngine(t, "dion/refusal_text.json", zzGenerator,
		[]string{
			"internal/auth/dion/api.go:44-85 (call), 88-113 (lookup, registerGuest)",
			"internal/protect/protect.go:231-248 (StatusError, redactSensitive)",
		}, list)
}

func TestZZVectors(t *testing.T) {
	zzParseRoom(t)
	zzIdentity(t)
	zzRequests(t)
	zzRefusals(t)
}
