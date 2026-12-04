//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// Golden vectors for the Rust port (olc/olc-ktalk in the xray-rust fork) of the
// Kontur Talk auth provider. An overlay file: regen.sh copies it into a clean
// checkout of the pin. It calls the provider's own functions against the
// package's own fake service (ktalk_test.go) and a small one of its own for the
// statuses; every name is made up and nothing here reaches a real service.

package ktalk

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

const zzGenerator = "internal/auth/ktalk/zz_vectors_test.go"

// zzLinkCase is parseLink's answer: host and room, or the error's class.
type zzLinkCase struct {
	Input string `json:"input"`
	Host  string `json:"host,omitempty"`
	Room  string `json:"room,omitempty"`
	Error string `json:"error,omitempty"`
}

func zzLinks(t *testing.T) {
	t.Helper()
	label := func(n int) string { return strings.Repeat("a", n) }
	room := func(n int) string { return strings.Repeat("r", n) }
	inputs := []string{
		"acme.ktalk.ru/abcdefghijkl",
		"https://acme.ktalk.ru/abcdefghijkl",
		"HTTPS://acme.ktalk.ru/abcdefghijkl",
		"http://acme.ktalk.ru/abcdefghijkl",
		"https://acme.ktalk.ru/abcdefghijkl/",
		"https://acme.ktalk.ru/abcdefghijkl//",
		"https://acme.ktalk.ru/abcdefghijkl?utm_source=x",
		"https://acme.ktalk.ru/abcdefghijkl#top",
		"acme.ktalk.ru/abcdefghijkl?next=https://x",
		"https://acme.ktalk.ru/abcdefghijkl#https://x",
		"https://acme.ktalk.ru:8443/abcdefghijkl",
		"https://user@acme.ktalk.ru/abcdefghijkl",
		"https://user:pw@acme.ktalk.ru/abcdefghijkl",
		"https://ACME.KTalk.RU/abcdefghijkl",
		"https://" + label(1) + ".ktalk.ru/abcdefghijkl",
		"https://" + label(63) + ".ktalk.ru/abcdefghijkl",
		"https://" + label(64) + ".ktalk.ru/abcdefghijkl",
		"https://-acme.ktalk.ru/abcdefghijkl",
		"https://acme-.ktalk.ru/abcdefghijkl",
		"https://acme-2.ktalk.ru/abcdefghijkl",
		"https://acme_x.ktalk.ru/abcdefghijkl",
		"https://a.b.ktalk.ru/abcdefghijkl",
		"https://ktalk.ru/abcdefghijkl",
		"https://acmektalk.ru/abcdefghijkl",
		"https://acme.example.org/abcdefghijkl",
		"https://acme.ktalk.ru.example.org/abcdefghijkl",
		"ftp://acme.ktalk.ru/abcdefghijkl",
		"https://acme.ktalk.ru/" + room(2),
		"https://acme.ktalk.ru/" + room(3),
		"https://acme.ktalk.ru/" + room(64),
		"https://acme.ktalk.ru/" + room(65),
		"https://acme.ktalk.ru/ab_cd-ef",
		"https://acme.ktalk.ru/ab.cd",
		"https://acme.ktalk.ru/abc/def",
		"https://acme.ktalk.ru/",
		"https://acme.ktalk.ru",
		"",
		"   ",
		"  https://acme.ktalk.ru/abcdefghijkl  ",
	}
	out := make([]zzLinkCase, 0, len(inputs))
	for _, in := range inputs {
		host, room, err := parseLink(in)
		c := zzLinkCase{Input: in, Host: host, Room: room}
		switch {
		case err == nil:
		case errors.Is(err, auth.ErrRoomIDRequired):
			c.Error = "required"
		case errors.Is(err, ErrInvalidRoomURL):
			c.Error = "invalid"
		default:
			t.Fatalf("parseLink(%q): %v", in, err)
		}
		out = append(out, c)
	}
	zzvectors.WriteEngine(t, "ktalk/link.json", zzGenerator,
		[]string{"internal/auth/ktalk/ktalk.go (parseLink, roomRE, labelRE)"}, out)
}

// zzHeaders are the header names and values Go set, without the ones net/http
// owns.
func zzHeaders(h http.Header) map[string]string {
	skip := map[string]bool{"Host": true, "Content-Length": true, "Accept-Encoding": true, "Cookie": true}
	out := map[string]string{}
	for k, v := range h {
		if !skip[k] {
			out[k] = strings.Join(v, ",")
		}
	}
	return out
}

type zzRequest struct {
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Header map[string]string `json:"header"`
	// Cookie: the cookie the context answer set came back on this call.
	Cookie bool `json:"cookie"`
	// Body is the JSON body's keys with the shape of each value: a literal,
	// or "re:" and the regular expression a value must match.
	Body map[string]any `json:"body,omitempty"`
}

type zzRequestsFlow struct {
	Flow     string      `json:"flow"`
	Link     string      `json:"link"`
	Name     string      `json:"name"`
	Requests []zzRequest `json:"requests"`
}

func zzRunRequests(t *testing.T, flow, link, name string) zzRequestsFlow {
	t.Helper()
	f := newFake(t, fakeBehavior{})
	if _, err := f.issue(auth.Config{RoomURL: link, Name: name}); err != nil {
		t.Fatalf("%s: %v", flow, err)
	}
	if len(f.calls) != 3 {
		t.Fatalf("%s: %d calls", flow, len(f.calls))
	}
	out := zzRequestsFlow{Flow: flow, Link: link, Name: name}
	for _, c := range f.calls {
		r := zzRequest{Method: c.method, Path: c.path, Header: zzHeaders(c.header), Cookie: c.cookie}
		if c.body != nil {
			r.Body = map[string]any{}
			for k, v := range c.body {
				switch k {
				case "anonymousSecret":
					secret, _ := v.(string)
					if len(secret) != 15 {
						t.Fatalf("%s: secret of %d", flow, len(secret))
					}
					r.Body[k] = "re:^[A-Za-z0-9]{15}$"
				default:
					r.Body[k] = v
				}
			}
		}
		out.Requests = append(out.Requests, r)
	}
	return out
}

func zzRequests(t *testing.T) {
	t.Helper()
	flows := []zzRequestsFlow{
		zzRunRequests(t, "named", "https://acme.ktalk.ru/abcdefghijkl", "n"),
		zzRunRequests(t, "nameless", "acme.ktalk.ru/abcdefghijkl", ""),
		zzRunRequests(t, "room_with_underscore_and_dash", "https://acme.ktalk.ru/Ab_9-Cd", "n"),
	}
	zzvectors.WriteEngine(t, "ktalk/requests.json", zzGenerator,
		[]string{
			"internal/auth/ktalk/ktalk.go (guest: the three calls and their order)",
			"internal/auth/ktalk/api.go (do), identity.go (browserHeaders)",
			"internal/auth/ktalk/ktalk_test.go (the fake service)",
		},
		struct {
			Note  string           `json:"note"`
			Flows []zzRequestsFlow `json:"flows"`
		}{
			"Every request of Provider.Issue as the package's fake service saw it: method, path, the header names " +
				"and values (not Host, Content-Length, Accept-Encoding, Cookie), whether the context answer's cookie " +
				"came back, and the body's keys with the shape of each value. Authorization is on the room call only.",
			flows,
		})
}

// zzService answers each call as the row says; the zero value is a healthy
// space.
type zzService struct {
	contextStatus int
	sessionStatus int
	sessionBody   string
	roomStatus    int
	roomBody      string
}

func (s zzService) handler() http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, status int, body string) {
		if status == 0 {
			status = http.StatusOK
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	mux.HandleFunc("/api/context", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, s.contextStatus, `{}`)
	})
	mux.HandleFunc("/api/authorize/session", func(w http.ResponseWriter, _ *http.Request) {
		body := s.sessionBody
		if body == "" {
			body = `{"token":"` + fakeToken + `","expiresIn":529000}`
		}
		reply(w, s.sessionStatus, body)
	})
	mux.HandleFunc("/api/rooms/", func(w http.ResponseWriter, _ *http.Request) {
		body := s.roomBody
		if body == "" {
			body = `{"roomName":"` + fakeRoom + `","allowAnonymous":true,"conferenceId":"` + fakeConference + `"}`
		}
		reply(w, s.roomStatus, body)
	})
	return mux
}

type zzClass struct {
	Call   string `json:"call"`
	Status int    `json:"status"`
	// Body is what the call answered with.
	Body string `json:"body"`
	// Class is "ok", "guests_refused", "space_unknown" or "unreachable".
	Class string `json:"class"`
	// Text is Issue's error text, with the space and the room withheld as
	// "<space>" and "<room>"; empty when Issue issued credentials.
	Text string `json:"text"`
	// CauseFrom, when set, is the byte offset in Text after which the text is
	// Go's own runtime's (a decoder's message) and not this package's.
	CauseFrom *int `json:"cause_from,omitempty"`
}

func zzClassOf(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrGuestsRefused):
		return "guests_refused"
	case errors.Is(err, ErrSpaceUnknown):
		return "space_unknown"
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	}
	return "other"
}

func zzClasses(t *testing.T) {
	t.Helper()
	const named = `{"errorMessage":"room abcdefghijkl does not exist"}`
	type row struct {
		call   string
		status int
		body   string
	}
	var rows []row
	for _, call := range []string{"context", "session", "room"} {
		for _, st := range []int{302, 400, 401, 403, 404, 408, 425, 429, 500, 503} {
			body := `{"errorMessage":"no"}`
			if st == 404 {
				body = named
			}
			rows = append(rows, row{call, st, body})
		}
	}
	rows = append(rows,
		row{"context", 200, `{}`},
		row{"context", 200, `<html></html>`},
		row{"session", 200, `{"expiresIn":1}`},
		row{"session", 200, `{"token":""}`},
		row{"session", 200, `{"token":"` + strings.Repeat("a", 7) + `"}`},
		row{"session", 200, `{"token":"` + strings.Repeat("a", 8) + `"}`},
		row{"session", 200, `{"token":"` + strings.Repeat("a", 512) + `"}`},
		row{"session", 200, `{"token":"` + strings.Repeat("a", 513) + `"}`},
		row{"session", 200, `{"token":"a b"}`},
		row{"session", 200, `<html></html>`},
		row{"session", 200, `null`},
		row{"room", 200, `{"allowAnonymous":false,"conferenceId":"` + fakeConference + `"}`},
		row{"room", 200, `{"allowAnonymous":true}`},
		row{"room", 200, `{"allowAnonymous":true,"conferenceId":""}`},
		row{"room", 200, `{"conferenceId":"` + fakeConference + `"}`},
		row{"room", 200, `<html></html>`},
	)
	out := make([]zzClass, 0, len(rows))
	for _, r := range rows {
		svc := zzService{}
		switch r.call {
		case "context":
			svc.contextStatus = r.status
		case "session":
			svc.sessionStatus = r.status
			if r.status == 200 {
				svc.sessionBody = r.body
			}
		case "room":
			svc.roomStatus = r.status
			if r.status == 200 {
				svc.roomBody = r.body
			}
		}
		srv := httptest.NewServer(svc.handler())
		_, err := Provider{apiBase: srv.URL}.Issue(context.Background(), auth.Config{RoomURL: fakeLink})
		srv.Close()
		c := zzClass{Call: r.call, Status: r.status, Body: r.body, Class: zzClassOf(err)}
		if c.Class == "other" {
			t.Fatalf("%s %d: %v", r.call, r.status, err)
		}
		if err != nil {
			c.Text = err.Error()
			if strings.Contains(c.Text, "127.0.0.1") || strings.Contains(c.Text, "acme") ||
				strings.Contains(c.Text, fakeRoom) {
				t.Fatalf("%s %d: the text names an address, the space or the room: %q", r.call, r.status, c.Text)
			}
			if i := strings.Index(c.Text, "decode answer: "); i >= 0 {
				from := i + len("decode answer: ")
				c.CauseFrom = &from
			}
		}
		out = append(out, c)
	}
	zzvectors.WriteEngine(t, "ktalk/classes.json", zzGenerator,
		[]string{
			"internal/auth/ktalk/api.go (classify, do)",
			"internal/auth/ktalk/ktalk.go (guest, withhold)",
		}, out)
}

type zzCredentialsCase struct {
	Host       string `json:"host"`
	Token      string `json:"token"`
	Conference string `json:"conference"`
	URL        string `json:"url"`
	TokenOut   string `json:"token_out"`
	Extra      struct {
		Room   string `json:"room"`
		Signal string `json:"signal"`
		Frame  string `json:"frame"`
	} `json:"extra"`
}

func zzCredentials(t *testing.T) {
	t.Helper()
	var out []zzCredentialsCase
	for _, token := range []string{fakeToken, "tok+/=0123456789abcdef"} {
		srv := httptest.NewServer(zzService{sessionBody: `{"token":"` + token + `"}`}.handler())
		creds, err := Provider{apiBase: srv.URL}.Issue(context.Background(), auth.Config{RoomURL: fakeLink})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		c := zzCredentialsCase{Host: fakeHost, Token: token, Conference: fakeConference, URL: creds.URL, TokenOut: creds.Token}
		c.Extra.Room = creds.Extra[CredentialKeyRoom]
		c.Extra.Signal = creds.Extra[CredentialKeySignal]
		c.Extra.Frame = creds.Extra[CredentialKeyFrame]
		if len(creds.Extra) != 3 {
			t.Fatalf("extra: %v", creds.Extra)
		}
		if _, err := url.Parse(c.Extra.Signal); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	zzvectors.WriteEngine(t, "ktalk/credentials.json", zzGenerator,
		[]string{"internal/auth/ktalk/ktalk.go (guest: the credentials)"}, out)
}

func TestZZVectors(t *testing.T) {
	zzLinks(t)
	zzRequests(t)
	zzClasses(t)
	zzCredentials(t)
}
