//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the fake of Kontur
// Talk's guest-session API held to the Go engine at the pin. A fake that the
// engine's own provider cannot pass proves nothing about the Rust client.
// Every name is made up; nothing here reaches a real service.

package ktalkfake

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authKtalk "github.com/openlibrecommunity/olcrtc/internal/auth/ktalk"
	"github.com/openlibrecommunity/olcrtc/internal/engine/jitsifake"
)

func startFront(t *testing.T) *Front {
	t.Helper()
	hub, err := jitsifake.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.Close)
	return NewFront(hub)
}

// goGuest is the Go provider's guest path against the front.
func goGuest(f *Front, link string) (auth.Credentials, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return authKtalk.ZZForBase(f.Base()).Issue(ctx, auth.Config{RoomURL: link, Name: "olcrtc"})
}

func TestConferenceNamesAreTheServicesShape(t *testing.T) {
	if got := ConferenceOf(Room); got != Conference || len(got) != len(Room)+1+64 {
		t.Errorf("the made-up room's conference is %q", got)
	}
	other := ConferenceOf("mnopqrstuvwx")
	if !strings.HasPrefix(other, "mnopqrstuvwx_") || len(other) != len("mnopqrstuvwx")+1+64 {
		t.Errorf("another room's conference is %q", other)
	}
	if ConferenceOf("mnopqrstuvwx") != other || ConferenceOf("mnopqrstuvwy") == other {
		t.Error("a conference id is not the room's own")
	}
	for _, c := range []string{Conference, other, ConferenceOf("ab_cd-ef")} {
		if roomOf(c) == "" || ConferenceOf(roomOf(c)) != c {
			t.Errorf("roomOf(%q) = %q", c, roomOf(c))
		}
	}
	for _, c := range []string{"", Room, Room + "_" + strings.Repeat("0", 64), "x" + Conference[1:]} {
		if c == Conference {
			continue
		}
		if roomOf(c) != "" {
			t.Errorf("roomOf(%q) = %q, want none", c, roomOf(c))
		}
	}
}

func TestGoKtalkFrontIssuesTheProvidersGuest(t *testing.T) {
	f := startFront(t)
	creds, err := goGuest(f, Link)
	if err != nil {
		t.Fatal(err)
	}
	if creds.URL != Host || creds.Extra[authKtalk.CredentialKeyRoom] != Conference ||
		creds.Extra[authKtalk.CredentialKeyFrame] != authKtalk.FrameSequenced {
		t.Errorf("credentials %+v", creds.Extra)
	}
	if want := "wss://" + Host + SignalPath + "?sessionToken=" + creds.Token; creds.Extra[authKtalk.CredentialKeySignal] != want {
		t.Error("the signalling URL is not built on the link's host with the token")
	}
	var calls []Call
	for _, r := range f.Requests() {
		calls = append(calls, r.Call)
		if r.Status != http.StatusOK {
			t.Errorf("%s answered %d", r.Call, r.Status)
		}
	}
	if len(calls) != 3 || calls[0] != CallContext || calls[1] != CallSession || calls[2] != CallRoom {
		t.Errorf("the provider's calls were %v, want context, session, room", calls)
	}
	if tokens := f.Tokens(); len(tokens) != 1 || tokens[0] != creds.Token {
		t.Error("the token the front issued is not the one the provider got")
	}
	// Another room: its own conference id.
	other, err := goGuest(f, "https://"+Host+"/mnopqrstuvwx")
	if err != nil {
		t.Fatal(err)
	}
	if other.Extra[authKtalk.CredentialKeyRoom] != ConferenceOf("mnopqrstuvwx") || other.Token == creds.Token {
		t.Error("another room did not get its own conference and a fresh token")
	}
}

func TestKtalkFrontAnswersTheClassesTheProviderReads(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*Front)
		want  error
	}{
		{"context 404", func(f *Front) { f.Status(CallContext, http.StatusNotFound) }, authKtalk.ErrSpaceUnknown},
		{"session 403", func(f *Front) { f.Status(CallSession, http.StatusForbidden) }, authKtalk.ErrGuestsRefused},
		{"room 404", func(f *Front) { f.Status(CallRoom, http.StatusNotFound) }, authKtalk.ErrGuestsRefused},
		{"room 503", func(f *Front) { f.Status(CallRoom, http.StatusServiceUnavailable) }, authKtalk.ErrUnreachable},
		{"anonymous denied", func(f *Front) { f.DenyAnonymous(true) }, authKtalk.ErrGuestsRefused},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := startFront(t)
			c.setup(f)
			if _, err := goGuest(f, Link); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestKtalkFrontChecksWhatAGuestSends(t *testing.T) {
	f := startFront(t)
	do := func(method, path, body string, header map[string]string) int {
		req, err := http.NewRequest(method, f.Base()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	good := `{"name":"n","anonymousSecret":"abcdefghijklmno","consentOnCreate":true}`
	json := map[string]string{"Content-Type": "application/json"}
	if got := do(http.MethodPost, PathSession, good, json); got != http.StatusBadRequest {
		t.Errorf("a session call with no cookie answered %d", got)
	}
	resp, err := http.Get(f.Base() + PathContext)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookie := resp.Header.Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "sid=") {
		t.Fatalf("the context call set no cookie: %q", cookie)
	}
	withCookie := map[string]string{"Content-Type": "application/json", "Cookie": strings.SplitN(cookie, ";", 2)[0]}
	for name, body := range map[string]string{
		"a short secret": `{"name":"n","anonymousSecret":"abc","consentOnCreate":true}`,
		"an extra key":   `{"name":"n","anonymousSecret":"abcdefghijklmno","consentOnCreate":true,"x":1}`,
		"no consent":     `{"name":"n","anonymousSecret":"abcdefghijklmno","consentOnCreate":false}`,
		"not JSON":       `name=n`,
	} {
		if got := do(http.MethodPost, PathSession, body, withCookie); got != http.StatusBadRequest {
			t.Errorf("%s: answered %d", name, got)
		}
	}
	if got := do(http.MethodPost, PathSession, good, map[string]string{"Cookie": withCookie["Cookie"]}); got != http.StatusBadRequest {
		t.Errorf("a session call that is not JSON answered %d", got)
	}
	if got := do(http.MethodPost, PathSession, good, withCookie); got != http.StatusOK {
		t.Errorf("a good session call answered %d", got)
	}
	if got := do(http.MethodGet, PathRooms+Room, "", map[string]string{"Authorization": "Session tok-not-issued0000"}); got != http.StatusUnauthorized {
		t.Errorf("a room call with a token the front never issued answered %d", got)
	}
	if got := do(http.MethodGet, PathRooms+Room, "", nil); got != http.StatusUnauthorized {
		t.Errorf("a room call with no authorization answered %d", got)
	}
	token := f.Tokens()[0]
	if got := do(http.MethodGet, PathRooms+Room, "", map[string]string{"Authorization": "Session " + token}); got != http.StatusOK {
		t.Errorf("a room call with its token answered %d", got)
	}
	if got := do(http.MethodGet, SignalPath+"?sessionToken=tok-not-issued0000&room="+Conference, "", nil); got != http.StatusUnauthorized {
		t.Errorf("a WebSocket with a token the front never issued answered %d", got)
	}
	if got := do(http.MethodGet, SignalPath+"?sessionToken="+token+"&room=x", "", nil); got != http.StatusNotFound {
		t.Errorf("a WebSocket for a conference that is none of the front's answered %d", got)
	}
}

func TestKtalkFrontSingleUseTokensOpenOneWebSocket(t *testing.T) {
	f := startFront(t)
	f.SingleUseTokens(true)
	creds, err := goGuest(f, Link)
	if err != nil {
		t.Fatal(err)
	}
	get := func() int {
		resp, err := http.Get(f.Base() + SignalPath + "?sessionToken=" + creds.Token + "&room=" + Conference)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(); got == http.StatusUnauthorized {
		t.Error("the first upgrade with a fresh token was refused")
	}
	if got := get(); got != http.StatusUnauthorized {
		t.Errorf("the second upgrade with the same token answered %d, want 401", got)
	}
	f.SingleUseTokens(false)
	if got := get(); got == http.StatusUnauthorized {
		t.Error("with the switch off a token is refused")
	}
}

func TestKtalkFrontHoldsTheSessionCallUntilReleased(t *testing.T) {
	f := startFront(t)
	f.HoldSession(true)
	done := make(chan error, 1)
	go func() {
		_, err := goGuest(f, Link)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the guest was issued while the session call was held: %v", err)
	case <-time.After(700 * time.Millisecond):
	}
	if n := f.Count(CallSession); n != 0 {
		t.Errorf("%d session calls answered while held", n)
	}
	f.HoldSession(false)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the guest was not issued after the release")
	}
}
