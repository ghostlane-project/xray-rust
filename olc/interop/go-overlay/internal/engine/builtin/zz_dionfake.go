//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).
//
// An overlay file (olc/interop in the xray-rust fork): a server built with
// the olcrtc_interop tag knows the "dionfake" provider, which the gate's
// dionfake target joins it through (auth: { provider: dionfake }).
//
// The DION engine has no direct-credentials path: its session needs the
// event id the provider's lookup returns, and the provider's API is a
// constant (https://api.dion.vc). So the Go server of the gate's fake call
// cannot be given the fake's address any way the engine allows. This
// provider is the engine's own (internal/auth/dion: lookup, guest, the same
// identity headers) against the API named in the room link it is given, a
// plain http://host:port/event/<slug> of the fake (internal/engine/dionfake),
// and hands the engine what the real provider would, the fake's API as
// Extra["api"]. The engine is the real one ("dion"); only the credentials
// come from elsewhere.

package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authDion "github.com/openlibrecommunity/olcrtc/internal/auth/dion"
)

// errDionFakeRoom is a room link that is no fake's.
var errDionFakeRoom = errors.New("dionfake: the room is http://host:port/event/<slug>")

// dionFake issues guests of the fake call.
type dionFake struct{}

func (dionFake) Engine() string { return "dion" }

func (dionFake) DefaultServiceURL() string { return "" }

func (dionFake) Issue(ctx context.Context, cfg auth.Config) (auth.Credentials, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.RoomURL))
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return auth.Credentials{}, errDionFakeRoom
	}
	slug, ok := strings.CutPrefix(u.Path, "/event/")
	if !ok || slug == "" {
		return auth.Credentials{}, errDionFakeRoom
	}
	api := u.Scheme + "://" + u.Host
	var event struct {
		ID string `json:"id"`
	}
	if err := dionFakeCall(ctx, http.MethodGet, api+"/conference/v1/events/slug/"+url.PathEscape(slug), nil, &event); err != nil {
		return auth.Credentials{}, err
	}
	name := cfg.Name
	if name == "" {
		name = "Guest"
	}
	var guest struct {
		AccessToken string `json:"access_token"`
	}
	body := map[string]string{"event_id": event.ID, "name": name}
	if err := dionFakeCall(ctx, http.MethodPost, api+"/platform/v1/users/register/guest", body, &guest); err != nil {
		return auth.Credentials{}, err
	}
	return auth.Credentials{
		URL:   "https://dion.vc/event/" + slug,
		Token: guest.AccessToken,
		Extra: map[string]string{"event_id": event.ID, "slug": slug, "api": api},
	}, nil
}

// dionFakeCall is one request with the web client's identity; a status other
// than 200 and 201 is an error that names the status alone.
func dionFakeCall(ctx context.Context, method, target string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("dionfake: encode: %w", err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return fmt.Errorf("dionfake: build request: %w", err)
	}
	authDion.Headers(req.Header)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("dionfake: request: %w", errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("dionfake: status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("dionfake: decode: %w", err)
	}
	return nil
}

func init() { //nolint:gochecknoinits // a provider registers at load, as the built-in ones do
	register("dionfake", dionFake{})
}
