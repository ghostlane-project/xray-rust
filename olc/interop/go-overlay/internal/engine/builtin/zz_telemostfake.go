//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): a server built with
// the olcrtc_interop tag knows the "telemostfake" provider, which the gate's
// telemostfake target joins it through. It is the engine's own Telemost
// provider against the API named in the room link it is given, a plain
// http://host:port/j/<id> of the fake (internal/engine/telemostfake).

package builtin

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authTelemostFake "github.com/openlibrecommunity/olcrtc/internal/auth/telemost"
)

// errTelemostFakeRoom is a room link that is no fake's.
var errTelemostFakeRoom = errors.New("telemostfake: the room is http://host:port/j/<id>")

// telemostFake issues guests of the fake call.
type telemostFake struct{}

func (telemostFake) Engine() string { return "goolom" }

func (telemostFake) DefaultServiceURL() string { return "" }

func (telemostFake) Issue(ctx context.Context, cfg auth.Config) (auth.Credentials, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.RoomURL))
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return auth.Credentials{}, errTelemostFakeRoom
	}
	id, ok := strings.CutPrefix(u.Path, "/j/")
	if !ok || id == "" {
		return auth.Credentials{}, errTelemostFakeRoom
	}
	cfg.RoomURL = id
	creds, err := authTelemostFake.At(u.Scheme+"://"+u.Host).Issue(ctx, cfg)
	if err != nil {
		return auth.Credentials{}, fmt.Errorf("telemostfake: %w", err)
	}
	return creds, nil
}

func init() { //nolint:gochecknoinits // a provider registers at load, as the built-in ones do
	register("telemostfake", telemostFake{})
}
