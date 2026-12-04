//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): a server built with
// the olcrtc_interop tag knows the "ktalkfake" provider, which the gate's
// ktalkfake target and the TestRustKtalk* tests join it through
// (auth: { provider: ktalkfake }).
//
// A Kontur Talk room link names the space's host, and the engine's provider
// never lets a test name another (its API base is unexported). This
// provider is the engine's own (internal/auth/ktalk, ZZForBase) with its
// three calls sent to the fake's API, which OLCRTC_KTALKFAKE_API names (a
// plain http://host:port); the signalling URL it returns keeps its path and
// query and takes its scheme and host from the fake's TLS address,
// OLCRTC_KTALKFAKE_TLS (host:port), whose certificate the server trusts by
// SSL_CERT_FILE. The engine is the real one ("jitsi"); only the credentials
// come from elsewhere.

package builtin

import (
	"context"
	"errors"
	"net/url"
	"os"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authKtalk "github.com/openlibrecommunity/olcrtc/internal/auth/ktalk"
)

const (
	ktalkFakeAPIEnv = "OLCRTC_KTALKFAKE_API"
	ktalkFakeTLSEnv = "OLCRTC_KTALKFAKE_TLS"
)

// errKtalkFakeEnv is a server started without the fake's addresses.
var errKtalkFakeEnv = errors.New("ktalkfake: " + ktalkFakeAPIEnv + " and " + ktalkFakeTLSEnv + " name the fake's API and TLS address")

// ktalkFake issues guests of the fake service.
type ktalkFake struct{}

func (ktalkFake) Engine() string { return "jitsi" }

func (ktalkFake) DefaultServiceURL() string { return "" }

func (ktalkFake) Issue(ctx context.Context, cfg auth.Config) (auth.Credentials, error) {
	api, tls := os.Getenv(ktalkFakeAPIEnv), os.Getenv(ktalkFakeTLSEnv)
	if api == "" || tls == "" {
		return auth.Credentials{}, errKtalkFakeEnv
	}
	creds, err := authKtalk.ZZForBase(api).Issue(ctx, cfg)
	if err != nil {
		return auth.Credentials{}, err
	}
	u, err := url.Parse(creds.Extra[authKtalk.CredentialKeySignal])
	if err != nil {
		return auth.Credentials{}, errKtalkFakeEnv
	}
	u.Scheme, u.Host = "wss", tls
	creds.Extra[authKtalk.CredentialKeySignal] = u.String()
	return creds, nil
}

func init() { //nolint:gochecknoinits // a provider registers at load, as the built-in ones do
	register("ktalkfake", ktalkFake{})
}
