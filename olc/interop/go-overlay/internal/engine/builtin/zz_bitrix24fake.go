//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): a server built with
// the olcrtc_interop tag knows the "bitrix24fake" provider, which the gate's
// bitrix24fake target and the TestRustBitrix24* tests host their call with
// (auth: { provider: bitrix24fake }).
//
// The provider is the engine's own (internal/auth/bitrix24) over an HTTP
// client that sends the made-up portal's and the load balancer's requests to
// the fake, which OLCRTC_BITRIX24FAKE_API names (a plain
// http://127.0.0.1:port), and refuses every other host. It hosts with the
// pair in the file OLCRTC_BITRIX24FAKE_PAIR names: auth.pair_file is the
// configuration's only for the provider "bitrix24". The engine is the real
// one ("bitrix24") and trusts the fake's TLS by SSL_CERT_FILE.

package builtin

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	authBitrix24 "github.com/openlibrecommunity/olcrtc/internal/auth/bitrix24"
	"github.com/openlibrecommunity/olcrtc/internal/engine/bitrix24fake"
)

const (
	bitrix24FakeAPIEnv  = "OLCRTC_BITRIX24FAKE_API"
	bitrix24FakePairEnv = "OLCRTC_BITRIX24FAKE_PAIR"
)

// errBitrix24FakeEnv is a server started without the fake's address and pair.
var errBitrix24FakeEnv = errors.New("bitrix24fake: " + bitrix24FakeAPIEnv + " and " + bitrix24FakePairEnv +
	" name the fake's API and the host's pair file")

// bitrix24Fake hosts calls of the fake service.
type bitrix24Fake struct {
	mu       sync.Mutex
	provider *authBitrix24.Provider
}

func (*bitrix24Fake) Engine() string { return "bitrix24" }

func (*bitrix24Fake) DefaultServiceURL() string { return "" }

func (f *bitrix24Fake) Issue(ctx context.Context, cfg auth.Config) (auth.Credentials, error) {
	api, pair := os.Getenv(bitrix24FakeAPIEnv), os.Getenv(bitrix24FakePairEnv)
	if api == "" || pair == "" {
		return auth.Credentials{}, errBitrix24FakeEnv
	}
	f.mu.Lock()
	if f.provider == nil {
		client, err := bitrix24fake.Client(api)
		if err != nil {
			f.mu.Unlock()
			return auth.Credentials{}, err //nolint:wrapcheck // the fake's own words
		}
		f.provider = authBitrix24.NewWithClient(client)
	}
	provider := f.provider
	f.mu.Unlock()
	cfg.HostPair = auth.HostPair{File: pair}
	return provider.Issue(ctx, cfg) //nolint:wrapcheck // the provider's errors as they are
}

func init() { //nolint:gochecknoinits // a provider registers at load, as the built-in ones do
	register("bitrix24fake", &bitrix24Fake{})
}
