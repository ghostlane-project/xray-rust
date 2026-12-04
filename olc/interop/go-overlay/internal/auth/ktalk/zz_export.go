//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the provider's own
// guest path against the API of a fake (internal/engine/ktalkfake), which
// the engine allows tests alone (Provider.apiBase is unexported). Built only
// with the olcrtc_interop tag.

package ktalk

// ZZForBase is the Kontur Talk provider with its three calls sent to base
// (scheme and host) instead of the link's own host. The signalling URL is
// still built on the link's host, as the engine builds it.
func ZZForBase(base string) Provider { return Provider{apiBase: base} }
