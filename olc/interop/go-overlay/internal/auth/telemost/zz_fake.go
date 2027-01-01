//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the Telemost provider
// against another API base, which only the overlay's "telemostfake" provider
// asks for.

package telemost

// At is the provider asking the API at base.
func At(base string) Provider { return Provider{apiBase: base} }
