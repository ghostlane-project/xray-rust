#!/usr/bin/env bash
# ktalk.sh --dry
# ktalk.sh <rust-client-bin|-> <gate|rust|go> [go test flags...]
#
# T2 for the Kontur Talk carrier: the Rust client against the Go fake of a
# Jitsi Meet room (internal/engine/jitsifake) behind a fake of Kontur Talk's
# guest-session API (internal/engine/ktalkfake: the context, session and room
# calls, then the signalling WebSocket with the session token the guest was
# given). No Kontur Talk deployment is contacted and no real room is used.
# Run it on the build box, never on DATA:
#   go-remote.sh olc-ktalk-rust <repo>/olc/interop bash ktalk.sh <bin> rust
# The binary is olc-client built with the shaped-tls feature.
#
#   --dry the engine at the pin plus the overlay, gofmt, go vet with and
#         without olcrtc_lean over the carrier's packages and the gate, and
#         which of the sets below the overlay holds today; runs no test;
#   gate  TestGateRustKtalkFake (internal/gate/zz_rust_ktalkfake_test.go):
#         S0-S7 over datachannel on the ktalkfake target, the Go
#         server (provider ktalkfake: the engine's own Talk provider on the
#         fake's API) and the client in one room; it also reads the client's
#         log for the room, a JID, stanzas, the space, the token and the
#         conference id;
#   rust  the TestRustKtalk* tests (internal/engine/ktalkfake): the Rust
#         client's three guest calls and its upgrade read against the Go
#         engine's in the same front, a 2 MiB pull and push through the Go
#         server, a new guest for every rejoin, a sequence gap, the server
#         leaving, a stop during a rejoin;
#   go    the engine's own tests of internal/auth/ktalk and
#         internal/engine/jitsi, the baseline the rust ones are read against,
#         and the fake's own tests ("-" for the binary).
# A set whose tests the overlay does not hold yet fails, it does not pass
# empty. Extra flags go to go test; -run=<re> replaces the set's own.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

OLC_CARRIER=ktalk
OLC_GATE_TARGET=ktalkfake
OLC_GATE_RUN='^TestGateRustKtalkFake$'
OLC_RUST_PKG=./internal/engine/ktalkfake
OLC_RUST_RUN='^TestRustKtalk'
OLC_GO_PKGS=(./internal/auth/ktalk ./internal/engine/jitsi ./internal/engine/ktalkfake ./internal/gate)
olc_carrier_main "$@"
