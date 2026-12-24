#!/usr/bin/env bash
# bitrix24.sh --dry
# bitrix24.sh <rust-client-bin|-> <gate|rust|go> [go test flags...]
#
# T2 for the Bitrix24 carrier: the Rust client against the Go fake of a
# conference (internal/engine/bitrix24fake: the portal's three guest calls,
# the load balancer and the media server). No Bitrix24 portal is contacted and
# no real conference is used.
# Run it on the build box, never on DATA:
#   go-remote.sh olc-bitrix24-rust <repo>/olc/interop bash bitrix24.sh <bin> rust
# The binary is olc-client built with the shaped-tls feature.
#
#   --dry the engine at the pin plus the overlay, gofmt, go vet with and
#         without olcrtc_lean over the carrier's packages and the gate, and
#         which of the sets below the overlay holds today; runs no test;
#   gate  TestGateRustBitrix24Fake (internal/gate/zz_rust_bitrix24fake_test.go):
#         S0-S5, S7, S9 and S10 over datachannel on the bitrix24fake target, the Go server
#         (provider bitrix24fake: the engine's own Bitrix24 provider on the
#         fake, as the call's host) and the client as a guest; it also reads
#         the client's log for the portal, the alias, the chat, the
#         conference, tokens, join data and participant ids;
#   rust  the TestRustBitrix24* tests (internal/engine/bitrix24fake): the
#         Rust client's guest calls and its upgrade read against the Go
#         engine's on the same fake, a 2 MiB pull and push through the Go
#         server, a UDP echo over the lossy channel, a new join for every
#         rejoin, a wait for the host, a gone conference, a new server, a stop
#         during a rejoin;
#   go    the engine's own tests of internal/auth/bitrix24 and
#         internal/engine/bitrix24, the baseline the rust ones are read
#         against, and the fake's own tests ("-" for the binary).
# A set whose tests the overlay does not hold yet fails, it does not pass
# empty. Extra flags go to go test; -run=<re> replaces the set's own.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

OLC_CARRIER=bitrix24
OLC_GATE_TARGET=bitrix24fake
OLC_GATE_RUN='^TestGateRustBitrix24Fake$'
OLC_RUST_PKG=./internal/engine/bitrix24fake
OLC_RUST_RUN='^TestRustBitrix24'
OLC_GO_PKGS=(./internal/auth/bitrix24 ./internal/engine/bitrix24 ./internal/engine/bitrix24fake ./internal/gate)
olc_carrier_main "$@"
