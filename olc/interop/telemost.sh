#!/usr/bin/env bash
# telemost.sh --dry
# telemost.sh <rust-client-bin|-> <gate|rust|go> [go test flags...]
#
# T2 for the Telemost carrier: the Rust client against a fake of Telemost's
# SFU that forwards as the real relay does (internal/engine/telemostfake:
# the connection API, the signalling socket and pion peers on loopback). No
# Yandex service is contacted and no room or account is used. Run it on the
# build box, never on DATA:
#   go-remote.sh olc-telemost-rust <repo>/olc/interop bash telemost.sh <bin> rust
#
# The engine must be one whose Goolom says keyframes sparingly. While OLC_PIN
# does not name such a commit, OLC_ENGINE_DIR names a directory that holds the
# engine's tree instead.
#
#   --dry the engine plus the overlay, gofmt, go vet with and without
#         olcrtc_lean over the carrier's packages and the gate, and which of
#         the sets below the overlay holds; runs no test and needs no client;
#   gate  TestGateRustTelemostFake (internal/gate/zz_rust_telemostfake_test.go):
#         S0-S5 over VP8 on the telemostfake target, the Go server (engine
#         goolom on the overlay's telemostfake provider) and the client in one
#         room, and both ends held to saying of few frames that they are
#         keyframes;
#   rust  TestRustTelemost* (internal/engine/telemostfake): the client alone
#         asks the fake's API, joins, beats with keyframes while nobody
#         answers, and rejoins after its socket is lost;
#   go    the engine's own tests of internal/engine/goolom and the fake's,
#         with the Go engine in both roles ("-" for the binary).
# A set whose tests the overlay does not hold yet fails, it does not pass
# empty. Extra flags go to go test; -run=<re> replaces the set's own.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

OLC_CARRIER=telemost
OLC_GATE_TARGET=telemostfake
OLC_GATE_RUN='^(TestGateRustTelemostFake|TestTelemostRoomFailuresNameWhatARoomSawWrong)$'
OLC_RUST_PKG=./internal/engine/telemostfake
OLC_RUST_RUN='^TestRustTelemost'
OLC_GO_PKGS=(./internal/engine/goolom ./internal/engine/telemostfake)
olc_carrier_main "$@"
