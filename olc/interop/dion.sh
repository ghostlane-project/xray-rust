#!/usr/bin/env bash
# dion.sh --dry
# dion.sh <rust-client-bin|-> <gate|rust|go> [go test flags...]
#
# T2 for the DION carrier: the Rust client against the engine's fakes of a
# DION call (the API, the signalling socket and a pion answerer on loopback).
# No DION service is contacted and no room or account is used. Run it on the
# build box, never on DATA:
#   go-remote.sh olc-dion-rust <repo>/olc/interop bash dion.sh <bin> rust
#
#   --dry the engine at the pin plus the overlay, gofmt, go vet with and
#         without olcrtc_lean over the carrier's packages and the gate, and
#         which of the sets below the overlay holds today; runs no test and
#         needs no client;
#   gate  TestGateRustDionFake (internal/gate/zz_rust_dionfake_test.go): S0-S5
#         over VP8 on the dionfake target, the Go server (engine dion on
#         the overlay's dionfake provider: the engine has no direct
#         credentials for DION) and the client in one forwarding fake call
#         (internal/engine/dionfake), whose hub says what the real call
#         says (a heartbeat every 5 s, no answer to client_stat_zip); with
#         it run the test that holds the room's checks to what they name
#         and the one that holds the client's idle rule to a hub with its
#         heartbeat off (S4 alone, the client drops the quiet socket and
#         joins again; its cell is meant to fail) and the one in which the
#         server's call drops and is rebuilt, and the client must be back
#         with it in 15 s; these two write no report: the gate's directory
#         holds the report of S0-S5 alone;
#   rust  the TestRustDion* tests (internal/engine/dion): the Rust client
#         against the engine's own fake call, one guest: the identity, the
#         join and the subscription to the sharer, the retry after a refusal,
#         and the rejoin after a kick and after the call closes the media;
#   go    the engine's own tests of internal/engine/dion and the forwarding
#         fake's own tests with the Go engine in both roles ("-" for the
#         binary).
# A set whose tests the overlay does not hold yet fails, it does not pass
# empty. Extra flags go to go test; -run=<re> replaces the set's own.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

OLC_CARRIER=dion
OLC_GATE_TARGET=dionfake
OLC_GATE_RUN='^(TestGateRustDionFake|TestGateRustDionFakeWithoutHeartbeat|TestGateRustDionFakeServerRejoins|TestDionRoomFailuresNameWhatARoomSawWrong)$'
OLC_RUST_PKG=./internal/engine/dion
OLC_RUST_RUN='^TestRustDion'
OLC_GO_PKGS=(./internal/engine/dion ./internal/engine/dionfake)
olc_carrier_main "$@"
