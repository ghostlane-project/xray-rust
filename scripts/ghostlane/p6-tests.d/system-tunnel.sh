#!/usr/bin/env bash
# system-tunnel.sh <host|windows-report>
#
# A drop-in of p6-ci.sh for the C library and a tunnel that the system made, as
# the phones hand it over (xray_core_serve_tunnel).
#
#   host            on Linux and on a Mac, whose utun is the iPhone's too (it
#                   needs passwordless sudo, which GitHub's runners have): runs
#                   the one test of crates/xray-ffi/tests/tunnel_tests.rs that
#                   makes an interface and routes, as root. Programs that know
#                   of nothing fetch, send and talk in datagrams through the
#                   library's core. On Linux it has a network namespace of its
#                   own. What it prints of speeds is a look, not a measurement.
#   windows-report  nothing: Windows has no such descriptor.
set -uo pipefail
mode="${1:?usage: system-tunnel.sh host|windows-report}"
[ "$mode" = host ] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_TERM_COLOR=never

echo "== system-tunnel: build the library's tests (release)"
test="$(cargo test --locked --release -p xray-ffi --test tunnel_tests --no-run --message-format=json \
    | python3 -I -c '
import json, sys
for line in sys.stdin:
    said = json.loads(line)
    if said.get("executable") and said["target"]["name"] == "tunnel_tests":
        print(said["executable"])')"
[ -x "$test" ] || { echo "FAILED: the test does not build" >&2; exit 1; }

apart=()
[ "$(uname -s)" = Linux ] && apart=(unshare --net sh -c 'ip link set lo up && exec "$@"' sh)
if sudo -n env TUNNEL_MTUS=1500,4064,9000,65535 TUNNEL_MIB=128 ${apart[@]+"${apart[@]}"} \
    "$test" --ignored --nocapture programs_that_know_of_nothing_get_through; then
    echo "ok: a tunnel of the system's own"
    echo "- xray-ffi: a tunnel of the system's own is served." >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
else
    echo "FAILED: a tunnel of the system's own" >&2
    exit 1
fi
