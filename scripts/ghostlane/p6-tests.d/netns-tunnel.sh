#!/usr/bin/env bash
# netns-tunnel.sh <host|windows-report>
#
# A drop-in of p6-ci.sh for ghostlane-engine and the system's tunnel on Linux.
#
#   host            on Linux only (the ubuntu leg; it needs passwordless sudo,
#                   which GitHub's ubuntu runners have): builds the engine as
#                   it ships (release, with the rooms and BoringSSL;
#                   netns-escape.sh builds the same) and runs
#                   crates/ghostlane-engine/tests/netns_tunnel.py as root: in
#                   a network namespace, programs that know of no proxy fetch,
#                   send and talk in datagrams through an interface that the
#                   engine takes with no right of its own.
#                   A runner where no namespace can be made fails the step:
#                   it is not skipped. Other systems have nothing to run.
#   windows-report  nothing: the engine serves no tunnel on Windows yet.
set -uo pipefail
mode="${1:?usage: netns-tunnel.sh host|windows-report}"
[ "$mode" = host ] || exit 0
[ "$(uname -s)" = Linux ] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
export CARGO_TERM_COLOR=never

shipped="${CARGO_TARGET_DIR:-target}/release/ghostlane-engine"
bad=0
tunnel="not run"

echo "== netns-tunnel: build the engine as it ships (release), with rooms and BoringSSL"
if ! cargo build --locked --release -p ghostlane-engine --features boring; then
    echo "FAILED: the release engine does not build" >&2
    tunnel="the engine does not build"
    bad=1
fi

if [ "$bad" = 0 ]; then
    echo "== netns-tunnel: the engine serves the system's tunnel"
    if ! sudo -n true; then
        tunnel="no passwordless sudo on this runner: no namespace can be made"
        echo "FAILED: $tunnel" >&2
        bad=1
    elif sudo -n python3 -I crates/ghostlane-engine/tests/netns_tunnel.py "$shipped"; then
        tunnel="every case passed"
        echo "ok: the namespace test"
    else
        tunnel="a case failed: see the log of this job"
        echo "FAILED: the namespace test" >&2
        bad=1
    fi
fi

{
    echo "### ghostlane-engine: the system's tunnel on Linux"
    echo
    echo "- The namespace test, on the release build: $tunnel."
} >> "$summary"
exit "$bad"
