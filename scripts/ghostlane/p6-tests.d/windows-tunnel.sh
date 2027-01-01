#!/usr/bin/env bash
# windows-tunnel.sh <host|windows-report>
#
# A drop-in of p6-ci.sh for ghostlane-engine and the system's tunnel on
# Windows.
#
#   windows-report  builds the engine (release, with the rooms), puts Wintun's
#                   library beside it (the official signed release, held to its
#                   hash) and runs crates/ghostlane-engine/tests/
#                   windows_tunnel.py: programs that know of no proxy fetch,
#                   send and talk in datagrams through an interface that one
#                   run of the program makes and another serves. GitHub's
#                   runners are administrators, which it needs.
#   host            nothing: netns-tunnel.sh and system-tunnel.sh are Linux's
#                   and the Mac's.
set -uo pipefail
mode="${1:?usage: windows-tunnel.sh host|windows-report}"
[ "$mode" = windows-report ] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_TERM_COLOR=never

WINTUN=https://www.wintun.net/builds/wintun-0.14.1.zip
WINTUN_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

echo "== windows-tunnel: build the engine (release)"
cargo build --locked --release -p ghostlane-engine || exit 1
work="$(mktemp -d)"
cp "${CARGO_TARGET_DIR:-target}/release/ghostlane-engine.exe" "$work/"
curl -fsSL --retry 5 --retry-all-errors -o "$work/wintun.zip" "$WINTUN" || exit 1
echo "$WINTUN_SHA256  $work/wintun.zip" | sha256sum -c - || exit 1
python="$(command -v python3 || command -v python)"
# The runners' Bash has no unzip.
"$python" -I -c 'import pathlib, sys, zipfile
work = pathlib.Path(sys.argv[1])
work.joinpath("wintun.dll").write_bytes(zipfile.ZipFile(work / "wintun.zip").read("wintun/bin/amd64/wintun.dll"))
' "$(cygpath -w "$work")" || exit 1

echo "== windows-tunnel: the engine serves the system's tunnel"
if "$python" -I crates/ghostlane-engine/tests/windows_tunnel.py "$(cygpath -w "$work/ghostlane-engine.exe")"; then
    echo "- ghostlane-engine: the system's tunnel on Windows is served." >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
else
    echo "FAILED: the system's tunnel on Windows" >&2
    exit 1
fi
