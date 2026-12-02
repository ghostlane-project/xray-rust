#!/usr/bin/env bash
# dion-live.sh <rust-bin> <rooms-file>
#
# T1's live slice (lab branch only): the Go server and a Go control in the
# SECOND room of <rooms-file>, then <rust-bin> (dion-slice, built with
# shaped-tls) as a guest, TestRustDionSliceLive in the overlay's
# internal/engine/dion. Run it on the build box, never on DATA:
#   go-remote.sh olc-dion-live <repo>/olc/interop bash dion-live.sh <bin> <rooms-file>
#
# <rooms-file> is read here, into OLCRTC_GATE_DION_ROOMS, and never echoed. ALL
# output goes through a scrub that replaces each line of the file, each slug in
# it and dion://<slug> with <room-N>; the scrub's self-test runs first and a
# failing one ends the script before any room is touched.
# DION_LIVE_RUN overrides the -run pattern.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# dion_scrub_script <rooms-file> <out>: writes a sed script (mode 600) that
# hides every room named in <rooms-file>.
dion_scrub_script() {
	local file=$1 out=$2 line slug n=0
	: >"$out"
	chmod 600 "$out"
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%$'\r'}
		[ -n "$line" ] || continue
		n=$((n + 1))
		slug=${line##*/event/}
		slug=${slug%%[?#]*}
		slug=${slug%/}
		slug=${slug#dion://}
		# Longest forms first: the line, then dion://<slug>, then the bare slug.
		printf 's|%s|<room-%d>|g\n' "$(dion_sed_escape "$line")" "$n" >>"$out"
		if [ -n "$slug" ]; then
			printf 's|dion://%s|<room-%d>|g\n' "$(dion_sed_escape "$slug")" "$n" >>"$out"
			printf 's|%s|<room-%d>|g\n' "$(dion_sed_escape "$slug")" "$n" >>"$out"
		fi
	done <"$file"
}

# dion_sed_escape <text>: text safe inside s|...|...| (BRE, delimiter |).
dion_sed_escape() {
	printf '%s' "$1" | sed -e 's/[][\.*^$|/&]/\\&/g'
}

# The self-test: a fake rooms file, a line naming its slug.
dion_scrub_selftest() {
	local dir fake script out
	dir=$(mktemp -d)
	chmod 700 "$dir"
	fake=$dir/rooms
	script=$dir/scrub.sed
	printf '%s\n%s\n' 'https://dion.vc/event/abc-def-ghi' 'zzz-yyy-xxx' >"$fake"
	dion_scrub_script "$fake" "$script"
	out=$(printf '%s\n' 'joined https://dion.vc/event/abc-def-ghi ok' 'slug abc-def-ghi again dion://abc-def-ghi' 'second zzz-yyy-xxx' | sed -f "$script")
	/bin/rm -rf "$dir"
	case $out in *abc-def-ghi* | *zzz-yyy-xxx*) olc_die "dion-live: the scrub's self-test failed: a slug got through" ;; esac
	case $out in *'<room-1>'*) ;; *) olc_die "dion-live: the scrub's self-test failed: no <room-1>" ;; esac
	case $out in *'<room-2>'*) ;; *) olc_die "dion-live: the scrub's self-test failed: no <room-2>" ;; esac
}

dion_scrub_selftest
echo "dion-live: the scrub's self-test passed"
[ "${DION_LIVE_SELFTEST_ONLY:-}" != 1 ] || exit 0

bin=${1:?usage: dion-live.sh <rust-bin> <rooms-file>}
rooms=${2:?usage: dion-live.sh <rust-bin> <rooms-file>}
[ -r "$rooms" ] || olc_die "dion-live: no rooms file"

work=$(mktemp -d)
chmod 700 "$work"
trap '/bin/rm -rf "$work"' EXIT
scrub=$work/scrub.sed
dion_scrub_script "$rooms" "$scrub"

engine=$OLC_WORK/engine
olc_prepare "$engine" 2>&1 | sed -f "$scrub"
cd "$engine"

OLCRTC_GATE_DION_ROOMS=$(paste -sd, "$rooms")
export OLCRTC_GATE_DION_ROOMS
OLC_DION_SLICE_BIN=$bin
export OLC_DION_SLICE_BIN
set +e
GOFLAGS=-mod=readonly go test -count=1 -timeout 20m -tags "$OLC_GO_TAGS" ./internal/engine/dion \
	-run "${DION_LIVE_RUN:-^TestRustDionSliceLive\$}" -v 2>&1 | sed -f "$scrub"
rc=${PIPESTATUS[0]}
set -e
cd "$OLC_INTEROP"
olc_guard "$engine" 2>&1 | sed -f "$scrub" || true
exit "$rc"
