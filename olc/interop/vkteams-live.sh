#!/usr/bin/env bash
# vkteams-live.sh <ghostlane-engine-bin> <rooms-file> [go test flags...]
#
# The live leg of the VK Teams carrier: the gate's TestGateRustLive on the
# local target's vkteams pair, run from the build box. The pinned Go server
# joins the room the gate picks from <rooms-file>, and `ghostlane-engine`
# joins it as a guest through the shim the gate drives (olc_engine_client),
# S0-S3 with no Go client in the room. Run it on the build box, never on DATA:
#   go-remote.sh olc-vkteams-live <repo>/olc/interop bash vkteams-live.sh <bin> <rooms-file>
#
# The service asks no repair of a lost packet and marks what it forwards anew,
# so this leg shows what no fake does: that a frame's packets come out of the
# real call as the lane wrote them.
#
# One run is the server's join and the client's, plus a rejoin for any
# reconnect a cell reports: read the count in the log before running it
# again, and look for leftover processes after it. Two parties in one room
# break both runs: the file holds rooms no other run uses, and must be mode
# 600 (refused otherwise). VKTEAMS_LIVE_RUN_NUMBER=<n> picks another line.
#
# <rooms-file> is read here, into OLCRTC_GATE_VKTEAMS_ROOMS, and never echoed.
# ALL output goes through a scrub that replaces each line of the file and each
# room's hash with <room-N>; the scrub's self-test runs first and a failing
# one ends the script before any room is touched.
# VKTEAMS_LIVE_SELFTEST_ONLY=1 runs the self-test and nothing else.
# VKTEAMS_LIVE_RUN overrides the -run pattern; extra arguments go to go test.
# TMPDIR points inside the script's own work directory while go test runs, so
# what a timed-out test leaves behind is removed by the script's trap.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# vkteams_scrub_script <rooms-file> <out>: writes a sed script (mode 600) that
# hides every room named in <rooms-file>, in any letter case (the rules carry
# sed's I flag): each line as it stands, without its scheme, and the room's
# hash alone, which is what the service's answers and the engine's logs name.
vkteams_scrub_script() {
	local file=$1 out=$2 line rest hash n=0
	: >"$out"
	chmod 600 "$out"
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%$'\r'}
		[ -n "$line" ] || continue
		n=$((n + 1))
		rest=${line#*://}
		hash=${rest%%[?#]*}
		hash=${hash%/}
		hash=${hash##*/}
		# Longest forms first.
		printf 's|%s|<room-%d>|gI\n' "$(vkteams_sed_escape "$line")" "$n" >>"$out"
		printf 's|%s|<room-%d>|gI\n' "$(vkteams_sed_escape "$rest")" "$n" >>"$out"
		[ -z "$hash" ] || printf 's|%s|<room-%d>|gI\n' "$(vkteams_sed_escape "$hash")" "$n" >>"$out"
	done <"$file"
}

# vkteams_sed_escape <text>: text safe inside s|...|...| (BRE, delimiter |).
vkteams_sed_escape() {
	printf '%s' "$1" | sed -e 's/[][\.*^$|/&]/\\&/g'
}

# vkteams_run_number: the run number that picks the room of the pool, the first
# unless VKTEAMS_LIVE_RUN_NUMBER says another.
vkteams_run_number() {
	printf '%s' "${VKTEAMS_LIVE_RUN_NUMBER:-0}"
}

# The self-test: a fake rooms file, lines naming its hashes.
vkteams_scrub_selftest() {
	local dir fake script out k
	dir=$(mktemp -d)
	chmod 700 "$dir"
	fake=$dir/rooms
	script=$dir/scrub.sed
	# Entries as a person writes them: a plain link, a bare hash, a link with
	# a query, one with a trailing slash, one in capitals.
	printf '%s\n' 'https://calls.myteam.mail.ru/join/aaaBBB111' 'cccDDD222' \
		'https://calls.myteam.mail.ru/join/eeeFFF333?from=mail' 'https://calls.myteam.mail.ru/join/gggHHH444/' \
		'HTTPS://CALLS.MYTEAM.MAIL.RU/Join/iiiJJJ555' >"$fake"
	vkteams_scrub_script "$fake" "$script"
	out=$(printf '%s\n' 'joined https://calls.myteam.mail.ru/join/aaaBBB111 ok' 'link=aaaBBB111&next' 'second cccDDD222' \
		'q https://calls.myteam.mail.ru/join/eeeFFF333?from=mail and eeeFFF333' \
		't calls.myteam.mail.ru/join/gggHHH444/ and gggHHH444' \
		'c https://calls.myteam.mail.ru/JOIN/IIIjjj555 and iiiJJJ555' | sed -f "$script")
	/bin/rm -rf "$dir"
	case ${out,,} in *aaabbb111* | *cccddd222* | *eeefff333* | *ggghhh444* | *iiijjj555*) olc_die "vkteams-live: the scrub's self-test failed: a hash got through" ;; esac
	for k in 1 2 3 4 5; do
		case $out in *"<room-$k>"*) ;; *) olc_die "vkteams-live: the scrub's self-test failed: no <room-$k>" ;; esac
	done
}

vkteams_scrub_selftest
echo "vkteams-live: the scrub's self-test passed"
[ "${VKTEAMS_LIVE_SELFTEST_ONLY:-}" != 1 ] || exit 0

bin=${1:?usage: vkteams-live.sh <ghostlane-engine-bin> <rooms-file>}
rooms=${2:?usage: vkteams-live.sh <ghostlane-engine-bin> <rooms-file>}
shift 2
[ -r "$rooms" ] || olc_die "vkteams-live: no rooms file"
[ "$(stat -c %a "$rooms")" = 600 ] || olc_die "vkteams-live: the rooms file must be mode 600"

work=$(mktemp -d)
chmod 700 "$work"
trap '/bin/rm -rf "$work"' EXIT
scrub=$work/scrub.sed
vkteams_scrub_script "$rooms" "$scrub"
# The client the gate drives: a shim in front of the shipped engine.
shim=$work/olc-engine-client
olc_engine_client "$bin" "$shim"

engine=$OLC_WORK/engine
olc_prepare "$engine" 2>&1 | sed -f "$scrub"
cd "$engine"

OLCRTC_GATE_VKTEAMS_ROOMS=$(paste -sd, "$rooms")
export OLCRTC_GATE_VKTEAMS_ROOMS
# What a test that times out leaves in its temp directory is removed by the
# trap above, with the rest of $work.
export TMPDIR=$work
set +e
env -u OLCRTC_GATE_LINK -u OLCRTC_GATE_TELEMOST_ROOMS -u OLCRTC_GATE_WBSTREAM_ROOMS \
	-u OLCRTC_GATE_VKCALLS_ROOMS -u OLCRTC_GATE_MTSLINK_ROOMS -u OLCRTC_GATE_MAX_ROOMS \
	-u OLCRTC_GATE_JITSI_HOSTS -u OLCRTC_GATE_WBSTREAM_TOKEN -u OLCRTC_GATE_MAX_KEYS \
	GOFLAGS=-mod=readonly go test -count=1 -timeout 20m -tags "$OLC_GO_TAGS" ./internal/gate \
	-run "${VKTEAMS_LIVE_RUN:-^TestGateRustLive\$}" -v -olcrtc.gate -olcrtc.gate-target=local \
	-olcrtc.gate-providers=vkteams -olcrtc.gate-transports=vp8channel \
	-olcrtc.gate-rust-live -olcrtc.gate-rust-only -olcrtc.gate-rust-live-scenarios=S0,S1,S2,S3 \
	-olcrtc.gate-rust-bin="$shim" -olcrtc.gate-dir="$OLC_WORK/gate-artifacts" \
	-olcrtc.gate-run-number="$(vkteams_run_number)" "$@" 2>&1 |
	sed -f "$scrub" | grep -v '^=== \(RUN\|PAUSE\|CONT\)'
rc=${PIPESTATUS[0]}
set -e
cd "$OLC_INTEROP"
olc_guard "$engine" 2>&1 | sed -f "$scrub" || true
exit "$rc"
