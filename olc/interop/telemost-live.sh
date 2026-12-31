#!/usr/bin/env bash
# telemost-live.sh <ghostlane-engine-bin> <rooms-file>
#
# The live leg of the Telemost carrier: the gate's TestGateRustLive on the
# local target's Telemost pair, run from the build box. The Go server joins
# the room the gate picks from <rooms-file> (a pool of two, nothing else uses
# them), and the shipped client, `ghostlane-engine` built with the boring
# feature, joins it as a guest through the shim the gate drives
# (olc_engine_client), S0-S3 with no Go client in the room. Run it on the
# build box, never on DATA:
#   go-remote.sh olc-telemost-live <repo>/olc/interop bash telemost-live.sh <bin> <rooms-file>
# While OLC_PIN lacks the Go side's keyframe changes, OLC_ENGINE_DIR names a
# directory with the engine's tree (lib.sh).
#
# One run is the server's join and the client's, plus a rejoin for any
# reconnect a cell reports: read the count in the log before running it
# again, and look for leftover processes after it.
#
# The rooms: the file holds the pool (two rooms). The app's release gate takes
# the FIRST room (run number 0), so a hand run takes the SECOND by default
# (-olcrtc.gate-run-number=1); TELEMOST_LIVE_RUN_NUMBER=<n> picks another.
# Two parties in one room break both runs: look at the release gate before a
# run. The file must be mode 600 (refused otherwise).
#
# <rooms-file> is read here, into OLCRTC_GATE_TELEMOST_ROOMS, and never echoed.
# ALL output goes through a scrub that replaces each line of the file and each
# room id in it with <room-N>; the scrub's self-test runs first and a failing
# one ends the script before any room is touched.
# TELEMOST_LIVE_SELFTEST_ONLY=1 runs the self-test and nothing else.
# TELEMOST_LIVE_RUN overrides the -run pattern; extra arguments go to go test.
# TMPDIR points inside the script's own work directory while go test runs, so
# what a timed-out test leaves behind (its room and key files) is removed by
# the script's trap.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# telemost_scrub_script <rooms-file> <out>: writes a sed script (mode 600) that
# hides every room named in <rooms-file>, in any letter case (the rules carry
# sed's I flag, and the link is split on /event/ in any case).
telemost_scrub_script() {
	local file=$1 out=$2 line slug lower prefix n=0
	: >"$out"
	chmod 600 "$out"
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%$'\r'}
		[ -n "$line" ] || continue
		n=$((n + 1))
		slug=$line
		lower=${line,,}
		if [[ $lower == */j/* ]]; then
			# The last /j/, whatever its case.
			prefix=${lower%/j/*}
			slug=${line:$((${#prefix} + 3))}
		fi
		slug=${slug%%[?#]*}
		slug=${slug%/}
		# Longest forms first: the line, then the bare id.
		printf 's|%s|<room-%d>|gI\n' "$(telemost_sed_escape "$line")" "$n" >>"$out"
		[ -z "$slug" ] || printf 's|%s|<room-%d>|gI\n' "$(telemost_sed_escape "$slug")" "$n" >>"$out"
	done <"$file"
}

# telemost_sed_escape <text>: text safe inside s|...|...| (BRE, delimiter |).
telemost_sed_escape() {
	printf '%s' "$1" | sed -e 's/[][\.*^$|/&]/\\&/g'
}

# telemost_run_number: the run number that picks the room of the pool: the
# SECOND (1) unless TELEMOST_LIVE_RUN_NUMBER says another; the app's release gate
# takes the first.
telemost_run_number() {
	printf '%s' "${TELEMOST_LIVE_RUN_NUMBER:-1}"
}

# The self-test: a fake rooms file, a line naming its slug.
telemost_scrub_selftest() {
	local dir fake script out
	dir=$(mktemp -d)
	chmod 700 "$dir"
	fake=$dir/rooms
	script=$dir/scrub.sed
	# Entries as a person writes them: a plain link, a bare slug, a link with
	# a query, one with a trailing slash, one in capitals.
	printf '%s\n' 'https://telemost.yandex.ru/j/11112222333344' '55556666777788' \
		'https://telemost.yandex.ru/j/99990000111122?utm=1' 'https://telemost.yandex.ru/j/33334444555566/' \
		'HTTPS://TELEMOST.YANDEX.RU/J/AbCdEf77778888' >"$fake"
	telemost_scrub_script "$fake" "$script"
	out=$(printf '%s\n' 'joined https://telemost.yandex.ru/j/11112222333344 ok' 'id 11112222333344 again' 'second 55556666777788' \
		'q https://telemost.yandex.ru/j/99990000111122?utm=1 and 99990000111122' \
		't https://telemost.yandex.ru/j/33334444555566/ and 33334444555566' \
		'c https://telemost.yandex.ru/j/abcdef77778888 and ABCDEF77778888' | sed -f "$script")
	/bin/rm -rf "$dir"
	case ${out,,} in *11112222333344* | *55556666777788* | *99990000111122* | *33334444555566* | *abcdef77778888*) olc_die "telemost-live: the scrub's self-test failed: a room got through" ;; esac
	local k
	for k in 1 2 3 4 5; do
		case $out in *"<room-$k>"*) ;; *) olc_die "telemost-live: the scrub's self-test failed: no <room-$k>" ;; esac
	done
}

# The hand run takes the second room unless told otherwise.
telemost_run_number_selftest() {
	(unset TELEMOST_LIVE_RUN_NUMBER; [ "$(telemost_run_number)" = 1 ]) || olc_die "telemost-live: the default run number is not the second room's"
	(TELEMOST_LIVE_RUN_NUMBER=0; [ "$(telemost_run_number)" = 0 ]) || olc_die "telemost-live: TELEMOST_LIVE_RUN_NUMBER is not read"
}

telemost_scrub_selftest
telemost_run_number_selftest
echo "telemost-live: the scrub's self-test passed"
[ "${TELEMOST_LIVE_SELFTEST_ONLY:-}" != 1 ] || exit 0

bin=${1:?usage: telemost-live.sh <ghostlane-engine-bin> <rooms-file>}
rooms=${2:?usage: telemost-live.sh <ghostlane-engine-bin> <rooms-file>}
shift 2
[ -r "$rooms" ] || olc_die "telemost-live: no rooms file"
[ "$(stat -c %a "$rooms")" = 600 ] || olc_die "telemost-live: the rooms file must be mode 600"

work=$(mktemp -d)
chmod 700 "$work"
trap '/bin/rm -rf "$work"' EXIT
scrub=$work/scrub.sed
telemost_scrub_script "$rooms" "$scrub"
# The client the gate drives: a shim in front of the shipped engine.
shim=$work/olc-engine-client
olc_engine_client "$bin" "$shim"

engine=$OLC_WORK/engine
olc_prepare "$engine" 2>&1 | sed -f "$scrub"
cd "$engine"

OLCRTC_GATE_TELEMOST_ROOMS=$(paste -sd, "$rooms")
export OLCRTC_GATE_TELEMOST_ROOMS
# What a test that times out leaves in its temp directory is removed by the
# trap above, with the rest of $work.
export TMPDIR=$work
set +e
env -u OLCRTC_GATE_LINK -u OLCRTC_GATE_DION_ROOMS -u OLCRTC_GATE_WBSTREAM_ROOMS \
	-u OLCRTC_GATE_VKCALLS_ROOMS -u OLCRTC_GATE_MTSLINK_ROOMS -u OLCRTC_GATE_MAX_ROOMS \
	-u OLCRTC_GATE_JITSI_HOSTS -u OLCRTC_GATE_WBSTREAM_TOKEN -u OLCRTC_GATE_MAX_KEYS \
	GOFLAGS=-mod=readonly go test -count=1 -timeout 20m -tags "$OLC_GO_TAGS" ./internal/gate \
	-run "${TELEMOST_LIVE_RUN:-^TestGateRustLive\$}" -v -olcrtc.gate -olcrtc.gate-target=local \
	-olcrtc.gate-providers=telemost -olcrtc.gate-transports=vp8channel \
	-olcrtc.gate-rust-live -olcrtc.gate-rust-only -olcrtc.gate-rust-live-scenarios=S0,S1,S2,S3 \
	-olcrtc.gate-rust-bin="$shim" -olcrtc.gate-dir="$OLC_WORK/gate-artifacts" \
	-olcrtc.gate-run-number="$(telemost_run_number)" "$@" 2>&1 |
	sed -f "$scrub" | grep -v '^=== \(RUN\|PAUSE\|CONT\)'
rc=${PIPESTATUS[0]}
set -e
cd "$OLC_INTEROP"
olc_guard "$engine" 2>&1 | sed -f "$scrub" || true
exit "$rc"
