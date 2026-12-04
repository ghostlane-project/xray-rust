#!/usr/bin/env bash
# ktalk-live.sh --self-test
# ktalk-live.sh <ghostlane-engine-bin> <rooms-file> [restart] [go test flags...]
#
# The live leg of the Kontur Talk carrier: the gate's TestGateRustLive on the
# local target's ktalk pair, run from the build box. The pinned Go server
# joins the room the gate takes from <rooms-file> (its first line: a pool of
# one, nothing else uses it), and the shipped client, `ghostlane-engine` built
# with the boring feature, joins it as a guest through the shim the gate
# drives (olc_engine_client), S0, S1, S2, S3 with no Go client in the room,
# and S8R, the relay cell with the Rust client as its relay client. Run it on
# the build box, never on DATA:
#   go-remote.sh olc-ktalk-live <repo>/olc/interop bash ktalk-live.sh <bin> <rooms-file>
#   go-remote.sh olc-ktalk-live <repo>/olc/interop bash ktalk-live.sh <bin> <rooms-file> restart
#
# S8R needs a second client: the relay-only hook is a test feature, and the
# gate's other cells run the build that ships. RELAY_ENGINE_BIN names a
# `ghostlane-engine` built with --features ice-test-relay (and boring); the
# script makes a second shim from it and hands it to the gate as
# -olcrtc.gate-rust-relay-bin. Without it the script ends before any room is
# touched. A `restart` run does not use it.
#
# restart runs TestRustKtalkLiveRestart instead (internal/gate/
# zz_rust_ktalk_restart_test.go): the Go server and the Rust client in the
# room, a 1 MiB pull, the server stopped and a new one in the same room, the
# client's next whole pull within 15 s, three times, and the client's log says
# why it rejoined each time.
#
# One run joins the service for the server's join, the client's, and a rejoin
# for any reconnect a cell reports (S8R adds a second client join): read the
# count in the log before running it again, and look for leftover processes
# after it. Two parties in one room break both runs: the file holds a room no
# other run uses (the engine's CI takes line 1 of its own file, the app's gate
# its own lines). The file must be mode 600 (refused otherwise).
#
# <rooms-file> is read here, its first line into OLCRTC_GATE_KTALK_ROOMS, and
# never echoed. ALL output goes through a scrub: the gate's three Talk
# patterns (internal/gate/scrub.go: sessionToken=..., Authorization: Session
# ..., <room>_<64 hex>), then each line of the file, its host, its room and its
# label, in any letter case, as <room-N>, <space-N> and <label-N>. The scrub's
# self-test runs first, and a failing one ends the script before any room is
# touched. --self-test (or KTALK_LIVE_SELFTEST_ONLY=1) runs it and nothing
# else, and says "scrub ok".
# KTALK_LIVE_RUN overrides the -run pattern; extra arguments go to go test.
# TMPDIR points inside the script's own work directory while go test runs, so
# what a timed-out test leaves behind is removed by the script's trap.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# ktalk_sed_escape <text>: text safe inside s|...|...| (BRE, delimiter |).
ktalk_sed_escape() {
	printf '%s' "$1" | sed -e 's/[][\.*^$|/&]/\\&/g'
}

# ktalk_fixed_script <out>: the gate's three Talk patterns, as an ERE sed
# script (mode 600), applied before the file's own lines.
ktalk_fixed_script() {
	local out=$1
	: >"$out"
	chmod 600 "$out"
	cat >>"$out" <<'SED'
s/sessionToken=[^&[:space:]"'<>]+/sessionToken=<room>/g
s/(authorization:[[:space:]]*session[[:space:]]+)[A-Za-z0-9._~+\/=-]{8,}/\1<room>/gI
s/[A-Za-z0-9_-]{3,64}_[0-9a-f]{64}/<room>/g
SED
}

# ktalk_scrub_script <rooms-file> <out>: a BRE sed script (mode 600) that
# hides every room named in <rooms-file>: the link, the host, the room and the
# label of each line, in any letter case (sed's I flag), longest first.
ktalk_scrub_script() {
	local file=$1 out=$2 line rest host room label n=0
	: >"$out"
	chmod 600 "$out"
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%$'\r'}
		line=${line#"${line%%[![:space:]]*}"}
		line=${line%"${line##*[![:space:]]}"}
		[ -n "$line" ] || continue
		n=$((n + 1))
		rest=${line#*://}
		[ "$rest" != "$line" ] || rest=$line
		host=${rest%%[/?#]*}
		room=""
		if [[ $rest == */* ]]; then
			room=${rest#*/}
			room=${room%%[?#]*}
			room=${room%/}
		fi
		label=${host%%.*}
		# The line as given, then the same without its scheme, then the host,
		# the room and the label.
		printf 's|%s|<room-%d>|gI\n' "$(ktalk_sed_escape "$line")" "$n" >>"$out"
		printf 's|%s|<room-%d>|gI\n' "$(ktalk_sed_escape "$rest")" "$n" >>"$out"
		[ -z "$host" ] || printf 's|%s|<space-%d>|gI\n' "$(ktalk_sed_escape "$host")" "$n" >>"$out"
		[ -z "$room" ] || printf 's|%s|<room-%d>|gI\n' "$(ktalk_sed_escape "$room")" "$n" >>"$out"
		[ -z "$label" ] || printf 's|%s|<label-%d>|gI\n' "$(ktalk_sed_escape "$label")" "$n" >>"$out"
	done <"$file"
}

# ktalk_scrub <fixed-script> <file-script>: stdin to stdout, scrubbed.
ktalk_scrub() {
	sed -E -f "$1" | sed -f "$2"
}

# The self-test: a made-up rooms file and lines that name what it holds.
ktalk_scrub_selftest() {
	local dir fake fixed script out conf bad
	dir=$(mktemp -d)
	chmod 700 "$dir"
	fake=$dir/rooms
	fixed=$dir/fixed.sed
	script=$dir/scrub.sed
	conf=abcdefghijkl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
	printf '%s\n' 'https://acme.ktalk.ru/abcdefghijkl' >"$fake"
	ktalk_fixed_script "$fixed"
	ktalk_scrub_script "$fake" "$script"
	out=$(printf '%s\n' \
		'joined https://acme.ktalk.ru/abcdefghijkl ok' \
		'space acme and ACME.ktalk.ru' \
		'room abcdefghijkl, upper ABCDEFGHIJKL' \
		"conference $conf" \
		'wss://x/jitsi/xmpp-websocket?sessionToken=tok-0123456789abcdef&room=y' \
		'Authorization: Session tok-0123456789abcdef' \
		'authorization:session tok-0123456789abcdef' \
		'dial acme.ktalk.ru:443' |
		ktalk_scrub "$fixed" "$script")
	/bin/rm -rf "$dir"
	for bad in acme ACME abcdefghijkl ABCDEFGHIJKL 0123456789abcdef tok-; do
		case $out in *"$bad"*) olc_die "ktalk-live: the scrub's self-test failed: $bad got through" ;; esac
	done
	for bad in '<room-1>' '<space-1>' '<label-1>' 'sessionToken=<room>'; do
		case $out in *"$bad"*) ;; *) olc_die "ktalk-live: the scrub's self-test failed: no $bad" ;; esac
	done
	echo "ktalk-live: scrub ok"
}

ktalk_scrub_selftest
if [ "${1:-}" = --self-test ] || [ "${KTALK_LIVE_SELFTEST_ONLY:-}" = 1 ]; then
	exit 0
fi

usage="usage: ktalk-live.sh --self-test | ktalk-live.sh <ghostlane-engine-bin> <rooms-file> [restart] [go test flags...]"
bin=${1:?$usage}
rooms=${2:?$usage}
shift 2
what=gate
if [ "${1:-}" = restart ]; then
	what=restart
	shift
fi
[ -r "$rooms" ] || olc_die "ktalk-live: no rooms file"
[ "$(stat -c %a "$rooms")" = 600 ] || olc_die "ktalk-live: the rooms file must be mode 600"
if [ "$what" = gate ]; then
	[ -n "${RELAY_ENGINE_BIN:-}" ] ||
		olc_die "ktalk-live: RELAY_ENGINE_BIN names a ghostlane-engine built with --features ice-test-relay (the relay cell S8R's client)"
fi

work=$(mktemp -d)
chmod 700 "$work"
trap '/bin/rm -rf "$work"' EXIT
fixed=$work/fixed.sed
scrub=$work/scrub.sed
ktalk_fixed_script "$fixed"
ktalk_scrub_script "$rooms" "$scrub"
# The client the gate drives: a shim in front of the shipped engine.
shim=$work/olc-engine-client
olc_engine_client "$bin" "$shim"
relay_args=()
if [ "$what" = gate ]; then
	relay=$work/olc-engine-client-relay
	olc_engine_client "$RELAY_ENGINE_BIN" "$relay"
	relay_args=(-olcrtc.gate-rust-relay-bin="$relay")
fi

engine=$OLC_WORK/engine
olc_prepare "$engine" 2>&1 | ktalk_scrub "$fixed" "$scrub"
cd "$engine"

# The pool is the file's first line.
OLCRTC_GATE_KTALK_ROOMS=$(sed -n '1{s/\r$//;p;q}' "$rooms")
[ -n "$OLCRTC_GATE_KTALK_ROOMS" ] || olc_die "ktalk-live: the rooms file's first line is empty"
export OLCRTC_GATE_KTALK_ROOMS
export TMPDIR=$work

if [ "$what" = gate ]; then
	run=${KTALK_LIVE_RUN:-^TestGateRustLive\$}
	flags=(-olcrtc.gate -olcrtc.gate-target=local -olcrtc.gate-providers=ktalk -olcrtc.gate-transports=datachannel
		-olcrtc.gate-rust-live -olcrtc.gate-rust-only -olcrtc.gate-rust-live-scenarios=S0,S1,S2,S3,S8R
		-olcrtc.gate-rust-bin="$shim" "${relay_args[@]}")
else
	run=${KTALK_LIVE_RUN:-^TestRustKtalkLiveRestart\$}
	flags=(-olcrtc.gate -olcrtc.gate-target=local -olcrtc.gate-providers=ktalk -olcrtc.gate-transports=datachannel
		-olcrtc.gate-big-mb=1 -olcrtc.gate-rust-bin="$shim")
fi

set +e
env -u OLCRTC_GATE_LINK -u OLCRTC_GATE_TELEMOST_ROOMS -u OLCRTC_GATE_WBSTREAM_ROOMS \
	-u OLCRTC_GATE_VKCALLS_ROOMS -u OLCRTC_GATE_MTSLINK_ROOMS -u OLCRTC_GATE_MAX_ROOMS \
	-u OLCRTC_GATE_DION_ROOMS -u OLCRTC_GATE_JITSI_HOSTS -u OLCRTC_GATE_WBSTREAM_TOKEN \
	-u OLCRTC_GATE_MAX_KEYS \
	GOFLAGS=-mod=readonly go test -count=1 -timeout 40m -tags "$OLC_GO_TAGS" ./internal/gate \
	-run "$run" -v "${flags[@]}" -olcrtc.gate-dir="$OLC_WORK/gate-artifacts" "$@" 2>&1 |
	ktalk_scrub "$fixed" "$scrub" | grep -v '^=== \(RUN\|PAUSE\|CONT\)'
rc=${PIPESTATUS[0]}
set -e
cd "$OLC_INTEROP"
olc_guard "$engine" 2>&1 | ktalk_scrub "$fixed" "$scrub" || true
exit "$rc"
