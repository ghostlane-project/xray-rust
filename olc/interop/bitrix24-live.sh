#!/usr/bin/env bash
# bitrix24-live.sh --self-test
# bitrix24-live.sh --dry
# bitrix24-live.sh <ghostlane-engine-bin> <env-file> [scenarios] [go test flags...]
#
# The live leg of the Bitrix24 carrier: the gate's TestGateRustLive on the
# local target's bitrix24 pair, run from the build box. The pinned Go server
# hosts a real conference of the pool with a pair the gate mints from a portal
# session, and the shipped client, `ghostlane-engine` built with the boring
# feature, joins it as a guest through the shim the gate drives
# (olc_engine_client). Cells: S0-S5 and S7, S9 (the server leaves and returns,
# five times) and S10 (ten Rust guests at once), with no Go client in the
# room. [scenarios] is a comma-separated list that narrows them (S0,S1,S9).
# Run it on the build box, never on DATA:
#   go-remote.sh olc-bitrix24-live <repo>/olc/interop bash bitrix24-live.sh <bin> <env-file>
#
# <env-file> must be mode 600 (refused otherwise) and holds, besides blank
# lines and # comments, these two lines and nothing else:
#   OLCRTC_GATE_BITRIX24_ROOMS='<guest links, comma-separated>'
#   OLCRTC_GATE_BITRIX24_SESSION='<a Cookie header of a signed-in user>'
# It is read line by line here, never sourced and never echoed.
#
# One run joins the service for the server and the client, five more server
# joins in S9, ten guests in S10, and a rejoin for any reconnect. Each server
# join mints a pair, and a new pair voids the one before it for the same
# conference: no other run may use the room meanwhile.
#
# ALL output and every artifact goes through a scrub: the links, portals,
# portal labels and aliases of the env file, every cookie's value, anything
# shaped like a token (the minted pairs' too), *.bitrix24.* and ruNN media
# hosts, IP addresses, participant ids, session ids and long hex. The gate
# writes its artifacts into a private directory; scrubbed copies of its text
# files go to .work/gate-artifacts/bitrix24-live, and nothing else is kept.
# The scrub's self-test runs first, and a failing one ends the script before
# any room is touched. --self-test (or BITRIX24_LIVE_SELFTEST_ONLY=1) runs it
# alone. --dry prepares the engine at the pin with the overlay, runs gofmt,
# go vet and the overlay's own tests of this step, and contacts nothing.
# BITRIX24_LIVE_RUN overrides the -run pattern; extra arguments go to go test.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

usage="usage: bitrix24-live.sh --self-test | --dry | bitrix24-live.sh <ghostlane-engine-bin> <env-file> [scenarios] [go test flags...]"

# b24_read_env <file>: sets b24_rooms and b24_session. No message quotes a
# line.
b24_read_env() {
	local file=$1 line n=0 re
	re="^(OLCRTC_GATE_BITRIX24_ROOMS|OLCRTC_GATE_BITRIX24_SESSION)='([^']*)'\$"
	b24_rooms=
	b24_session=
	[ -f "$file" ] && [ -r "$file" ] || olc_die "bitrix24-live: no env file"
	[ "$(stat -c %a "$file")" = 600 ] || olc_die "bitrix24-live: the env file must be mode 600"
	while IFS= read -r line || [ -n "$line" ]; do
		n=$((n + 1))
		line=${line%$'\r'}
		case $line in '' | '#'*) continue ;; esac
		[[ $line =~ $re ]] ||
			olc_die "bitrix24-live: line $n of the env file is not NAME='value' of the two names"
		case ${BASH_REMATCH[1]} in
		*_ROOMS) b24_rooms=${BASH_REMATCH[2]} ;;
		*) b24_session=${BASH_REMATCH[2]} ;;
		esac
	done <"$file"
	[ -n "$b24_rooms" ] || olc_die "bitrix24-live: the env file names no room"
	[ -n "$b24_session" ] || olc_die "bitrix24-live: the env file holds no session"
}

# b24_write_scrub <out>: the scrub, a filter from stdin to stdout, or with
# `--tree <src> <dst>` over a directory's text files. It takes the run's rooms
# and session from B24_ROOMS and B24_SESSION.
b24_write_scrub() {
	cat >"$1" <<'PY'
import os, re, signal, sys, urllib.parse

# Ctrl-C reaches the whole group: the filter drains what is left and ends with
# its input.
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGHUP, signal.SIG_IGN)


def literals():
    found = {}

    def add(value, name):
        for form in (value, urllib.parse.unquote(value), urllib.parse.quote(value, safe="")):
            if form:
                found.setdefault(form.lower(), name)

    for link in re.split(r"[,\r\n]+", os.environ.get("B24_ROOMS", "")):
        link = link.strip()
        if not link:
            continue
        rest = link.split("://", 1)[-1]
        host, _, path = rest.partition("/")
        alias = re.split(r"[?#]", path)[0].rstrip("/").rsplit("/", 1)[-1]
        add(link, "<room>")
        add(rest, "<room>")
        add(host, "<portal>")
        add(host.split(".")[0], "<label>")
        add(alias, "<alias>")
    session = os.environ.get("B24_SESSION", "").strip()
    add(session, "<session>")
    for cookie in session.split(";"):
        value = cookie.partition("=")[2].strip().strip('"')
        # Six and up: a shorter value is a flag or a language code.
        if len(value) >= 6:
            add(value, "<cookie>")
    return found


LITERALS = literals()
LITERAL_RE = re.compile(
    "|".join(re.escape(k) for k in sorted(LITERALS, key=len, reverse=True)) or r"(?!)", re.I
)

B64 = r"[A-Za-z0-9_-]"
PATTERNS = [
    (r"roomData=[^&\s\"'<>]+", "roomData=<token>"),
    (r"\"(roomData|call_token|user_token|callToken|userToken)\"\s*:\s*\"[^\"]*\"", r'"\1":"<token>"'),
    (r"eyJ" + B64 + r"+(\." + B64 + r"+)+", "<token>"),
    (B64 + r"{8,}\." + B64 + r"{8,}\." + B64 + r"{8,}", "<token>"),
    (r"(sessid=)[^&\s\"'<>]+", r"\1<session>"),
    (r"((?:x-bitrix-csrf-token|x-olcrtc-pair-key|set-cookie|cookie|authorization):\s*).+", r"\1<session>"),
    (r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+\.bitrix24\.[a-z]{2,}(?:\.[a-z]{2})?", "<host>"),
    (r"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]*-)?ru\d\d(?:-[A-Za-z0-9-]*)?(?:\.[A-Za-z0-9-]+)*(?![A-Za-z0-9-])", "<host>"),
    (r"/video/[A-Za-z0-9]{4,32}", "/video/<alias>"),
    (r"\b(?:PA|TR|RM)_[A-Za-z0-9]+", "<participant>"),
    (r"\b((?:participant|identity|user|chat|conference|call)(?:[ _-]?id)?[\"']?(?:\s*[=:]\s*|\s+)[\"']?)\d{3,}", r"\1<id>"),
    (r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>"),
    (r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])", "<hex>"),
    (r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.]*\d)", "<ip>"),
    # IPv6: a "::" between hex groups, or five groups and more. A time of day
    # has three.
    (r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{0,4}::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?:%\w+)?(?![\w:])", "<ip>"),
    (r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}(?![\w:])", "<ip>"),
]
PATTERNS = [(re.compile(p, re.I), r) for p, r in PATTERNS]
NOISE = re.compile(r"^=== (RUN|PAUSE|CONT)")


def scrub(line):
    line = LITERAL_RE.sub(lambda m: LITERALS[m.group(0).lower()], line)
    for pattern, replacement in PATTERNS:
        line = pattern.sub(replacement, line)
    return line


def stream():
    out = sys.stdout
    for raw in iter(sys.stdin.buffer.readline, b""):
        line = raw.decode("utf-8", "replace")
        if not NOISE.match(line):
            out.write(scrub(line))
            out.flush()


def tree(src, dst):
    for top, _, names in os.walk(src):
        for name in names:
            path = os.path.join(top, name)
            with open(path, "rb") as source:
                data = source.read()
            # A file that is not text cannot be scrubbed, so it is not kept.
            if b"\0" in data:
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            target = os.path.join(dst, scrub(os.path.relpath(path, src)))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as sink:
                sink.write("".join(scrub(line) for line in text.splitlines(True)))


if sys.argv[1:2] == ["--tree"]:
    tree(sys.argv[2], sys.argv[3])
else:
    stream()
PY
	chmod 600 "$1"
}

# The self-test: made-up rooms, a made-up session and lines that name what
# they hold, through the filter and the tree; then the env file's refusals.
b24_selftest() (
	dir=$(mktemp -d)
	chmod 700 "$dir"
	trap '/bin/rm -rf "$dir"' EXIT
	b24_write_scrub "$dir/scrub.py"
	export B24_ROOMS='https://acme.bitrix24.ru/video/abcd1234,boxed.example.org/wxyz5678'
	export B24_SESSION='BITRIX_SM_LOGIN=made-login; PHPSESSID=madesessionvalue01; BITRIX_SM_UIDH=ab%3D12%3Dcd; lang=ru'
	mkdir -p "$dir/src/a"
	printf '%s\n' \
		'joined https://acme.bitrix24.ru/video/abcd1234 and ACME.Bitrix24.RU, label Acme, alias ABCD1234' \
		'boxed.example.org/wxyz5678 label boxed' \
		'cookies made-login madesessionvalue01 ab%3D12%3Dcd ab=12=cd' \
		'token aaaaaaaaaaaa.bbbbbbbbbbbb.cccccccccccc and eyJhbGci.eyJzdWIi.c2ln' \
		'{"call_token":"zz1","user_token":"zz2"} roomData=zz3&x=1 sessid=zz4' \
		'X-Bitrix-Csrf-Token: zz5' \
		'dial media-a-ru02-001.bitrix24.tech and turn-ru15.example.net, site ru02' \
		'peer PA_AbC123 chat id 7700770 identity=7700771 uuid 12345678-1234-1234-1234-123456789abc' \
		'key 0123456789abcdef0123456789abcdef' \
		'from 203.0.113.7:3478, [2001:db8::17]:443, fe80::1%eth0 and 2001:db8:1:2:3:4:5:6' \
		'=== RUN   TestNoise' \
		'10:32:03.172 olc_client::lane kept, version 1.6.7, 135486 bps' >"$dir/src/a/log"
	printf 'bin\0ary acme' >"$dir/src/a/heap"
	python3 -I "$dir/scrub.py" <"$dir/src/a/log" >"$dir/filtered"
	python3 -I "$dir/scrub.py" --tree "$dir/src" "$dir/dst"
	[ ! -e "$dir/dst/a/heap" ] || olc_die "bitrix24-live: the scrub's self-test failed: a binary file was kept"
	for out in "$dir/filtered" "$dir/dst/a/log"; do
		for bad in acme abcd1234 boxed wxyz5678 made-login madesessionvalue01 'ab%3D12' 'ab=12=cd' aaaaaaaaaaaa eyJ \
			zz1 zz2 zz3 zz4 zz5 ru02 ru15 AbC123 7700770 7700771 123456789abc 0123456789abcdef 203.0.113 2001:db8 fe80; do
			! grep -qiF -- "$bad" "$out" || olc_die "bitrix24-live: the scrub's self-test failed: $bad got through"
		done
		for good in '10:32:03.172' 'olc_client::lane' '1.6.7' '135486' '<room>' '<portal>' '<label>' '<alias>' '<cookie>' \
			'<token>' '<session>' '<host>' '<participant>' '<id>' '<uuid>' '<hex>' '<ip>'; do
			grep -qF -- "$good" "$out" || olc_die "bitrix24-live: the scrub's self-test failed: no $good"
		done
	done
	! grep -q '^=== RUN' "$dir/filtered" || olc_die "bitrix24-live: the scrub's self-test failed: noise kept"

	# The env file: taken as written, refused when open or when it says more.
	env_file=$dir/env
	printf '%s\n' '# made up' "OLCRTC_GATE_BITRIX24_ROOMS='acme.bitrix24.ru/abcd1234'" \
		"OLCRTC_GATE_BITRIX24_SESSION='a=\$(touch $dir/ran); b=\`x\`'" >"$env_file"
	chmod 600 "$env_file"
	b24_read_env "$env_file"
	[ "$b24_rooms" = acme.bitrix24.ru/abcd1234 ] && [ "$b24_session" = "a=\$(touch $dir/ran); b=\`x\`" ] &&
		[ ! -e "$dir/ran" ] || olc_die "bitrix24-live: the env file's self-test failed: the values"
	chmod 644 "$env_file"
	! (b24_read_env "$env_file") 2>/dev/null || olc_die "bitrix24-live: the env file's self-test failed: mode 644 taken"
	chmod 600 "$env_file"
	echo 'export SECRETWORD=1' >>"$env_file"
	said=$( (b24_read_env "$env_file") 2>&1) && olc_die "bitrix24-live: the env file's self-test failed: a third line taken"
	case $said in *SECRETWORD*) olc_die "bitrix24-live: the env file's self-test failed: a line was quoted" ;; esac
	echo "bitrix24-live: scrub ok"
)

b24_selftest
if [ "${1:-}" = --self-test ] || [ "${BITRIX24_LIVE_SELFTEST_ONLY:-}" = 1 ]; then
	exit 0
fi

engine=$OLC_WORK/engine
if [ "${1:-}" = --dry ]; then
	[ $# -eq 1 ] || olc_die "$usage"
	olc_prepare "$engine"
	cd "$engine"
	names=$(gofmt -l $(olc_overlay_files | grep '\.go$'))
	[ -z "$names" ] || olc_die "gofmt: $names"
	GOFLAGS=-mod=readonly go vet -tags "$OLC_GO_TAGS" ./internal/gate
	GOFLAGS=-mod=readonly go vet -tags "$OLC_GO_TAGS,olcrtc_lean" ./internal/gate
	GOFLAGS=-mod=readonly go test -count=1 -tags "$OLC_GO_TAGS" ./internal/gate \
		-run '^(TestBitrix24Live|TestARustGuest)' -v | grep -v '^=== \(RUN\|PAUSE\|CONT\)'
	[ -n "$(olc_tests ./internal/gate '^TestGateRustLive$')" ] || olc_die "bitrix24-live: the overlay holds no TestGateRustLive"
	cd "$OLC_INTEROP"
	olc_guard "$engine"
	echo "bitrix24-live: dry run clean"
	exit 0
fi

bin=${1:?$usage}
env_file=${2:?$usage}
shift 2
scenarios=S0,S1,S2,S3,S4,S5,S7,S9,S10
if [[ ${1:-} =~ ^S[0-9]+(,S[0-9]+)*$ ]]; then
	scenarios=$1
	shift
fi
b24_read_env "$env_file"
[ -x "$bin" ] || olc_die "bitrix24-live: no engine binary at $bin"

work=$(mktemp -d)
chmod 700 "$work"
mkdir "$work/tmp" "$work/artifacts"
kept=$OLC_WORK/gate-artifacts/bitrix24-live
gate_pid=
scrub_pid=

# b24_stop_run ends everything this run started: the go test's process group,
# then whatever of it left the group, known by the TMPDIR only this run's
# processes carry.
b24_stop_run() {
	local p i
	[ -n "$gate_pid" ] || return 0
	if kill -TERM -- "-$gate_pid" 2>/dev/null; then
		for i in {1..50}; do
			kill -0 -- "-$gate_pid" 2>/dev/null || break
			sleep 0.2
		done
		kill -KILL -- "-$gate_pid" 2>/dev/null || true
	fi
	for p in /proc/[0-9]*; do
		if grep -qzxF "TMPDIR=$work/tmp" "$p/environ" 2>/dev/null; then
			kill -KILL "${p#/proc/}" 2>/dev/null || true
		fi
	done
	gate_pid=
}

b24_cleanup() {
	local rc=$?
	trap '' INT TERM HUP
	set +e
	b24_stop_run
	[ -z "$scrub_pid" ] || wait "$scrub_pid" 2>/dev/null
	if [ -f "$work/scrub.py" ] && [ -n "$(ls -A "$work/artifacts")" ]; then
		/bin/rm -rf "$kept"
		B24_ROOMS=$b24_rooms B24_SESSION=$b24_session python3 -I "$work/scrub.py" --tree "$work/artifacts" "$kept" ||
			/bin/rm -rf "$kept"
	fi
	/bin/rm -rf "$work"
	exit "$rc"
}
trap b24_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

b24_write_scrub "$work/scrub.py"
# The client the gate drives: a shim in front of the shipped engine.
shim=$work/olc-engine-client
olc_engine_client "$bin" "$shim"
olc_prepare "$engine"
cd "$engine"

mkfifo "$work/out"
B24_ROOMS=$b24_rooms B24_SESSION=$b24_session python3 -I "$work/scrub.py" <"$work/out" &
scrub_pid=$!
# The session goes to the gate in its environment, never on a command line.
# setsid: a group of its own, so the whole run can be ended at once.
(
	export OLCRTC_GATE_BITRIX24_ROOMS=$b24_rooms OLCRTC_GATE_BITRIX24_SESSION=$b24_session
	export TMPDIR=$work/tmp GOFLAGS=-mod=readonly
	unset OLCRTC_GATE_LINK OLCRTC_GATE_TELEMOST_ROOMS OLCRTC_GATE_WBSTREAM_ROOMS OLCRTC_GATE_VKCALLS_ROOMS \
		OLCRTC_GATE_MTSLINK_ROOMS OLCRTC_GATE_MAX_ROOMS OLCRTC_GATE_DION_ROOMS OLCRTC_GATE_KTALK_ROOMS \
		OLCRTC_GATE_JITSI_HOSTS OLCRTC_GATE_WBSTREAM_TOKEN OLCRTC_GATE_MAX_KEYS
	exec setsid go test -count=1 -timeout 40m -tags "$OLC_GO_TAGS" ./internal/gate \
		-run "${BITRIX24_LIVE_RUN:-^TestGateRustLive\$}" -v -olcrtc.gate -olcrtc.gate-target=local \
		-olcrtc.gate-providers=bitrix24 -olcrtc.gate-transports=datachannel \
		-olcrtc.gate-rust-live -olcrtc.gate-rust-only -olcrtc.gate-rust-live-scenarios="$scenarios" \
		-olcrtc.gate-rust-bin="$shim" -olcrtc.gate-dir="$work/artifacts" "$@"
) >"$work/out" 2>&1 &
gate_pid=$!
rc=0
wait "$gate_pid" || rc=$?
b24_stop_run
wait "$scrub_pid" || rc=1
scrub_pid=
cd "$OLC_INTEROP"
olc_guard "$engine"
exit "$rc"
