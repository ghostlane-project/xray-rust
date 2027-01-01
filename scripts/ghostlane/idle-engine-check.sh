#!/usr/bin/env bash
# idle-engine-check.sh <engine> <enforce|record> [VAR=value ...]
#
# Starts the engine on a minimal core line (one SOCKS inbound, a direct
# outbound, no traffic), waits until it says `ready` and 3 s more, then reads
# its memory from /proc/<pid>/status and /proc/<pid>/smaps and prints it with
# the host's transparent huge page mode.
#
# `enforce` fails unless no mapping of the engine holds huge pages, the kernel
# is told to give it none later either (`THP_enabled`, Linux 5.0 and newer), and
# RssAnon is at most 4096 KiB. `record` only prints. Extra arguments are
# environment variables for the engine. Only the process this script starts is
# stopped, by its pid, by closing its stdin.
set -euo pipefail
engine=${1:?usage: idle-engine-check.sh <engine> <enforce|record> [VAR=value ...]}
mode=${2:?usage: idle-engine-check.sh <engine> <enforce|record> [VAR=value ...]}
shift 2
dir=$(mktemp -d)
cleanup() { exec 7>&- 2>/dev/null || true; [ -z "${pid:-}" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }; rm -rf "$dir"; }
trap cleanup EXIT
umask 077
cat > "$dir/session.json" <<'J'
{"version":1,"core":{"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}}
J
mkfifo "$dir/stdin"
env "$@" "$engine" run --session "$dir/session.json" < "$dir/stdin" > "$dir/out" 2> "$dir/err" &
pid=$!
exec 7> "$dir/stdin"
for _ in $(seq 1 200); do
  grep -q '"ready"' "$dir/out" 2>/dev/null && break
  kill -0 "$pid" 2>/dev/null || { echo "the engine ended before ready"; cat "$dir/out" "$dir/err"; exit 1; }
  sleep 0.1
done
grep -q '"ready"' "$dir/out" || { echo "the engine was not ready in 20 s"; cat "$dir/out" "$dir/err"; exit 1; }
sleep 3
thp=$(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || echo unknown)
rss_anon=$(awk '/^RssAnon:/ {print $2}' "/proc/$pid/status")
huge=$(awk '/^AnonHugePages:/ {s += $2} END {print s + 0}' "/proc/$pid/smaps")
allowed=$(awk '/^THP_enabled:/ {print $2}' "/proc/$pid/status")
echo "engine pid $pid ($*): RssAnon ${rss_anon} KiB, AnonHugePages ${huge} KiB, huge pages for it: ${allowed:-unknown}, THP mode: ${thp}"
if [ "$mode" = enforce ]; then
  fail=0
  [ "$huge" -eq 0 ] || { echo "a mapping of the engine holds huge pages"; fail=1; }
  [ "${allowed:-0}" -eq 0 ] || { echo "the kernel may give the engine huge pages"; fail=1; }
  [ "$rss_anon" -le 4096 ] || { echo "RssAnon is above 4096 KiB"; fail=1; }
  exit "$fail"
fi
