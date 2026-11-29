#!/usr/bin/env bash
# LAB ONLY (lab/jitsi-live-upload-*): never lands.
#
# lab-netem.sh up <dir>             the cgroup, the mark and the netem class on
#                                   the deployment's bridge; writes <dir>/lab-netem.env
#                                   (OLC_LAB_WRAP, OLC_LAB_NETEM) and checks the sensor
# lab-netem.sh set <delay> <loss> [<cpus>]
#                                   the netem class's delay and loss (loss is
#                                   netem's words: "0.002%" or "gemodel 0.01% 10%
#                                   100% 0%"); with <cpus> the videobridge
#                                   container is capped at that many CPUs (0 or
#                                   none: no cap)
# lab-netem.sh show                 the counters
#
# The clients (Rust and Go) run through lab-wrap.sh, which moves the process
# into the cgroup olclab before it execs the client: every socket it opens is
# that cgroup's. iptables marks what those sockets send (mangle OUTPUT, -m
# cgroup), and on the bridge of the deployment's network a prio qdisc sends
# the marked packets through a netem class. So the clients' uplink to the
# videobridge (and to the front) is delayed and lossy, and nothing else is:
# not the Go server's, not the SOCKS answers on loopback.
set -euo pipefail

CG=/sys/fs/cgroup/olclab
MARK=0x7
here=$(cd "$(dirname "$0")" && pwd)

die() {
	echo "lab-netem: $*" >&2
	exit 1
}

dev() {
	local id
	id=$(docker network inspect -f '{{.Id}}' olc-jitsi-live_meet.jitsi)
	echo "br-${id:0:12}"
}

netem_sent() {
	sudo tc -s qdisc show dev "$1" | awk '/netem/ {on = 1; next} on && /Sent/ {print $2; exit}'
}

case "${1:-}" in
up)
	dir=${2:?usage: lab-netem.sh up <dir>}
	if ! sudo modprobe sch_netem 2>/dev/null; then
		sudo apt-get install -y -q "linux-modules-extra-$(uname -r)" >/dev/null
		sudo modprobe sch_netem
	fi
	sudo mkdir -p "$CG"
	sudo iptables -t mangle -A OUTPUT -m cgroup --path olclab -j MARK --set-mark "$MARK"
	br=$(dev)
	ip link show "$br" >/dev/null || die "no bridge $br"
	sudo tc qdisc add dev "$br" root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
	sudo tc qdisc add dev "$br" parent 1:3 handle 30: netem delay 0ms limit 100000
	sudo tc filter add dev "$br" parent 1: protocol ip prio 1 handle 7 fw flowid 1:3
	jvb=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose -p olc-jitsi-live ps -q jvb)")
	hostip=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
	echo "lab-netem: bridge $br, the videobridge at $jvb (container) and $hostip:10000 (advertised)"
	# The sensor: a datagram of the wrapper's passes the netem class, one of
	# this shell's does not.
	for to in "$jvb" "$hostip"; do
		a=$(netem_sent "$br")
		bash -c "echo control >/dev/udp/$to/10000" || true
		sleep 0.3
		b=$(netem_sent "$br")
		bash "$here/lab-wrap.sh" bash -c "echo marked >/dev/udp/$to/10000" || true
		sleep 0.3
		c=$(netem_sent "$br")
		echo "lab-netem: sensor to $to:10000: unwrapped +$((b - a)) bytes, wrapped +$((c - b)) bytes through netem"
		[ "$b" -eq "$a" ] || die "an unwrapped datagram went through netem"
		[ "$c" -gt "$b" ] || die "the wrapped datagram to $to did not go through netem"
	done
	{
		echo "OLC_LAB_WRAP=$here/lab-wrap.sh"
		echo "OLC_LAB_NETEM=$here/lab-netem.sh"
	} >"$dir/lab-netem.env"
	;;
set)
	delay=${2:?usage: lab-netem.sh set <delay> <loss> [<cpus>]}
	loss=${3:?usage: lab-netem.sh set <delay> <loss> [<cpus>]}
	cpus=${4:-0}
	# docker update reads --cpus 0 as "leave it", so no cap is all the host's CPUs.
	[ "$cpus" != 0 ] || cpus=$(nproc)
	br=$(dev)
	# shellcheck disable=SC2086 # the loss is netem's words
	sudo tc qdisc change dev "$br" parent 1:3 handle 30: netem delay "$delay" loss $loss limit 100000
	sudo tc qdisc show dev "$br" | grep netem
	jvbc=$(docker compose -p olc-jitsi-live ps -q jvb)
	docker update --cpus "$cpus" "$jvbc" >/dev/null
	echo "lab-netem: the videobridge's CPU cap: $(docker inspect -f '{{.HostConfig.NanoCpus}}' "$jvbc") nano-CPUs (0: none), host CPUs $(nproc)"
	;;
show)
	br=$(dev)
	sudo tc -s qdisc show dev "$br"
	sudo iptables -t mangle -L OUTPUT -v -n
	;;
*)
	die "usage: lab-netem.sh up <dir> | set <delay> <loss> [<cpus>] | show"
	;;
esac
