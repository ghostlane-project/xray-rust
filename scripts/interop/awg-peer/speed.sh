#!/bin/sh
# speed.sh <awg-peer> <xray-rust> <xray> <sing-box> [seconds]
#
# Plain WireGuard of this core, Xray-core and sing-box against the same peer,
# each a SOCKS proxy on loopback: Gbit/s down and up through the tunnel, and
# the CPU seconds the proxy (in user and kernel code) and the peer spent for
# each gigabyte.
set -eu
peer=$1 ours=$2 xray=$3 singbox=$4 seconds=${5:-5}
# The Go programs take every core, as the core does.
unset GOMAXPROCS
work=$(mktemp -d)
pids=
stop() {
	for pid in $pids; do kill "$pid" 2>/dev/null || true; done
	pids=
}
trap 'stop; rm -rf "$work"' EXIT

# Made-up keys: the secrets are 32 bytes of 0x42 (client) and 0x53 (server).
client_secret=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=
client_public_hex=132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472
server_public=JhzZzS6TX5wkVYdqgPAqTWeGuKuHfwcidzfKC1d78WE=
server_secret_hex=$(printf '53%.0s' $(seq 32))

# User and kernel ticks of a process, all its threads.
ticks() { awk '{print $14, $15}' "/proc/$1/stat"; }
hertz=$(getconf CLK_TCK)

run() {
	name=$1 direction=$2
	shift 2
	mkfifo "$work/in"
	"$peer" <"$work/in" >"$work/peer" &
	server=$!
	exec 3>"$work/in"
	printf 'private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.44.0.2/32\nup\n' \
		"$server_secret_hex" "$client_public_hex" >&3
	until grep -q LISTEN "$work/peer"; do sleep 0.1; done
	port=$(awk '/LISTEN/ {print $2}' "$work/peer")
	socks=$((20000 + $$ % 20000))
	config "$name" "$port" "$socks" >"$work/config.json"
	"$@" "$work/config.json" >"$work/engine.log" 2>&1 &
	engine=$!
	pids="$server $engine"
	sleep 1
	flag=
	[ "$direction" = upload ] && flag=-upload
	engine_before=$(ticks "$engine") peer_before=$(ticks "$server")
	if ! speed=$("$peer" -socks "127.0.0.1:$socks" $flag -seconds "$seconds"); then
		cat "$work/engine.log" >&2
		exit 1
	fi
	echo "$engine_before $(ticks "$engine") $peer_before $(ticks "$server")" |
		awk -v name="$name" -v direction="$direction" -v speed="${speed% Gbit/s}" \
			-v hertz="$hertz" -v seconds="$seconds" '{
		second = hertz * speed * seconds / 8
		printf "%-9s %-8s %6.3f Gbit/s, CPU s/GB: proxy %.2f user + %.2f kernel, peer %.2f\n",
			name, direction, speed, ($3 - $1) / second, ($4 - $2) / second,
			($7 + $8 - $5 - $6) / second
	}'
	exec 3>&-
	stop
	wait 2>/dev/null || true
	rm "$work/in"
}

config() {
	if [ "$1" = sing-box ]; then
		cat <<JSON
{"log":{"level":"error"},
 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":$3}],
 "endpoints":[{"type":"wireguard","tag":"wg","mtu":1420,"address":["10.44.0.2/32"],
   "private_key":"$client_secret",
   "peers":[{"address":"127.0.0.1","port":$2,"public_key":"$server_public","allowed_ips":["0.0.0.0/0"]}]}],
 "route":{"final":"wg"}}
JSON
	else
		cat <<JSON
{"log":{"loglevel":"warning"},
 "inbounds":[{"tag":"in","listen":"127.0.0.1","port":$3,"protocol":"socks","settings":{"auth":"noauth"}}],
 "outbounds":[{"tag":"wg","protocol":"wireguard","settings":{"secretKey":"$client_secret",
   "address":["10.44.0.2/32"],"mtu":1420,"noKernelTun":true,
   "peers":[{"publicKey":"$server_public","endpoint":"127.0.0.1:$2","allowedIPs":["0.0.0.0/0"]}]}}]}
JSON
	fi
}

for direction in download upload; do
	for round in 1 2; do
		run this-core "$direction" "$ours" run -config
		run xray "$direction" "$xray" run -config
		run sing-box "$direction" "$singbox" run -c
	done
done
