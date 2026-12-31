#!/bin/sh
# speed.sh <awg-peer> <xray-rust> <xray> <sing-box> [seconds [mihomo]]
#
# Plain WireGuard of this core, Xray-core and sing-box against the same peer,
# each a SOCKS proxy on loopback: Gbit/s down and up through the tunnel, and
# the CPU seconds the proxy (in user and kernel code) and the peer spent for
# each gigabyte. With mihomo, then this core and mihomo with plain WireGuard and
# AmneziaWG 2.0 and 3.1 parameters.
set -eu
peer=$1 ours=$2 xray=$3 singbox=$4 seconds=${5:-5} mihomo=${6:-}
version=plain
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
	{
		printf 'private_key=%s\nlisten_port=0\n' "$server_secret_hex"
		server_amnezia
		printf 'public_key=%s\nallowed_ip=10.44.0.2/32\nup\n' "$client_public_hex"
	} >&3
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

# The header protection key is the bytes 1..32.
key_base64=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
key_hex=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20

# 2.0 and 3.1: the second is what AmneziaVPN gives a new server. The first
# leaves s4 at 0: mihomo 1.19.36 reads nothing from this peer with 16.
server_amnezia() {
	case $version in
	2.0) printf '%s\n' jc=4 jmin=40 jmax=70 s1=15 s2=20 s3=25 s4=0 \
		h1=100000-200000 h2=300000-400000 h3=500000-600000 h4=700000-800000 ;;
	3.1) printf '%s\n' jc=5 jmin=10 jmax=50 s1=72 s2=72 s3=72 s4=72 \
		"header_protection_key=$key_hex" random_trailers=true disable_cookies=true \
		rekey_after_time=100-120 rekey_timeout=3-7 reject_after_time=150-180 \
		keepalive_timeout=5-15 max_handshake_attempts=15-20 ;;
	esac
}

ours_amnezia() {
	case $version in
	2.0) echo ',"amnezia":{"jc":4,"jmin":40,"jmax":70,"s1":15,"s2":20,"s3":25,"s4":0,"h1":"100000-200000","h2":"300000-400000","h3":"500000-600000","h4":"700000-800000"}' ;;
	3.1) echo ",\"amnezia\":{\"jc\":5,\"jmin\":10,\"jmax\":50,\"s1\":72,\"s2\":72,\"s3\":72,\"s4\":72,\"headerProtectionKey\":\"$key_base64\",\"randomTrailers\":true,\"disableCookies\":true,\"rekeyAfterTime\":\"100-120\",\"rekeyTimeout\":\"3-7\",\"rejectAfterTime\":\"150-180\",\"keepaliveTimeout\":\"5-15\",\"maxHandshakeAttempts\":\"15-20\"}" ;;
	esac
}

mihomo_amnezia() {
	case $version in
	2.0) echo '    amnezia-wg-option: {version: 2, jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 20, s3: 25, s4: 0, h1: 100000-200000, h2: 300000-400000, h3: 500000-600000, h4: 700000-800000}' ;;
	3.1) echo "    amnezia-wg-option: {version: 3, jc: 5, jmin: 10, jmax: 50, s1: 72, s2: 72, s3: 72, s4: 72, header-protection-key: \"$key_base64\", random-trailers: true, disable-cookies: true, rekey-after-time: 100-120, rekey-timeout: 3-7, reject-after-time: 150-180, keepalive-timeout: 5-15, max-handshake-attempts: 15-20}" ;;
	esac
}

config() {
	if [ "$1" = mihomo ]; then
		cat <<YAML
socks-port: $3
log-level: error
mode: rule
proxies:
  - name: wg
    type: wireguard
    server: 127.0.0.1
    port: $2
    ip: 10.44.0.2
    private-key: $client_secret
    public-key: $server_public
    mtu: 1420
    udp: true
$(mihomo_amnezia)
rules:
  - MATCH,wg
YAML
	elif [ "$1" = sing-box ]; then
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
   "address":["10.44.0.2/32"],"mtu":1420,"noKernelTun":true$(ours_amnezia),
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

[ -n "$mihomo" ] || exit 0
for version in plain 2.0 3.1; do
	echo "AmneziaWG $version"
	for direction in download upload; do
		for round in 1 2; do
			run this-core "$direction" "$ours" run -config
			run mihomo "$direction" "$mihomo" -d "$work" -f
		done
	done
done
