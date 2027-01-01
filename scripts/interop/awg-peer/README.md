# awg-peer

An AmneziaWG server for the interoperability tests of the core's `wireguard`
outbound: amneziawg-go v3.1.20261221 (MIT) over its userspace netstack,
listening on loopback, without root. `main.go` says what it serves.

```sh
./build.sh /tmp/awg-peer
AMNEZIAWG_PEER_BINARY=/tmp/awg-peer \
  cargo test -p xray-wireguard --test amnezia_interop -- --ignored
AMNEZIAWG_PEER_BINARY=/tmp/awg-peer \
  cargo test --release -p xray-wireguard --test amnezia_interop speed -- --ignored --nocapture
```

`speed.sh` sets this core's plain WireGuard beside Xray-core's and sing-box's,
each a SOCKS proxy in front of the same peer, and with a fifth argument's
seconds and mihomo's path it sets this core beside mihomo with AmneziaWG 2.0
and 3.1 parameters.
