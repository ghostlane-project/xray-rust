# WireGuard adapter boundary for v0.7

Reviewed 2026-09-08. Xray-core remains v26.7.28,
`5ca6f4b7d4dc20a881d4330e498892697627ec0c`.

## Concrete engine candidate

Use **GotaTun v0.9.1**, commit
`dab390cdf9dcfb7a6fa85dd8798db92b681ad296`, as the vendored runtime engine
reference. The [immutable release](https://github.com/mullvad/gotatun/releases/tag/v0.9.1)
was published 2026-08-27. The production dependency now uses this exact vendored source plus the bounded-memory
patch below; its manifest normalization and source comparison are reproducible.
See [provenance](../vendor/gotatun/XRAY-PATCH.md), retained MPL/BSD notices and the
[runtime contract](v07-wireguard-runtime.md). This is not a completed cryptographic audit.

The exact release offers `ring` as an AEAD backend, with
`default-features = false` to avoid its default `aws-lc-rs` backend. `device`
enables the async runtime and socket support; `tun`, DAITA, PCAP and UAPI listeners
are unnecessary for a mobile client adapter. Declared MSRV is Rust 1.95; the core
uses 1.96. Platform declarations include Apple and Android library use, which is
not a substitute for our cross-compilation and physical-device tests.

Local build evidence on macOS arm64: the exact source archive above passed
`cargo +1.96.0 check --locked -p gotatun --no-default-features --features ring,device --lib`
using its own lockfile in an isolated directory. This initial evidence is supplemented by the TCP/UDP/core runtime tests below.

Source paths below refer to that exact commit:

- [`device/builder.rs`](https://github.com/mullvad/gotatun/blob/dab390cdf9dcfb7a6fa85dd8798db92b681ad296/gotatun/src/device/builder.rs):
  `DeviceBuilder::with_udp`, `with_ip_pair`, `with_private_key`, `with_peers`,
  `suspended` and async `build` permit injected transports without creating a
  system TUN device or starting a UAPI server.
- [`udp/mod.rs`](https://github.com/mullvad/gotatun/blob/dab390cdf9dcfb7a6fa85dd8798db92b681ad296/gotatun/src/udp/mod.rs):
  `UdpTransportFactory::bind` can own bind/protect/nonblocking conversion. The
  initial bind and every resume/rebind must invoke our existing socket protector
  before any handshake or keepalive. Implement bounded `UdpSend`/`UdpRecv` on this
  socket; do not select `with_default_udp` and bypass protection.
- [`tun/mod.rs`](https://github.com/mullvad/gotatun/blob/dab390cdf9dcfb7a6fa85dd8798db92b681ad296/gotatun/src/tun/mod.rs):
  `IpSend`/`IpRecv` carry complete validated IP packets; `MtuWatcher` supplies MTU
  updates. Connect these through bounded queues to a separate smoltcp client
  interface. The core uses smoltcp 0.14; it needs an outbound client
  adapter, not reuse of a VPN inbound flow as though it were a remote socket.
- [`device/mod.rs`](https://github.com/mullvad/gotatun/blob/dab390cdf9dcfb7a6fa85dd8798db92b681ad296/gotatun/src/device/mod.rs):
  async `stop`, `suspend`, and `resume` own background tasks. Resume clears old
  sessions and rebinds sockets. Preserve this ownership in the core runtime;
  cancellation of a start/stop future must not strand detached workers.

Prefer the device adapter for the first prototype, preserving the engine's
handshake, rate-limiter, rekey, replay and peer-validation paths. Its lower-level
`noise::Tunn` API also exists, but wrapping it directly would make our code own
receiver-index demultiplexing, cookie/rate checks, timers, queued-packet draining,
endpoint roaming and authenticated source validation. That is a materially larger
implementation and review surface. The runtime has such a loop today, for its
speed: see [from the stack to the socket](#from-the-stack-to-the-socket).

## Memory and contract work before adoption

The device has a fixed `MAX_PACKET_BUFS = 4000`, reused for packet-pool and I/O
buffer capacities. The pool allocates lazily but can allocate additional buffers
when empty; its capacity is a recycling limit, not a hard total-memory limit.
The isolated prototype now applies the bounded-memory patch described below.
Production now enables that patch; physical-device memory acceptance remains a separate gate.
Do not infer a process memory ceiling from a pool capacity or from bounded external
channels.

Prototype one peer first, then test multiple peers. Existing Rust `PeerRoutes`
matches the pinned wireguard-go longest-prefix and identical-prefix precedence.
Compare GotaTun's actual device ordering with those fixtures before accepting
overlapping/equal prefixes across peers; reject unsupported ambiguous configs
explicitly until equivalent behavior is established. Never substitute a UDP
endpoint address for authenticated peer identity when checking decrypted sources.

Endpoint bootstrap DNS stays outside the tunnel, under the selected core resolver
and protected-socket policy. Target DNS follows the outbound's tunnel/routing
contract. Do not import v26.9.8-only `remoteDNS` or `dialerProxy` options. Standard
WireGuard was the initial protocol. Xray's `reserved` bytes are supported since
0.12.0: the adapter writes them over bytes 1..3 of each datagram
(`crates/xray-wireguard/src/line.rs`) and clears those bytes on each
datagram received, so the GotaTun engine and fork are unchanged; see
[reserved bytes](config-compatibility.md#wireguard-reserved-bytes).
Nonstandard obfuscation beyond the UDP masks stays an explicitly rejected option.

The runtime has real TCP/UDP coverage against pinned Xray and
[direct official wireguard-go](v07-native-wireguard-interop.md). Both gates cover
wrong keys/PSK, allowed-IP overlap, IPv4/IPv6, MTU payload bounds and fresh startup;
the direct gate also replaces controlled GotaTun peers for source-spoofing and
unavailable-peer isolation tests. Existing client tests cover exhausted queues,
socket-protector rejection and cancellation. Broader independent authenticated
roaming, replay, timed keepalive/rekey, fragmentation and physical suspend/resume
remain release work. No crypto protocol is implemented anew in this repository.


## Executed IP/UDP adoption probe

The [standalone probe](../tools/wireguard-adapter-prototype/main.rs) now implements
GotaTun's `UdpTransportFactory`, `UdpSend`/`UdpRecv` and `IpSend`/`IpRecv` boundary
against checksum-pinned v0.9.1 sources plus the
[bounded-memory patch](../tools/wireguard-adapter-prototype/patches/gotatun-mobile-memory.patch).
Its external IP channels hold eight packets,
MTU is 1420, socket creation has an explicit rejection gate before nonblocking
conversion/I/O, and resume recreates that gated socket. It uses one peer and
synthetic test keys. The gate is a test double at the future host-protection call
site; the production adapter now invokes the actual `SocketProtector`.

The [guarded script](../scripts/check-wireguard-adapter-prototype.sh) downloads the
exact GotaTun commit archive and verifies SHA-256
`2a2745851b2989b6d388330b3b9ccfa180ecd12260014b708e01489abae02722`, then builds the
probe using that archive's unchanged Cargo.lock with `ring,device` and no default
features. It applies the local patch with zero fuzz, runs the library tests, verifies
the clean exact Xray checkout and builds the reference itself.
Upstream's Cargo example runner invokes sudo for system TUN examples; this script
overrides the runner for library tests, then builds and executes its injected probe
directly. It creates
no system TUN or routes and keeps reference configuration in a private temporary
directory, removed on exit. The same guard verifies the production vendor tree
and runs native TCP/UDP and core integration tests.

Observed locally on macOS arm64, 2026-09-08: the guarded script passed encrypted
IPv4 UDP exchange, a 1392-byte UDP payload (1420-byte inner IP packet), replay
rejection, unauthorized inner-source rejection, suspend/resume followed by a new
handshake and data exchange, socket release after stop, and rejection before the
first send. A loopback echo server observes that replay/spoof probes do not
arrive. These are point scenarios, not a comprehensive replay/crypto audit.

Pinned Xray's gVisor stack rejects inner IP packets addressed to loopback as
martian traffic. The fixture therefore sends to documentation address
`198.51.100.7` inside WireGuard, with Xray Freedom redirecting it to
`127.0.0.1` at the original destination port. No traffic is sent to that
documentation address over the host network. The response retains the inner
virtual destination as its source.

Reproduce with Go 1.26.5 on PATH and Rust 1.96.0:

```sh
bash scripts/check-wireguard-adapter-prototype.sh
```

`GOTATUN_ARCHIVE` optionally supplies a local archive, still verified by checksum;
`WIREGUARD_PROBE_TARGET_DIR` selects a reusable build cache. Reference binaries
cannot bypass the script's checkout/version guard.

## From the stack to the socket

The runtime drives GotaTun's sessions (`noise::Tunn`) with a loop of its own,
`crates/xray-wireguard/src/line.rs`, and does not build the engine's `device`
feature. Handshakes, keys, replay windows and timers are the engine's. The
order of checks is that of its device: rate limit and cookies, the peer by the
index or the key a message names, authentication, and the source address last.

- **On the way out** a packet is written where it leaves from: behind those
  that go with it, with room for WireGuard's header and tag around it. What the
  flows have to say at one time is sealed there under one hold of the session,
  and up to 64 messages of one size go to the system in one call
  (`UDP_SEGMENT`, on Linux and Android since kernel 4.18). A socket that
  refuses such a call gets one for each message from then on, as on every
  other system. Nothing waits for a batch to fill.
- **On the way in** Linux and Android read up to 32 batches of messages in one
  call, eight with a phone's memory (`recvmmsg`, with `UDP_GRO` for messages
  the kernel puts together); other systems read one message a call and as many
  in a row. A message is opened where it was read, and the stack has seen all of
  them before it answers.
- **On the wire** nothing differs but how close together messages leave: their
  order, sizes, keepalives and timers are as before.
- **Sockets without room** make the flows wait. What is sealed by then stays
  where it is and goes first, by the new sockets if the network has changed.
  Masked sockets (`finalmask.udp`) take one datagram after another, from a
  task of their own.

| Resource | Limit |
| --- | --- |
| Memory for what is sent together | 64 KiB, given back when nothing is sent |
| Memory for what is read together | 32 × 64 KiB, or 8 × 64 KiB with a phone's memory; given back after five seconds without anything |
| Packets that wait for a session | 16 across all peers, divided among them |
| Handshake messages that wait for room | 256 |
| Datagrams that wait for the masks | 32 |
| Configured peers / total allowed-IP prefixes | 8 / 256 |
| Addresses whose handshakes are counted | 128 |

The backlog is divided among the configured peers, so an unreachable peer
cannot starve a healthy peer's first UDP packet. Tests saturate one, two and seven
unreachable peers without losing the healthy peer's response. When the counter
table is full, a new source must prove a valid cookie, without adding an entry
or evicting another source's counter.
Each enabled carrier family requests 7 MiB kernel UDP receive and send buffers,
matching the pinned wireguard-go requests. The OS can clamp or reject them;
kernel storage is excluded from process RSS. During carrier
replacement, the three-second drain can temporarily retain an old
socket set as well.

### The TCP and UDP of a tunnel

The flows go through a TCP/IP stack of the core's own
(`crates/xray-wireguard/src/stack/`), which opens connections and accepts none.
Through 0.12.0 it was smoltcp, whose buffers had a fixed size for each flow and
which looked at every flow for each packet; smoltcp still is the other end in
the tests.

- **Many flows.** A packet finds its flow by its addresses in a hash table.
  Flows that have something to send stand in a queue and take turns of 64
  packets, and those that wait for a time have one entry in an ordered map, so
  an open flow with nothing to do costs no work, and little more than a
  kilobyte. Applications read and write under the flow's own lock and send
  from their own thread; the stack's task takes what comes, all that one look
  at the sockets brings, and acknowledges the packets of one flow together.
- **Memory.** All flows share one budget
  ([flow limits](config-compatibility.md#wireguard-flow-limits)). Bytes lie in
  blocks of 512 bytes to 64 KiB, taken when bytes come and given back when
  they are read or acknowledged, and no flow holds more than an equal part of
  what is free.
- **Receiving.** The window begins at 64 KiB and grows with what the
  application reads in a round trip, unless packets have waited for this end
  for 20 ms without a break: more of them would wait longer and arrive no
  sooner. What came is acknowledged every second
  segment while a connection is new or was quiet, later once a batch, and
  after 40 ms at the latest. Up to 4,096 separate parts of what came after
  something that was lost are kept, and told in selective acknowledgments
  (RFC 2018); what came twice is told too (RFC 2883).
- **Sending.** The rate comes from what arrives and not from what is lost:
  BBR (draft-cardwell-iccrg-bbr-congestion-control-00), with the later
  version's shorter look for the shortest round trip. A tunnel's line often
  loses packets for reasons other than its rate, and a sender that halves its
  window for each crawls there. Ten segments go before the first
  acknowledgment (RFC 6928); pieces are paced a millisecond at a time.
- **Loss** is told by time (RACK and the tail loss probe, RFC 8985): what was
  sent a round trip before something that has arrived is lost and sent again,
  a lost retransmission included, and a lost end is found with one more
  segment after two round trips. The timeout comes from measured round trips
  (RFC 6298), 200 ms above them at least and twice as long each time; what was
  taken for lost and was only late is not sent again (RFC 3522). After fifteen
  timeouts, a quarter of an hour, the connection is over.
- **Strangers.** A reset has to name the very next byte, and other segments of
  that kind are asked about (RFC 5961); segments from before the numbers began
  anew are told by their clocks (RFC 7323). ICMP messages count when they
  quote a segment that is on the way: a packet too large makes segments
  smaller, and an unreachable host ends a connection that is not open yet.
- **UDP.** A flow keeps up to 256 KiB of datagrams for its application, out of
  the same budget, and eight that wait for room in the way out; what is more
  is dropped.
- **A change of network** sends what was on the way again over the new sockets
  and has the other side do the same, at once.

The core TUN bridge limits Hysteria2/WireGuard upload queues to eight messages
of at most 32 KiB, with a 64 KiB write-batch target (a final message can overshoot
that target). Transport windows remain separately bounded. Releasing upload
capacity explicitly wakes a backpressured TUN stack without waiting for another
packet or TCP probe. Other outbounds retain their existing bridge limits.


## The device's bounded-memory patch

The [bounded-memory patch](../tools/wireguard-adapter-prototype/patches/README.md)
adds opt-in `DeviceBuilder::with_limits(DeviceLimits::mobile())` to the engine's
`device`. The isolated probe uses it, and so do the servers in the tests.
Its packet allocation and transport changes leave the Noise/WireGuard algorithms,
crypto dependencies, upstream revision and lockfile unchanged.

Every packet the device holds has a reservation, 64 of them with these limits
and 8 of those for handshakes and cookies. Each accounts for a normalized
allocation of up to 4096 bytes and a simultaneously live encryption copy of the
same size; up to 32 buffers of 4096 bytes are kept for reuse. These are
bounds on requested packet-buffer storage, **not process RSS**.

Admission copies externally supplied packets into a normalized allocation, so a
small slice cannot retain a huge backing allocation. Reservations survive IP/WG
casts, in-place decryption and the encryption copy; they are released only when
packet storage is dropped. Replies retained by the caller keep their reservations.
Oversized or excess packets are dropped as packet loss. Full channels apply
backpressure; pressure does not terminate the device's I/O workers.

The shared budget and recycling cache persist across suspend/resume. Pending
packets and sessions are cleared on suspend/stop, including when diagnostic state
owners remain alive. UDP receive uses one packet per call and send batching is
clamped. Injected adapters must themselves bound their allocations and input
batches; our probe returns one IP packet and uses eight-packet external channels.

Expired receiver-index mappings are pruned whenever a new handshake index is
registered. Bounded mode rejects UAPI, external index tables and TUN/DAITA
feature combinations.

Observed locally on macOS arm64, 2026-09-08:

- All 86 library tests pass, including 12 new memory/pressure tests. They cover
  160,000 contended admissions, all 64 slots including the control reserve,
  normalization of a slice from a 4 MiB buffer, lease ownership through real
  encryption/decryption, global/per-peer pending limits, and cookie acceptance
  when the source table is full.
- 50,000 MTU-sized packets to an unreachable peer across five suspend/resume
  cycles keep the per-peer backlog at eight and release all reservations on each
  suspend. Blocked UDP send cancellation also releases queued reservations.
- Source-table flooding stays at 128 entries; 10,000 forced handshakes keep the
  receiver map limited to live indices without relying on timer cleanup.
- The live Xray probe floods up to 10,000 MTU-sized packets while the application
  does not drain replies. One observed run reached 56 data reservations and
  dropped 9,936 excess admissions. Reading replies again restores encrypted UDP
  exchange; suspend drains the remaining reservations and resume performs a fresh
  handshake. Scheduling can produce backpressure before admission saturation;
  both pressure paths are accepted, and successful recovery is required.
- Strict Clippy passes for the library, tests and probe. The guarded script is
  included in the Go-oracle CI job. Only the local macOS run is reported here;
  Linux CI and physical Apple/Android results are not claimed.

The subsequent [PSK ownership patch](../tools/wireguard-adapter-prototype/patches/gotatun-psk-hygiene.patch)
replaces plain PSK arrays in peer, update, inspection and Noise state with a
redacted boxed zeroizing owner. KDF calls borrow its bytes. Three additional
ownership/redaction tests join the existing PSK/rekey cases; the full engine suite
has 90 tests including the receive-backpressure regression. The runtime accepts optional PSK; see its
[configuration and lifetime contract](v07-wireguard-runtime.md).

The [runtime increment](v07-wireguard-runtime.md) now adds protected sockets,
cancellation ownership, smoltcp TCP/UDP, IPv4/IPv6 and JSON/core registration.
The runtime now covers up to eight peers, prefix overlap and authenticated source
isolation. Direct reference coverage and mobile SDK profiles are implemented;
broader independent protocol cases, application integration and physical-device
acceptance remain pending.

Sending never waits: a socket that has no room is asked again when it has.
Tests cover a carrier that is replaced while a batch waits, a batch the system
does not cut, one that holds the messages of a handshake, and what strangers
send.

The one-way stop state uses an atomic flag and a notification shared by all
waiters. Waiters register before rechecking the flag, so closure racing with
subscription cannot lose the wakeup; late subscribers observe the permanent
closed state. Closure wakes every waiter, including when another waiter was
canceled. This removes the stop-state read lock from per-packet checks without
changing restart, suspend or transport ownership.
