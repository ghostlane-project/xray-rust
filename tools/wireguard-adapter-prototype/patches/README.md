# GotaTun prototype patch provenance

- Upstream: [mullvad/gotatun v0.9.1](https://github.com/mullvad/gotatun/tree/dab390cdf9dcfb7a6fa85dd8798db92b681ad296),
  exact commit `dab390cdf9dcfb7a6fa85dd8798db92b681ad296`.
- Source archive SHA-256:
  `2a2745851b2989b6d388330b3b9ccfa180ecd12260014b708e01489abae02722`.
- First local patch: [gotatun-mobile-memory.patch](gotatun-mobile-memory.patch),
  authored for xray-rust's isolated mobile adapter probe on 2026-09-08.
- License: MPL-2.0; original source headers and incorporated upstream notices are
  preserved. Added source files carry MPL-2.0 identifiers. The production vendor tree
  retains the complete upstream licenses and notices.
- The first patch makes no Cargo manifest, Cargo.lock, crypto algorithm or reference pin changes.
  The production vendor tree applies this same patch and separately normalizes
  the crate manifest; see [vendor provenance](../../../vendor/gotatun/XRAY-PATCH.md).

The patch adds configurable packet admission, bounded pending queues/source
counters, receiver-index cleanup, immutable bounded device configuration,
suspend/stop reclamation, and 12 tests. It transfers packet reservations across
existing encryption/decryption calls; it does not replace those implementations.

The guarded script verifies the exact archive before applying this patch with
zero fuzz. It runs library tests and real IPv4 UDP interoperability/pressure
recovery against the unchanged Xray-core v26.7.28 reference. Run from the core
repository with Go 1.26.5 on PATH and Rust 1.96.0:

```sh
bash scripts/check-wireguard-adapter-prototype.sh
```

The [adapter contract](../../../docs/v07-wireguard-adapter.md) explains the actual
limits, exclusions and remaining adoption work. Allocation counters describe
packet storage reservations, not a process RSS measurement or a completed audit.

## PSK ownership patch

Apply [gotatun-psk-hygiene.patch](gotatun-psk-hygiene.patch) after the memory patch.
It replaces plain owned PSK arrays with a non-Copy, redacted, zeroizing boxed key
in `Peer`, `PeerMut`, Noise state and inspection snapshots. Constructors and
explicit clones allocate zero-filled owned storage before copying the secret;
ownership moves keep that allocation's address. The two handshake KDF calls now
borrow the key instead of producing a copied optional-array temporary. Replacement
and removal drop the old zeroizing owner. Set/update/get APIs now use the explicit
`PresharedKey` type; device/UAPI conversion and existing tests are adapted.

The patch adds `zeroize = 1.8.2` as a direct dependency of GotaTun using the version
already present in the upstream lockfile. Only that dependency edge is added to
the lockfile. It adds three tests for stable ownership/independent wiping,
redacted peer snapshots and Noise key replacement. Existing matching/mismatching
PSK, one-sided PSK, rekey and peer-update tests remain enabled.

Bounded mobile mode continues to reject UAPI. Its authorized plaintext export
format and broader UAPI key serialization are outside this runtime's secret
lifetime guarantee. Caller JSON/string buffers also remain caller-owned; the
runtime guarantees redaction and cleanup for its decoded key owners, not removal
of every compiler/crypto temporary or memory locking against swap/core dumps.

The shared guard verifies all eight patches with zero fuzz, compares the vendor tree,
runs all 91 engine tests, and tests PSK TCP/UDP and failed authentication against
Xray-core v26.7.28. Algorithm code and both upstream reference revisions remain
unchanged.

## Mobile build patch

Apply [gotatun-mobile-build.patch](gotatun-mobile-build.patch) after the PSK patch. The send-batch
limit helper is used only by the Linux, Android and Windows implementations.
Restrict its compilation to those platforms so `-D warnings` does not fail an
`aarch64-apple-ios` build on an unused helper. Socket behavior is unchanged.
Privileged kernel-TUN integration tests also require the `tun` feature. Gate
that module accordingly so Linux can compile the production `ring,device`
feature set, retaining all device, memory and protocol library tests.

## Receive backpressure patch

Apply [gotatun-mobile-progress.patch](gotatun-mobile-progress.patch) after the build patch. A full
inner IP receive queue must not hold the peer encryption lock: draining that
queue can require outgoing TCP ACKs through the same peer. Release the peer and
device locks after authentication/allowed-IP validation, before awaiting delivery.
Packet and queue budgets are unchanged. The regression test saturates the bounded
receive path and verifies that reverse traffic still arrives without draining it.

## Windows oversized-datagram patch

Apply [gotatun-windows-msgsize.patch](gotatun-windows-msgsize.patch) after the progress patch. It is
upstream commit `891e2137` (GotaTun 0.10.0), unchanged: the fix for
RUSTSEC-2026-0663. On Windows, a datagram larger than the receive buffer made
Winsock return `WSAEMSGSIZE`, and the receive worker ended instead of dropping
it, so one oversized datagram stopped inbound processing. The patched receive
path discards such a datagram and keeps receiving. Only
`src/udp/socket/windows.rs` changes; it is compiled for Windows alone.

## TAI64N base patch

Apply [gotatun-tai64n-base.patch](gotatun-tai64n-base.patch) after the oversized-datagram patch. GotaTun kept
boringtun's TAI64 label of the Unix epoch, 2^62 + 37, for the timestamp in a
handshake initiation. wireguard-go (`tai64n.base = 0x400000000000000a`, module
`golang.zx2c4.com/wireguard` v0.0.0-20250521234502-f333402bd9cb, the one
Xray-core v26.11.9 builds on) and the Linux kernel module use 2^62 + 10. A
responder accepts an initiation only with a timestamp after the last one it took
from that peer, so a wireguard-go client that took over a key right after this
one was refused for 27 seconds. The patch sets the base to 2^62 + 10 and moves
the arithmetic into `tai64n_stamp`, whose test pins the stamp of a fixed time to
wireguard-go's formula. wireguard-go also clears the low 24 bits of the
nanoseconds ("whitening"); GotaTun does not, and the patch leaves that: the
seconds decide every comparison more than 16.7 ms apart, and a responder
throttles initiations from one peer to one per 20 ms in any case. Only
`src/noise/handshake.rs` changes.

## Windows build patch

Apply [gotatun-windows-build.patch](gotatun-windows-build.patch) after the TAI64N patch.
`is_fatal_tun_error` downcasts to `wintun_bindings::Error` on Windows, but that
crate is a dependency only with the `tun` feature, which production does not
select (`ring,device`). Gate the downcast on `tun`; the `ERROR_HANDLE_EOF` check
before it stays. Nothing changes on other platforms or with `tun` on.

## Router atomics patch

Apply [gotatun-router-atomics.patch](gotatun-router-atomics.patch) after the Windows build patch.
32-bit MIPS (`mipsel-unknown-linux-musl`, most cheap routers) has no 64-bit
atomics, so `std::sync::atomic::AtomicU64` does not exist there. The Noise
session counters and the rate limiter take `AtomicU64` from a new module of
GotaTun's own, `src/atomic64.rs`, instead: it re-exports std's type wherever
the target has 64-bit atomics, so nothing changes on amd64, arm64, armv7 or any
Apple, Android or Windows target, and uses portable-atomic's lock-based
fallback only where it has not. portable-atomic is a dependency only for those
targets (`cfg(not(target_has_atomic = "64"))`); the patch adds it, at the
1.15.0 the workspace already locks, and its one edge to upstream's lockfile.
The patch is self-contained on purpose: `scripts/check-wireguard-runtime.sh`
builds and tests upstream's tree, patched, in a temporary directory of its own,
where no path into this workspace resolves. The workspace's other crates take
the same types from `crates/ghostlane-atomic64`;
`scripts/ghostlane/check-atomic64.py` allows only these two aliases.

## AmneziaWG patch

Apply [gotatun-amneziawg.patch](gotatun-amneziawg.patch) after the router
atomics patch. It adds `noise::TransportShape` (zeros appended to a transport
message's plaintext, set per peer), reads a plaintext that starts with a zero
byte as a keepalive, and gives `TimerParams` a rejection age, a count of
handshake attempts and a persistent keepalive range. With the defaults and no
shape, nothing changes on the wire or in the timers.

## In-place patch

Apply [gotatun-in-place.patch](gotatun-in-place.patch) after the AmneziaWG
patch. It lets a caller that has a buffer of its own seal and open transport
messages where they lie: `Tunn::seal_in_place` and `Tunn::open_in_place` do
what `handle_outgoing_packet` and `handle_incoming_packet` do with a packet
there is a session for, timers, counters and `TransportShape` included, and the
functions that take a `Packet` go through the same code. For a loop other than
the `device` feature's there are also `Tunn::set_queue_limit`, how many packets
wait for a session, and `RateLimiter::set_source_limit`, which only the device
could set. Nothing changes on the wire, in the timers or for the device.
