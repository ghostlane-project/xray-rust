# GotaTun provenance and local changes

Upstream: Mullvad GotaTun v0.9.1, commit
`dab390cdf9dcfb7a6fa85dd8798db92b681ad296`.
Archive: `https://codeload.github.com/mullvad/gotatun/tar.gz/dab390cdf9dcfb7a6fa85dd8798db92b681ad296`.
SHA-256: `2a2745851b2989b6d388330b3b9ccfa180ecd12260014b708e01489abae02722`.

The exact source is modified by
`tools/wireguard-adapter-prototype/patches/gotatun-mobile-memory.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-psk-hygiene.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-mobile-build.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-mobile-progress.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-windows-msgsize.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-tai64n-base.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-windows-build.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-router-atomics.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-amneziawg.patch`, then
`tools/wireguard-adapter-prototype/patches/gotatun-in-place.patch`.
It adds opt-in bounded device resources; see that directory's README for the
changed files and scope. The second patch replaces owned PSK arrays with a
redacted `PresharedKey(Box<Zeroizing<[u8; 32]>>)` through peer, update and Noise
state. Handshake KDF calls borrow it. It adds a direct dependency on the already
locked zeroize 1.8.2 and one edge in the upstream lockfile; no package version is
changed by the PSK patch. Cryptographic algorithms remain upstream's.
The build patch compiles the batched-send size helper only on Linux, Android
and Windows, where it is used. The generic iOS/tvOS implementation does not
call it; the upstream macOS-only exclusion otherwise fails `-D warnings` on
those targets. It also gates privileged kernel-TUN integration tests on the
`tun` feature they require, so the `ring,device` library tests compile on Linux
without kernel-TUN support. The device, memory and protocol tests remain enabled.
No socket or packet behavior changes.
The progress patch releases the peer/device locks after authenticated source
validation and before waiting for inner IP receive capacity. This prevents a
stalled receiver from blocking outgoing encryption for the same peer. Its
bounded-queue regression test also runs in the upstream adapter gate.
The Windows patch is upstream commit `891e2137` (GotaTun 0.10.0), the fix for
RUSTSEC-2026-0663, taken unchanged: the Windows receive path drops a datagram
that Winsock rejects with `WSAEMSGSIZE` and keeps receiving, instead of ending
the receive loop. It changes only `src/udp/socket/windows.rs`, which is
compiled for Windows alone; xray-rust supplies its own UDP transport, so its
build never reached this code.
The TAI64N patch stamps handshake initiations on wireguard-go's base,
2^62 + 10, instead of boringtun's 2^62 + 37, so that a wireguard-go client and
this one can take over one key from each other without the responder refusing
the newcomer's timestamp as old. It changes only `src/noise/handshake.rs`; the
nanoseconds stay unwhitened.
The Windows build patch gates one `wintun_bindings` error downcast in
`src/tun/buffer.rs` on the `tun` feature that makes that crate a dependency.
Without it the production feature set (`ring,device`) does not compile for
Windows. Nothing changes where `tun` is on or off elsewhere.
The router atomics patch takes `AtomicU64` in `noise/session.rs` and
`noise/rate_limiter.rs` from a new module, `src/atomic64.rs`: std's own type
wherever the target has 64-bit atomics, and portable-atomic's lock-based
fallback on 32-bit MIPS routers, which have none. portable-atomic 1.15.0 is a
dependency only where the target has no 64-bit atomics, with one new package
and one edge in the upstream lockfile. The patch needs nothing outside
upstream's tree. Nothing changes on any other target.
`tools/wireguard-adapter-prototype/prepare_vendor.py` copies the crate sources,
README and license notices, expands workspace manifest fields/dependencies and
removes benchmark declarations. It does not copy upstream's privileged TUN runner.

The same script makes the copy the package `xray-gotatun` 0.9.102: GotaTun
0.9.1, fork release 2 (`docs/vendored-forks.md`). It sets the manifest's name,
version, description and `repository`, names the library `gotatun` as before,
and puts a notice above upstream's README.

`scripts/check-wireguard-runtime.sh` verifies the archive, applies all ten patches with
zero fuzz, regenerates this crate and compares every file except this note. It
then runs engine tests, the IP adapter probe and TCP/UDP/core interoperability
against a freshly built, verified Xray-core v26.7.28 checkout. The
`--verify-vendor-only` option checks source provenance without building or running
the test suites. `GOTATUN_ARCHIVE` supplies an optional checksum-verified local
archive for offline provenance checks.

MPL-2.0 and upstream BSD notices are retained in LICENSE and LICENSE-CLOUDFLARE.
Production selects only `ring`, and the tests of `xray-wireguard` `ring,device`;
no kernel TUN, UAPI, PCAP or DAITA feature is enabled. The runtime accepts one peer with optional PSK and rejects nonzero reserved bytes.
The AmneziaWG patch lets a tunnel append zeros to the plaintext of its
transport messages (`TransportShape`, set per peer), treats a plaintext that
starts with a zero byte as a keepalive, and adds to `TimerParams` the session
age at which keys are rejected, a count of handshake attempts and a persistent
keepalive interval drawn from a range; a device with bounded resources takes
a peer's timer parameters. With the defaults and no shape, nothing
changes.
The in-place patch splits what `Tunn` does with a transport message from the
buffer it is in: `seal_in_place` and `open_in_place` work on the caller's bytes,
and the functions that take a `Packet` go through them. It also lets a caller
bound the packets that wait for a session (`Tunn::set_queue_limit`) and the
addresses whose handshakes are counted (`RateLimiter::set_source_limit`)
without the `device` feature, which the runtime does not build.
