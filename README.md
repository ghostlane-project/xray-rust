<p align="center">
  <a href="https://github.com/ghostlane-project/ghostlane"><img src="https://github.com/ghostlane-project/ghostlane/raw/main/androidApp/src/main/res/playstore_icon.png" alt="Ghostlane" width="96"></a>
</p>

<h1 align="center">Ghostlane core</h1>

<p align="center">
  <b>The Rust core of the Ghostlane apps.</b><br>
  One native library for the ordinary proxy protocols and for olcRTC.
</p>

<p align="center">
  <a href="#licence"><img src="docs/badges/license-mpl-2.0.svg" alt="License: MPL-2.0"></a>
  <a href="https://github.com/ghostlane-project/ghostlane"><img src="docs/badges/app-ghostlane.svg" alt="The app: ghostlane-project/ghostlane"></a>
  <a href="https://opencollective.com/ghostlane"><img src="docs/badges/funding.svg" alt="Funding: Open Collective"></a>
</p>

<p align="center">
  Thanks to these VPN providers, who help test the Ghostlane core.
</p>

<p align="center">
  <a href="https://proofkit.org"><img src="docs/badges/partners/proofkit-testing-partner.svg" width="138" align="middle" alt="Testing partner: proofkit.org"></a>&nbsp;
  <a href="https://xrayreality.org"><img src="docs/badges/partners/xrayreality-testing-partner.svg" width="159" align="middle" alt="Testing partner: xrayreality.org"></a>
</p>

## What this is

[Ghostlane](https://github.com/ghostlane-project/ghostlane) is an open-source
VPN client for Android, iOS, macOS, Windows and Linux. This repository is the
core its apps run on: one Rust library, `ghostlane-core`, with two engines
inside.

- **A proxy core** for the ordinary protocols: VLESS with REALITY, Vision,
  XHTTP and Mux, VMess AEAD, Trojan, AnyTLS, Shadowsocks, Hysteria 2, TUIC,
  WireGuard, AmneziaWG, MASQUE and more. [What it carries](#what-it-carries) is
  the whole list.
- **An olcRTC client.** olcRTC is the project's transport, a tunnel inside a
  WebRTC video call. Its engine in Go is
  [ghostlane-project/olcrtc](https://github.com/ghostlane-project/olcrtc).

Both run on one Tokio runtime, with one allocator that counts the heap and one
budget for the bytes held in flight, because an iPhone packet tunnel extension
gets about 50 MB.

## Measured in the open

<p align="center">
  <a href="https://ghostlane-project.github.io/benchmarks/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://ghostlane-project.github.io/benchmarks-card/latest/card-en-dark.svg">
      <img src="https://ghostlane-project.github.io/benchmarks-card/latest/card-en-light.svg" width="100%" alt="Four engines side by side: memory with a large list of sites, memory with eight downloads, speed of eight downloads, processor time for 1 GB.">
    </picture>
  </a>
</p>

Every release of the app measures this core beside sing-box, Xray-core and mihomo, and holds it to the
release before: a number that got worse stops the release. The picture is of the newest one. The
**[Benchmarks page](https://ghostlane-project.github.io/benchmarks/)** has the charts, every protocol and
release after release, the numbers where another engine is ahead, and what is not measured.

The script is in the app's repository and measures any commit of this one:
[how it is measured, and how to repeat it](https://github.com/ghostlane-project/ghostlane/blob/main/docs/speed.md).

What keeps the memory low: the names of a large list are held as short keyed hashes, a stream is encrypted
and decrypted in the buffer it came in, and the bytes in flight have one budget for the whole process. What
was done for speed is told change by change in the [changelog](CHANGELOG.md) and [`changelog.d/`](changelog.d).

## What it carries

All of it is the client's side. "In the apps" is what a person connects with in
the release of Ghostlane made from this branch; the rest works here, from a
configuration, and no screen of the apps opens it yet.

| Protocol | In the apps | Whose work |
| --- | --- | --- |
| VLESS with REALITY or TLS, with Vision and VLESS Encryption | yes | upstream |
| VMess AEAD, Trojan, Shadowsocks (AEAD and 2022), SOCKS5 | yes | upstream |
| Hysteria 2, with Salamander, Gecko and port hopping | yes | upstream |
| Hysteria 2 through a TURN relay of a meeting service | yes | **Ghostlane** |
| olcRTC: a tunnel inside a video call, in nine meeting services | yes | **Ghostlane** |
| TUIC version 5, and AnyTLS over TLS or REALITY | yes | **Ghostlane** |
| WireGuard | yes | upstream, on a TCP and UDP stack by **Ghostlane** |
| AmneziaWG, up to version 3.1 | yes | **Ghostlane** |
| MASQUE: CONNECT-IP over HTTP/3 and HTTP/2 | yes | upstream, on the same stack |
| XDRIVE: VLESS through files in a cloud storage | not yet | upstream |
| HTTP proxy, and the bridge side of VLESS reverse proxy | not yet | upstream |

| Carried over | In the apps | Whose work |
| --- | --- | --- |
| TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP | yes | upstream |
| HTTP/2 (`type=http`), through XHTTP's `stream-one` | yes | **Ghostlane** |
| mKCP | not yet | upstream |

| Disguised as | In the apps | Whose work |
| --- | --- | --- |
| a TLS greeting cut into pieces, noise before the first packet | yes | upstream |
| scripted headers, sudoku | not yet | upstream |
| DNS queries (`xdns`), pings (`xicmp`), a Minecraft login (`xmc`) | not yet | upstream |
| a meeting point for a server behind NAT (`realm`) | not yet | upstream |

In VPN mode the core takes the packets of the system's own interface and makes
connections and datagrams of them itself, with no second program in between. That
tunnel is Ghostlane's, and so is routing by the program a connection comes from.

olcRTC was begun by [openlibrecommunity/olcrtc](https://github.com/openlibrecommunity/olcrtc),
now archived. Ghostlane took it over: the meeting services added since and this
client in Rust are ours. How far each part of the proxy core goes, and what it
was checked against, is in upstream's [status](docs/status.md).

## Versions

The core carries the version of the app it ships in: Ghostlane 1.0.556 runs on
core 1.0.556. When a release of the app keeps the core of the one before, the
core gets no new version.

The [releases](https://github.com/ghostlane-project/xray-rust/releases) say what
changed in each and which xray-rust it is built on. The numbers begin with
1.0.503, of 28 November 2026. The version in `Cargo.toml` is upstream's.

## Built on xray-rust

The proxy core is
**[aimalygin/xray-rust](https://github.com/aimalygin/xray-rust)**, under the
MPL-2.0. Its author and contributors wrote the configuration parser, routing
and DNS, the TUN stack, the protocol clients and transports, the C ABI, the
Swift and Kotlin adapters, the fuzz targets and the checks against Xray-core.
What is not listed under [What Ghostlane adds](#what-ghostlane-adds) comes from
that project, and we are grateful for it.

For everything we did not change, upstream is the reference: its
[README](https://github.com/aimalygin/xray-rust#readme) for the protocol
matrix, benchmarks, releases and mobile SDK packages, and its documentation,
kept in [`docs/`](docs) with our additions: [status](docs/status.md),
[configuration compatibility](docs/config-compatibility.md),
[differences from Xray-core](docs/xray-core-differences.md),
[architecture](docs/architecture.md) and [verification](docs/verification.md).

## What Ghostlane adds

- [`olc/`](olc): the olcRTC client in Rust, ported from the Go engine
- [`crates/ghostlane-core`](crates/ghostlane-core): the one library the apps link, with both engines
- [`crates/ghostlane-runtime`](crates/ghostlane-runtime): the runtime, counting allocator and byte budget they share
- [`crates/ghostlane-aead`](crates/ghostlane-aead): AES-GCM from whichever cipher library is the faster one on the processor
- [`crates/ghostlane-tunnel`](crates/ghostlane-tunnel): the packets of the system's tunnel turned into connections and datagrams
- [`crates/xray-ffi`](crates/xray-ffi): a [network reset](docs/ffi.md#network-reset) and a [log callback](docs/ffi.md#runtime-log-abi-121) in the C ABI
- `crates/xray-transport/src/tuic`, `crates/xray-proxy/src/{tuic,anytls}`: TUIC and AnyTLS
- `crates/xray-wireguard`, [`vendor/gotatun`](vendor/gotatun): AmneziaWG
- `crates/xray-transport/src/relay`: Hysteria 2 through a TURN relay
- `crates/xray-config`: VLESS over HTTP/2 (`type=http`), through XHTTP's `stream-one`
- `crates/xray-core-rs`, `xray-proxy`: routing by the program a connection comes from
- `crates/xray-core-rs`, `xray-proxy`, `xray-config`: hev-socks5's [`FWD_UDP`](docs/xray-core-differences.md#socks-inbound-fwd_udp-hev-socks5), a [DNS forward rule](docs/config-compatibility.md#dns-outbound), a runtime log that follows the config
- `crates/xray-transport`, [`vendor/`](vendor): one byte budget for the payload held in flight, HTTP/2 receive credit inside it
- [`ghostlane-guards.yml`](.github/workflows/ghostlane-guards.yml): memory guards (size lints and release-profile size tests)

Inside `olc/`: the client and its SOCKS5 front, WebRTC on str0m, the wire and
mux crates, one crate per meeting service, the apps' API (`olc-ffi`), patched
dependencies (`olc/vendor`) and an interop suite that runs this client against
the Go engine at a pinned commit (`olc/interop`). The changes to the proxy core
in this list are described under `Unreleased` in the [changelog](CHANGELOG.md).

## Branches

| Branch | What it is |
| --- | --- |
| `main` | A mirror of upstream. We never commit to it |
| `ghostlane` | Upstream plus our changes. The apps build from it, pinned by commit |
| `gl/*`, `p6/*`, `lab/*` | Work in progress, deleted once it is merged |
| `p6/integ` | Where changes were gathered until December 2026 |

`ghostlane` does not carry upstream's `website/`: nothing here is built from it,
and its npm packages only filled the security alerts. When a merge from upstream
stops at a file in that folder, delete it again.

## Layout

- [`crates/`](crates): `xray-*` (the proxy core), `ghostlane-core`, `ghostlane-runtime`
- [`olc/`](olc): the olcRTC client, its vendored crates, its interop suite
- [`platform/`](platform): upstream's Swift and Kotlin adapters and sample apps
- [`vendor/`](vendor): patched third-party crates
- [`tests/`](tests), [`fuzz/`](fuzz): shared fixtures, cargo-fuzz targets
- [`tools/`](tools), [`scripts/`](scripts): Go oracles; build, interop, benchmark and release checks
- [`docs/`](docs): documentation

## Building and testing

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml). These
are commands the workflow files on this branch run:

```sh
# upstream's test suite, .github/workflows/ci.yml
cargo test --workspace --exclude xray-rust-fuzz --all-targets --locked
# Ghostlane's memory guards, .github/workflows/ghostlane-guards.yml
cargo test --release --locked -p xray-core-rs --lib size_tests
cargo test --release --locked -p xray-transport --test size_guards
cargo test --release --locked -p xray-core-rs --test udp_association_memory
# the olcRTC crates, .github/workflows/olc-p2p-lab.yml
cargo test --locked -p olc-rtc -p olc-vp8channel -p olc-kcp -p olc-client -p olc-net
```

The gates under [`olc/interop`](olc/interop) need Go and fetch the Go engine at
its pin. The olcRTC crates' `boring` feature, which the apps' builds turn on,
needs cmake and libclang.

## Using it

The apps link `ghostlane-core`. They call the proxy core through upstream's
C ABI ([`xray_ffi.h`](crates/xray-ffi/include/xray_ffi.h), explained in
[docs/ffi.md](docs/ffi.md)) and the olcRTC client through `OlcrtcRuntime` in
[`olc/olc-ffi`](olc/olc-ffi), a UniFFI API with generated Swift and Kotlin
bindings. The app repository's
[`build-ghostlane-core-ios.sh`](https://github.com/ghostlane-project/ghostlane/blob/main/scripts/build-ghostlane-core-ios.sh)
is a complete build at a pinned commit.

## Status

- In active development. A version here is a commit that builds, the one an app
  release was made from; no crates or packages are published.
- What works in the Ghostlane apps today is what the
  [app repository](https://github.com/ghostlane-project/ghostlane) says.
- The olcRTC client on this branch reaches nine meeting services: Jitsi, Sber
  SaluteJazz, VK Calls, VK Teams, MTS Link, DION, Kontur Talk, Bitrix24 and
  Yandex Telemost.
- No independent security audit: upstream says so of the proxy core in its
  [security policy](SECURITY.md), and none is recorded here for what we added.

## Funding

Ghostlane is free, and nothing in it is sold. The project, this core included,
is funded through **[Open Collective](https://opencollective.com/ghostlane)**.
Open Source Collective holds the funds as fiscal host, and every contribution
and expense is public on the collective's page. The rules are in the app's
[FUNDING.md](https://github.com/ghostlane-project/ghostlane/blob/main/FUNDING.md).

The donation addresses in upstream's README belong to upstream's author, not to
this project. To support that work, see
[upstream's README](https://github.com/aimalygin/xray-rust#support-the-project).

## Help and security

Issues are switched off here. Bugs and questions go to the
[app's tracker](https://github.com/ghostlane-project/ghostlane/issues).
Security problems never go in a public issue: report them privately, as the app's
[SECURITY.md](https://github.com/ghostlane-project/ghostlane/blob/main/SECURITY.md)
describes. [`SECURITY.md`](SECURITY.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md)
in this tree are upstream's own and describe upstream's process.

## Licence

The repository is under the [Mozilla Public License 2.0](LICENSE), as upstream
is. The [`olc/`](olc) directory is under the Apache License 2.0
([`olc/LICENSE`](olc/LICENSE), [`olc/NOTICE`](olc/NOTICE)), as is the olcRTC
engine it is ported from. The crates under [`vendor/`](vendor) and
[`olc/vendor/`](olc/vendor) are third-party code under their own licences,
named in each crate's `Cargo.toml`. Downloaded geodata and other third-party
components remain under their respective licences; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
