#!/usr/bin/env bash
# router-build.sh: ghostlane-engine for routers, static musl.
#
#   router-build.sh <out-dir> <target>...     build the engine for each target
#   router-build.sh --toolchain <target>      fetch the cross compiler, print its directory
#   router-build.sh --env <target>            print, for `eval`, the environment a
#                                             cargo build of another crate (the
#                                             app's CLI) for the target needs:
#                                             the same compiler, flags and nightly,
#                                             with ROUTER_NIGHTLY, ROUTER_BUILD_STD
#                                             and ROUTER_STRIP
#   router-build.sh --version <out-dir> <target>
#                                             run the built engine's `version`
#                                             under qemu-user and check it
#   router-build.sh --qemu <target>           print the qemu-user program for it
#
# Targets (design: ghostlane-project/ghostlane openspec change
# ghostlane-router-client, "Spike results (2026-11-28)"):
#   mipsel-unknown-linux-musl   most cheap routers (MT7621 and others: Keenetic,
#                               OpenWrt). Tier 3: a pinned nightly with
#                               -Zbuild-std. Soft-float o32, as Rust's target
#                               is, so the C of BoringSSL, AWS-LC and ring is
#                               built by a soft-float cross compiler
#                               (mipsel-unknown-linux-muslsf; a hard-float
#                               compiler's objects do not link).
#   aarch64-unknown-linux-musl  ARM routers. Tier 2; built with the same
#                               nightly so both legs share one toolchain.
#
# Per target, under <out-dir>:
#   bin/<target>/ghostlane-engine       stripped
#   symbols/<target>/ghostlane-engine   the same program before the strip
#   report/<target>.txt                 BUILD, SIZE, LINK and VERSION lines
#
# The profile is the workspace's release profile made small: opt-level "z",
# fat LTO, one codegen unit. panic stays "unwind" (the tun bridges catch a
# panicking flow). ROUTER_ROOMS=0 builds without the rooms (no BoringSSL, no
# olc crate); the default carries them, `--features boring`.
#
# Environment:
#   ROUTER_TOOLCHAINS   where the cross compilers live or are unpacked
#                       (default ${RUNNER_TEMP:-/tmp}/router-toolchains); a
#                       toolchain already unpacked there is used as it is.
#   ROUTER_NIGHTLY      the nightly (default below; the spike's).
#   ROUTER_JOBS         cargo's -j (default: cargo's own).
#   ROUTER_TARGET_DIR   cargo's target directory (default <checkout>/target).
#   QEMU_MIPSEL, QEMU_AARCH64   the qemu-user programs for --version (default
#                       qemu-mipsel-static, qemu-aarch64-static on PATH).
#
# Blockers the spike met, and where each is handled here:
#   1. no 64-bit atomics on mips32: crates/ghostlane-atomic64 in the source
#      (scripts/ghostlane/check-atomic64.py holds it);
#   2. boring 5.5's time_t on 32-bit musl: RUST_LIBC_UNSTABLE_MUSL_V1_2_3=1;
#   3. float ABI: the soft-float cross compiler;
#   4. no libunwind.a with -Zbuild-std: the cross compiler's libgcc_eh.a under
#      that name, and a static, non-PIE link;
#   5. -Dwarnings of .cargo/config.toml against a newer nightly's lints:
#      RUSTFLAGS from here replaces it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NIGHTLY="${ROUTER_NIGHTLY:-nightly-2026-11-28}"
TC="${ROUTER_TOOLCHAINS:-${RUNNER_TEMP:-/tmp}/router-toolchains}"

usage() {
    sed -n '3,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

# The cross compilers are musl-cross-make builds published as GitHub release
# assets by cross-tools/musl-cross (gcc 16.2, musl 1.2.5), checksum-pinned to
# the digests of release 20261001. GitHub's runners reach them; musl.cc,
# whose compilers the spike used, refuses those runners, and OpenWrt's
# release toolchain does not link a static C++ program (no _Unwind_Resume
# from libgcc_eh under -static), which BoringSSL's configure needs.
# mipsel-unknown-linux-muslsf is soft-float, as Rust's
# mipsel-unknown-linux-musl is (a hard-float compiler's objects do not link).
MUSL_CROSS_RELEASE=20261001

# toolchain_of <target>: "<toolchain name, also its prefix>"
toolchain_of() {
    case "$1" in
    mipsel-unknown-linux-musl) echo "mipsel-unknown-linux-muslsf" ;;
    aarch64-unknown-linux-musl) echo "aarch64-unknown-linux-musl" ;;
    *) echo "router-build.sh: no router target $1 (mipsel-unknown-linux-musl, aarch64-unknown-linux-musl)" >&2; return 2 ;;
    esac
}

# sum_of <toolchain name>: the sha256 of its archive in the release.
sum_of() {
    case "$1" in
    mipsel-unknown-linux-muslsf) echo 93fcfc5e8d28096941df04c3c5bc56b653d8aa81f8634671f236e0f443a451b6 ;;
    aarch64-unknown-linux-musl) echo 7bf54ef24ecbca3f418e6b74ddc055e3a23b2cbf31ffc0b9a25775189df344ad ;;
    esac
}

# fetch_toolchain <target>: unpacks the cross compiler once; prints its
# directory (its sysroot is <dir>/<name>/sysroot).
fetch_toolchain() {
    local name dir url tmp
    name="$(toolchain_of "$1")"
    dir="$TC/$name"
    if [ -x "$dir/bin/$name-gcc" ]; then
        echo "$dir"
        return 0
    fi
    mkdir -p "$TC"
    tmp="$(mktemp -d "$TC/.fetch.XXXXXX")"
    url="https://github.com/cross-tools/musl-cross/releases/download/$MUSL_CROSS_RELEASE/$name.tar.xz"
    # The archive's directories are read-only: a directory is moved to
    # another parent, and removed, only once its owner may write it (root
    # never notices; a runner's user does). Every step is checked by hand:
    # this runs inside $(...), where set -e does not stop it.
    if curl -fsSL --retry 3 --max-time 900 -o "$tmp/t.tar.xz" "$url" &&
        echo "$(sum_of "$name")  $tmp/t.tar.xz" | sha256sum -c --quiet - >&2 &&
        tar -C "$tmp" -xJf "$tmp/t.tar.xz" &&
        chmod -R u+w "$tmp" &&
        rm -rf "$dir" &&
        mv "$tmp/$name" "$dir" &&
        [ -x "$dir/bin/$name-gcc" ]; then
        rm -rf "$tmp"
        echo "$dir"
        return 0
    fi
    chmod -R u+w "$tmp" 2>/dev/null || true
    rm -rf "$tmp"
    echo "router-build.sh: $url: the download, its checksum or the unpacking failed" >&2
    return 1
}

# target_env <target>: the cross compiler, bindgen's sysroot, BoringSSL's C++
# runtime and the link flags, exported for cargo.
target_env() {
    local target="$1" prefix dir low up shim
    prefix="$(toolchain_of "$target")"
    dir="$(fetch_toolchain "$target")" || exit 1
    export PATH="$dir/bin:$PATH"
    low="$(echo "$target" | tr - _)"
    up="$(echo "$low" | tr a-z A-Z)"
    export "CC_$low=$prefix-gcc" "CXX_$low=$prefix-g++" "AR_$low=$prefix-ar"
    export "CARGO_TARGET_${up}_LINKER=$prefix-gcc"
    export "BINDGEN_EXTRA_CLANG_ARGS_$low=--sysroot=$dir/$prefix/sysroot"
    export "BORING_BSSL_RUST_CPPLIB_$low=static:-bundle=stdc++"
    STRIP_PROGRAM="$prefix-strip"
    BUILD_STD=""
    case "$target" in
    mipsel-*)
        shim="$TC/shim-$target"
        mkdir -p "$shim"
        cp -f "$(find "$dir/lib/gcc/$prefix" -name libgcc_eh.a | head -n 1)" "$shim/libunwind.a"
        export RUST_LIBC_UNSTABLE_MUSL_V1_2_3=1
        export RUSTFLAGS="-C link-self-contained=no -C target-feature=+crt-static -C relocation-model=static -C link-arg=-static -C link-arg=-no-pie -L native=$shim"
        BUILD_STD="-Zbuild-std=std,panic_unwind"
        ;;
    *)
        export RUSTFLAGS="-C target-feature=+crt-static"
        ;;
    esac
}

static_program() {
    local readelf
    readelf="$(command -v llvm-readelf || command -v readelf)"
    if "$readelf" -lW "$1" | grep -q INTERP; then echo "asks for an interpreter"; return 1; fi
    if "$readelf" -dW "$1" 2>/dev/null | grep -q NEEDED; then echo "needs a shared library"; return 1; fi
    echo "static"
}

qemu_of() {
    case "$1" in
    mipsel-*) echo "${QEMU_MIPSEL:-qemu-mipsel-static}" ;;
    aarch64-*) echo "${QEMU_AARCH64:-qemu-aarch64-static}" ;;
    esac
}

# run_version <out-dir> <target>: the engine prints its version JSON under
# qemu-user, with the rooms and BoringSSL when it was built with them.
run_version() {
    local out="$1" target="$2" exe said
    exe="$out/bin/$target/ghostlane-engine"
    [ -s "$exe" ] || { echo "router-build.sh: no $exe" >&2; return 1; }
    said="$("$(qemu_of "$target")" "$exe" version)"
    echo "$said"
    if [ "${ROUTER_ROOMS:-1}" = 1 ]; then
        echo "$said" | grep -q '"rooms":true' || { echo "router-build.sh: $target engine has no rooms" >&2; return 1; }
        echo "$said" | grep -q '"boringssl":true' || { echo "router-build.sh: $target engine has no BoringSSL" >&2; return 1; }
    fi
    mkdir -p "$out/report"
    echo "VERSION $target: $said" >> "$out/report/$target.txt"
}

build() {
    local out="$1" target="$2" start features="--features boring" tdir exe sym how
    target_env "$target"
    [ "${ROUTER_ROOMS:-1}" = 1 ] || features="--no-default-features"
    tdir="${ROUTER_TARGET_DIR:-$ROOT/target}"
    mkdir -p "$out/bin/$target" "$out/symbols/$target" "$out/report"
    : > "$out/report/$target.txt"
    start=$(date +%s)
    # shellcheck disable=SC2086
    (
        cd "$ROOT"
        CARGO_PROFILE_RELEASE_OPT_LEVEL=z CARGO_PROFILE_RELEASE_LTO=fat \
            CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_STRIP=false \
            CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never CARGO_NET_RETRY=5 \
            RUSTFMT="$(rustup which --toolchain "$NIGHTLY" rustfmt)" \
            cargo "+$NIGHTLY" build --locked --release --target "$target" --target-dir "$tdir" \
            ${ROUTER_JOBS:+-j "$ROUTER_JOBS"} $BUILD_STD -p ghostlane-engine $features
    )
    sym="$out/symbols/$target/ghostlane-engine"
    exe="$out/bin/$target/ghostlane-engine"
    cp -f "$tdir/$target/release/ghostlane-engine" "$sym"
    cp -f "$sym" "$exe"
    "$STRIP_PROGRAM" --strip-all "$exe"
    how="$(static_program "$exe")" || { echo "router-build.sh: $target engine: $how" >&2; return 1; }
    {
        echo "BUILD $target: ghostlane-engine ($features, $NIGHTLY) in $(($(date +%s) - start)) s"
        echo "SIZE $target: $(wc -c < "$exe" | tr -d ' ') bytes stripped, $(wc -c < "$sym" | tr -d ' ') with its symbols"
        echo "LINK $target: $how"
    } | tee -a "$out/report/$target.txt"
}

# print_env <target>: target_env's result as shell `export` lines.
print_env() {
    local target="$1" low up name
    target_env "$target" > /dev/null
    low="$(echo "$target" | tr - _)"
    up="$(echo "$low" | tr a-z A-Z)"
    for name in PATH "CC_$low" "CXX_$low" "AR_$low" "CARGO_TARGET_${up}_LINKER" \
        "BINDGEN_EXTRA_CLANG_ARGS_$low" "BORING_BSSL_RUST_CPPLIB_$low" RUSTFLAGS; do
        printf 'export %s=%q\n' "$name" "${!name}"
    done
    [ -z "${RUST_LIBC_UNSTABLE_MUSL_V1_2_3:-}" ] || echo "export RUST_LIBC_UNSTABLE_MUSL_V1_2_3=1"
    printf 'export ROUTER_NIGHTLY=%q ROUTER_BUILD_STD=%q ROUTER_STRIP=%q\n' "$NIGHTLY" "$BUILD_STD" "$STRIP_PROGRAM"
}

case "${1:-}" in
--env)
    [ $# -eq 2 ] || usage
    print_env "$2"
    ;;
--qemu)
    [ $# -eq 2 ] || usage
    qemu_of "$2"
    ;;
--toolchain)
    [ $# -eq 2 ] || usage
    fetch_toolchain "$2"
    ;;
--version)
    [ $# -eq 3 ] || usage
    run_version "$2" "$3"
    ;;
"" | -*) usage ;;
*)
    [ $# -ge 2 ] || usage
    out="$1"
    shift
    mkdir -p "$out"
    out="$(cd "$out" && pwd)"
    rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src,rustfmt --no-self-update >/dev/null
    for target in "$@"; do
        toolchain_of "$target" >/dev/null
        case "$target" in mipsel-*) ;; *) rustup target add --toolchain "$NIGHTLY" "$target" >/dev/null ;; esac
    done
    for target in "$@"; do
        ( build "$out" "$target" )
    done
    ;;
esac
