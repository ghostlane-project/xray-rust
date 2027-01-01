#!/usr/bin/env bash
# A stand-in for cargo: a static library with every function of the header, each of them one instruction.
set -euo pipefail
target=""
while [ $# -gt 0 ]; do [ "$1" = --target ] && target=$2; shift; done
case "$target" in
  aarch64-apple-ios) sdk=iphoneos triple=arm64-apple-ios15.0 ;;
  aarch64-apple-ios-sim) sdk=iphonesimulator triple=arm64-apple-ios15.0-simulator ;;
  x86_64-apple-ios) sdk=iphonesimulator triple=x86_64-apple-ios15.0-simulator ;;
  aarch64-apple-tvos) sdk=appletvos triple=arm64-apple-tvos14.0 ;;
  aarch64-apple-tvos-sim) sdk=appletvsimulator triple=arm64-apple-tvos14.0-simulator ;;
  x86_64-apple-tvos) sdk=appletvsimulator triple=x86_64-apple-tvos14.0-simulator ;;
  aarch64-apple-darwin) sdk=macosx triple=arm64-apple-macos11.0 ;;
  x86_64-apple-darwin) sdk=macosx triple=x86_64-apple-macos11.0 ;;
  *) echo "no stub for $target" >&2; exit 1 ;;
esac
out="$CARGO_TARGET_DIR/$target/release"
mkdir -p "$out"
grep -oE '\bxray_[a-z0-9_]+ *\(' crates/xray-ffi/include/xray_ffi.h | tr -d ' (' | sort -u |
  awk '{print ".globl _" $1; print "_" $1 ":"; print "  ret"}' > "$out/stub.s"
xcrun --sdk "$sdk" clang -target "$triple" -c "$out/stub.s" -o "$out/stub.o"
xcrun --sdk "$sdk" libtool -static -o "$out/libxray_ffi.a" "$out/stub.o"
echo "stub for $target: $(grep -c globl "$out/stub.s") functions"
