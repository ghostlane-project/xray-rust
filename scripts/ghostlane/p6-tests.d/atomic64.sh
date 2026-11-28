#!/usr/bin/env bash
# atomic64.sh <host|windows-report>
#
# A drop-in of p6-ci.sh: shipped code takes AtomicU64 and AtomicI64 only from
# crates/ghostlane-atomic64, or the mipsel router build (no 64-bit atomics on
# mips32) breaks. The check reads source text only, so it runs once, on the
# Linux host leg; the self-test first, then the tree.
set -euo pipefail
mode="${1:?usage: atomic64.sh host|windows-report}"
[ "$mode" = host ] && [ "$(uname -s)" = Linux ] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
python3 scripts/ghostlane/check-atomic64.py --selftest
python3 scripts/ghostlane/check-atomic64.py .
