#!/usr/bin/env python3
"""check-atomic64.py [--selftest] [root]

Fails when shipped Rust code takes AtomicU64 or AtomicI64 from anywhere but
crates/ghostlane-atomic64 (or, inside vendored GotaTun, its own alias module
src/atomic64.rs, which the router patch adds so that upstream's tree, patched
in a directory of its own, needs nothing from this workspace). 32-bit MIPS routers (mipsel-unknown-linux-musl)
have no 64-bit atomics: std's AtomicU64 and AtomicI64 do not exist there, and
one direct use breaks the router build of the whole engine. The alias crate
is std's own type wherever the target has 64-bit atomics, so amd64 and arm64
pay nothing; portable-atomic named directly would cost them its lock-based
fallback, so that is refused too.

Scanned: every tracked .rs file under crates/, olc/ and vendor/, except the
two aliases and test, bench, example and fuzz code (no router build compiles
them). Refused:
  std::sync::atomic::AtomicU64 (or core::, or AtomicI64)
  atomic::{..., AtomicU64, ...}   a use tree, nested or over several lines
  atomic::AtomicU64               inside a `use std::sync::{...}` tree
  atomic::*                       in a file that names AtomicU64 or AtomicI64
  portable_atomic::               anywhere
"""
import re
import subprocess
import sys

ALIASES = ("crates/ghostlane-atomic64/", "vendor/gotatun/src/atomic64.rs")
SKIP_DIRS = {"tests", "benches", "examples", "fuzz"}
RULES = [
    (re.compile(r"\b(?:std|core)::sync::atomic::Atomic[UI]64\b"), "std's 64-bit atomic named directly"),
    (re.compile(r"\batomic::\{[^}]*\bAtomic[UI]64\b", re.S), "std's 64-bit atomic in a use tree"),
    (re.compile(r"(?<!ghostlane_)\batomic::Atomic[UI]64\b"), "std's 64-bit atomic in a use tree"),
    (re.compile(r"\bportable_atomic::"), "portable-atomic named directly (amd64 and arm64 would pay its fallback)"),
]
GLOB = re.compile(r"\b(?:std|core)::sync::atomic::\*|\batomic::\*")
NAMES = re.compile(r"\bAtomic[UI]64\b")
COMMENT = re.compile(r"//[^\n]*")


def scanned(path):
    if not path.endswith(".rs") or path.startswith(ALIASES):
        return False
    if not path.startswith(("crates/", "olc/", "vendor/")):
        return False
    return not (set(path.split("/")[:-1]) & SKIP_DIRS)


def problems(path, text):
    """[(line, why)] for one file's text; line comments are not code."""
    code = COMMENT.sub(lambda m: " " * len(m.group(0)), text)
    found = []
    for rule, why in RULES:
        for m in rule.finditer(code):
            found.append((code.count("\n", 0, m.start()) + 1, why))
    if NAMES.search(code):
        for m in GLOB.finditer(code):
            found.append((code.count("\n", 0, m.start()) + 1, "a glob import of std's atomics in a file that names a 64-bit one"))
    return sorted(set(found))


def selftest():
    bad = {
        "plain": "use std::sync::atomic::AtomicU64;\n",
        "signed": "static X: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);\n",
        "list": "use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};\n",
        "multi-line list": "use std::sync::atomic::{\n    AtomicBool,\n    AtomicU64,\n};\n",
        "nested tree": "use std::{\n    sync::{\n        atomic::{AtomicBool, AtomicU64, Ordering},\n        Arc,\n    },\n};\n",
        "nested name": "use std::sync::{atomic::AtomicI64, Arc};\n",
        "portable": "use portable_atomic::AtomicU64;\n",
        "glob": "use std::sync::atomic::*;\nstatic X: AtomicU64 = AtomicU64::new(0);\n",
    }
    good = {
        "alias": "use ghostlane_atomic64::AtomicU64;\nuse std::sync::atomic::{AtomicBool, Ordering};\n",
        "alias path": "x: ghostlane_atomic64::AtomicI64,\n",
        "gotatun's alias": "use crate::atomic64::AtomicU64;\nuse std::sync::atomic::Ordering;\n",
        "gotatun's alias in a tree": "use crate::{\n    atomic64::AtomicU64,\n    noise::errors::WireGuardError,\n};\n",
        "32-bit only": "use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};\n",
        "glob without 64": "use std::sync::atomic::*;\nstatic X: AtomicU32 = AtomicU32::new(0);\n",
        "comment": "// std::sync::atomic::AtomicU64 does not exist on mips32\n",
    }
    failed = 0
    for name, text in bad.items():
        if not problems("crates/x/src/lib.rs", text):
            print(f"selftest: '{name}' was not refused", file=sys.stderr)
            failed += 1
    for name, text in good.items():
        got = problems("crates/x/src/lib.rs", text)
        if got:
            print(f"selftest: '{name}' was refused: {got}", file=sys.stderr)
            failed += 1
    for path, want in [
        ("crates/xray-core-rs/src/tun.rs", True),
        ("olc/olc-rtc/src/peer.rs", True),
        ("vendor/gotatun/src/noise/session.rs", True),
        ("crates/ghostlane-atomic64/src/lib.rs", False),
        ("vendor/gotatun/src/atomic64.rs", False),
        ("vendor/gotatun/src/noise/rate_limiter.rs", True),
        ("crates/xray-core-rs/tests/udp.rs", False),
        ("olc/vendor/str0m-0.25.0/examples/chat.rs", False),
        ("fuzz/fuzz_targets/x.rs", False),
        ("tools/x/main.rs", False),
    ]:
        if scanned(path) != want:
            print(f"selftest: {path} scanned={scanned(path)}, want {want}", file=sys.stderr)
            failed += 1
    print("check-atomic64 selftest: " + ("ok" if not failed else f"{failed} failed"))
    return 1 if failed else 0


def main(argv):
    if argv[:1] == ["--selftest"]:
        return selftest()
    root = argv[0] if argv else "."
    files = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "*.rs"],
                           check=True, capture_output=True).stdout.decode().split("\0")
    bad = 0
    count = 0
    for path in filter(None, files):
        if not scanned(path):
            continue
        count += 1
        with open(f"{root}/{path}", encoding="utf-8", errors="replace") as f:
            text = f.read()
        for line, why in problems(path, text):
            print(f"{path}:{line}: {why}; take it from ghostlane_atomic64 (crates/ghostlane-atomic64), in GotaTun from crate::atomic64")
            bad += 1
    if bad:
        print(f"check-atomic64: {bad} direct 64-bit atomic(s) in {count} files: the mipsel router build has none", file=sys.stderr)
        return 1
    print(f"check-atomic64: ok, {count} files take AtomicU64/AtomicI64 only from the aliases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
