#!/usr/bin/env python3
"""Number the core after the Ghostlane release that carries it.

Fork only (ghostlane-project/xray-rust). Every release of the app names one
commit of this repository, the pin. For each app release newer than the newest
numbered core, this makes a release here with the app's own version, at that
commit. A release that carries the same core as the one before gets none.

  core-release.py            make what is missing
  core-release.py --dry-run  print it instead

It needs a full clone and GITHUB_TOKEN. A release that exists is never
changed, so one written by hand stays as it is.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from datetime import datetime

APP = "ghostlane-project/ghostlane"
CORE = "ghostlane-project/xray-rust"
UPSTREAM = "aimalygin/xray-rust"
BRANCH = "origin/ghostlane"
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
MERGE = re.compile(r"^Merge pull request #(\d+) from ghostlane-project/")
ASIDE = re.compile(r"^(docs?|tests?|ci|lab|changelog|notices|interop)\b", re.I)
PIN = re.compile(r"^GHOSTLANE_CORE_COMMIT=([0-9a-f]{40})$", re.M)


def number(tag: str) -> tuple[int, ...] | None:
    """v1.0.558 or 1.0.558 -> (1, 0, 558); anything else is no version."""
    match = VERSION.match(tag)
    return tuple(map(int, match.groups())) if match else None


def pin_of(text: str) -> str:
    found = PIN.findall(text)
    if len(found) != 1:
        raise SystemExit(f"the pin file names {len(found)} commits, not one")
    return found[0]


def bullets(text: str) -> list[str]:
    """The top-level `- ` entries of a changelog, each on one line."""
    found: list[str] = []
    entry: list[str] | None = None
    for line in text.split("\n"):
        if line.startswith("- "):
            entry = [line]
            found.append("")
        elif entry is not None and line.startswith("  ") and line.strip():
            entry.append(line.strip())
        else:
            entry = None
            continue
        found[-1] = " ".join(entry)
    return found


def fresh(now: list[str], *before: list[str]) -> list[str]:
    known = {entry for entries in before for entry in entries}
    return [entry for entry in dict.fromkeys(now) if entry not in known]


def missing(app_tags: list[str], core_tags: list[str]) -> list[str]:
    """The app's versions after the newest numbered core, oldest first."""
    done = max((n for n in map(number, core_tags) if n), default=None)
    if done is None:
        raise SystemExit("no numbered core to go on from")
    return sorted((t for t in app_tags if (n := number(t)) and n > done), key=number)


def pulls(log: str) -> list[str]:
    """The pull requests of this repository in `git log --merges`, oldest first."""
    found = []
    for message in log.split("\0"):
        lines = [line for line in message.strip().split("\n") if line.strip()]
        match = MERGE.match(lines[0]) if len(lines) > 1 else None
        if match:
            found.append(f"- {lines[1].strip()} (#{match[1]})")
    return found[::-1]


def commits(log: str, most: int = 20) -> list[str]:
    """What the commits' own subjects say, for a core with neither entry nor pull request."""
    subjects = [s for s in reversed(log.splitlines()) if s and not ASIDE.match(s)]
    more = len(subjects) - most
    return [f"- {s}" for s in subjects[:most]] + ([f"- and {more} more"] if more > 0 else [])


def page(version: str, date: str, previous: str, entries: list[str], merged: list[str], base: str) -> str:
    parts = [("What changed", entries), ("Pull requests", merged)]
    changed = "".join(f"### {title}\n\n" + "\n".join(lines) + "\n\n" for title, lines in parts if lines)
    return (
        f"The core inside [Ghostlane {version}](https://github.com/{APP}/releases/tag/v{version}), {date}.\n\n"
        f"{changed}"
        f"### Built on\n\n[xray-rust](https://github.com/{UPSTREAM}), its `main` of {base}.\n\n"
        f"[Every change since {previous}](https://github.com/{CORE}/compare/{previous}...{version})\n")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def entries_at(commit: str) -> list[str]:
    names = git("ls-tree", "--name-only", commit, "changelog.d/").split()
    texts = [git("show", f"{commit}:{n}") for n in names if n.endswith(".md") and not n.endswith("/README.md")]
    return [b for text in [*texts, git("show", f"{commit}:CHANGELOG.md")] for b in bullets(text)]


def fetch(url: str, body: dict | None = None):
    request = urllib.request.Request(url, headers={"User-Agent": "ghostlane-core-release"})
    if url.startswith("https://api.github.com/"):
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
    if body is not None:
        request.data = json.dumps(body).encode()
    with urllib.request.urlopen(request, timeout=30) as answer:
        return answer.read().decode()


def releases(repository: str) -> list[dict]:
    return json.loads(fetch(f"https://api.github.com/repos/{repository}/releases?per_page=100"))


def main(argv: list[str]) -> int:
    dry = argv == ["--dry-run"]
    if argv and not dry:
        print(__doc__)
        return 2
    app = {r["tag_name"]: r for r in releases(APP) if not r["draft"]}
    numbered = [r["tag_name"] for r in releases(CORE) if not r["draft"] and number(r["tag_name"])]
    todo = missing(list(app), numbered)
    if not todo:
        print("every release of the app has its core")
        return 0
    previous = max(numbered, key=number)
    before = git("rev-parse", f"{previous}^{{commit}}").strip()
    git("fetch", "-q", f"https://github.com/{UPSTREAM}.git", "main:refs/upstream/main")
    for tag in todo:
        version = tag.removeprefix("v")
        commit = pin_of(fetch(f"https://raw.githubusercontent.com/{APP}/{tag}/scripts/ghostlane-core-pin.sh"))
        if commit == before:
            print(f"{version}: the same core as {previous}")
            continue
        if subprocess.run(["git", "merge-base", "--is-ancestor", commit, BRANCH]).returncode:
            raise SystemExit(f"{version}: {commit} is not on the ghostlane branch")
        origin = git("merge-base", commit, "refs/upstream/main").strip()
        base = git("log", "-1", "--format=%cd", "--date=format:%-d %B %Y", origin).strip()
        entries = fresh(entries_at(commit), entries_at(before), entries_at(origin))
        date = datetime.fromisoformat(app[tag]["published_at"]).strftime("%-d %B %Y")
        merged = pulls(git("log", "--merges", "--format=%B%x00", f"{before}..{commit}"))
        if not entries and not merged:
            entries = commits(git("log", "--no-merges", "--format=%s", f"{before}..{commit}", "--not", origin))
        body = page(version, date, previous, entries, merged, base)
        if dry:
            print(f"=== {version} at {commit}\n{body}")
        else:
            made = json.loads(fetch(f"https://api.github.com/repos/{CORE}/releases", {
                "tag_name": version, "target_commitish": commit, "name": f"Ghostlane core {version}",
                "body": body, "make_latest": "true"}))
            print(made["html_url"])
        previous, before = version, commit
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
