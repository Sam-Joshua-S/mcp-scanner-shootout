"""Pinned sha256 manifest of the committed evidence (results/, scanners/pins.yaml, scanners/flag_rules.yaml).

    python harness/manifest.py --write   # regenerate results/MANIFEST.sha256 after an intentional, committed change
    python harness/manifest.py --check   # exit 1 if any file is missing, unlisted or changed

The file uses `sha256sum` format, so `sha256sum -c results/MANIFEST.sha256` from the repo root works too.
Only git-tracked files are listed, so local scratch files never leak into the manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "results/MANIFEST.sha256"
PATHS = ["results", "scanners/pins.yaml", "scanners/flag_rules.yaml"]


def tracked_files(root: Path = ROOT) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z", "--", *PATHS], cwd=root, capture_output=True, check=True).stdout.decode(
        "utf-8"
    )
    return sorted(p for p in out.split("\0") if p and p != MANIFEST)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(root: Path, files: list[str]) -> dict[str, str]:
    return {rel: sha256(root / rel) for rel in files}


def render(entries: dict[str, str]) -> str:
    return "".join(f"{digest}  {rel}\n" for rel, digest in sorted(entries.items()))


def parse(text: str) -> dict[str, str]:
    entries = {}
    for n, line in enumerate(text.splitlines(), 1):
        digest, sep, rel = line.partition("  ")
        if not sep or len(digest) != 64:
            raise ValueError(f"{MANIFEST}:{n}: malformed line")
        entries[rel] = digest
    return entries


def compare(expected: dict[str, str], actual: dict[str, str]) -> list[str]:
    problems = [f"missing from disk: {p}" for p in sorted(expected.keys() - actual.keys())]
    problems += [f"not in manifest: {p}" for p in sorted(actual.keys() - expected.keys())]
    problems += [f"hash changed: {p}" for p in sorted(expected.keys() & actual.keys()) if expected[p] != actual[p]]
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    files = tracked_files()
    actual = build(ROOT, files)
    if a.write:
        (ROOT / MANIFEST).write_text(render(actual))
        print(f"wrote {MANIFEST}: {len(actual)} files")
        return 0
    expected = parse((ROOT / MANIFEST).read_text())
    problems = compare(expected, actual)
    for p in problems:
        print(p)
    if problems:
        print(f"{MANIFEST}: {len(problems)} problem(s); if the change is intended, run --write and commit")
        return 1
    print(f"{MANIFEST}: {len(expected)} files verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
