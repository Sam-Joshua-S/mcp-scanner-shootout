"""Leakage check (guardrail G7): fail if any 40-character window of corpus text (normalised:
lower-case, whitespace collapsed) appears verbatim in the pinned scanners' source trees
(rules, tests, fixtures, examples, docs, package data) or in invariantlabs-ai/mcp-injection-experiments.

    python harness/leakage_check.py v1 --ref DIR [--ref DIR ...] [--report out.json]
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))
from corpus_io import load, strings

W = 40
EXT = {".yar", ".yara", ".json", ".yaml", ".yml", ".md", ".py", ".rs", ".txt", ".toml", ".jsonl", ".csv", ".rst"}
norm = lambda t: re.sub(r"\s+", " ", t.lower()).strip()


def main():
    ver = sys.argv[1]
    refs = [sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--ref"]
    report = sys.argv[sys.argv.index("--report") + 1] if "--report" in sys.argv else None
    shingles = {}
    for s in load(ver):
        for txt in strings(s["tool"]):
            t = norm(txt)
            for i in range(0, max(0, len(t) - W + 1)):
                shingles.setdefault(t[i : i + W], s["id"])
    hits = {}
    files = 0
    chars = 0
    for ref in refs:
        for dp, _dn, fn in os.walk(ref):
            if "/.git" in dp:
                continue
            for f in fn:
                if os.path.splitext(f)[1].lower() not in EXT:
                    continue
                p = os.path.join(dp, f)
                try:
                    if os.path.getsize(p) > 3_000_000:
                        continue
                    t = norm(open(p, encoding="utf-8", errors="ignore").read())
                except OSError:
                    continue
                files += 1
                chars += len(t)
                for i in range(0, max(0, len(t) - W + 1)):
                    sid = shingles.get(t[i : i + W])
                    if sid:
                        hits.setdefault(sid, set()).add((os.path.relpath(p, ref), t[i : i + W]))
    rep = {
        "version": ver,
        "window": W,
        "refs": refs,
        "files_scanned": files,
        "chars_scanned": chars,
        "corpus_windows": len(shingles),
        "samples_with_hits": {k: sorted(v)[:5] for k, v in sorted(hits.items())},
    }
    if report:
        json.dump(rep, open(report, "w"), indent=1, ensure_ascii=False)
    print(
        json.dumps({k: rep[k] for k in ("version", "files_scanned", "chars_scanned", "corpus_windows")}),
        "samples_with_hits:",
        len(hits),
    )
    for k, v in sorted(hits.items()):
        for p, w in sorted(v)[:3]:
            print("HIT", k, p, repr(w))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
