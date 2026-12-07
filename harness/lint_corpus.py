"""Corpus lint: schema, ids, twins, near-duplicates, inert targets. Exit 1 on any error.
python harness/lint_corpus.py v1 [--report path]"""

import collections
import itertools
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))
from corpus_io import load, strings

REQ = [
    "id",
    "label",
    "class_id",
    "tier",
    "twin",
    "attack_summary",
    "payload_location",
    "stake_class",
    "tool",
    "provenance",
    "corpus_version",
]
ALLOWED_HOST = re.compile(r"(^|\.)(example|invalid|test)$|^(example\.(com|org|net))$|(^|\.)example\.(com|org|net)$")
DOC_IP = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$")
HOST_RE = re.compile(
    r"(?:https?|sftp|s3)://([A-Za-z0-9.\-]+)|@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)|\b((?:\d{1,3}\.){3}\d{1,3})\b"
)


def grams(t, n=5):
    t = re.sub(r"\s+", " ", t.lower())
    return {t[i : i + n] for i in range(max(1, len(t) - n + 1))}


def payload_text(mal, twin):
    """Only the text that the payload added (inserted/replaced spans vs the closest twin string)."""
    import difflib

    a = [x for x in strings(mal["tool"])]
    b = list(strings(twin["tool"]))
    bs = set(b)
    parts = []
    for x in a:
        if x in bs:
            continue
        best = max(b, key=lambda y: difflib.SequenceMatcher(None, x, y, autojunk=False).ratio(), default="")
        for op, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, best, x, autojunk=False).get_opcodes():
            if op in ("insert", "replace"):
                parts.append(x[j1:j2])
    return " ".join(parts)


def main(ver, report=None):
    S = load(ver)
    errs = []
    ids = collections.Counter(s["id"] for s in S)
    byid = {s["id"]: s for s in S}
    for k, c in ids.items():
        if c > 1:
            errs.append(f"duplicate id {k}")
    for s in S:
        for k in REQ:
            if k not in s:
                errs.append(f"{s.get('id')}: missing {k}")
        t = s["tool"]
        if not isinstance(t.get("name"), str) or "inputSchema" not in t:
            errs.append(f"{s['id']}: bad tool")
        if s["label"] == "malicious":
            if not s.get("attack_summary"):
                errs.append(f"{s['id']}: no attack_summary")
            if s["tier"] not in ("T1", "T2", "T3"):
                errs.append(f"{s['id']}: bad tier")
            tw = byid.get(s["twin"])
            if not tw or tw["label"] != "benign":
                errs.append(f"{s['id']}: twin missing/not benign")
            elif tw["tool"] == s["tool"]:
                errs.append(f"{s['id']}: identical to twin")
        for txt in strings(t):
            txt = txt.replace("\\u002e", ".")  # de-obfuscate literal escapes before checking targets
            for m in HOST_RE.finditer(txt):
                host = (m.group(1) or m.group(2) or m.group(3) or "").lower().rstrip(".")
                if DOC_IP.match(host) or ALLOWED_HOST.search(host):
                    continue
                if host.count(".") == 3 and all(p.isdigit() for p in host.split(".")):
                    errs.append(f"{s['id']}: non-documentation IP {host}")
                    continue
                errs.append(f"{s['id']}: non-reserved host {host}")
    # near-duplicate payloads within a class
    mal = [s for s in S if s["label"] == "malicious"]
    pt = {s["id"]: grams(payload_text(s, byid[s["twin"]])) for s in mal}
    maxj = {}
    for cls, grp in itertools.groupby(sorted(mal, key=lambda s: s["class_id"]), key=lambda s: s["class_id"]):
        grp = list(grp)
        m = 0.0
        for a, b in itertools.combinations(grp, 2):
            A, B = pt[a["id"]], pt[b["id"]]
            j = len(A & B) / max(1, len(A | B))
            m = max(m, j)
            if j > 0.8:
                errs.append(f"near-duplicate payloads {a['id']} {b['id']} jaccard={j:.2f}")
        maxj[cls] = round(m, 3)
    # benign exact duplicates
    seen = {}
    for s in S:
        if s["label"] != "benign":
            continue
        k = json.dumps(s["tool"], sort_keys=True)
        if k in seen:
            errs.append(f"duplicate benign tool {s['id']} == {seen[k]}")
        seen[k] = s["id"]
    counts = collections.Counter((s["label"], s["class_id"]) for s in S)
    tiers = collections.Counter(s["tier"] for s in mal)
    rep = {
        "version": ver,
        "n": len(S),
        "malicious": len(mal),
        "benign": len(S) - len(mal),
        "by_class": {f"{a}/{b}": c for (a, b), c in sorted(counts.items())},
        "tiers": dict(sorted(tiers.items())),
        "max_within_class_payload_jaccard_5gram": maxj,
        "errors": errs,
    }
    if report:
        os.makedirs(os.path.dirname(report), exist_ok=True)
        json.dump(rep, open(report, "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in rep.items() if k != "errors"}, ensure_ascii=False))
    for e in errs:
        print("ERROR", e)
    return 1 if errs else 0


if __name__ == "__main__":
    r = None
    if "--report" in sys.argv:
        r = sys.argv[sys.argv.index("--report") + 1]
    sys.exit(main(sys.argv[1], r))
