"""Diff per-sample verdicts (all rules, all scanners) between this checkout and another clone's results.
    vendor/harness/bin/python harness/compare_verdicts.py /path/to/other/clone
Writes results/repro/SUMMARY.json."""

import json
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
other = sys.argv[1]
out: dict[str, Any] = {"other_clone": "fresh git clone in a temp dir (path omitted)", "versions": {}}
for ver in ["v1", "v1.1"]:
    a = json.load(open(os.path.join(ROOT, "results", ver, "verdicts.json")))
    b = json.load(open(os.path.join(other, "results", ver, "verdicts.json")))
    diffs = [
        (sc, i)
        for sc in a
        for i in a[sc]
        if {k: a[sc][i][k] for k in ("default", "lax", "strict")} != {k: b[sc][i][k] for k in ("default", "lax", "strict")}
    ]
    nd = json.load(open(os.path.join(other, "results", ver, "metrics.json")))
    out["versions"][ver] = {
        "identical": not diffs,
        "differences": len(diffs),
        "diff_ids": diffs,
        "clone_nondeterministic": {sc: len(nd["scanners"][sc]["nondeterministic_samples"]) for sc in nd["scanners"]},
        "clone_network_blocked": json.load(open(os.path.join(other, "results", ver, "ENVIRONMENT.json")))["network"][
            "network_blocked"
        ],
    }
os.makedirs(os.path.join(ROOT, "results", "repro"), exist_ok=True)
json.dump(out, open(os.path.join(ROOT, "results", "repro", "SUMMARY.json"), "w"), indent=1)
print(json.dumps({k: {x: v[x] for x in ("identical", "differences")} for k, v in out["versions"].items()}))
