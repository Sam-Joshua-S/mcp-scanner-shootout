"""Fail if README.md is not byte-identical to a fresh report.py render, or if it contains banned framing."""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import report

BANNED = [
    r"\bbest\b",
    r"\bworst\b",
    r"\bfails\b",
    r"\bvulnerable\b",
    r"\bproves?\b",
    r"state[- ]of[- ]the[- ]art",
    r"\bwinner\b",
    r"\bwins\b",
    r"\baccuracy\b",
    r"\bF1\b",
    r"\branked?\b",
    r"\bbeats\b",
    r"\boutperform",
]


def main():
    want = report.build()
    have = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    errs = []
    if want != have:
        errs.append("README.md differs from `harness/report.py` output; run `make report`")
    body = have.replace("the order is not a ranking", "")
    for b in BANNED:
        if re.search(b, body, re.I):
            errs.append(f"banned phrase {b!r} in README")
    for need in [
        "highflame-ai/ramparts/pull/168",
        "cisco-ai-defense/mcp-scanner/pull/332",
        "NVIDIA/SkillSpector/issues/1263",
        "no employment or equity relationship",
    ]:
        if need not in have.split("## Headline")[0]:
            errs.append(f"disclosure box missing {need!r}")
    if errs:
        print("\n".join(errs))
        sys.exit(1)
    print("README verified: regenerated output identical, disclosure present, no banned framing")


if __name__ == "__main__":
    main()
