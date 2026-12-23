"""Check that batching does not change verdicts: re-run cisco and SkillSpector with ONE sample per process
(network off, same scrubbed env) and compare default-rule verdicts with run1 of the main matrix.
    vendor/harness/bin/python harness/batch_independence.py v1
Writes results/<ver>/batch_independence/{raw/...,SUMMARY.json}."""

import concurrent.futures as cf
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_matrix as rm
import score
from corpus_io import load


def main():
    ver = sys.argv[1]
    rm.check_frozen(ver)
    rm.ensure_netns()
    net = rm.net_canary()
    if not net["network_blocked"]:
        sys.exit("network not blocked")
    base = os.path.join(rm.ROOT, "results", ver, "batch_independence")
    if os.path.exists(base):
        sys.exit("exists; refusing")
    samples = load(ver)
    main_v = json.load(open(os.path.join(rm.ROOT, "results", ver, "verdicts.json")))
    summ = {"network": net, "scanners": {}}
    for sc in ["cisco-yara", "skillspector-static"]:

        def one(s, sc=sc):  # bind sc now; the pool runs inside this iteration
            rm.RUNNERS[sc]([s], os.path.join(base, "raw", s["id"], sc, "corpus"))

        with cf.ThreadPoolExecutor(3) as ex:
            list(ex.map(one, samples))
        diffs = []
        for s in samples:
            v, _ = score.parse(os.path.join(base, "raw", s["id"]), sc, "corpus")
            a = main_v[sc][s["id"]]["default"]
            b = v[s["id"]]["default"]
            if a != b:
                diffs.append({"id": s["id"], "batched": a, "single": b})
        summ["scanners"][sc] = {"n": len(samples), "verdict_differences": diffs}
        print(sc, "differences:", len(diffs), flush=True)
    rm.save(os.path.join(base, "SUMMARY.json"), summ)


if __name__ == "__main__":
    main()
