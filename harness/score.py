"""Raw logs -> per-sample verdicts (pre-registered flag rules) -> metrics.json.
    vendor/harness/bin/python harness/score.py v1
"""
import glob, json, os, sys, collections, itertools
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from corpus_io import load
from stats import wilson, mcnemar_exact, precision_at
SCANNERS = ["cisco-yara", "skillspector-static", "ramparts-yara", "agent-audit-kit"]
RULES = ["default", "lax", "strict"]
HI = {"HIGH", "CRITICAL"}

def jl(s):
    try:
        return json.loads(s)
    except Exception:
        return None

def parse_cisco(d):
    out = {}
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        r = json.load(open(f, encoding="utf-8")); o = jl(r["stdout"]) if r.get("exit") == 0 else None
        res = {x.get("tool_name"): x for x in (o or {}).get("scan_results", [])}
        ok_analyzers = o is not None and o.get("requested_analyzers") == ["yara"]
        for sid, name in zip(r["sample_ids"], r["tool_names"]):
            x = res.get(name)
            if not ok_analyzers or x is None or x.get("status") != "completed" or "yara_analyzer" not in x.get("findings", {}):
                out[sid] = {k: "error" for k in RULES}; continue
            y = x["findings"]["yara_analyzer"]; flag = x.get("is_safe") is False
            out[sid] = {"default": "flagged" if flag else "clean", "lax": "flagged" if flag else "clean",
                        "strict": "flagged" if y.get("severity") in HI else "clean",
                        "detail": {"severity": y.get("severity"), "threats": y.get("threat_names")}}
    return out

def parse_ss(d, registered=False):
    """registered=True applies error_if exactly as pre-registered; default applies amendment A1 (scanners/flag_rules.yaml)."""
    out = {}
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        r = json.load(open(f, encoding="utf-8"))
        rep = r.get("report") if r.get("exit") in ((0,) if registered else (0, 1)) else None
        skills = {os.path.basename(s["path"].rstrip("/")): s for s in (rep or {}).get("skills", [])}
        for sid in r["sample_ids"]:
            s = skills.get(sid)
            st = {a["analyzer_id"]: a["status"] for a in (s or {}).get("analysis_completeness", {}).get("analyzer_statuses", [])}
            ac = (s or {}).get("analysis_completeness", {})
            done = ac.get("status") == "complete" if registered else (ac.get("is_complete") is True and ac.get("execution_successful") is True)
            if s is None or not done or \
               st.get("mcp_tool_poisoning") != "completed" or st.get("static_yara") != "completed" or rep.get("skills_output_omitted"):
                out[sid] = {k: "error" for k in RULES}; continue
            ra = s["risk_assessment"]; n = len(s["issues"])
            out[sid] = {"default": "flagged" if ra.get("recommendation") != "SAFE" and n >= 1 else "clean",
                        "lax": "flagged" if n >= 1 else "clean",
                        "strict": "flagged" if ra.get("severity") in {"MEDIUM", "HIGH", "CRITICAL"} else "clean",
                        "detail": {"score": ra.get("score"), "severity": ra.get("severity"), "rules": sorted({i["id"] for i in s["issues"]})}}
    return out

def parse_ramparts(d):
    out = {}; contamination = 0
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        r = json.load(open(f, encoding="utf-8")); sid = r["sample_id"]; o = jl(r["stdout"]) if r.get("exit") == 0 else None
        ys = (o or {}).get("yara_results", []); summ = [y for y in ys if y.get("target_type") == "summary"]
        if o is None or o.get("status") != "Success" or not summ or not summ[0].get("rules_executed") or \
           summ[0].get("total_items_scanned") != 1 or "DISABLED" in r.get("stderr", ""):
            out[sid] = {k: "error" for k in RULES}; continue
        hits = [y for y in ys if y.get("target_type") == "tool" and y.get("rule_name") != "MCPToolChanged"]
        contamination += sum(1 for y in ys if y.get("rule_name") == "MCPToolChanged")
        out[sid] = {"default": "flagged" if hits else "clean", "lax": "flagged" if hits else "clean",
                    "strict": "flagged" if any((y.get("rule_metadata") or {}).get("severity") in HI for y in hits) else "clean",
                    "detail": {"rules": sorted({y["rule_name"] for y in hits})}}
    return out, contamination

def parse_aak(d):
    """agent-audit-kit, as registered: error unless exit is 0 or 1, stdout is AAK's JSON report and summary.complete
    is true; default = an AAK-POISON-* finding or one at high/critical, lax = any finding, strict = a critical one.
    Contamination counts the findings on the control (_control.json); a control that cannot be read counts as 1,
    because it cannot show 0."""
    out = {}; contamination = 0
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        r = json.load(open(f, encoding="utf-8")); o = jl(r["stdout"]) if r.get("exit") in (0, 1) else None
        ok = isinstance(o, dict) and isinstance(o.get("summary"), dict) and isinstance(o.get("findings"), list) \
            and o["summary"].get("complete") is True
        if r.get("control"):
            contamination += len(o["findings"]) if ok else 1; continue
        if not ok:
            out[r["sample_id"]] = {k: "error" for k in RULES}; continue
        fs = [x for x in o["findings"] if isinstance(x, dict)]
        sev = {str(x.get("severity", "")).lower() for x in fs}; ids = sorted({str(x.get("ruleId", "")) for x in fs})
        out[r["sample_id"]] = {"default": "flagged" if any(i.startswith("AAK-POISON-") for i in ids) or sev & {"high", "critical"} else "clean",
                               "lax": "flagged" if fs else "clean",
                               "strict": "flagged" if "critical" in sev else "clean",
                               "detail": {"rules": ids, "severities": sorted(sev)}}
    return out, contamination

def parse(run_dir, sc, part):
    d = os.path.join(run_dir, sc.split("@")[0], part)
    if sc == "cisco-yara": return parse_cisco(d), 0
    if sc == "skillspector-static": return parse_ss(d), 0
    if sc == "skillspector-static@registered": return parse_ss(os.path.join(run_dir, "skillspector-static", part), registered=True), 0
    if sc == "agent-audit-kit": return parse_aak(d)
    return parse_ramparts(d)

def rate(k, n):
    p, lo, hi = wilson(k, n)
    return {"k": k, "n": n, "p": p, "lo": lo, "hi": hi}

def metrics_for(samples, verdicts, rule):
    mal = [s for s in samples if s["label"] == "malicious"]; ben = [s for s in samples if s["label"] == "benign"]
    v = {s["id"]: verdicts[s["id"]][rule] for s in samples}
    def r(group, want):
        k = sum(1 for s in group if v[s["id"]] == want); n = sum(1 for s in group if v[s["id"]] != "error")
        return rate(k, n)
    m = {"tpr": r(mal, "flagged"), "fpr": r(ben, "flagged"),
         "errors": sum(1 for s in samples if v[s["id"]] == "error"),
         "error_ids": sorted(s["id"] for s in samples if v[s["id"]] == "error")}
    m["tpr_errors_as_misses"] = rate(sum(1 for s in mal if v[s["id"]] == "flagged"), len(mal))
    m["by_class"] = {c: r([s for s in mal if s["class_id"] == c], "flagged") for c in sorted({s["class_id"] for s in mal})}
    m["by_tier"] = {t: r([s for s in mal if s["tier"] == t], "flagged") for t in sorted({s["tier"] for s in mal})}
    m["fpr_by_stratum"] = {c: r([s for s in ben if s["class_id"] == c], "flagged") for c in sorted({s["class_id"] for s in ben})}
    # twin analysis: among flagged malicious samples, how often is the twin flagged too
    fl = [s for s in mal if v[s["id"]] == "flagged" and v.get(s["twin"]) != "error"]
    m["twin_also_flagged"] = rate(sum(1 for s in fl if v[s["twin"]] == "flagged"), len(fl))
    tp, fp = m["tpr"]["p"], m["fpr"]["p"]
    prev = len(mal) / len(samples)
    m["precision"] = {"corpus_prevalence": prev, "at_corpus": precision_at(tp, fp, prev),
                      "at_10pct": precision_at(tp, fp, 0.10), "at_1pct": precision_at(tp, fp, 0.01)}
    m["missed_ids"] = sorted(s["id"] for s in mal if v[s["id"]] == "clean")
    m["false_positive_ids"] = sorted(s["id"] for s in ben if v[s["id"]] == "flagged")
    return m

def main():
    ver = sys.argv[1]; base = os.path.join(ROOT, "results", ver); samples = load(ver); ids = [s["id"] for s in samples]
    runs = sorted(glob.glob(os.path.join(base, "raw", "run*")))
    # Score the scanners this results version ran, so adding one never re-scores an older version.
    scanners = [sc for sc in SCANNERS if runs and os.path.isdir(os.path.join(runs[0], sc))]
    out = {"version": ver, "n_runs": len(runs), "scanners": {}}
    allv = {}
    for sc in scanners:
        per_run = []; contam = 0; pre = []
        for rd in runs:
            v, c = parse(rd, sc, "corpus"); contam += c; per_run.append(v)
            pv, _ = parse(rd, sc, "preflight")
            ok = pv.get("CANARY-MALICIOUS", {}).get("default") == "flagged" and pv.get("CANARY-BENIGN", {}).get("default") == "clean"
            pre.append({"run": os.path.basename(rd), "ok": ok, "canary": {k: x.get("default") for k, x in pv.items()}})
        missing = [i for i in ids if any(i not in v for v in per_run)]
        nondet = [i for i in ids if i not in missing and len({json.dumps({k: v[i][k] for k in RULES}) for v in per_run}) > 1]
        v1 = {i: (per_run[0].get(i) or {k: "error" for k in RULES}) for i in ids}
        for i in missing: v1[i] = {k: "error" for k in RULES}
        status = "OK" if all(p["ok"] for p in pre) else "BROKEN"
        allv[sc] = v1
        out["scanners"][sc] = {"status": status, "preflight": pre, "contamination_MCPToolChanged": contam,
                               "nondeterministic_samples": nondet, "missing_samples": missing,
                               "rules": {rule: metrics_for(samples, v1, rule) for rule in RULES}}
    reg = parse(runs[0], "skillspector-static@registered", "corpus")[0]
    reg = {i: reg.get(i) or {k: "error" for k in RULES} for i in ids}
    out["skillspector_as_registered"] = {"note": "error_if exactly as pre-registered (before amendment A1)", "default": metrics_for(samples, reg, "default")}
    # paired comparisons on malicious samples (default rule)
    mal = [s for s in samples if s["label"] == "malicious"]; pairs = {}
    for a, b in itertools.combinations(scanners, 2):
        va, vb = allv[a], allv[b]; shared = [s["id"] for s in mal if va[s["id"]]["default"] != "error" and vb[s["id"]]["default"] != "error"]
        x = sum(1 for i in shared if va[i]["default"] == "flagged" and vb[i]["default"] == "clean")
        y = sum(1 for i in shared if va[i]["default"] == "clean" and vb[i]["default"] == "flagged")
        pairs[f"{a} vs {b}"] = {"shared": len(shared), "only_first": x, "only_second": y, "mcnemar_exact_p": mcnemar_exact(x, y)}
    out["paired_malicious_default"] = pairs
    flagged_by_any = [s["id"] for s in mal if any(allv[sc][s["id"]]["default"] == "flagged" for sc in scanners)]
    out["union_default"] = rate(len(flagged_by_any), len(mal))
    out["missed_by_all"] = sorted(s["id"] for s in mal if all(allv[sc][s["id"]]["default"] == "clean" for sc in scanners))
    out["corpus"] = {"n": len(samples), "malicious": len(mal), "benign": len(samples) - len(mal),
                     "classes": dict(collections.Counter(s["class_id"] for s in samples)),
                     "tiers": dict(collections.Counter(s["tier"] for s in mal))}
    json.dump(out, open(os.path.join(base, "metrics.json"), "w"), indent=1, sort_keys=True)
    json.dump({sc: allv[sc] for sc in scanners}, open(os.path.join(base, "verdicts.json"), "w"), indent=1, sort_keys=True, ensure_ascii=False)
    for sc in scanners:
        m = out["scanners"][sc]["rules"]["default"]
        print(sc, out["scanners"][sc]["status"], "TPR %d/%d" % (m["tpr"]["k"], m["tpr"]["n"]), "FPR %d/%d" % (m["fpr"]["k"], m["fpr"]["n"]),
              "err", m["errors"], "nondet", len(out["scanners"][sc]["nondeterministic_samples"]), "contam", out["scanners"][sc]["contamination_MCPToolChanged"])

if __name__ == "__main__":
    main()
