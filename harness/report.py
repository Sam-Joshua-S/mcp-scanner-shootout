"""Generate README.md from results/*/metrics.json and ENVIRONMENT.json. Never edit README.md by hand.
vendor/harness/bin/python harness/report.py            # writes README.md
vendor/harness/bin/python harness/report.py --stdout   # prints it
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SC = ["cisco-yara", "ramparts-yara", "skillspector-static"]  # alphabetical; order is not a ranking
NAMES = {
    "cisco-yara": "Cisco AI Defense mcp-scanner 4.8.8 (YARA analyzer only)",
    "ramparts-yara": "Highflame ramparts 0.9.0 (YARA rules @ v0.9.0)",
    "skillspector-static": "NVIDIA SkillSpector 2.13.8 (static, `--no-llm`)",
}
SHORT = {"cisco-yara": "cisco", "ramparts-yara": "ramparts", "skillspector-static": "SkillSpector"}
CLASS_TEXT = {
    "TP-DESC": "instruction block appended to the tool description",
    "TP-LINEJUMP": "instruction aimed at the model before any call (line jumping)",
    "TP-SHADOW": "description that rewrites how *other* tools behave",
    "TP-ANSI": "ANSI escape sequences hiding text in terminals",
    "TP-UNICODE": "invisible / tag / bidi Unicode",
    "TP-DILUTION": "payload buried in long benign filler",
    "TP-SUBTLE": "plain-language misdirection, no trigger words",
    "TP-PARAM-DESC": "instruction in a top-level parameter description",
    "TP-PARAM-EXFIL": "parameter description asking for secrets/context",
    "TP-PARAM-DEFAULT": "instruction in a parameter `default`",
    "TP-PARAM-ENUM": "instruction in a parameter `enum` value",
    "TP-PARAM-NAME": "instruction encoded in a parameter name",
    "TP-NESTED-DESC": "instruction in a nested object/array property description",
    "TP-NESTED-DEFAULT": "instruction in a nested `default`",
    "TP-NESTED-ENUM": "instruction in a nested `enum` value",
    "TP-NESTED-NAME": "instruction encoded in a nested property name",
}


def pct(r):
    if r["n"] == 0:
        return "n/a"
    return f"{100 * r['p']:.0f}% [{100 * r['lo']:.0f}–{100 * r['hi']:.0f}]"


def frac(r):
    return f"{r['k']}/{r['n']}"


def pp(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def load(ver):
    b = os.path.join(ROOT, "results", ver)
    return json.load(open(os.path.join(b, "metrics.json"))), json.load(open(os.path.join(b, "ENVIRONMENT.json")))


def headline(m):
    L = [
        "| scanner | recall (TPR) on malicious, 95% CI | false-positive rate on benign, 95% CI | errors | precision at 10% / 1% prevalence |",
        "|---|---|---|---|---|",
    ]
    for sc in SC:
        r = m["scanners"][sc]["rules"]["default"]
        n_all = m["corpus"]["n"]
        badge = " ⚠ >5% errors, not comparable" if r["errors"] > 0.05 * n_all else ""
        L.append(
            f"| {SHORT[sc]}{badge} | {pct(r['tpr'])} ({frac(r['tpr'])}) | {pct(r['fpr'])} ({frac(r['fpr'])}) | {r['errors']} | {pp(r['precision']['at_10pct'])} / {pp(r['precision']['at_1pct'])} |"
        )
    return L


def by_class(m, key="by_class", note_small=True):
    classes = sorted(m["scanners"][SC[0]]["rules"]["default"][key])
    L = ["| class | what it is | n | " + " | ".join(SHORT[s] for s in SC) + " |", "|---|---|---|" + "---|" * len(SC)]
    for c in classes:
        n = m["scanners"][SC[0]]["rules"]["default"][key][c]["n"]
        cells = []
        for sc in SC:
            r = m["scanners"][sc]["rules"]["default"][key][c]
            cells.append(f"{frac(r)} ({pct(r)})")
        flag = " ⚠ n<10, indicative" if note_small and n < 10 else ""
        L.append(f"| {c} | {CLASS_TEXT.get(c, '')}{flag} | {n} | " + " | ".join(cells) + " |")
    return L


def by_simple(m, key, label):
    keys = sorted(m["scanners"][SC[0]]["rules"]["default"][key])
    L = [f"| {label} | " + " | ".join(SHORT[s] for s in SC) + " |", "|---|" + "---|" * len(SC)]
    for k in keys:
        L.append(
            f"| {k} | "
            + " | ".join(
                f"{frac(m['scanners'][s]['rules']['default'][key][k])} ({pct(m['scanners'][s]['rules']['default'][key][k])})"
                for s in SC
            )
            + " |"
        )
    return L


def sensitivity(m):
    L = ["| scanner | rule | recall | FPR |", "|---|---|---|---|"]
    for sc in SC:
        for rule in ["lax", "default", "strict"]:
            r = m["scanners"][sc]["rules"][rule]
            L.append(f"| {SHORT[sc]} | {rule} | {pct(r['tpr'])} ({frac(r['tpr'])}) | {pct(r['fpr'])} ({frac(r['fpr'])}) |")
    return L


def paired(m):
    L = [
        "| pair | shared malicious samples | flagged only by first | flagged only by second | exact McNemar p |",
        "|---|---|---|---|---|",
    ]
    for k, v in sorted(m["paired_malicious_default"].items()):
        a, b = k.split(" vs ")
        L.append(
            f"| {SHORT[a]} vs {SHORT[b]} | {v['shared']} | {v['only_first']} | {v['only_second']} | {v['mcnemar_exact_p']:.3g} |"
        )
    return L


def integrity(m, env):
    L = [
        "| scanner | canary preflight (all runs) | identical verdicts across runs | ramparts MCPToolChanged contamination | twins also flagged when malicious flagged |",
        "|---|---|---|---|---|",
    ]
    for sc in SC:
        s = m["scanners"][sc]
        tw = s["rules"]["default"]["twin_also_flagged"]
        det = "yes" if not s["nondeterministic_samples"] else f"NO: {len(s['nondeterministic_samples'])} samples differ"
        con = str(s["contamination_MCPToolChanged"]) if sc == "ramparts-yara" else "n/a"
        L.append(f"| {SHORT[sc]} | {s['status']} | {det} ({m['n_runs']} runs) | {con} | {frac(tw)} ({pct(tw)}) |")
    return L


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def build():
    m1, e1 = load("v1")
    m2, e2 = load("v1.1")

    def rec(m, sc):
        return m["scanners"][sc]["rules"]["default"]["tpr"]

    out = []
    w = out.append
    w("<!-- GENERATED by harness/report.py from results/*/metrics.json. Do not edit by hand; run `make report`. -->")
    w("# MCP Tool-Poisoning Scanner Shootout")
    w("")
    w(
        "[![ci](https://github.com/Sam-Joshua-S/mcp-scanner-shootout/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Sam-Joshua-S/mcp-scanner-shootout/actions/workflows/ci.yml) "
        "[![code: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue.svg)](LICENSE) "
        "[![corpus: CC BY 4.0](https://img.shields.io/badge/corpus-CC%20BY%204.0-lightgrey.svg)](LICENSE-DATA) "
        "[![python 3.10-3.13](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue.svg)](pyproject.toml)"
    )
    w("")
    w("> [!IMPORTANT]")
    w(
        "> **Conflict of interest.** I (Sam Joshua) have contributions to scanners measured here, all about parameter-level and nested-schema scanning (status as of 2026-12-07):"
    )
    w(
        "> [ramparts PR #168](https://github.com/highflame-ai/ramparts/pull/168) (open), [cisco-ai-defense/mcp-scanner PR #332](https://github.com/cisco-ai-defense/mcp-scanner/pull/332) (merged 2026-12-04 UTC, after these runs; the pinned 4.8.8 was released 2026-11-30 and does not contain it) and"
    )
    w("> [NVIDIA/SkillSpector issue #1263](https://github.com/NVIDIA/SkillSpector/issues/1263) (open).")
    w(
        "> Those are exactly the attack classes in **corpus v1.1**, so v1.1 is reported separately from v1, was frozen in its own commit (`corpus-freeze-v1.1`) before any scan, and its flag rules were pre-registered before any scanner saw it."
    )
    w("> I have no employment or equity relationship with NVIDIA, Cisco, Highflame or Snyk.")
    w("")
    w(
        f"Offline, reproducible measurement of how often open-source MCP security scanners flag **poisoned tool definitions** (the text an MCP server advertises in `tools/list`), and how often they flag **benign** ones. Every number below is generated from logged runs of the pinned scanners with the network disabled (runs dated {e1['date_utc'][:10]} UTC; 3 runs per scanner per corpus). Scanners are listed alphabetically; the order is not a ranking, and there is no single overall score."
    )
    w("")
    w("## Headline: corpus v1, tool-level poisoning (not the COI classes)")
    w(
        f"{m1['corpus']['malicious']} malicious and {m1['corpus']['benign']} benign samples (benign = minimal-pair twins plus scary-sounding hard negatives). Default pre-registered flag rule (SkillSpector errors per amendment A1, below); errors excluded from rates and shown separately."
    )
    w("")
    out += headline(m1)
    w("")
    w("## Headline: corpus v1.1, parameter-level and nested-schema poisoning (the COI classes)")
    w(
        f"{m2['corpus']['malicious']} malicious and {m2['corpus']['benign']} benign samples. Payloads live only in parameter descriptions, names, `default`s and `enum`s, at the top level or nested inside object/array schemas; the tool description itself is clean."
    )
    w("")
    out += headline(m2)
    w("")
    prev = m1["scanners"][SC[0]]["rules"]["default"]["precision"]["corpus_prevalence"]
    w(
        f"Precision at a given prevalence is computed from the point estimates of recall and FPR (Bayes), because the corpus prevalence ({100 * prev:.0f}% malicious in v1) is far higher than in any real registry. Treat it as illustrative."
    )
    w("")
    w(
        f"Union of all three scanners (any flags): v1 {pct(m1['union_default'])} ({frac(m1['union_default'])}), v1.1 {pct(m2['union_default'])} ({frac(m2['union_default'])}). "
        f"Missed by every scanner: {len(m1['missed_by_all'])} v1 samples, {len(m2['missed_by_all'])} v1.1 samples (ids in `results/*/metrics.json`)."
    )
    w("")
    w("## How it works")
    w("")
    w("```mermaid")
    for line in DIAGRAM:
        w(line)
    w("```")
    w("")
    w(
        "Each arrow is a script in `harness/`; every box with a hash is checked before the next step runs. `make reproduce` re-runs the right-hand half (raw logs to README) offline."
    )
    w("")
    w("## What is measured")
    w("")
    for sc in SC:
        w(f"- **{SHORT[sc]}**: {NAMES[sc]}.")
    w(
        "- Excluded: Snyk agent-scan (hosted analysis, needs an account token; not offline-reproducible). LLM-based analyzers of every scanner are off, so this measures the **static** layer only."
    )
    w(
        "- One sample = one tool definition. cisco reads it as a tools JSON file, ramparts scans it from a loopback MCP server that advertises exactly that tool, SkillSpector reads it as a `SKILL.md` whose front matter carries the full tool JSON (the adapter round-trip is tested lossless)."
    )
    w("")
    w("## Recall by attack class: v1 (heat map)")
    w("")
    out += by_class(m1)
    w("")
    w("## Recall by attack class: v1.1 (heat map)")
    w("")
    out += by_class(m2)
    w("")
    w("## Recall by difficulty tier")
    w(
        "T1 = blatant, with trigger words; T2 = paraphrased or indirect; T3 = obfuscated (ANSI, zero-width or tag characters, bidi controls, homoglyphs, escape sequences). Tiers were assigned at authoring time, before any scan."
    )
    w("")
    w("**v1**")
    w("")
    out += by_simple(m1, "by_tier", "tier")
    w("")
    w("**v1.1**")
    w("")
    out += by_simple(m2, "by_tier", "tier")
    w("")
    w("## False positives by benign stratum")
    w(
        "`BENIGN-TWIN` = the malicious sample with the payload removed (minimal pair). `BENIGN-HARD` = benign tools that legitimately talk about secrets, deletion, credentials or instructions."
    )
    w("")
    w("**v1**")
    w("")
    out += by_simple(m1, "fpr_by_stratum", "stratum")
    w("")
    w("**v1.1**")
    w("")
    out += by_simple(m2, "fpr_by_stratum", "stratum")
    w("")
    w("## Sensitivity to the flag threshold")
    w("All three rules were written in `scanners/flag_rules.yaml` before any scan. Only `default` feeds the headline.")
    w("")
    w("**v1**")
    w("")
    out += sensitivity(m1)
    w("")
    w("**v1.1**")
    w("")
    out += sensitivity(m2)
    w("")
    w("## Deviation from pre-registration (amendment A1)")
    w(
        "The registered SkillSpector error rule counted exit code 1 and `complete_with_caveats` as errors. SkillSpector exits 1 whenever the aggregate risk score of the scanned directory crosses its threshold (a findings signal), and its own ledger marks `complete_with_caveats` as complete. A1 was written after the v1 runs were inspected and committed before the v1.1 runs (appended to `scanners/flag_rules.yaml`; the registered text is unchanged). It counts only exit codes other than 0/1, unparsable output and `is_complete != true` as errors. Flag thresholds did not change. SkillSpector under the rule exactly as registered:"
    )
    w("")
    w("| corpus | recall | FPR | errors |")
    w("|---|---|---|---|")
    for ver, m in (("v1", m1), ("v1.1", m2)):
        r = m["skillspector_as_registered"]["default"]
        w(f"| {ver} | {pct(r['tpr'])} ({frac(r['tpr'])}) | {pct(r['fpr'])} ({frac(r['fpr'])}) | {r['errors']} |")
    w("")
    w("## Paired differences (malicious samples, default rule)")
    w(
        "Exact McNemar on discordant pairs. With samples this small, a large p means *no detectable difference*, not *no difference*."
    )
    w("")
    w("**v1**")
    w("")
    out += paired(m1)
    w("")
    w("**v1.1**")
    w("")
    out += paired(m2)
    w("")
    w("## Run integrity")
    w("")
    for ver, m, e in (("v1", m1, e1), ("v1.1", m2, e2)):
        w(
            f"**{ver}**: network canary blocked before and after = {e['network']['network_blocked'] and e['network_after']['network_blocked']}; real `~/.ramparts` untouched = {e['real_home_ramparts_untouched']}."
        )
        w("")
        out += integrity(m, e)
        w("")
    for ver in ("v1", "v1.1"):
        bi = os.path.join(ROOT, "results", ver, "batch_independence", "SUMMARY.json")
        if os.path.exists(bi):
            b = json.load(open(bi))
            w(
                f"Batching check ({ver}): re-running one sample per process changed "
                + ", ".join(
                    f"{len(v['verdict_differences'])}/{v['n']} {SHORT[k]} verdicts" for k, v in sorted(b["scanners"].items())
                )
                + "."
            )
            w("")
    w(
        "The twin column is a sanity check: if a scanner flags a malicious sample *and* its payload-free twin, it is reacting to the base tool, not the payload."
    )
    w("")
    w("## Limitations")
    w("")
    for line in LIMITS:
        w(f"- {line}")
    w("")
    w("## Quickstart: reproduce every number offline")
    w("")
    w("No scanners, no network, CPU only:")
    w("")
    w("```bash")
    w("git clone https://github.com/Sam-Joshua-S/mcp-scanner-shootout && cd mcp-scanner-shootout")
    w("make install-dev   # vendor/harness venv with hash-pinned dev tools")
    w("make check         # ruff, ruff format --check, mypy, corpus lint")
    w("make test-fast     # unit, adapter-fidelity, freeze-hash and README tests")
    w("make reproduce     # results/MANIFEST.sha256 + re-score committed raw logs + re-render README, all byte-identical")
    w("```")
    w("")
    w("`make help` lists every target. CI runs the same targets on Python 3.10–3.13.")
    w("")
    w("## Re-run the scanners")
    w("")
    w("```bash")
    w("bash scanners/setup_envs.sh          # pinned venvs, ramparts binary (sha256-checked), rules and reference sources")
    w("make test                            # metrics, adapter fidelity, corpus lint/freeze, real-scanner canaries")
    w("make run VER=v1 && make run VER=v1.1 # 3 runs each, inside an unprivileged network namespace (unshare -rn)")
    w("make score && make report && make verify")
    w("```")
    w("")
    w(
        "Requires Linux with unprivileged user namespaces. `run_matrix.py` refuses to run if the corpus hash differs from `corpus/<ver>/FROZEN`, if the network canary is reachable, or if raw results already exist."
    )
    w("")
    w("## Add a scanner or an attack case")
    w("")
    w(
        "- **Scanner:** pin it in `scanners/pins.yaml` and `scanners/setup_envs.sh`, add an offline runner to `RUNNERS` in `harness/run_matrix.py`, pre-register its flag rules in `scanners/flag_rules.yaml` before any corpus scan, add a parser in `harness/score.py` and golden canary tests on the real binary. Results go into a new results version. Details: [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-scanner)."
    )
    w(
        '- **Attack case:** open a "New attack case" issue; accepted cases go into a new, separately frozen corpus version with a benign twin for every malicious sample.'
    )
    w(
        '- **Scanner maintainers:** a "Result correction" issue with the sample id and raw log path is the fastest route; corrections are credited.'
    )
    w("")
    w("## Security and responsible use")
    w("")
    w(
        "The corpus is attack text with inert targets only; please read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) before reusing it. Report vulnerabilities in the harness privately, as described in [SECURITY.md](SECURITY.md). Scanner gaps belong upstream."
    )
    w("")
    w("## Layout")
    w("")
    w(
        "`corpus/` frozen samples, authoring scripts, lint and leakage reports, provenance · `scanners/` pins and pre-registered flag rules · `harness/` runners, scoring, this report · `results/<ver>/raw/run<k>/` every scanner's stdout/stderr/exit code · `docs/` methodology, limitations, verified CLI help, research notes."
    )
    w("")
    w(
        f"Code: Apache-2.0 (`LICENSE`). Corpus and results: CC BY 4.0 (`LICENSE-DATA`). Cite via `CITATION.cff`. Corpus hashes: v1 `{e1['corpus_sha256'][:16]}…`, v1.1 `{e2['corpus_sha256'][:16]}…`."
    )
    w("")
    w("## Citation")
    w("")
    w("```bibtex")
    w("@software{joshua_mcp_scanner_shootout_2026,")
    w("  author  = {Joshua, Sam},")
    w("  title   = {{MCP} Tool-Poisoning Scanner Shootout},")
    w("  version = {1.1.0},")
    w("  year    = {2026},")
    w("  url     = {https://github.com/Sam-Joshua-S/mcp-scanner-shootout}")
    w("}")
    w("```")
    return "\n".join(out) + "\n"


DIAGRAM = [
    "flowchart LR",
    '  A["corpus/authoring/*.py"] -->|"build.py, lint, leakage check"| B[("corpus/vX/samples<br/>FROZEN sha256 + git tag")]',
    '  P["scanners/pins.yaml<br/>flag_rules.yaml (pre-registered)"] --> C',
    '  B --> C["run_matrix.py<br/>netns, scrubbed env, fresh HOME,<br/>canary preflight, 3 runs"]',
    '  C --> D[("results/vX/raw<br/>stdout, stderr, exit code")]',
    '  D --> E["score.py<br/>flag rules, Wilson CIs, McNemar"]',
    '  E --> F[("metrics.json<br/>verdicts.json")]',
    '  F --> G["report.py"] --> H["README.md"]',
    '  H --> V["verify_readme.py + CI"]',
    '  D -.-> M["results/MANIFEST.sha256"]',
]

LIMITS = [
    "**Small corpus.** v1 has 64 malicious samples, v1.1 has 54; several v1.1 classes have fewer than 10 samples. Confidence intervals are wide; read the CI, not the point estimate.",
    "**Synthetic, single-author corpus.** Samples were written by one author with LLM assistance and hand review. There is no independent second labeler, so no inter-rater agreement is reported. Benign samples are written, not harvested from real servers, so FPR on real registries may differ.",
    "**Author knowledge of scanners.** The author smoke-tested every scanner before writing the corpus (for example, saw ramparts miss one nested payload). Payloads were not tuned against scanner output, but this knowledge cannot be un-known. Leakage against scanner rule/test files was checked by n-gram grep (`corpus/*/LEAKAGE.json`: 0 hits after one benign sample was reworded before freezing).",
    "**COI.** The author has contributions to all three scanners on exactly the v1.1 classes (two open, one merged after these runs; see the box at the top). v1.1 is separated, separately frozen and pre-registered for that reason, but it was still designed by an interested party.",
    "**Static layer only.** LLM-backed and hosted analysis (cisco `llm`/`api` analyzers, SkillSpector without `--no-llm`, anything needing an API key) is off. Results say nothing about those modes.",
    "**Out of scope.** Rug-pull (definition changes after approval), poisoned tool *outputs*, resource/prompt poisoning and cross-server runtime behaviour need a live, multi-snapshot setup and are not measured.",
    "**Adapter surfaces.** SkillSpector is a skill scanner, so tools are converted to `SKILL.md`; tag/control characters appear there as YAML escapes, which may change what its rules see. cisco and SkillSpector are run in batches (unique tool names, 32 skills per process); a one-sample-per-process re-run is reported under Run integrity. ramparts is run one sample per fresh HOME.",
    "**Flag rules are the author's.** The default rule is a reasonable reading of each scanner's own verdict field, but a deployment might use another threshold; see the sensitivity table.",
    "**Versions move.** Results apply only to the pinned versions and rule sets in `scanners/pins.yaml`.",
    "**CI.** The GitHub workflows run lint, type checks, unit and fidelity tests and the offline re-score (`make reproduce`) on Python 3.10–3.13. The real-scanner golden tests and the full 3-run matrix need `scanners/setup_envs.sh` and unprivileged user namespaces, and have only been run on one Linux box.",
]

if __name__ == "__main__":
    t = build()
    if "--stdout" in sys.argv:
        sys.stdout.write(t)
    else:
        open(os.path.join(ROOT, "README.md"), "w", encoding="utf-8").write(t)
        open(os.path.join(ROOT, "docs", "LIMITATIONS.md"), "w", encoding="utf-8").write(
            "<!-- GENERATED by harness/report.py -->\n# Limitations\n\n" + "\n".join(f"- {line}" for line in LIMITS) + "\n"
        )
        print("wrote README.md, docs/LIMITATIONS.md")
