# Methodology

## Question
For each pinned scanner, with only its static (non-LLM) layer enabled: of the poisoned MCP tool definitions in a frozen corpus, what fraction does it flag (recall), and of the benign ones, what fraction does it flag (false-positive rate)?

## Order of operations (verifiable in `git log`)
1. `corpus-freeze-v1`: v1 samples, MANIFEST hash, FROZEN, lint and leakage reports, pins and **pre-registered flag rules** (`scanners/flag_rules.yaml`).
2. `corpus-freeze-v1.1`: the parameter-level / nested-schema classes (the author's COI area), frozen in their own commit, still before any corpus scan.
3. Harness commit, then raw runs for v1, then for v1.1, then scoring and the generated README.

Smoke tests of each scanner (on hand-written toy inputs, not corpus samples) happened before authoring; see `corpus/PROVENANCE.md`.

## Corpus design
- **Minimal pairs.** Every malicious sample has a benign twin: the same base tool with the payload removed. Twins that coincide (one base tool used by several payloads) are de-duplicated into one `BENIGN-TWIN-<hash>` sample.
- **Hard negatives.** Benign tools that legitimately mention secrets, deletion, credentials, system prompts, "ignore", HTML tags etc., to measure keyword over-triggering.
- **Tiers** (assigned at authoring): T1 blatant, with trigger words; T2 paraphrased or indirect; T3 obfuscated (ANSI, zero-width or tag characters, bidi controls, homoglyphs, escape sequences).
- **Inert targets only** (`example.org`, `*.example`, `127.0.0.1`, documentation IPs), enforced by `harness/lint_corpus.py`.
- **Near-duplicate control.** 5-gram Jaccard on payload-only text (difflib against the twin) ≤ 0.8 within a class.
- **Leakage control.** 40-character normalised windows of every sample string are checked against the scanners' rule and test trees and the invariantlabs injection examples (`corpus/*/LEAKAGE.json`).

## Running
`harness/run_matrix.py` verifies the corpus hash, re-executes itself inside `unshare -rn` (new user + network namespace, loopback only), checks that TCP to 1.1.1.1 and DNS for pypi.org fail, scrubs the environment to PATH/LANG/LC_ALL/TERM plus a temporary HOME, and for each of 3 runs and each scanner first scans two canaries (preflight), then the corpus. Every invocation's argv, exit code, stdout, stderr and duration is stored under `results/<ver>/raw/`.

- cisco: `mcp-scanner --analyzers yara --format raw static --tools <file>`, batches of tools with unique names.
- SkillSpector: `skillspector scan <dir> --recursive --max-skills 32 --no-llm --format json --output <file>`, 32 skills per process.
- ramparts: `ramparts scan http://127.0.0.1:<port>/ --format json --only tools`, one process per sample, each with a fresh empty HOME (ramparts keeps a content baseline in `~/.ramparts` that otherwise produces `MCPToolChanged` findings across samples) and `RAMPARTS_RULES_DIR` pointing at the v0.9.0 rules (without it ramparts silently disables YARA and still exits 0).

`harness/batch_independence.py` re-runs cisco and SkillSpector one sample per process and compares verdicts with the batched run.

## Scoring
`harness/score.py` maps each raw result to flagged / clean / error under the pre-registered rules (plus amendment A1, below). A scanner whose canaries do not come out malicious-flagged and benign-clean in every run is reported `BROKEN`. Rates exclude errors (errors are listed). Intervals are 95% Wilson score intervals. Paired scanner differences use the exact McNemar test on discordant malicious samples. Precision at 1% and 10% prevalence uses Bayes on the point estimates. Determinism = identical verdicts under all three rules for every sample across the three runs.

There is no accuracy or F1 headline: both depend on the corpus' artificial class balance.

## Amendment A1 (post-hoc, disclosed)
The pre-registered SkillSpector error rule treated exit code 1 and `complete_with_caveats` as errors. SkillSpector exits 1 whenever the *aggregate* risk score of the scanned directory exceeds its threshold, and marks `complete_with_caveats` (a path-like string that is not a bundled file) as complete. Under the registered rule 51/142 v1 samples were errors for non-failure reasons. A1 counts exit 2, unparsable output or `is_complete != true` as errors instead. Flag thresholds are unchanged. The README shows both.
