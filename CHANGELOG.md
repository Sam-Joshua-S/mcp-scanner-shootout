# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the corpus/results version in
`CITATION.cff`. Corpus versions are frozen by git tag and never change after release.

## [Unreleased]

### Added
- `pyproject.toml` with project metadata and ruff, mypy and pytest configuration; hash-pinned `requirements-dev.txt`.
- Quality gates: ruff lint and format check, mypy, pre-commit hooks, `make check`, and `actionlint` for workflows.
- CI on Python 3.10–3.13 with concurrency cancellation and read-only permissions; CodeQL (Python and Actions), OpenSSF Scorecard and Dependabot (pip, GitHub Actions).
- `results/MANIFEST.sha256` and `harness/manifest.py`, pinning every committed result file by sha256.
- `make reproduce`: offline re-score of the committed raw logs in a temporary copy, compared byte-for-byte with `results/`, plus the README check.
- Tests for error handling in scoring, the manifest, and the reproduction path.
- SECURITY.md, RESPONSIBLE_USE.md, CODE_OF_CONDUCT.md (Contributor Covenant 2.1), issue and PR templates, CODEOWNERS, devcontainer.

### Changed
- `harness/` and `tests/` reformatted with ruff (no behaviour change: re-scoring reproduces `results/` byte-for-byte). `corpus/authoring/` is untouched.
- README: badges, method diagram, quickstart, how to add a scanner, citation. The conflict-of-interest box now records that cisco-ai-defense/mcp-scanner PR #332 was merged on 2026-12-05 (IST), after these runs, and is not in the pinned 4.8.8.

## [1.1.0] - 2026-12-02

### Added
- Corpus v1 (64 malicious, 78 benign; tag `corpus-freeze-v1`) and corpus v1.1 (54 malicious, 56 benign; parameter-level and nested-schema poisoning; tag `corpus-freeze-v1.1`), each frozen before any scan, with pre-registered flag rules and scanner pins.
- Offline harness: network-namespace runners, scrubbed environment, fresh HOME, canary preflight, Wilson CIs, exact McNemar tests.
- Results: 3 runs of Cisco AI Defense mcp-scanner 4.8.8 (YARA), Highflame ramparts 0.9.0 and NVIDIA SkillSpector 2.13.8 (static) on both corpora, with raw logs, environment records, batching-independence and fresh-clone reproduction checks.
- Amendment A1 to the SkillSpector error rule (disclosed; as-registered numbers also reported).

[Unreleased]: https://github.com/Sam-Joshua-S/mcp-scanner-shootout/compare/742fc98...HEAD
[1.1.0]: https://github.com/Sam-Joshua-S/mcp-scanner-shootout/tree/742fc98
