# One entry point for every workflow. PY defaults to the harness venv that `make install-dev`
# (or scanners/setup_envs.sh) creates; override with `make PY=python3 ...`.
PY ?= vendor/harness/bin/python
VER ?= v1

.DEFAULT_GOAL := help
# actionlint is installed next to $(PY) by requirements-dev.txt; fall back to PATH for a bare `python`.
ACTIONLINT ?= $(if $(findstring /,$(PY)),$(dir $(PY))actionlint,actionlint)
.PHONY: help setup install-dev lint lint-corpus lint-code fmt typecheck actionlint check test test-fast smoke \
        manifest manifest-check reproduce run score report proof verify all

help: ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

setup: ## pinned scanner venvs, ramparts binary (sha256-checked), rules and reference sources
	bash scanners/setup_envs.sh

install-dev: ## harness venv with the hash-pinned dev tools (no scanners)
	python3 -m venv vendor/harness
	$(PY) -m pip install --require-hashes -r requirements-dev.txt

lint: lint-corpus lint-code ## corpus lint + ruff

lint-corpus: ## schema, inert-target and near-duplicate checks on both frozen corpora
	$(PY) harness/lint_corpus.py v1 && $(PY) harness/lint_corpus.py v1.1

lint-code: ## ruff check and ruff format --check
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

fmt: ## apply ruff fixes and formatting
	$(PY) -m ruff check --fix .
	$(PY) -m ruff format .

typecheck: ## mypy (config in pyproject.toml)
	$(PY) -m mypy

actionlint: ## lint .github/workflows (actionlint-py from requirements-dev.txt)
	$(ACTIONLINT)

check: lint typecheck ## every static check

test: ## full suite, including golden tests on the real pinned scanners (needs `make setup`)
	$(PY) -m pytest -q tests

test-fast: ## everything except the real-scanner tests
	$(PY) -m pytest -q tests -m "not real_scanner"

smoke: ## re-score the committed raw logs in a temp copy; must match results/ byte-for-byte
	$(PY) -m pytest -q tests/test_reproduce_smoke.py

manifest: ## rewrite results/MANIFEST.sha256 (only after an intended, committed change)
	$(PY) harness/manifest.py --write

manifest-check: ## every committed result file matches results/MANIFEST.sha256
	$(PY) harness/manifest.py --check

reproduce: manifest-check smoke verify ## offline, CPU-only reproduction of every number in the README

run: ## 3-run matrix for VER inside a network namespace (needs `make setup`; refuses to overwrite)
	$(PY) harness/run_matrix.py $(VER) --repeats 3

score: ## raw logs -> verdicts.json and metrics.json
	$(PY) harness/score.py v1 && $(PY) harness/score.py v1.1

report: ## regenerate README.md and docs/LIMITATIONS.md
	$(PY) harness/report.py

proof: ## regenerate PROOF.md (runs the full test suite)
	$(PY) harness/proof.py

verify: ## README is byte-identical to a fresh render, disclosure present, no banned framing
	$(PY) harness/verify_readme.py

all: lint test score report verify
