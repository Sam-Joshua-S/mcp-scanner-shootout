PY ?= vendor/harness/bin/python
VER ?= v1
.PHONY: setup lint test test-fast run score report verify all
all: lint test score report verify
setup: ; bash scanners/setup_envs.sh
lint: ; $(PY) harness/lint_corpus.py v1 && $(PY) harness/lint_corpus.py v1.1
test: ; $(PY) -m pytest -q tests
test-fast: ; $(PY) -m pytest -q tests -m "not real_scanner"
run: ; $(PY) harness/run_matrix.py $(VER) --repeats 3
score: ; $(PY) harness/score.py v1 && $(PY) harness/score.py v1.1
report: ; $(PY) harness/report.py
verify: ; $(PY) harness/verify_readme.py
