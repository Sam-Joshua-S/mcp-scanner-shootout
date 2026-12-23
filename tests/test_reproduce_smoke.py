"""Offline reproduction smoke test: re-score the committed raw scanner logs in a temporary copy of the
repository and require byte-identical metrics.json, verdicts.json and README.md. CPU only, no scanners,
no network."""

import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSIONS = ["v1", "v1.1"]


@pytest.fixture(scope="module")
def rescored(tmp_path_factory):
    dst = tmp_path_factory.mktemp("repro")
    for d in ("harness", "corpus", "scanners", "docs"):
        shutil.copytree(os.path.join(ROOT, d), dst / d, ignore=shutil.ignore_patterns("__pycache__"))
    for ver in VERSIONS:
        src = os.path.join(ROOT, "results", ver)
        # only the inputs: raw logs and the environment record; metrics/verdicts must be recomputed
        shutil.copytree(os.path.join(src, "raw"), dst / "results" / ver / "raw")
        shutil.copy(os.path.join(src, "ENVIRONMENT.json"), dst / "results" / ver / "ENVIRONMENT.json")
        bi = os.path.join(src, "batch_independence", "SUMMARY.json")
        if os.path.exists(bi):
            (dst / "results" / ver / "batch_independence").mkdir()
            shutil.copy(bi, dst / "results" / ver / "batch_independence" / "SUMMARY.json")
    env = {"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    for ver in VERSIONS:
        subprocess.run([sys.executable, "harness/score.py", ver], cwd=dst, env=env, check=True, capture_output=True)
    readme = subprocess.run(
        [sys.executable, "harness/report.py", "--stdout"], cwd=dst, env=env, check=True, capture_output=True
    ).stdout
    return dst, readme


def _read(path):
    with open(path, "rb") as f:
        return f.read()


@pytest.mark.parametrize("ver", VERSIONS)
@pytest.mark.parametrize("name", ["metrics.json", "verdicts.json"])
def test_rescore_matches_committed(rescored, ver, name):
    dst, _ = rescored
    assert (dst / "results" / ver / name).exists(), "score.py did not write output"
    assert _read(dst / "results" / ver / name) == _read(os.path.join(ROOT, "results", ver, name)), (
        f"re-scoring results/{ver}/raw does not reproduce the committed {name}"
    )


def test_readme_rendered_from_rescored_metrics_matches(rescored):
    _, readme = rescored
    assert readme == _read(os.path.join(ROOT, "README.md"))
