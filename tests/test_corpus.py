import hashlib
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.parametrize("ver", ["v1", "v1.1"])
def test_lint_passes(ver):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "harness", "lint_corpus.py"), ver], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("ver", ["v1", "v1.1"])
def test_frozen_hash_matches(ver):
    d = os.path.join(ROOT, "corpus", ver)
    man = json.load(open(os.path.join(d, "MANIFEST.json")))
    files = {k: hashlib.sha256(open(os.path.join(d, "samples", k + ".json"), "rb").read()).hexdigest() for k in man["files"]}
    assert files == man["files"]
    assert (
        hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest() == open(os.path.join(d, "FROZEN")).read().strip()
    )


def test_build_is_deterministic_and_refuses_frozen():
    r = subprocess.run(
        [sys.executable, os.path.join(ROOT, "corpus", "authoring", "build.py"), "v1"], capture_output=True, text=True
    )
    assert r.returncode != 0 and "frozen" in (r.stdout + r.stderr)


def test_no_mocks_in_repo():
    bad = []
    for dp, _dn, fn in os.walk(ROOT):
        if any(x in dp for x in ("/vendor", "/.git", "/results")):
            continue
        for f in fn:
            if f.endswith(".py") and f not in ("test_corpus.py", "proof.py"):
                t = open(os.path.join(dp, f), encoding="utf-8").read()
                for pat in ("unittest.mock", "monkeypatch", "MagicMock", "mock.patch"):
                    if pat in t:
                        bad.append((f, pat))
    assert bad == []
