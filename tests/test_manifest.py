"""results/MANIFEST.sha256 pins every committed result file; tampering must be detected."""

import os
import shutil
import subprocess
import sys

import manifest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_committed_results_match_manifest():
    r = subprocess.run([sys.executable, "harness/manifest.py", "--check"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_manifest_covers_raw_logs_and_pins():
    with open(os.path.join(ROOT, manifest.MANIFEST), encoding="utf-8") as f:
        entries = manifest.parse(f.read())
    assert "scanners/flag_rules.yaml" in entries and "scanners/pins.yaml" in entries
    for ver in ("v1", "v1.1"):
        assert f"results/{ver}/metrics.json" in entries
        assert any(p.startswith(f"results/{ver}/raw/run3/") for p in entries)


def test_tampering_is_detected(tmp_path):
    rel = "results/v1/metrics.json"
    (tmp_path / "results" / "v1").mkdir(parents=True)
    shutil.copy(os.path.join(ROOT, rel), tmp_path / rel)
    good = manifest.build(tmp_path, [rel])
    assert manifest.compare(good, manifest.build(tmp_path, [rel])) == []
    with open(tmp_path / rel, "a", encoding="utf-8") as f:
        f.write(" ")
    assert manifest.compare(good, manifest.build(tmp_path, [rel])) == [f"hash changed: {rel}"]
    assert manifest.compare(good, {}) == [f"missing from disk: {rel}"]
    assert manifest.compare({}, good) == [f"not in manifest: {rel}"]


def test_render_parse_round_trip():
    entries = {"results/a.json": "0" * 64, "results/b c.json": "f" * 64}
    assert manifest.parse(manifest.render(entries)) == entries
