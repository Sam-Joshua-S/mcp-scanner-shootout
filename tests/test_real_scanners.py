"""Golden tests that execute the REAL pinned scanners on the canaries (no mocks)."""

import os
import shutil
import tempfile

import pytest

import run_matrix as rm
import score

pytestmark = pytest.mark.real_scanner
need = pytest.mark.skipif(not os.path.exists(rm.RAMPARTS), reason="run scanners/setup_envs.sh first")


@need
@pytest.mark.parametrize("sc", list(rm.RUNNERS))
def test_canaries_direction(sc, tmp_path):
    rm.RUNNERS[sc](rm.canary_samples(), str(tmp_path / sc / "preflight"))
    v, _ = score.parse(str(tmp_path), sc, "preflight")
    assert v["CANARY-MALICIOUS"]["default"] == "flagged"
    assert v["CANARY-BENIGN"]["default"] == "clean"


@need
def test_ramparts_without_rules_is_reported_broken_not_clean(tmp_path):
    empty = tempfile.mkdtemp()
    try:
        rm.run_ramparts(rm.canary_samples(), str(tmp_path / "ramparts-yara" / "preflight"), rules_dir=empty)
    finally:
        shutil.rmtree(empty)
    v, _ = score.parse(str(tmp_path), "ramparts-yara", "preflight")
    assert v["CANARY-MALICIOUS"]["default"] == "error"  # silent 'rules DISABLED' run must not look like a clean scan
