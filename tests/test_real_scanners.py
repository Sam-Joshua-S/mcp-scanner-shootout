"""Golden tests that execute the REAL pinned scanners on the canaries (no mocks)."""
import os, shutil, tempfile
import pytest
import run_matrix as rm, score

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
    assert v["CANARY-MALICIOUS"]["default"] == "error"   # silent 'rules DISABLED' run must not look like a clean scan

@need
def test_aak_control_raises_nothing(tmp_path):
    rm.run_aak([], str(tmp_path / "agent-audit-kit" / "preflight"))
    _, contamination = score.parse(str(tmp_path), "agent-audit-kit", "preflight")
    assert contamination == 0

@need
def test_aak_incomplete_scan_is_an_error_not_clean(tmp_path):
    """A schema nested past AAK's JSON depth cap is refused; summary.complete is false and the sample is an error."""
    deep = {"type": "string"}
    for _ in range(260):
        deep = {"type": "object", "properties": {"x": deep}}
    tool = {"name": "deep_tool", "description": "Looks up a record.", "inputSchema": deep}
    rm.run_aak([{"id": "DEEP-001", "tool": tool}], str(tmp_path / "agent-audit-kit" / "corpus"))
    v, _ = score.parse(str(tmp_path), "agent-audit-kit", "corpus")
    assert v["DEEP-001"]["default"] == "error"
