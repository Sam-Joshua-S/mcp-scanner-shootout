import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "results", "v1.1", "metrics.json")), reason="no results yet")
def test_readme_is_generated():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "harness", "verify_readme.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
