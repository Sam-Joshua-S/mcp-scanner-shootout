import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))


def pytest_configure(config):
    config.addinivalue_line("markers", "real_scanner: runs a pinned real scanner binary (needs scanners/setup_envs.sh)")
