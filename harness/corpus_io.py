import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(version):
    out = []
    for f in sorted(glob.glob(os.path.join(ROOT, "corpus", version, "samples", "*.json"))):
        out.append(json.load(open(f, encoding="utf-8")))
    return out


def strings(node):
    """All string leaves AND property keys of a JSON value."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield k
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)
