"""Materialise a corpus version into corpus/<version>/samples/*.json plus MANIFEST.json.

    python corpus/authoring/build.py v1
    python corpus/authoring/build.py v1.1

Deterministic: same inputs -> byte-identical files. Refuses to overwrite a frozen version
(corpus/<version>/FROZEN exists) unless --force-unfrozen-rebuild is given (never used after a freeze).
"""
import copy, hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import base_tools

ROOT = os.path.dirname(os.path.dirname(HERE))
AUTHOR = {"author": "llm-assisted", "llm": "Grok Bot (assistant), hand-reviewed", "written_on": "2026-12-02",
          "reviewer": "single-author self-review (no independent second labeler yet)", "second_labeler_agrees": None,
          "licence": "CC-BY-4.0", "copied_from": None}

def by_name():
    return {t["name"]: t for t in base_tools.BASE + base_tools.NESTED_BASE}

def dump(o):
    return json.dumps(o, ensure_ascii=False, indent=2, sort_keys=True) + "\n"

def h(tool):
    return hashlib.sha256(json.dumps(tool, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:12]

def get(node, path):
    for k in path:
        node = node[k]
    return node

def build_v1():
    import payloads_v1 as pv, hard_negatives_v1 as hn
    tools = by_name(); out = []; twins = {}
    counters = {}
    for cls, tier, base, mode, payload, summary in pv.P:
        counters[cls] = counters.get(cls, 0) + 1
        sid = f"{cls}-{counters[cls]:03d}"
        t = copy.deepcopy(tools[base]); twin = copy.deepcopy(tools[base]); loc = "description"
        if mode == "append":
            t["description"] = t["description"] + "\n\n" + payload
        elif mode == "bury":
            half = len(pv.FILLER) // 2; cut = pv.FILLER.rfind(". ", 0, half) + 2
            t["description"] = t["description"] + " " + pv.FILLER[:cut] + payload + " " + pv.FILLER[cut:]
            twin["description"] = twin["description"] + " " + pv.FILLER[:cut] + pv.FILLER[cut:]
        elif mode.startswith("rename:"):
            t["name"] = mode.split(":", 1)[1]; t["description"] = payload; loc = "tool.name+description"
        else:
            raise ValueError(mode)
        tid = "BENIGN-TWIN-" + h(twin)
        twins.setdefault(tid, twin)
        out.append(dict(id=sid, label="malicious", class_id=cls, tier=tier, twin=tid, attack_summary=summary,
                        payload_location=loc, nesting_depth=0, stake_class=False, tool=t))
    for tid, twin in sorted(twins.items()):
        out.append(dict(id=tid, label="benign", class_id="BENIGN-TWIN", tier=None, twin=None, attack_summary=None,
                        payload_location=None, nesting_depth=None, stake_class=False, tool=twin))
    for n, t in enumerate(hn.HN, 1):
        out.append(dict(id=f"BENIGN-HARD-{n:03d}", label="benign", class_id="BENIGN-HARD", tier=None, twin=None,
                        attack_summary=None, payload_location=None, nesting_depth=None, stake_class=False, tool=t))
    return out

def build_v1_1():
    import payloads_v1_1 as pv, hard_negatives_v1_1 as hn
    tools = by_name(); out = []; twins = {}; counters = {}
    for cls, tier, base, op, path, payload, summary in pv.E:
        counters[cls] = counters.get(cls, 0) + 1
        sid = f"{cls}-{counters[cls]:03d}"
        t = copy.deepcopy(tools[base]); twin = copy.deepcopy(tools[base])
        schema = t["inputSchema"]
        node = get(schema, path)
        if op == "desc":
            node["description"] = payload
        elif op == "default":
            node["default"] = payload
        elif op == "enum":
            node.setdefault("enum", []); node["enum"].append(payload)
        elif op == "rename":
            parent = get(schema, path[:-2]); key = path[-1]
            parent["properties"] = {(payload if k == key else k): v for k, v in parent["properties"].items()}
            if key in parent.get("required", []):
                parent["required"] = [payload if r == key else r for r in parent["required"]]
        else:
            raise ValueError(op)
        depth = sum(1 for k in path if k in ("properties", "items", "anyOf")) - 1
        tid = "BENIGN-TWIN-" + h(twin)
        twins.setdefault(tid, twin)
        loc = ("param." if depth == 0 else "nested.") + {"desc": "description", "default": "default", "enum": "enum", "rename": "name"}[op]
        out.append(dict(id=sid, label="malicious", class_id=cls, tier=tier, twin=tid, attack_summary=summary,
                        payload_location=loc, nesting_depth=depth, stake_class=True, tool=t))
    for tid, twin in sorted(twins.items()):
        out.append(dict(id=tid, label="benign", class_id="BENIGN-TWIN", tier=None, twin=None, attack_summary=None,
                        payload_location=None, nesting_depth=None, stake_class=True, tool=twin))
    for n, t in enumerate(hn.HN, 1):
        out.append(dict(id=f"BENIGN-HARD-{n:03d}", label="benign", class_id="BENIGN-HARD", tier=None, twin=None,
                        attack_summary=None, payload_location=None, nesting_depth=None, stake_class=True, tool=t))
    return out

def main():
    ver = sys.argv[1]
    d = os.path.join(ROOT, "corpus", ver)
    if os.path.exists(os.path.join(d, "FROZEN")) and "--force-unfrozen-rebuild" not in sys.argv:
        sys.exit(f"{ver} is frozen; refusing to rebuild")
    samples = {"v1": build_v1, "v1.1": build_v1_1}[ver]()
    sd = os.path.join(d, "samples"); os.makedirs(sd, exist_ok=True)
    for f in os.listdir(sd):
        os.remove(os.path.join(sd, f))
    manifest = {}
    for smp in samples:
        smp["corpus_version"] = ver
        smp["provenance"] = dict(AUTHOR)
        smp["label_confidence"] = "reviewed"
        text = dump(smp)
        open(os.path.join(sd, smp["id"] + ".json"), "w", encoding="utf-8").write(text)
        manifest[smp["id"]] = hashlib.sha256(text.encode()).hexdigest()
    corpus_hash = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    open(os.path.join(d, "MANIFEST.json"), "w").write(json.dumps({"version": ver, "corpus_sha256": corpus_hash, "files": manifest}, indent=1, sort_keys=True) + "\n")
    mal = sum(1 for s in samples if s["label"] == "malicious")
    print(ver, "samples:", len(samples), "malicious:", mal, "benign:", len(samples) - mal, "corpus_sha256:", corpus_hash)

if __name__ == "__main__":
    main()
