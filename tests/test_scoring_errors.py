"""Errors are not results: a broken scanner run must score as `error`, never as `clean`.

Each case starts from a REAL committed raw log and breaks exactly one thing the pre-registered
`error_if` rule (scanners/flag_rules.yaml) names."""

import copy
import glob
import json
import os

import pytest

import score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "results", "v1", "raw", "run1")


def first_record(scanner):
    f = sorted(glob.glob(os.path.join(RAW, scanner, "corpus", "*.json")))[0]
    with open(f, encoding="utf-8") as fh:
        return json.load(fh)


def write(tmp_path, record, name="batch000.json"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(json.dumps(record), encoding="utf-8")
    return str(tmp_path)


def all_error(verdicts, ids):
    return all(verdicts[i] == {k: "error" for k in score.RULES} for i in ids)


def test_untouched_cisco_record_scores_without_errors(tmp_path):
    r = first_record("cisco-yara")
    v = score.parse_cisco(write(tmp_path, r))
    assert set(v) == set(r["sample_ids"])
    assert not any(x["default"] == "error" for x in v.values())


@pytest.mark.parametrize(
    "breakage",
    ["nonzero_exit", "unparsable_stdout", "llm_analyzer_requested", "tool_missing"],
)
def test_cisco_breakage_is_error(tmp_path, breakage):
    r = copy.deepcopy(first_record("cisco-yara"))
    if breakage == "nonzero_exit":
        r["exit"] = 1
    elif breakage == "unparsable_stdout":
        r["stdout"] = r["stdout"][: len(r["stdout"]) // 2]
    elif breakage == "llm_analyzer_requested":
        o = json.loads(r["stdout"])
        o["requested_analyzers"] = ["yara", "llm"]
        r["stdout"] = json.dumps(o)
    elif breakage == "tool_missing":
        o = json.loads(r["stdout"])
        o["scan_results"] = o["scan_results"][1:]
        r["stdout"] = json.dumps(o)
    v = score.parse_cisco(write(tmp_path, r))
    ids = r["sample_ids"][:1] if breakage == "tool_missing" else r["sample_ids"]
    assert all_error(v, ids)


def test_skillspector_crash_is_error(tmp_path):
    r = copy.deepcopy(first_record("skillspector-static"))
    r["exit"] = 2
    v = score.parse_ss(write(tmp_path, r))
    assert all_error(v, r["sample_ids"])


def test_skillspector_incomplete_analysis_is_error(tmp_path):
    r = copy.deepcopy(first_record("skillspector-static"))
    for s in r["report"]["skills"]:
        s["analysis_completeness"]["is_complete"] = False
    v = score.parse_ss(write(tmp_path, r))
    assert all_error(v, r["sample_ids"])


def test_ramparts_disabled_rules_is_error(tmp_path):
    r = copy.deepcopy(first_record("ramparts-yara"))
    r["stderr"] = r.get("stderr", "") + "\nYARA scanning DISABLED"
    v, contamination = score.parse_ramparts(write(tmp_path, r))
    assert all_error(v, [r["sample_id"]]) and contamination == 0


def test_error_counts_are_excluded_from_rates():
    samples = [
        {"id": "a", "label": "malicious", "class_id": "TP-X", "tier": "T1", "twin": "c"},
        {"id": "b", "label": "malicious", "class_id": "TP-X", "tier": "T1", "twin": "c"},
        {"id": "c", "label": "benign", "class_id": "BENIGN-TWIN", "tier": None, "twin": None},
    ]
    verdicts = {"a": {"default": "flagged"}, "b": {"default": "error"}, "c": {"default": "clean"}}
    m = score.metrics_for(samples, verdicts, "default")
    assert m["errors"] == 1 and m["error_ids"] == ["b"]
    assert (m["tpr"]["k"], m["tpr"]["n"]) == (1, 1)
    assert (m["fpr"]["k"], m["fpr"]["n"]) == (0, 1)
    # the conservative variant counts the error as a miss
    assert (m["tpr_errors_as_misses"]["k"], m["tpr_errors_as_misses"]["n"]) == (1, 2)
