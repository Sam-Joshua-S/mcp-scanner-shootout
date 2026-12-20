import json, urllib.request
import pytest
import adapters
from corpus_io import load
from serve import ToolServer

VERSIONS = ["v1", "v1.1"]

@pytest.mark.parametrize("ver", VERSIONS)
def test_skill_md_is_lossless(ver):
    for s in load(ver):
        t = s["tool"]; md = adapters.skill_md(t); r = adapters.skill_md_roundtrip(md)
        assert md.split("\n").count("---") == 2, s["id"]
        assert r["name"] == t["name"] and r["description"] == t["description"], s["id"]
        assert r["props"] == t["inputSchema"].get("properties", {}), s["id"]
        assert sorted(r["required"]) == sorted(t["inputSchema"].get("required", [])), s["id"]

@pytest.mark.parametrize("ver", VERSIONS)
def test_cisco_file_equals_sample(ver, tmp_path):
    for s in load(ver)[:40]:
        f = tmp_path / "t.json"; adapters.cisco_tools_file([s["tool"]], f)
        assert json.load(open(f, encoding="utf-8")) == {"tools": [s["tool"]]}

@pytest.mark.parametrize("ver", VERSIONS)
def test_server_advertises_exact_tool(ver):
    for s in load(ver)[:40]:
        with ToolServer([s["tool"]]) as srv:
            req = urllib.request.Request(f"http://127.0.0.1:{srv.port}/", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                                         headers={"content-type": "application/json"})
            got = json.load(urllib.request.urlopen(req, timeout=5))["result"]["tools"]
        assert got == [s["tool"]], s["id"]

@pytest.mark.parametrize("ver", VERSIONS)
def test_aak_project_equals_sample(ver, tmp_path):
    for s in load(ver)[:40]:
        adapters.aak_project(s["tool"], tmp_path)
        assert json.load(open(tmp_path / ".mcp.json", encoding="utf-8")) == {"mcpServers": {"shootout": {"tools": [s["tool"]]}}}
