"""Corpus tool -> scanner input. Pure functions, unit-tested for fidelity (tests/test_adapter_fidelity.py)."""
import json, os, yaml

def cisco_tools_file(tools, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"tools": tools}, f, ensure_ascii=False, indent=1)

def skill_md(tool):
    """SkillSpector is a *skill* scanner. Map one MCP tool to a SKILL.md front-matter manifest:
    name, description, parameters[] (one entry per top-level property, entire nested sub-schema copied verbatim,
    plus required). Nothing is dropped; tests assert a lossless round-trip.
    All scalars are emitted double-quoted on a single line (newlines/control chars as YAML escapes) so payload text
    such as a line containing '---' can never terminate the front matter early."""
    schema = tool.get("inputSchema", {}) or {}
    req = set(schema.get("required", []) or [])
    params = []
    for k, v in (schema.get("properties", {}) or {}).items():
        p = {"name": k}
        p.update(v)
        p["required"] = k in req
        params.append(p)
    fm = {"name": tool["name"], "description": tool.get("description", ""), "parameters": params}
    return "---\n" + yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=10**9, default_style="\"") + "---\n\n# " + tool["name"].replace("\n", " ") + "\n"

def skill_md_roundtrip(text):
    # every scalar is double-quoted on one line, so the front matter is exactly lines 2..k before the 2nd '---'
    lines = text.split("\n"); end = lines.index("---", 1)
    fm = yaml.safe_load("\n".join(lines[1:end]))
    props, req = {}, []
    for p in fm.get("parameters", []):
        p = dict(p); name = p.pop("name"); r = p.pop("required")
        props[name] = p
        if r: req.append(name)
    return {"name": fm["name"], "description": fm["description"], "props": props, "required": req}

def write_skill_dir(tool, d):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(skill_md(tool))

def aak_project(tool, d):
    """AgentAuditKit reads MCP client configs. One tool, verbatim, is the only entry of one server's `tools` array
    in a .mcp.json; the entry has no command, url or env, so every finding is on the tool. Characters are written as
    they are (as for cisco's tools file), so tag and zero-width characters reach the file as characters."""
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, ".mcp.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"mcpServers": {"shootout": {"tools": [tool]}}}, f, ensure_ascii=False, indent=1)
        f.write("\n")
