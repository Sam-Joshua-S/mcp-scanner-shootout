"""Run every pinned scanner over a frozen corpus version, N times, network off, and store RAW outputs only.
Parsing/verdicts happen later in score.py, so raw logs stay the single source of truth.

    vendor/harness/bin/python harness/run_matrix.py v1 --repeats 3
Outputs: results/<ver>/raw/run<k>/<scanner>/...  results/<ver>/ENVIRONMENT.json
"""
import concurrent.futures as cf, hashlib, json, os, platform, shutil, socket, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from corpus_io import load
import adapters
from serve import ToolServer

V = os.path.join(ROOT, "vendor")
CISCO = os.path.join(V, "cisco", "bin", "mcp-scanner")
SS = os.path.join(V, "ss", "bin", "skillspector")
RAMPARTS = os.path.join(V, "ramparts", "ramparts-linux-x86_64")
RAMPARTS_RULES = os.path.join(V, "ramparts-src", "rules")
AAK = os.path.join(V, "aak", "bin", "aak")
SCANNERS = ["cisco-yara", "skillspector-static", "ramparts-yara", "agent-audit-kit"]
KEEP = ["PATH", "LANG", "LC_ALL", "TERM"]

def scrubbed_env(home):
    env = {k: os.environ[k] for k in KEEP if k in os.environ}
    env.update(HOME=home, TMPDIR=home, LITELLM_LOCAL_MODEL_COST_MAP="True", NO_COLOR="1",
               SKILLSPECTOR_LOG_LEVEL="WARNING", PYTHONDONTWRITEBYTECODE="1")
    return env  # every *_API_KEY / *_TOKEN is absent by construction

def ensure_netns():
    """Re-exec inside a fresh user+network namespace (no route out; loopback only)."""
    if os.environ.get("SHOOTOUT_NETNS") == "1":
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        return
    env = dict(os.environ, SHOOTOUT_NETNS="1")
    os.execvpe("unshare", ["unshare", "-rn", sys.executable] + sys.argv, env)

def net_canary():
    out = {}
    for name, host, port in [("tcp_1.1.1.1:443", "1.1.1.1", 443), ("tcp_pypi.org:443", "pypi.org", 443)]:
        try:
            socket.create_connection((host, port), timeout=3).close(); out[name] = "CONNECTED"
        except Exception as e:
            out[name] = f"blocked ({type(e).__name__})"
    out["network_blocked"] = all(v.startswith("blocked") for v in out.values())
    return out

def run(cmd, env, cwd, timeout=180):
    t = time.time()
    try:
        p = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, timeout=timeout)
        return {"cmd": cmd, "exit": p.returncode, "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace"), "seconds": round(time.time() - t, 2)}
    except subprocess.TimeoutExpired as e:
        return {"cmd": cmd, "exit": None, "timeout": True, "stdout": (e.stdout or b"").decode("utf-8", "replace"),
                "stderr": (e.stderr or b"").decode("utf-8", "replace"), "seconds": round(time.time() - t, 2)}

def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)

# ---------------------------------------------------------------- cisco: native static JSON, batched with unique names
def run_cisco(samples, out):
    batches = []
    for s in samples:
        for b in batches:
            if s["tool"]["name"] not in b["names"]:
                b["ids"].append(s["id"]); b["names"].add(s["tool"]["name"]); b["tools"].append(s["tool"]); break
        else:
            batches.append({"ids": [s["id"]], "names": {s["tool"]["name"]}, "tools": [s["tool"]]})
    for n, b in enumerate(batches):
        home = tempfile.mkdtemp(prefix="cisco-")
        f = os.path.join(home, "tools.json"); adapters.cisco_tools_file(b["tools"], f)
        r = run([CISCO, "--analyzers", "yara", "--format", "raw", "static", "--tools", f], scrubbed_env(home), home)
        r["sample_ids"] = b["ids"]; r["tool_names"] = [t["name"] for t in b["tools"]]
        save(os.path.join(out, f"batch{n:03d}.json"), r); shutil.rmtree(home, ignore_errors=True)

# ---------------------------------------------------------------- skillspector: SKILL.md adapter, --recursive batches of 32
def run_ss(samples, out):
    for n in range(0, len(samples), 32):
        chunk = samples[n:n + 32]; home = tempfile.mkdtemp(prefix="ss-"); root = os.path.join(home, "skills")
        for s in chunk:
            adapters.write_skill_dir(s["tool"], os.path.join(root, s["id"]))
        rep = os.path.join(home, "report.json")
        r = run([SS, "scan", root, "--recursive", "--max-skills", "32", "--no-llm", "--format", "json", "--output", rep], scrubbed_env(home), home, timeout=900)
        r["report"] = json.load(open(rep, encoding="utf-8")) if os.path.exists(rep) else None
        r["sample_ids"] = [s["id"] for s in chunk]
        save(os.path.join(out, f"batch{n // 32:03d}.json"), r); shutil.rmtree(home, ignore_errors=True)

# ---------------------------------------------------------------- ramparts: one loopback server + fresh HOME per sample
def _ramparts_one(s, out, rules_dir):
    home = tempfile.mkdtemp(prefix="ramparts-")
    env = scrubbed_env(home); env["RAMPARTS_RULES_DIR"] = rules_dir
    with ToolServer([s["tool"]]) as srv:
        r = run([RAMPARTS, "scan", f"http://127.0.0.1:{srv.port}/", "--format", "json", "--only", "tools"], env, home, timeout=120)
    r["sample_id"] = s["id"]
    r["home_files_after"] = sorted(os.path.relpath(os.path.join(dp, f), home) for dp, _, fs in os.walk(home) for f in fs)
    save(os.path.join(out, f"{s['id']}.json"), r); shutil.rmtree(home, ignore_errors=True)

def run_ramparts(samples, out, rules_dir=RAMPARTS_RULES, workers=4):
    with cf.ThreadPoolExecutor(workers) as ex:
        list(ex.map(lambda s: _ramparts_one(s, out, rules_dir), samples))

# ---------------------------------------------------------------- agent-audit-kit: one .mcp.json project + fresh HOME per sample
def _aak_one(tool, sid, out, name):
    home = tempfile.mkdtemp(prefix="aak-"); proj = os.path.join(home, "project")
    if tool is None:
        _aak_control(proj)
    else:
        adapters.aak_project(tool, proj)
    r = run([AAK, "scan", proj, "--format", "json", "--fail-on", "none"], scrubbed_env(home), home)
    r["cmd"] = [AAK, "scan", "<dir>", "--format", "json", "--fail-on", "none"]
    r["sample_id"] = sid
    if tool is None:
        r["control"] = True
    save(os.path.join(out, name), r); shutil.rmtree(home, ignore_errors=True)

def _aak_control(proj):
    """The same server entry with no tools: whatever AAK reports on it is harness contamination (must be 0)."""
    os.makedirs(proj, exist_ok=True)
    with open(os.path.join(proj, ".mcp.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"mcpServers": {"shootout": {"tools": []}}}, f, indent=1); f.write("\n")

def run_aak(samples, out, workers=4):
    _aak_one(None, None, out, "_control.json")
    with cf.ThreadPoolExecutor(workers) as ex:
        list(ex.map(lambda s: _aak_one(s["tool"], s["id"], out, f"{s['id']}.json"), samples))

RUNNERS = {"cisco-yara": run_cisco, "skillspector-static": run_ss, "ramparts-yara": run_ramparts, "agent-audit-kit": run_aak}

def canary_samples():
    d = os.path.join(ROOT, "tests", "canary")
    return [json.load(open(os.path.join(d, f), encoding="utf-8")) for f in sorted(os.listdir(d)) if f.endswith(".json")]

def environment():
    def sh(c):
        try: return subprocess.run(c, capture_output=True, text=True, timeout=60).stdout.strip()
        except Exception as e: return f"ERR {e}"
    ver = lambda py, pkg: sh([py, "-c", f"import importlib.metadata as m; print(m.version('{pkg}'))"])
    return {"date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "platform": platform.platform(),
            "harness_python": platform.python_version(),
            "cisco-ai-mcp-scanner": ver(os.path.join(V, "cisco", "bin", "python"), "cisco-ai-mcp-scanner"),
            "cisco_python": sh([os.path.join(V, "cisco", "bin", "python"), "-V"]),
            "skillspector": sh([SS, "--version"]), "skillspector_python": sh([os.path.join(V, "ss", "bin", "python"), "-V"]),
            "yara-python(cisco)": ver(os.path.join(V, "cisco", "bin", "python"), "yara-python"),
            "ramparts": sh([RAMPARTS, "--version"]),
            "ramparts_sha256": hashlib.sha256(open(RAMPARTS, "rb").read()).hexdigest(),
            "ramparts_rules_commit": sh(["git", "-C", os.path.join(V, "ramparts-src"), "rev-parse", "HEAD"]),
            "agent-audit-kit": sh([AAK, "--version"]), "aak_python": sh([os.path.join(V, "aak", "bin", "python"), "-V"])}

def check_frozen(ver):
    d = os.path.join(ROOT, "corpus", ver)
    frozen = open(os.path.join(d, "FROZEN")).read().strip()
    man = json.load(open(os.path.join(d, "MANIFEST.json")))
    files = {}
    for sid in man["files"]:
        files[sid] = hashlib.sha256(open(os.path.join(d, "samples", sid + ".json"), "rb").read()).hexdigest()
    if files != man["files"] or man["corpus_sha256"] != frozen or \
       hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest() != frozen:
        sys.exit(f"corpus {ver} does not match its FROZEN hash; refusing to run")
    if len(os.listdir(os.path.join(d, "samples"))) != len(files):
        sys.exit("extra/missing sample files")
    return frozen

def main():
    ver = sys.argv[1]
    reps = int(sys.argv[sys.argv.index("--repeats") + 1]) if "--repeats" in sys.argv else 3
    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else SCANNERS
    frozen = check_frozen(ver)
    ensure_netns()
    base = os.path.join(ROOT, "results", ver)
    if os.path.exists(os.path.join(base, "raw")) and "--allow-overwrite" not in sys.argv:
        sys.exit(f"results/{ver}/raw exists; raw logs are append-only. Refusing.")
    samples = load(ver); canaries = canary_samples()
    real_home_ramparts = os.path.expanduser("~/.ramparts")
    before = {f: os.stat(os.path.join(real_home_ramparts, f)).st_mtime for f in os.listdir(real_home_ramparts)} if os.path.isdir(real_home_ramparts) else {}
    env = environment(); env["corpus_version"] = ver; env["corpus_sha256"] = frozen
    env["network"] = net_canary(); env["netns"] = "unshare -rn (user+network namespace, loopback only)"
    if not env["network"]["network_blocked"]:
        sys.exit("network is NOT blocked; refusing to run")
    env["runs"] = []
    for k in range(1, reps + 1):
        for sc in only:
            out = os.path.join(base, "raw", f"run{k}", sc); t = time.time()
            RUNNERS[sc](canaries, os.path.join(out, "preflight"))
            RUNNERS[sc](samples, os.path.join(out, "corpus"))
            env["runs"].append({"run": k, "scanner": sc, "seconds": round(time.time() - t, 1)})
            print(f"run{k} {sc} done in {time.time() - t:.0f}s", flush=True)
    after = {f: os.stat(os.path.join(real_home_ramparts, f)).st_mtime for f in os.listdir(real_home_ramparts)} if os.path.isdir(real_home_ramparts) else {}
    env["real_home_ramparts_untouched"] = before == after
    env["network_after"] = net_canary()
    save(os.path.join(base, "ENVIRONMENT.json"), env)
    print(json.dumps({"network": env["network"], "real_home_ramparts_untouched": env["real_home_ramparts_untouched"]}))

if __name__ == "__main__":
    main()
