import json, os, subprocess, sys, time, statistics, tempfile
from pathlib import Path
S = Path(__file__).resolve().parent
ROOT = Path("/Users/n3m0/Documents/SAST")
PROTO = S/"target/release/sast-python-prototype"
SEMGREP = S/"semgrep-venv/bin/semgrep"
OPENGREP = S/"opengrep"
home = tempfile.mkdtemp(prefix="sg-home-", dir=S)
ENV = dict(os.environ, PATH=f"{SEMGREP.parent}:{os.environ['PATH']}", HOME=home, SEMGREP_SETTINGS_FILE=f"{home}/settings.yml", SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
def pyfiles(d): return sorted(p.relative_to(d).as_posix() for p in d.rglob("*.py") if p.is_file())
ARMS = {
 "django": (S/"django-5a4511adb247a44a1cada11fe4763abba0a42663", ROOT/"tests/fixtures/python/oss/rules.yaml"),
 "reference": (ROOT/"tests/conformance/reference", ROOT/"tests/conformance/reference/rules.yaml"),
 "oss": (ROOT/"tests/fixtures/python/oss", ROOT/"tests/fixtures/python/oss/rules.yaml"),
 "pygoat": (S/"pygoat-19d17cc8874861142b330636d068bbde54e86b85", ROOT/"tests/fixtures/python/oss/rules.yaml"),
 "starlette": (S/"starlette-63c5760d8a672cee96e1e523d84bfa1c77d9ee4c", ROOT/"tools/python-analysis-prototype/evidence/starlette-smoke/rules.yaml"),
}
def cmd(tool, cwd, rules, files):
    if tool == "prototype": return [str(PROTO), "scan", "--config", str(rules), "--json", *files]
    if tool == "semgrep": return [str(SEMGREP), "scan", "--oss-only", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--json", "--quiet", "--config", str(rules), *files]
    if tool == "opengrep": return [str(OPENGREP), "scan", "--disable-version-check", "--no-git-ignore", "--json", "--quiet", "--config", str(rules), *files]
out = {}
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5
for arm, (cwd, rules) in ARMS.items():
    if len(sys.argv) > 2 and arm != sys.argv[2]: continue
    files = pyfiles(cwd)
    lines = sum(len((cwd/f).read_bytes().splitlines()) for f in files)
    out[arm] = {"files": len(files), "lines": lines, "tools": {}}
    for tool in ["prototype", "semgrep", "opengrep"]:
        times = []; last = None
        for _ in range(N):
            t = time.perf_counter(); p = subprocess.run(cmd(tool, cwd, rules, files), cwd=cwd, env=ENV, capture_output=True, text=True); times.append(time.perf_counter()-t); last = p
        try: rep = json.loads(last.stdout)
        except Exception as e: out[arm]["tools"][tool] = {"error": last.stderr[-800:], "exit": last.returncode}; continue
        if tool == "prototype":
            f = sorted((x["rule"], x["file"], x["start_byte"], x["end_byte"]) for x in rep["findings"])
            extra = {"complete": rep["complete"], "diagnostics": len(rep["diagnostics"])}
        else:
            f = sorted((x["check_id"].split(".")[-1], x["path"], x["start"]["offset"], x["end"]["offset"]) for x in rep["results"])
            extra = {"errors": len(rep.get("errors", [])), "scanned": len(rep.get("paths", {}).get("scanned", []))}
        out[arm]["tools"][tool] = {"exit": last.returncode, "findings": f, "n": len(f), "median_s": round(statistics.median(times), 3), "min_s": round(min(times), 3), "max_s": round(max(times), 3), **extra}
(S/("out/bench-"+(sys.argv[2] if len(sys.argv)>2 else "all")+".json")).write_text(json.dumps(out, indent=1))
for arm, d in out.items():
    print(arm, d["files"], "files", d["lines"], "lines")
    for tool, r in d["tools"].items():
        print("  ", tool, {k: v for k, v in r.items() if k != "findings"})
    sets = {t: set(map(tuple, r.get("findings", []))) for t, r in d["tools"].items()}
    base = sets["prototype"]
    for t in ["semgrep", "opengrep"]:
        print("   prototype-only vs", t, sorted(base - sets[t])); print("  ", t, "only", sorted(sets[t] - base))
