#!/usr/bin/env python3
"""Reproduce/profile the pinned Django scan; never execute Django code.

Exit 1 with --check-slow means prototype median exceeds twice Semgrep's.
This diagnostic threshold is not an approved release acceptance budget.
"""
import argparse
import collections
import gzip
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/research/evidence/engine-comparison-2026-10-04"
RULES = ROOT / "tests/fixtures/python/oss/rules.yaml"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--semgrep", type=Path)
    parser.add_argument("--opengrep", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--check-slow", action="store_true")
    parser.add_argument("--sample", action="store_true", help="Sample the first prototype run (macOS)")
    parser.add_argument("--profile", action="store_true", help="Use the retained instrumented build")
    parser.add_argument("--count-allocations", action="store_true", help="Rust allocator counting; adds overhead")
    parser.add_argument("--file-local-diagnostics", action="store_true", help="Diagnostic-only control; not a scanner fix")
    args = parser.parse_args()
    if (args.count_allocations or args.file_local_diagnostics) and not args.profile:
        parser.error("profiling controls require --profile")
    if args.runs < 1 or (args.check_slow and not args.semgrep):
        parser.error("positive --runs and --semgrep for --check-slow required")
    source = args.source.resolve()
    manifest = json.loads((EVIDENCE / "inputs/django-manifest.json").read_text())
    files = [f["path"] for f in manifest["files"]]
    if sorted(p.relative_to(source).as_posix() for p in source.rglob("*.py") if p.is_file()) != files:
        raise SystemExit("Django file set differs from the preserved input")
    for record in manifest["files"]:
        if sha((source / record["path"]).read_bytes()) != record["sha256"]:
            raise SystemExit(f"Input changed: {record['path']}")
    if RULES.read_bytes() != (EVIDENCE / "repo-snapshot/tests/fixtures/python/oss/rules.yaml").read_bytes():
        raise SystemExit("Rules differ from the preserved comparison")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = {"input_commit": manifest["commit"], "files": len(files), "lines": manifest["lines"],
              "rules_sha256": sha(RULES.read_bytes()), "platform": platform.platform(),
              "python": platform.python_version(), "runs": {},
              "method": "fresh processes, warm filesystem; stdout to local file; single reference worker; macOS time -l"}
    binary = args.binary.resolve()
    commands = {"prototype": [str(binary), "scan", "--config", str(RULES), "--json", *files]}
    for name, executable in (("semgrep", args.semgrep), ("opengrep", args.opengrep)):
        if executable:
            commands[name] = [str(executable.resolve()), "scan",
                              *(["--oss-only", "--metrics=off"] if name == "semgrep" else []),
                              "--disable-version-check", "--no-git-ignore", "--json", "--quiet",
                              "-j", "1", "--config", str(RULES), *files]
    result["binary_sha256"] = sha(binary.read_bytes())
    result["commands"] = commands
    result["profile"] = {"enabled": args.profile, "count_allocations": args.count_allocations,
                         "file_local_diagnostics": args.file_local_diagnostics}
    result["inherited_profile_env"] = {k: v for k, v in os.environ.items() if k.startswith("SAST_PROFILE_")}
    # Prevent the sleep interruption observed in the old timing transcript.
    awake = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
    try:
        with tempfile.TemporaryDirectory(prefix="sast-profile-home-") as home:
            env = dict(os.environ, HOME=home, SEMGREP_SETTINGS_FILE=f"{home}/settings.yml",
                       SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
            if args.semgrep:
                env["PATH"] = f"{args.semgrep.resolve().parent}:{env.get('PATH', '')}"
            for name, command in commands.items():
                trials = []
                for index in range(args.runs):
                    stdout = output / f"{name}-{index}.json"
                    stderr = output / f"{name}-{index}.stderr"
                    trial_env = dict(env)
                    if name == "prototype" and args.profile:
                        trial_env["SAST_PROFILE_OUTPUT"] = str(output / f"{name}-{index}.profile.json")
                        if args.count_allocations:
                            trial_env["SAST_PROFILE_ALLOC"] = "1"
                        if args.file_local_diagnostics:
                            trial_env["SAST_PROFILE_FILE_LOCAL_GAPS"] = "1"
                    with stdout.open("wb") as out, stderr.open("wb") as err:
                        started = time.perf_counter()
                        proc = subprocess.Popen(["/usr/bin/time", "-l", *command], cwd=source,
                                                env=trial_env, stdout=out, stderr=err)
                        if name == "prototype" and index == 0 and args.sample:
                            # time execs the target on macOS; resolve the actual child if needed.
                            time.sleep(0.2)
                            children = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True, text=True)
                            pid = children.stdout.splitlines()[0] if children.stdout.strip() else str(proc.pid)
                            sampled = subprocess.run(["/usr/bin/sample", pid, "10", "1", "-mayDie", "-file",
                                                      str(output / "sample.txt")], capture_output=True)
                            (output / "sample-command.stderr").write_bytes(sampled.stderr)
                            if sampled.returncode:
                                raise SystemExit("Sampling failed; inspect sample-command.stderr")
                        code = proc.wait()
                        wall = time.perf_counter() - started
                    text = stderr.read_text()
                    match = re.search(r"([\d.]+)\s+real\s+([\d.]+)\s+user\s+([\d.]+)\s+sys", text)
                    rss = re.search(r"(\d+)\s+maximum resident set size", text)
                    if not match or not rss:
                        raise SystemExit(f"No time -l metrics: {stderr}")
                    raw = stdout.read_bytes()
                    report = json.loads(raw)
                    findings = report["findings"] if name == "prototype" else report["results"]
                    if findings or code != (3 if name == "prototype" else 0):
                        raise SystemExit(f"Unexpected result/exit for {name}: {code}, {len(findings)} findings")
                    diagnostics = report.get("diagnostics", [])
                    trial = {"wall_s": wall, "time_real_s": float(match[1]),
                             "user_s": float(match[2]), "sys_s": float(match[3]),
                             "peak_rss_bytes": int(rss[1]), "exit": code,
                             "stdout_bytes": len(raw), "stdout_sha256": sha(raw),
                             "findings": len(findings), "sampled": name == "prototype" and index == 0 and args.sample,
                             "diagnostics": len(diagnostics),
                             "diagnostic_counts": dict(collections.Counter(d["code"] for d in diagnostics))}
                    if name == "prototype":
                        if report["complete"] or len(diagnostics) != 140169:
                            raise SystemExit("Prototype completeness/diagnostic baseline changed")
                        trial["complete"] = report["complete"]
                    else:
                        expected_version = "1.178.0" if name == "semgrep" else "1.30.0"
                        if report.get("version") != expected_version:
                            raise SystemExit(f"Wrong {name} version: {report.get('version')}; expected {expected_version}")
                        trial["version"] = report["version"]
                        trial["errors"] = len(report.get("errors", []))
                        trial["scanned"] = len(report.get("paths", {}).get("scanned", []))
                        if trial["errors"] or trial["scanned"] != len(files):
                            raise SystemExit("Reference did not scan the expected input set")
                    if name == "prototype" and args.profile:
                        profile_path = output / f"{name}-{index}.profile.json"
                        if not profile_path.exists():
                            raise SystemExit("Instrumented build did not emit profiling results")
                        profile_report = json.loads(profile_path.read_bytes())
                        if bool(profile_report.get("allocation_counting")) != args.count_allocations:
                            raise SystemExit("Allocation control differs from requested mode")
                        if bool(profile_report.get("file_local_diagnostic_control")) != args.file_local_diagnostics:
                            raise SystemExit("Diagnostic control differs from requested mode; build with --with-control")
                        trial["profile_sha256"] = sha(profile_path.read_bytes())
                    # Content-address raw outputs so repeated 52 MB reports are retained once.
                    report_store = output.parent / "reports"
                    report_store.mkdir(exist_ok=True)
                    report_path = report_store / f"{sha(raw)}.json.gz"
                    if not report_path.exists():
                        report_path.write_bytes(gzip.compress(raw, mtime=0))
                    elif sha(gzip.decompress(report_path.read_bytes())) != sha(raw):
                        raise SystemExit(f"Corrupt retained report: {report_path}")
                    trial["report_path"] = f"../reports/{report_path.name}"
                    stdout.unlink()
                    trials.append(trial)
                    print(name, index, f"wall={wall:.3f}s cpu={float(match[2])+float(match[3]):.3f}s",
                          f"rss={int(rss[1])/1024/1024:.1f}MiB", flush=True)
                result["runs"][name] = trials
                (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    finally:
        awake.terminate()
        awake.wait()
    medians = {name: statistics.median(t["wall_s"] for t in trials)
               for name, trials in result["runs"].items()}
    result["median_wall_s"] = medians
    if "semgrep" in medians:
        result["prototype_to_semgrep_ratio"] = medians["prototype"] / medians["semgrep"]
    (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(medians, indent=2))
    if args.check_slow and result["prototype_to_semgrep_ratio"] > 2:
        print(f"RED: prototype/Semgrep = {result['prototype_to_semgrep_ratio']:.2f} (> 2 diagnostic threshold)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
