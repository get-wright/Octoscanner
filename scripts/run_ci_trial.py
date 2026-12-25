#!/usr/bin/env python3
"""Measure a scan the way a CI job runs it: in a cgroup of its own, watched from outside.

Every binary is run with every --jobs and --format. A first run is not measured, so
that no setting is charged alone for reading the files into the cache.

  run_ci_trial.py SOURCES --rules r.yaml --binary old --binary new --jobs default,1 -- --no-gitignore

Columns in MiB, the worst of the repeats (time: the median):
  group peak    everything the job holds, file cache included; counted by the system
  anon, file    parts of the group; sampled every 10 ms, so short peaks can be missed
  process peak  the scanner; counted by the system, never below this script's own 20 MiB
  files         source files below SOURCES; the scanner does not say how many it read

Without a cgroup (no systemd, no rights) only the numbers of the process are given.
Exit code 0: every setting was measured and they agree. 1: otherwise.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time

CGROUP_ROOT = Path("/sys/fs/cgroup")
SCAN_RESULTS = (0, 1, 3)  # clean, findings, degraded analysis (ADR 0003)
SAMPLE_SECONDS = 0.01
SOURCE_ENDINGS = set("py pyi go c h C cc cp cpp CPP cxx c++ H hh hp hpp HPP hxx h++ tcc cppm ixx ipp inl tpp".split())
PEAKS = ("group_peak", "anon", "file", "process_peak", "report", "oom_kills")

# The first process of the group. It says where the group is, leaves a `cat` behind
# and becomes the scanner. systemd removes an empty group at once, with its numbers;
# the `cat` keeps it until this script closes the pipe.
GROUP_ENTRY = """
cat /proc/self/cgroup
exec 3<&0
cat <&3 >/dev/null &
exec 3<&- "$@" </dev/null >/dev/null
"""

TEXT_FINDING = re.compile(r"^\S.*:\d+:\d+ \[\w+\] .* — ".encode(), re.MULTILINE)


def read_report(path: Path, format: str) -> tuple[str, int]:
    """Returns a digest, equal for reports that differ only in tool versions, and the number of findings."""
    data = path.read_bytes()
    if format == "text":
        findings = len(TEXT_FINDING.findall(data))
    else:
        report = json.loads(data)
        if format == "json":
            del report["header"]["tool_version"], report["header"]["grammar_versions"]
            findings = len(report["findings"])
        else:
            del report["runs"][0]["tool"]["driver"]["version"]
            findings = len(report["runs"][0]["results"])
        data = json.dumps(report, sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest(), findings


def start_in_group(command: list[str], memory_max: str | None, errors) -> tuple[subprocess.Popen, Path | None]:
    """Starts the command in a new systemd scope. The folder of its cgroup is None if there is none."""
    limit = ["-p", f"MemoryMax={memory_max}"] if memory_max else []
    process = subprocess.Popen(
        ["systemd-run", "--user", "--scope", "--quiet", "-p", "MemorySwapMax=0",
         # By default systemd stops and removes the whole scope on a memory kill.
         "-p", "OOMPolicy=continue", *limit, "sh", "-c", GROUP_ENTRY, "sh", *command],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
    )
    membership = process.stdout.readline().decode().strip()  # "0::/user.slice/...scope"
    group = CGROUP_ROOT / membership.split(":", 2)[2].lstrip("/") if membership else None
    return process, group


def release_group(process: subprocess.Popen) -> None:
    """Lets the `cat` end, and with it the group."""
    for pipe in (process.stdin, process.stdout):
        if pipe:
            pipe.close()


def read_counters(path: Path) -> dict[str, int]:
    return {name: int(value) for name, value in (line.split() for line in path.read_text().splitlines())}


def sample_group(group: Path, numbers: dict[str, int]) -> bool:
    """Raises `numbers` to what the group shows now. False if the group cannot be read."""
    try:
        stat = read_counters(group / "memory.stat")
        now = {
            "group_peak": int((group / "memory.peak").read_text()),
            "anon": stat["anon"],
            "file": stat["file"],
            "oom_kills": read_counters(group / "memory.events")["oom_kill"],
        }
    except OSError:
        return False
    for name, value in now.items():
        numbers[name] = max(value, numbers.get(name, 0))
    return True


def why_failed(exit_code: int, oom_kills: int | None, errors: str) -> str | None:
    """None if the run is a valid scan. `oom_kills` is None without a cgroup."""
    if oom_kills:
        return "killed for lack of memory"
    if exit_code in SCAN_RESULTS:
        return None
    if exit_code < 0:
        cause = " (cause unknown without a cgroup)" if oom_kills is None else ", no memory kill counted"
        return f"killed by signal {-exit_code}{cause}"
    last_line = errors.strip().splitlines()[-1:]
    return ": ".join([f"exit {exit_code}", *last_line])


def wait_and_sample(process: subprocess.Popen, group: Path | None, numbers: dict[str, int]) -> dict:
    """Waits for the scanner, sampling its group meanwhile. Returns time, exit code and process peak."""
    started = time.monotonic()
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            break
        if group:
            sample_group(group, numbers)
        time.sleep(SAMPLE_SECONDS)
    process.returncode = os.waitstatus_to_exitcode(status)  # wait4 has collected it, Popen must not
    # The peak is exact, but never below this script's own memory, which the process starts from.
    return {"time": time.monotonic() - started, "exit": process.returncode, "process_peak": usage.ru_maxrss * 1024}


def run_once(command: list[str], report: Path, format: str, memory_max: str | None, use_cgroup: bool) -> dict:
    """Runs one scan that writes `report`, measures it and removes the report."""
    errors_path = report.with_name(report.name + ".stderr")
    numbers: dict[str, int] = {}
    with errors_path.open("wb") as errors:
        if use_cgroup:
            process, group = start_in_group(command, memory_max, errors)
        else:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors)
            group = None
        run = wait_and_sample(process, group, numbers)
        group_read = group is not None and sample_group(group, numbers)
        release_group(process)
    message = errors_path.read_text(errors="replace")
    if use_cgroup and not group_read:
        # systemd refused it, or every process in it was killed. An exit code means nothing then.
        run["failure"] = ": ".join([f"no cgroup to read, exit {run['exit']}", *message.strip().splitlines()[-1:]])
    else:
        run |= numbers
        run["failure"] = why_failed(run["exit"], numbers.get("oom_kills"), message)
    if not run["failure"] and not report.exists():
        run["failure"] = f"exit {run['exit']} without a report"
    if not run["failure"]:
        run["report"] = report.stat().st_size
        # In a process of its own: a large report would raise the floor under later process peaks.
        with ProcessPoolExecutor(1) as other:
            run["digest"], run["findings"] = other.submit(read_report, report, format).result()
    report.unlink(missing_ok=True)
    errors_path.unlink()
    return run


def cgroup_available() -> bool:
    try:
        process, group = start_in_group(["true"], None, subprocess.DEVNULL)
    except FileNotFoundError:  # no systemd-run
        return False
    usable = group is not None and (group / "memory.peak").is_file()
    release_group(process)
    process.wait()
    return usable


def count_source_files(sources: Path) -> int:
    paths = [sources] if sources.is_file() else sources.rglob("*")
    return sum(path.suffix[1:] in SOURCE_ENDINGS and path.is_file() for path in paths)


def combine(runs: list[dict]) -> dict:
    """One row for the repeats of a setting. A failed run fails it, and leaves no peaks."""
    failures = [run["failure"] for run in runs if run["failure"]]
    if failures:
        row = {"failure": f"{failures[0]} ({len(failures)} of {len(runs)} runs)"}
        if any("oom_kills" in run for run in runs):
            row["oom_kills"] = max(run.get("oom_kills", 0) for run in runs)
        return row
    if len({(run["exit"], run["files"], run["digest"]) for run in runs}) > 1:
        return {"failure": "the repeats do not agree"}
    row = dict(runs[0])
    for name in PEAKS:
        if name in row:
            row[name] = max(run[name] for run in runs)
    row["time"] = statistics.median(run["time"] for run in runs)
    return row


def disagreements(formats: list[str], rows: list[dict]) -> list[str]:
    """What keeps the settings from being compared. Failed settings are left aside."""
    measured = [(format, row) for format, row in zip(formats, rows) if not row["failure"]]
    different = []
    for name, key in [("exit codes", "exit"), ("file counts", "files"), ("finding counts", "findings")]:
        if len({row[key] for _, row in measured}) > 1:
            different.append(f"the {name} differ")
    # Reports of different formats cannot be held against each other.
    for wanted in dict.fromkeys(formats):
        if len({row["digest"] for format, row in measured if format == wanted}) > 1:
            different.append(f"the {wanted} reports differ")
    return different


def render_table(settings: list[tuple[str, str, str]], rows: list[dict]) -> str:
    def mib(row, name, digits=0):
        return f"{row[name] / (1 << 20):.{digits}f}" if name in row else "-"

    header = ["binary", "jobs", "format", "result", "group peak", "anon (sampled)", "file (sampled)",
              "process peak", "report", "time s", "files", "findings", "memory kills"]
    lines = [header, ["---"] * len(header)]
    for setting, row in zip(settings, rows):
        lines.append([
            *setting, row["failure"] or f"exit {row['exit']}",
            mib(row, "group_peak"), mib(row, "anon"), mib(row, "file"), mib(row, "process_peak"),
            mib(row, "report", 1), f"{row['time']:.1f}" if "time" in row else "-",
            str(row.get("files", "-")), str(row.get("findings", "-")), str(row.get("oom_kills", "-")),
        ])
    return "\n".join(f"| {' | '.join(line)} |" for line in lines)


def parse_arguments(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    cut = argv.index("--") if "--" in argv else len(argv)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sources", type=Path, help="folder or file to scan")
    parser.add_argument("--binary", action="append", required=True, type=Path, help="scanner to run (repeatable)")
    parser.add_argument("--rules", action="append", required=True, type=Path, help="rules (repeatable)")
    parser.add_argument("--jobs", default="default", help="comma separated; `default` passes no --jobs")
    parser.add_argument("--format", default="json", help="comma separated: text, json, sarif")
    parser.add_argument("--repeat", type=int, default=3, help="runs per setting")
    parser.add_argument("--memory-max", help="memory limit of the job, such as 512M")
    parser.add_argument("--work-dir", type=Path, default=Path("/var/tmp"),
                        help="where reports are written; a disk, not a file system in memory")
    return parser.parse_args(argv[:cut]), argv[cut + 1:]


def main(argv: list[str] | None = None) -> int:
    args, extra = parse_arguments(sys.argv[1:] if argv is None else argv)
    use_cgroup = cgroup_available()
    if args.memory_max and not use_cgroup:
        raise SystemExit("error: --memory-max needs a cgroup of its own, and none can be made here")
    names = [binary.name for binary in args.binary]
    if len(set(names)) < len(names):
        names = [str(binary) for binary in args.binary]
    binaries = {name: str(binary.resolve()) for name, binary in zip(names, args.binary)}
    # Asked before the runs, so that a wrong path ends the script at once.
    versions = {name: subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout.strip()
                for name, binary in binaries.items()}
    settings = [(name, jobs, format) for name in binaries
                for jobs in args.jobs.split(",") for format in args.format.split(",")]

    with tempfile.TemporaryDirectory(prefix="ci-trial-", dir=args.work_dir) as folder:
        report = Path(folder) / "report"

        def scan(setting):
            name, jobs, format = setting
            command = [binaries[name], "scan", "--format", format, "--output", str(report)]
            for rules in args.rules:
                command += ["--rules", str(rules)]
            if jobs != "default":
                command += ["--jobs", jobs]
            run = run_once([*command, *extra, str(args.sources)], report, format, args.memory_max, use_cgroup)
            run["files"] = count_source_files(args.sources)
            return run

        scan(settings[0])  # not measured: it reads the files into the cache for all
        runs = [[] for _ in settings]
        for _ in range(args.repeat):
            for setting, results in zip(settings, runs):
                results.append(scan(setting))
    rows = [combine(results) for results in runs]

    print(f"sources: {args.sources}; rules: {', '.join(map(str, args.rules))}; scan flags: {' '.join(extra) or '-'}")
    # The CPUs say what `default` workers means.
    print(f"runs per setting: {args.repeat}; memory limit: {args.memory_max or 'none'}; "
          f"CPUs: {len(os.sched_getaffinity(0))}; MiB unless said otherwise")
    for name, version in versions.items():
        print(f"{name}: {version}")
    if not use_cgroup:
        print("NO CGROUP: these are the numbers of the scanner process only, no group and no memory kills")
    print()
    different = disagreements([format for _, _, format in settings], rows)
    if different:
        print(f"NOT COMPARABLE: {'; '.join(different)}")
        for setting, row in zip(settings, rows):
            outcome = row["failure"] or f"exit {row['exit']}, {row['files']} files, {row['findings']} findings"
            print(f"  {' '.join(setting)}: {outcome}")
        return 1
    print(render_table(settings, rows))
    return 1 if any(row["failure"] for row in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
