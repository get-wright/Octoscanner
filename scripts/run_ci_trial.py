#!/usr/bin/env python3
"""Measure a scan the way a CI job runs it: in a cgroup of its own, watched from outside.

Every binary is run with every --jobs and --format, on each of the sources by itself.
On each, a binary is first run once without being measured and without --memory-max,
which puts its program and the sources into the cache; if that run fails, so do all
its settings there.

  run_ci_trial.py SOURCES... --rules r.yaml --binary old --binary new --jobs default,1 -- --no-gitignore

Columns in MiB, the worst of the repeats (time: the median):
  group peak    everything the job holds, counted by the system; but not what the
                unmeasured run has left in the cache of the program and the sources
  anon, file    parts of the group; sampled every 10 ms, so short peaks can be missed
  process peak  the scanner; counted by the system, never below this script's own 20 MiB
  degradations  as the report states them (ADR 0003); a timeout among them fails the run

To compare two binaries, include json: text and SARIF only count some of the notes.

A group needs a user bus, systemd 253 (OOMPolicy on scopes) and Linux 5.19
(memory.peak). Without one, only the numbers of the process are given.
Exit code 0: every setting was measured and they agree. 1: otherwise. 2: wrong arguments.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time

CGROUP_ROOT = Path("/sys/fs/cgroup")
SCAN_RESULTS = (0, 1, 3)  # clean, findings, degraded analysis (ADR 0003)
SAMPLE_SECONDS = 0.01
# The endings of `language_for_path` in crates/octo-cli/src/scan.rs.
SOURCE_ENDINGS = set("py pyi go c h C cc cp cpp CPP cxx c++ H hh hp hpp HPP hxx h++ tcc cppm ixx ipp inl tpp".split())
PEAKS = ("group_peak", "anon", "file", "process_peak")

# A cgroup is a set of processes whose memory the kernel counts and limits as one, as
# for a CI job. A systemd scope gives a user such a group around a process that this
# script starts itself, so it still gets the exit code and the peak of that process.
# The group has no swap: with it, a scan over its limit slows down instead of dying.
#
# The first process of the group says where the group is, waits for a line, so that the
# scanner does not start before the clock does, leaves a `cat` behind and becomes the
# scanner. systemd removes an empty group at once, with its numbers; the `cat` keeps
# it until this script closes the pipe. It reads the pipe by way of descriptor 3,
# because a background job of a script gets /dev/null as its input.
GROUP_ENTRY = """
cat /proc/self/cgroup
read -r _ || exit
exec 3<&0
cat <&3 >/dev/null &
exec "$@" >/dev/null
"""

# `path:line:column [SEVERITY] rule — message`, where a path may begin with blanks. A step of
# a trace is `    kind at place — source text`, and that text may look like a finding.
TEXT_FINDING = re.compile(r"^(?!    [a-z]+ at ).*:\d+:\d+ \[[A-Z]+\] .* — ".encode(), re.MULTILINE)
TEXT_DEGRADATIONS = re.compile(rb"^  Analysis degradation: (\d+)$", re.MULTILINE)
TEXT_CODE = re.compile(rb"^    - (\w+): ", re.MULTILINE)


def read_report(path: Path, format: str) -> dict:
    """What a report says, with a digest that is equal for reports that differ only in tool versions."""
    data = path.read_bytes()
    if format == "text":
        findings = len(TEXT_FINDING.findall(data))
        degradations = sum(map(int, TEXT_DEGRADATIONS.findall(data)))
        codes = [code.decode() for code in TEXT_CODE.findall(data)]
    else:
        report = json.loads(data)
        if format == "json":
            del report["header"]["tool_version"], report["header"]["grammar_versions"]
            findings = len(report["findings"])
            counts = report["completeness"]["summary"]["degradation"]
            degradations, codes = sum(counts.values()), list(counts)
        else:
            run = report["runs"][0]
            del run["tool"]["driver"]["version"]
            findings = len(run["results"])
            # Each degradation is a notification of its own; everything else is a "note".
            codes = [notice["descriptor"]["id"] for notice in run["invocations"][0]["toolExecutionNotifications"]
                     if notice["level"] != "note"]
            degradations = len(codes)
        data = json.dumps(report, sort_keys=True).encode()
    timeout = next((code for code in codes if code.endswith("_TIMEOUT_EXCEEDED")), None)
    return {"digest": hashlib.sha256(data).hexdigest(), "findings": findings,
            "degradations": degradations, "timeout": timeout}


def start_in_group(command: list[str], memory_max: str | None, errors) -> tuple[subprocess.Popen, Path | None]:
    """Starts the command in a new systemd scope. The folder of its cgroup is None if there is none."""
    limit = ["-p", f"MemoryMax={memory_max}"] if memory_max else []
    process = subprocess.Popen(
        ["systemd-run", "--user", "--scope", "--quiet", "-p", "MemorySwapMax=0",
         # By default systemd stops and removes the whole scope on a memory kill.
         "-p", "OOMPolicy=continue", *limit, "sh", "-c", GROUP_ENTRY, "sh", *command],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
    )
    membership = process.stdout.readline().decode().strip()  # "0::/user.slice/...scope"
    group = CGROUP_ROOT / membership.split(":", 2)[2].lstrip("/") if membership else None
    return process, group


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


def why_failed(run: dict, in_group: bool, errors: str) -> str | None:
    """The one place that decides whether a run counts. None if it does."""
    last_line = errors.strip().splitlines()[-1:]
    kills = run.get("oom_kills")  # None without the numbers of a group
    if in_group and kills is None:
        return ": ".join(["the group was gone before its numbers could be read", *last_line])
    if kills:
        return f"killed for lack of memory, {kills} memory kill(s) counted"
    if run["exit"] < 0:
        cause = "no memory kill counted" if in_group else "cause unknown without a cgroup"
        return f"killed by signal {-run['exit']}, {cause}"
    if run["exit"] not in SCAN_RESULTS:
        return ": ".join([f"exit {run['exit']}", *last_line])
    if "unreadable" in run:
        return run["unreadable"]
    if "digest" not in run:
        return f"exit {run['exit']} without a report"
    if run["timeout"]:
        return f"{run['timeout']}: the result depends on how fast the machine is"
    return None


def wait_and_sample(process: subprocess.Popen, group: Path | None, numbers: dict[str, int], started: float) -> dict:
    """Waits for the scanner while a thread samples its group. Returns time, exit code and process peak."""
    ended = threading.Event()

    def sample():
        while group and not ended.wait(SAMPLE_SECONDS):
            sample_group(group, numbers)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    _, status, usage = os.wait4(process.pid, 0)
    seconds = time.monotonic() - started
    ended.set()
    sampler.join()  # before `numbers` is read again, and before the process pool starts
    process.returncode = os.waitstatus_to_exitcode(status)  # wait4 has collected it, Popen must not
    # The peak is exact, but never below this script's own memory, which the process starts from.
    return {"time": seconds, "exit": process.returncode, "process_peak": usage.ru_maxrss * 1024}


def run_once(command: list[str], report: Path, format: str, memory_max: str | None, use_cgroup: bool) -> dict:
    """Runs one scan that writes `report`, measures it and removes the report."""
    errors_path = report.with_name(report.name + ".stderr")
    numbers: dict[str, int] = {}
    with errors_path.open("wb") as errors:
        if use_cgroup:
            process, group = start_in_group(command, memory_max, errors)
            started = time.monotonic()
            with contextlib.suppress(BrokenPipeError):  # the group is gone, which is seen below
                process.stdin.write(b"\n")  # lets the first process go on to the scanner
        else:
            group = None
            started = time.monotonic()
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors)
        with process:  # closing its pipes lets the `cat` end, and with it the group
            run = wait_and_sample(process, group, numbers, started)
            if group and sample_group(group, numbers):
                run |= numbers
    if report.exists():
        run["report"] = report.stat().st_size
        try:
            # In a process of its own: a large report would raise the floor under later process peaks.
            with ProcessPoolExecutor(1) as other:
                run |= other.submit(read_report, report, format).result()
        except Exception as error:  # whatever is wrong with the report, only this setting fails
            run["unreadable"] = f"the report cannot be read: {error!r}"
        report.unlink()
    run["failure"] = why_failed(run, use_cgroup, errors_path.read_text(errors="replace"))
    errors_path.unlink()
    return run


def why_no_cgroup() -> str | None:
    """Why no group with its numbers can be made here, or None if one can."""
    with tempfile.TemporaryFile("w+") as errors:
        try:
            process, group = start_in_group(["true"], None, errors)
        except FileNotFoundError as error:  # no systemd-run
            return str(error)
        with process:
            if group and (group / "memory.peak").is_file():
                return None
        errors.seek(0)
        said = errors.read().strip().splitlines()
    return said[-1] if said else "no memory.peak"


def count_source_files(sources: Path) -> int:
    paths = [sources] if sources.is_file() else sources.rglob("*")
    return sum(path.suffix[1:] in SOURCE_ENDINGS and path.is_file() for path in paths)


def combine(runs: list[dict]) -> dict:
    """One row for the repeats of a setting. A failed run fails it, and leaves no peaks."""
    failures = [run["failure"] for run in runs if run["failure"]]
    if failures:
        return {"failure": f"{failures[0]} ({len(failures)} of {len(runs)} runs)"}
    if len({(run["exit"], run["digest"]) for run in runs}) > 1:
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
    for name, key in [("exit codes", "exit"), ("finding counts", "findings"), ("degradation counts", "degradations")]:
        if len({row[key] for _, row in measured}) > 1:
            different.append(f"the {name} differ")
    # Reports of different formats cannot be held against each other.
    for wanted in dict.fromkeys(formats):
        if len({row["digest"] for format, row in measured if format == wanted}) > 1:
            different.append(f"the {wanted} reports differ")
    return different


def render_table(columns: list[str], settings: list[tuple[str, ...]], rows: list[dict]) -> str:
    """`columns` names the parts of a setting."""
    def mib(row, name, digits=0):
        return f"{row[name] / (1 << 20):.{digits}f}" if name in row else "-"

    header = [*columns, "result", "group peak", "anon (sampled)", "file (sampled)",
              "process peak", "report", "time s", "findings", "degradations"]
    lines = [header, ["---"] * len(header)]
    for setting, row in zip(settings, rows):
        lines.append([
            *setting, row["failure"] or f"exit {row['exit']}",
            mib(row, "group_peak"), mib(row, "anon"), mib(row, "file"), mib(row, "process_peak"),
            mib(row, "report", 1), f"{row['time']:.1f}" if "time" in row else "-",
            str(row.get("findings", "-")), str(row.get("degradations", "-")),
        ])
    return "\n".join(f"| {' | '.join(line)} |" for line in lines)


def print_results(sources: list[tuple[str, int]], settings: list[tuple[str, str, str]],
                  results: list[list[dict]]) -> int:
    """Prints one table, and for sources whose settings cannot be compared why not.

    `sources` are the folders and their counts of source files, `results` the rows of each.
    Returns the exit code of the script.
    """
    several = len(sources) > 1
    lines, table, code = [], [], 0
    for (source, files), rows in zip(sources, results):
        different = disagreements([format for _, _, format in settings], rows)
        if different:
            code = 1
            lines.append(f"NOT COMPARABLE{f' on {source}' if several else ''}: {'; '.join(different)}")
            for setting, row in zip(settings, rows):
                outcome = row["failure"] or (
                    f"exit {row['exit']}, {row['findings']} findings, {row['degradations']} degradations")
                lines.append(f"  {' '.join(setting)}: {outcome}")
            continue
        code = 1 if any(row["failure"] for row in rows) else code
        first = (source, str(files)) if several else ()
        table += [((*first, *setting), row) for setting, row in zip(settings, rows)]
    if table:
        columns = [*(["sources", "files"] if several else []), "binary", "jobs", "format"]
        lines.append(render_table(columns, *zip(*table)))
    print("\n".join(lines))
    return code


def parse_arguments(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    cut = argv.index("--") if "--" in argv else len(argv)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sources", type=Path, nargs="+", help="folders or files, each scanned by itself")
    parser.add_argument("--binary", action="append", required=True, help="scanner to run (repeatable)")
    parser.add_argument("--rules", action="append", required=True, type=Path, help="rules (repeatable)")
    parser.add_argument("--jobs", default="default", help="comma separated; `default` passes no --jobs")
    parser.add_argument("--format", default="json", help="comma separated: text, json, sarif")
    parser.add_argument("--repeat", type=int, default=3, help="measured runs per setting")
    parser.add_argument("--memory-max", help="memory limit of the job, such as 512M")
    parser.add_argument("--work-dir", type=Path, default=Path("/var/tmp"),
                        help="where reports are written; a disk, not a file system in memory")
    args = parser.parse_intermixed_args(argv[:cut])
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    return args, argv[cut + 1:]


def main(argv: list[str] | None = None) -> int:
    args, extra = parse_arguments(sys.argv[1:] if argv is None else argv)
    no_cgroup = why_no_cgroup()
    if args.memory_max and no_cgroup:
        raise SystemExit(f"error: --memory-max needs a cgroup of its own, and none can be made here: {no_cgroup}")
    # A bare name would be looked up in PATH, so the path is made absolute.
    binaries = {name: str(Path(name).absolute()) for name in args.binary}
    # Asked before the runs, so that a wrong path ends the script at once.
    versions = {name: subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout.strip()
                for name, binary in binaries.items()}
    jobs_wanted, formats = args.jobs.split(","), args.format.split(",")
    settings = [(name, jobs, format) for name in args.binary for jobs in jobs_wanted for format in formats]

    with tempfile.TemporaryDirectory(prefix="ci-trial-", dir=args.work_dir) as folder:
        report = Path(folder) / "report"

        def scan(source, name, jobs, format, memory_max):
            command = [binaries[name], "scan", "--format", format, "--output", str(report)]
            for rules in args.rules:
                command += ["--rules", str(rules)]
            if jobs != "default":
                command += ["--jobs", jobs]
            return run_once([*command, *extra, str(source)], report, format, memory_max, not no_cgroup)

        def measure(source):
            """A row for each setting on this source."""
            # Not measured. Whoever reads a file into the cache first is charged for it, so a
            # run that stops half way leaves a bill for the next. The limit must not stop this one.
            broken = {}
            for name in binaries:
                failure = scan(source, name, jobs_wanted[0], formats[0], None)["failure"]
                if failure:
                    broken[name] = {"failure": f"the warm-up failed: {failure}"}
            runs = [[] for _ in settings]
            for _ in range(args.repeat):
                for setting, results in zip(settings, runs):
                    if setting[0] not in broken:
                        results.append(scan(source, *setting, args.memory_max))
            return [broken.get(setting[0]) or combine(results) for setting, results in zip(settings, runs)]

        results = [measure(source) for source in args.sources]

    sources = [(str(source), count_source_files(source)) for source in args.sources]
    listed = ", ".join(f"{source} ({files} source files)" for source, files in sources)
    print(f"sources: {listed}; rules: {', '.join(map(str, args.rules))}; scan flags: {' '.join(extra) or '-'}")
    # The CPUs say what `default` workers means.
    print(f"runs per setting: {args.repeat}; memory limit: {args.memory_max or 'none'}; "
          f"CPUs: {len(os.sched_getaffinity(0))}; MiB unless said otherwise")
    for name, version in versions.items():
        print(f"{name}: {version}")
    if no_cgroup:
        print(f"NO CGROUP ({no_cgroup}): these are the numbers of the scanner process only, no memory kills")
    print()
    return print_results(sources, settings, results)


if __name__ == "__main__":
    raise SystemExit(main())
