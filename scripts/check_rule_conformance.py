#!/usr/bin/env python3
"""Compare a pinned reference scanner with independently authored expectations.

This invokes a scanner on source text. It never imports or executes fixture code,
installs tools, downloads rules, or updates the expected manifest.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "tests/conformance/reference"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected_findings(manifest, suite=None):
    suite = SUITE if suite is None else Path(suite).resolve()
    expected = []
    for finding in manifest["findings"]:
        if finding["rule"] not in manifest["rules"]:
            raise ValueError(f"Unknown expected rule: {finding['rule']}")
        if finding["file"] not in manifest["inputs"]:
            raise ValueError(f"Unknown expected input: {finding['file']}")
        path = suite / finding["file"]
        data = path.read_bytes()
        anchor = finding["anchor"].encode("utf-8")
        if not anchor or data.count(anchor) != 1:
            raise ValueError(f"Expected anchor must occur exactly once: {finding}")
        start = data.index(anchor)
        selected = finding.get("focus", finding["anchor"]).encode("utf-8")
        if not selected or anchor.count(selected) != 1:
            raise ValueError(f"Focus must occur exactly once inside its anchor: {finding}")
        start += anchor.index(selected)
        expected.append((finding["rule"], path.relative_to(ROOT).as_posix(), start, start + len(selected)))
    if len(set(expected)) != len(expected):
        raise ValueError("Duplicate expected findings")
    return Counter(expected)


def normalize_results(payload, manifest):
    results = []
    for result in payload["results"]:
        path = Path(result["path"])
        path = path if path.is_absolute() else ROOT / path
        path = path.resolve()
        relative = path.relative_to(ROOT).as_posix()
        start, end = result["start"]["offset"], result["end"]["offset"]
        if not isinstance(start, int) or not isinstance(end, int):
            raise ValueError("Reference result offsets must be integer byte offsets")
        if not 0 <= start < end <= path.stat().st_size:
            raise ValueError(f"Invalid reference result span: {relative}:{start}-{end}")
        if result["check_id"] not in manifest["rules"]:
            raise ValueError(f"Unexpected rule ID: {result['check_id']}")
        results.append((result["check_id"], relative, start, end))
    return Counter(results)


def describe(counter):
    return [
        {"rule": rule, "file": file, "start_byte": start, "end_byte": end, "count": count}
        for (rule, file, start, end), count in sorted(counter.items())
    ]


def normalize_octoscanner_results(payload, manifest, suite):
    results = []
    for finding in payload["findings"]:
        raw_path = Path(finding["file"])
        if raw_path.is_absolute():
            path = raw_path.resolve()
        elif (ROOT / raw_path).exists():
            path = (ROOT / raw_path).resolve()
        else:
            path = (suite / raw_path).resolve()
        relative = path.relative_to(ROOT).as_posix()
        start, end = finding["start_byte"], finding["end_byte"]
        if not isinstance(start, int) or not isinstance(end, int):
            raise ValueError("octoscanner finding offsets must be integer byte offsets")
        if not 0 <= start < end <= path.stat().st_size:
            raise ValueError(f"Invalid octoscanner finding span: {relative}:{start}-{end}")
        if finding["rule"] not in manifest["rules"]:
            raise ValueError(f"Unexpected rule ID: {finding['rule']}")
        results.append((finding["rule"], relative, start, end))
    return Counter(results)


def check_octoscanner(executable, suite, manifest, expected, relative_inputs):
    executable = shutil.which(executable)
    if executable is None:
        raise ValueError("Executable not found for octoscanner")
    executable = str(Path(executable).resolve())
    command = [
        executable, "scan", "--format", "json", "--no-gitignore", "--jobs", "1",
        "--rules", (suite / "rules.yaml").relative_to(ROOT).as_posix(),
        *relative_inputs,
    ]
    process = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, timeout=180, check=False,
    )
    if process.returncode not in (0, 1):
        raise ValueError(f"octoscanner scan failed ({process.returncode}):\n{process.stderr[-6000:]}")
    payload = json.loads(process.stdout)
    if payload.get("schema_version") != "1.0":
        raise ValueError(f"Unexpected octoscanner schema_version: {payload.get('schema_version')}")
    if payload.get("completeness", {}).get("has_degradation"):
        raise ValueError(f"octoscanner reported analysis degradation: {payload['completeness']}")
    actual = normalize_octoscanner_results(payload, manifest, suite)
    return {
        "tool": "octoscanner",
        "version": payload.get("header", {}).get("tool_version", "unknown"),
        "command": [Path(command[0]).name, *command[1:]],
        "sha256": {
            path.relative_to(ROOT).as_posix(): digest(path)
            for path in [suite / "rules.yaml", suite / "expected.json", *(ROOT / path for path in relative_inputs)]
        },
        "rule_count": len(manifest["rules"]),
        "expected_finding_count": sum(expected.values()),
        "actual_finding_count": sum(actual.values()),
        "passed": actual == expected,
        "missing": describe(expected - actual),
        "unexpected": describe(actual - expected),
        "findings": describe(actual),
    }


def reference_env(executable, home):
    """The environment for Semgrep or OpenGrep: no settings of the user, `home` as its home."""
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("SEMGREP_", "OPENGREP_"))
    }
    env.update({
        "HOME": home,
        "PATH": str(Path(executable).parent) + os.pathsep + env.get("PATH", ""),
        "XDG_CONFIG_HOME": home,
        "SEMGREP_SETTINGS_FILE": str(Path(home) / "settings.yml"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    })
    return env


def check(tool, executable, suite=None):
    suite = SUITE if suite is None else Path(suite).resolve()
    if not suite.is_relative_to(ROOT):
        raise ValueError("Fixture suite must be inside the repository")
    manifest = json.loads((suite / "expected.json").read_text())
    expected = expected_findings(manifest, suite=suite)
    relative_inputs = [(suite / file).relative_to(ROOT).as_posix() for file in manifest["inputs"]]
    if tool == "octoscanner":
        return check_octoscanner(executable, suite, manifest, expected, relative_inputs)
    baselines = json.loads((SUITE / "baselines.json").read_text())
    baseline = baselines[tool]
    executable = shutil.which(executable)
    if executable is None:
        raise ValueError(f"Reference executable not found for {tool}")
    executable = str(Path(executable).resolve())
    with tempfile.TemporaryDirectory(prefix="sast-reference-") as temporary:
        env = reference_env(executable, temporary)
        version = subprocess.run(
            [executable, "--version"], cwd=ROOT, env=env,
            capture_output=True, text=True, timeout=30, check=False,
        )
        versions = re.findall(r"(?m)^\s*(\d+\.\d+\.\d+)\s*$", version.stdout)
        if version.returncode != 0 or versions != [baseline["version"]]:
            raise ValueError(
                f"Expected {tool} {baseline['version']}; version output was "
                f"{version.stdout.strip()!r} (exit {version.returncode}). "
                "Install the pinned version explicitly; this script never upgrades tools."
            )
        command = [
            executable, "scan", "--json", "--disable-version-check",
            "--no-git-ignore", "--no-rewrite-rule-ids", "--strict", "--jobs=1",
            *baseline["engine_flags"],
            "--config", (suite / "rules.yaml").relative_to(ROOT).as_posix(),
            *relative_inputs,
        ]
        process = subprocess.run(
            command, cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=180, check=False,
        )
        if process.returncode != 0:
            raise ValueError(f"Reference scan failed ({process.returncode}):\n{process.stderr[-6000:]}")
        payload = json.loads(process.stdout)
        if payload.get("errors"):
            raise ValueError(f"Reference reported errors: {payload['errors']}")
        if payload.get("version") != baseline["version"]:
            raise ValueError(f"Scan output version differs from the pinned baseline: {payload.get('version')}")
        paths = payload.get("paths", {})
        scanned = {
            (Path(path) if Path(path).is_absolute() else ROOT / path).resolve()
            for path in paths.get("scanned", [])
        }
        if scanned != {(ROOT / path).resolve() for path in relative_inputs}:
            raise ValueError(f"Expected every fixture to be scanned, got: {paths}")
        actual = normalize_results(payload, manifest)
    return {
        "tool": tool,
        "version": baseline["version"],
        "reference_commit": baseline["commit"],
        "command": [Path(command[0]).name, *command[1:]],
        "sha256": {
            path.relative_to(ROOT).as_posix(): digest(path)
            for path in [suite / "rules.yaml", suite / "expected.json", SUITE / "baselines.json", *(ROOT / path for path in relative_inputs)]
        },
        "rule_count": len(manifest["rules"]),
        "expected_finding_count": sum(expected.values()),
        "actual_finding_count": sum(actual.values()),
        "passed": actual == expected,
        "missing": describe(expected - actual),
        "unexpected": describe(actual - expected),
        "findings": describe(actual),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, choices=["semgrep", "opengrep", "octoscanner"])
    parser.add_argument("--executable", help="Executable name or absolute path; defaults to --tool")
    parser.add_argument("--suite", type=Path, default=SUITE, help="Local fixture suite containing rules.yaml and expected.json")
    parser.add_argument("--output", type=Path, help="Write the reference observation as JSON, not an expected snapshot")
    args = parser.parse_args()
    try:
        report = check(args.tool, args.executable or args.tool, suite=args.suite)
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        print(f"Conformance check failed: {error}", file=sys.stderr)
        return 2
    if args.output:
        output = args.output.resolve()
        if output.is_relative_to(SUITE) or output.is_relative_to(args.suite.resolve()) or output == Path(__file__).resolve():
            print("Observation output must be outside the fixture suite and checker", file=sys.stderr)
            return 2
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
