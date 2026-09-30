#!/usr/bin/env python3
"""Reproduce the throwaway evidence gate. Never import/execute source fixtures.

This compares an independently compiled Rust executable with existing manual
oracles. It writes observations only under this prototype's evidence directory.
It is not a production test suite and never regenerates expected findings.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from scripts.check_rule_conformance import expected_findings


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Already-built native prototype; otherwise build with Cargo --locked")
    args = parser.parse_args()
    binary = args.binary
    if binary is None:
        target = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "target")).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        subprocess.run(["cargo", "build", "--locked", "--manifest-path", str(HERE / "Cargo.toml")], cwd=ROOT, env=env, check=True)
        binary = target / "debug/sast-python-prototype"
    binary = binary.resolve()
    evidence = HERE / "evidence"
    evidence.mkdir(exist_ok=True)
    summary = {"prototype": True, "question": "Can native Rust/tree-sitter reproduce the manual local-rule oracles, retain valid traces, and surface incomplete analysis?", "suites": [], "diagnostics": [], "additional_rejections": [], "passed": True}

    def invoke(command):
        p = subprocess.run([str(binary), *command], cwd=ROOT, capture_output=True, text=True, timeout=30)
        if p.returncode not in (0, 1, 2, 3):
            raise ValueError(f"Native prototype failed: {p.returncode}: {p.stderr}")
        return p.returncode, json.loads(p.stdout)

    for label, suite in [("reference", ROOT / "tests/conformance/reference"), ("oss", ROOT / "tests/fixtures/python/oss"), ("control", HERE / "cases")]:
        manifest = json.loads((suite / "expected.json").read_text())
        files = [(suite / f).relative_to(ROOT).as_posix() for f in manifest["inputs"]]
        command = ["scan", "--config", (suite / "rules.yaml").relative_to(ROOT).as_posix(), "--json", *files]
        if label == "control":
            command.insert(4, "--state")
        code, report = invoke(command)
        (evidence / f"{label}.json").write_text(json.dumps(report, indent=2) + "\n")
        actual = Counter((f["rule"], Path(f["file"]).as_posix(), f["start_byte"], f["end_byte"]) for f in report["findings"])
        expected = expected_findings(manifest, suite=suite)
        assert report["files"] == sorted(files), "every fixture must be scanned"
        assert code == 3 and not report["complete"], "opaque-effect warnings must not become a clean scan"
        assert "W_OPAQUE_CALL_EFFECTS" in {d["code"] for d in report["diagnostics"]}
        assert not {"W_SOURCE_PARSE", "W_MATCH_BUDGET", "W_ANALYSIS_BUDGET", "W_LOOP_BUDGET"}.intersection(d["code"] for d in report["diagnostics"]), "normal walkthrough must not exhaust a budget"
        assert set(manifest.get("required_diagnostics", [])).issubset(d["code"] for d in report["diagnostics"])
        by_key = {(f["rule"], Path(f["file"]).as_posix(), f["start_byte"], f["end_byte"]): f for f in report["findings"]}
        for expected_finding in manifest["findings"]:
            only = dict(manifest, findings=[expected_finding])
            key = next(iter(expected_findings(only, suite=suite)))
            if key not in by_key:
                continue
            finding = by_key[key]
            data = (ROOT / finding["file"]).read_bytes()
            for trace in finding["traces"]:
                assert trace and trace[0]["kind"].startswith("source") and trace[-1]["kind"] == "sink"
                assert (trace[-1]["span"]["start"], trace[-1]["span"]["end"]) == (finding["start_byte"], finding["end_byte"])
                for step in trace:
                    start, end = step["span"]["start"], step["span"]["end"]
                    assert 0 <= start < end <= len(data)
                    assert data[start:end].decode() == step["text"], "trace byte slices must be actual source text"
            required = expected_finding.get("required_source_anchors", []) + ([expected_finding["required_source_anchor"]] if "required_source_anchor" in expected_finding else [])
            origins = {(t[0]["span"]["start"], t[0]["span"]["end"]) for t in finding["traces"]}
            for anchor in required:
                encoded = anchor.encode()
                assert data.count(encoded) == 1
                start = data.index(encoded)
                assert (start, start + len(encoded)) in origins, "required trace source missing"
            if label == "control" and expected_finding["rule"] == "demo-flow":
                assert finding["traces"], "every control-flow finding must have a source-to-sink trace"
        passed = actual == expected
        item = {"suite": label, "exit": code, "expected": sum(expected.values()), "actual": sum(actual.values()), "passed": passed, "missing": [list(k) for k in (expected - actual).elements()], "unexpected": [list(k) for k in (actual - expected).elements()], "complete": report["complete"], "diagnostic_count": len(report["diagnostics"])}
        summary["suites"].append(item)
        summary["passed"] &= passed
        print(f"{label}: {item['actual']}/{item['expected']} findings, byte spans {'MATCH' if passed else 'DIFFER'}, {item['diagnostic_count']} visible gaps")

    invalid = ROOT / "tests/conformance/invalid"
    for case in json.loads((invalid / "expected.json").read_text())["cases"]:
        code, report = invoke(["scan", "--config", str(invalid / case["file"]), "--json", "source-must-not-be-read.py"])
        passed = code == 2 and not report["files"] and not report["findings"] and report["diagnostics"][0]["code"] == case["code"]
        assert report["diagnostics"][0]["rule"] and report["diagnostics"][0]["line"] > 0
        summary["diagnostics"].append({"case": case["file"], "expected": case["code"], "passed": passed, "observation": report})
        summary["passed"] &= passed

    # Independent configuration probes: YAML duplicate keys, unsupported role
    # shapes, literal-metavariable syntax, flags, and type/schema validation.
    prefix = "rules:\n  - id: probe\n    languages: [python]\n    message: Probe\n    severity: INFO\n"
    probes = [
        ("duplicate-yaml-key", "E_YAML_PARSE", prefix + "    pattern: one()\n    pattern: two()\n"),
        ("quoted-metavariable", "E_UNSUPPORTED_OPERATOR", prefix + "    pattern: 'one(\"$VALUE\")'\n"),
        ("nonboolean-exact", "E_RULE_SHAPE", prefix + "    mode: taint\n    pattern-sources:\n      - pattern: source()\n        exact: nope\n    pattern-sinks:\n      - pattern: sink(...)\n"),
        ("nonexact-sink", "E_UNSUPPORTED_OPTION", prefix + "    mode: taint\n    pattern-sources:\n      - pattern: source()\n    pattern-sinks:\n      - pattern: sink(...)\n        exact: false\n"),
        ("statement-source", "E_UNSUPPORTED_OPERATOR", prefix + "    mode: taint\n    pattern-sources:\n      - pattern: x = source()\n    pattern-sinks:\n      - pattern: sink(...)\n"),
        ("unsupported-language", "E_UNSUPPORTED_LANGUAGE", prefix.replace("[python]", "[go]") + "    pattern: one()\n"),
    ]
    with tempfile.TemporaryDirectory(prefix="sast-prototype-rule-probes-") as directory:
        for label, expected_code, yaml in probes:
            path = Path(directory) / f"{label}.yaml"
            path.write_text(yaml)
            code, report = invoke(["scan", "--config", str(path), "--json", "source-must-not-be-read.py"])
            passed = code == 2 and report["files"] == [] and report["findings"] == [] and report["diagnostics"][0]["code"] == expected_code
            summary["additional_rejections"].append({"case": label, "expected": expected_code, "passed": passed})
            summary["passed"] &= passed

    code, exhausted = invoke(["scan", "--config", str(HERE / "cases/rules.yaml"), "--json", "--loop-limit", "1", str(HERE / "cases/control.py")])
    assert code == 3 and not exhausted["complete"] and any(d["code"] == "W_LOOP_BUDGET" for d in exhausted["diagnostics"])
    assert exhausted["findings"], "findings must survive incomplete loops"
    summary["loop_exhaustion"] = {"exit": code, "complete": False, "finding_count": len(exhausted["findings"]), "codes": sorted({d["code"] for d in exhausted["diagnostics"]})}
    (evidence / "loop-exhaustion.json").write_text(json.dumps(exhausted, indent=2) + "\n")
    files = [*HERE.glob("src/*.rs"), HERE / "Cargo.toml", HERE / "Cargo.lock", HERE / "verify.py", *HERE.glob("cases/*"), *invalid.glob("*.yaml"), invalid / "expected.json"]
    for suite in [ROOT / "tests/conformance/reference", ROOT / "tests/fixtures/python/oss"]:
        manifest = json.loads((suite / "expected.json").read_text())
        files.extend([suite / "rules.yaml", suite / "expected.json", *(suite / name for name in manifest["inputs"])])
    summary["sha256"] = {p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(set(files)) if p.is_file()}
    summary["rustc"] = subprocess.check_output(["rustc", "--version"], text=True).strip()
    summary["binary_sha256"] = digest(binary)
    summary["platform"] = sys.platform
    (evidence / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Manual diagnostic cases: {sum(c['passed'] for c in summary['diagnostics'])}/6; extra rejections: {sum(c['passed'] for c in summary['additional_rejections'])}/6; loop exhaustion: INCOMPLETE with findings retained")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Prototype evidence gate failed: {error}", file=sys.stderr)
        raise SystemExit(2)
