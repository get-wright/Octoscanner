#!/usr/bin/env python3
"""Offline 3-way differential harness: Octoscanner vs Semgrep CE 1.178.0 vs OpenGrep 1.30.0.

Runs both shared YAML rule tracks unchanged against pinned intentionally vulnerable
repositories and curated cross-file fixtures without ever building or executing any
target application.
"""

from __future__ import annotations

import argparse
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
DIFF_DIR = ROOT / "tests/differential"
MANIFEST_PATH = DIFF_DIR / "manifest.json"
EXPECTATIONS_PATH = DIFF_DIR / "expectations.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_manifest(manifest: dict) -> tuple[int, list[str]]:
    errors: list[str] = []
    checked = 0
    for section in ("rule_tracks", "targets"):
        for name, entry in sorted(manifest[section].items()):
            lic_file = entry.get("license_file")
            if lic_file and not (ROOT / lic_file).is_file():
                errors.append(f"missing retained license file for {section}.{name}: {lic_file}")
            for rel, expected_hash in sorted(entry["files"].items()):
                path = ROOT / rel
                if not path.is_file():
                    errors.append(f"missing manifest file: {rel}")
                    continue
                actual = sha256_file(path)
                if actual != expected_hash:
                    errors.append(
                        f"SHA-256 mismatch for {rel}: expected {expected_hash}, got {actual}"
                    )
                checked += 1
    return checked, errors


def resolve_anchor_span(target_dir: Path, spec: dict) -> tuple[str, str, int, int]:
    path = target_dir / spec["file"]
    data = path.read_bytes()
    anchor = spec["anchor"].encode("utf-8")
    count = data.count(anchor)
    if not anchor or count != 1:
        raise ValueError(
            f"anchor in {spec['file']} must occur exactly once (found {count}): {spec['anchor']!r}"
        )
    start = data.index(anchor)
    search_slice = anchor
    base_offset = 0
    if "focus_after" in spec:
        marker = spec["focus_after"].encode("utf-8")
        if anchor.count(marker) != 1:
            raise ValueError(
                f"focus_after in {spec['file']} must occur exactly once inside anchor: {spec['focus_after']!r}"
            )
        base_offset = anchor.index(marker) + len(marker)
        search_slice = anchor[base_offset:]
    if "focus_before" in spec:
        end_marker = spec["focus_before"].encode("utf-8")
        if search_slice.count(end_marker) != 1:
            raise ValueError(
                f"focus_before in {spec['file']} must occur exactly once after focus_after: {spec['focus_before']!r}"
            )
        search_slice = search_slice[: search_slice.index(end_marker)]
    focus = spec.get("focus", spec["anchor"]).encode("utf-8")
    if not focus or search_slice.count(focus) != 1:
        raise ValueError(
            f"focus in {spec['file']} must occur exactly once inside anchor: {spec.get('focus')!r}"
        )
    start += base_offset + search_slice.index(focus)
    return (spec["rule"], spec["file"], start, start + len(focus))


def check_ref_version(tool: str, exe: str, expected_version: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"octo-ver-{tool}-") as tmp:
        env = _ref_env(exe, tmp)
        proc = subprocess.run(
            [exe, "--version"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        versions = re.findall(r"(?m)^\s*(\d+\.\d+\.\d+)\s*$", proc.stdout)
        if proc.returncode != 0 or versions != [expected_version]:
            raise ValueError(
                f"Expected {tool} {expected_version}; got {proc.stdout.strip()!r} (exit {proc.returncode})"
            )


def _ref_env(exe: str, tmp: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("SEMGREP_", "OPENGREP_"))
    }
    env.update(
        {
            "HOME": tmp,
            "PATH": str(Path(exe).parent) + os.pathsep + env.get("PATH", ""),
            "XDG_CONFIG_HOME": tmp,
            "SEMGREP_SETTINGS_FILE": str(Path(tmp) / "settings.yml"),
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        }
    )
    return env


def run_octoscanner(
    exe: str, rules_rel: str, target_rel: str, extra_args: list[str]
) -> tuple[set[tuple[str, str, int, int]], dict[int, set[str]], dict]:
    cmd = [
        exe,
        "scan",
        "--format",
        "json",
        "--no-gitignore",
        "--jobs",
        "1",
        "--rules",
        str(ROOT / rules_rel),
        *extra_args,
        str(ROOT / target_rel),
    ]
    proc = subprocess.run(
        cmd, cwd=ROOT, capture_output=True, text=True, timeout=180, check=False
    )
    if proc.returncode not in (0, 1, 3):
        raise RuntimeError(
            f"octoscanner failed ({proc.returncode}) on {target_rel}:\n{proc.stderr[-2000:]}"
        )
    payload = json.loads(proc.stdout)
    target_root = (ROOT / target_rel).resolve()
    findings: set[tuple[str, str, int, int]] = set()
    lines_by_file: dict[str, set[int]] = {}
    for f in payload.get("findings", []):
        raw = Path(f["file"])
        abs_path = raw.resolve() if raw.is_absolute() else (target_root / raw).resolve()
        rel = abs_path.relative_to(target_root).as_posix()
        findings.add((f["rule"], rel, f["start_byte"], f["end_byte"]))
        lines_by_file.setdefault(rel, set()).add(f["start_line"])
    return findings, lines_by_file, payload.get("completeness", {})


def run_ref_engine(
    tool: str, exe: str, engine_flags: list[str], rules_rel: str, target_rel: str
) -> set[tuple[str, str, int, int]]:
    # Copy target snapshot into a clean temp dir so Semgrep/OpenGrep's built-in
    # `.semgrepignore` rule ignoring `tests/` directories never skips inputs.
    with tempfile.TemporaryDirectory(prefix=f"octo-diff-{tool}-") as tmp:
        tgt_copy = Path(tmp) / "target"
        shutil.copytree(ROOT / target_rel, tgt_copy)
        env = _ref_env(exe, tmp)
        cmd = [
            exe,
            "scan",
            "--json",
            "--disable-version-check",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
            "--strict",
            "--jobs=1",
            *engine_flags,
            "--config",
            str(ROOT / rules_rel),
            ".",
        ]
        proc = subprocess.run(
            cmd,
            cwd=tgt_copy,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"{tool} rejected rules or failed ({proc.returncode}) on {target_rel}:\n{proc.stderr[-2000:]}"
            )
        payload = json.loads(proc.stdout)
        if payload.get("errors"):
            raise RuntimeError(f"{tool} reported errors on {target_rel}: {payload['errors']}")
        if payload.get("skipped_rules"):
            raise RuntimeError(
                f"{tool} skipped compatible rules on {target_rel}: {payload['skipped_rules']}"
            )
        findings: set[tuple[str, str, int, int]] = set()
        for r in payload.get("results", []):
            rel = Path(r["path"]).as_posix().lstrip("./")
            findings.add(
                (r["check_id"], rel, r["start"]["offset"], r["end"]["offset"])
            )
        return findings


def validate_rule_tracks(octo_exe: str, expectations: dict) -> list[str]:
    errors: list[str] = []
    for d in ("tests/differential/rules/track1_community", "tests/differential/rules/track2_shared"):
        proc = subprocess.run(
            [octo_exe, "validate-rules", "--rules", str(ROOT / d)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"compatible rule track rejected ({d}): {proc.stderr.strip()}")
    for probe in expectations["out_of_subset_probes"]:
        proc = subprocess.run(
            [octo_exe, "validate-rules", "--rules", str(ROOT / probe["rule_file"])],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != probe["expected_exit_code"]:
            errors.append(
                f"out-of-subset probe {probe['rule_file']} exited {proc.returncode}, expected {probe['expected_exit_code']}"
            )
        if probe["expected_error_code"] not in proc.stderr:
            errors.append(
                f"out-of-subset probe {probe['rule_file']} missing {probe['expected_error_code']}: {proc.stderr.strip()}"
            )
    return errors


def format_finding(f: tuple[str, str, int, int]) -> dict:
    return {"rule": f[0], "file": f[1], "start_byte": f[2], "end_byte": f[3]}


def render_table(rows: list[dict], three_way: bool) -> str:
    if three_way:
        header = (
            f"{'Scan ID':<34} {'Bkt':<5} {'Octo':>4} {'SG':>4} {'OG':>4} "
            f"{'Cons':>4} {'Adv':>4} {'Diag':>4} {'Status'}"
        )
    else:
        header = (
            f"{'Scan ID':<34} {'Bkt':<5} {'Octo':>4} {'Cons':>4} {'Adv':>4} {'Diag':>4} {'Status'}"
        )
    sep = "-" * len(header)
    lines = [header, sep]
    for r in rows:
        status = "PASS" if r["passed"] else f"FAIL ({len(r['errors'])})"
        if three_way:
            sg = str(r["semgrep_count"]) if r["semgrep_count"] is not None else "-"
            og = str(r["opengrep_count"]) if r["opengrep_count"] is not None else "-"
            lines.append(
                f"{r['id']:<34} {r['bucket']:<5} {r['octo_count']:>4} {sg:>4} {og:>4} "
                f"{r['consensus_matches']:>4} {r['octo_advantage_matches']:>4} "
                f"{r['diagnostic_probes_passed']:>4} {status}"
            )
        else:
            lines.append(
                f"{r['id']:<34} {r['bucket']:<5} {r['octo_count']:>4} "
                f"{r['consensus_matches']:>4} {r['octo_advantage_matches']:>4} "
                f"{r['diagnostic_probes_passed']:>4} {status}"
            )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--octoscanner", default="target/debug/octoscanner")
    parser.add_argument("--semgrep", default="semgrep")
    parser.add_argument("--opengrep", default="opengrep")
    parser.add_argument(
        "--octoscanner-only",
        action="store_true",
        help="Run offline manifest/rule/Bucket A+B+C checks using only octoscanner",
    )
    parser.add_argument("--output", type=Path, help="Write deterministic JSON report")
    args = parser.parse_args()

    octo_exe = shutil.which(args.octoscanner) or str(Path(args.octoscanner).resolve())
    if not Path(octo_exe).is_file():
        print(f"error: octoscanner executable not found: {args.octoscanner}", file=sys.stderr)
        return 2

    manifest = json.loads(MANIFEST_PATH.read_text())
    expectations = json.loads(EXPECTATIONS_PATH.read_text())
    three_way = not args.octoscanner_only

    checked_files, manifest_errors = verify_manifest(manifest)
    # Fail fast on any invalid manual expectation anchor before invoking scanners.
    for scan in expectations["scans"]:
        td = ROOT / scan["target"]
        for key in ("expected_findings", "required_bucket_a", "required_bucket_b_octo_advantage"):
            for s in scan.get(key, []):
                resolve_anchor_span(td, s)
    rule_errors = validate_rule_tracks(octo_exe, expectations)

    sg_exe = og_exe = None
    if three_way:
        sg_exe = shutil.which(args.semgrep)
        og_exe = shutil.which(args.opengrep)
        if not sg_exe or not og_exe:
            print("error: --semgrep and --opengrep must exist unless --octoscanner-only is set", file=sys.stderr)
            return 2
        sg_exe = str(Path(sg_exe).resolve())
        og_exe = str(Path(og_exe).resolve())
        check_ref_version("semgrep", sg_exe, manifest["reference_tools"]["semgrep"]["version"])
        check_ref_version("opengrep", og_exe, manifest["reference_tools"]["opengrep"]["version"])

    rows: list[dict] = []
    all_errors: list[str] = [*manifest_errors, *rule_errors]

    for scan in expectations["scans"]:
        target_dir = ROOT / scan["target"]
        octo_findings, octo_lines, completeness = run_octoscanner(
            octo_exe, scan["rules"], scan["target"], scan.get("octo_extra_args", [])
        )
        sg_findings = og_findings = None
        if three_way:
            sg_findings = run_ref_engine(
                "semgrep",
                sg_exe,
                manifest["reference_tools"]["semgrep"]["engine_flags"],
                scan["rules"],
                scan["target"],
            )
            og_findings = run_ref_engine(
                "opengrep",
                og_exe,
                manifest["reference_tools"]["opengrep"]["engine_flags"],
                scan["rules"],
                scan["target"],
            )

        errors: list[str] = []
        if scan.get("allow_degradation") is False and completeness.get("has_degradation"):
            errors.append(
                f"unexpected analysis degradation: {completeness.get('summary', {}).get('degradation')}"
            )

        # Bucket A checks
        bucket_a_specs = scan.get("expected_findings", []) + scan.get("required_bucket_a", [])
        bucket_a_expected = {resolve_anchor_span(target_dir, s) for s in bucket_a_specs}
        missing_octo_a = sorted(bucket_a_expected - octo_findings)
        if missing_octo_a:
            errors.append(f"missing Bucket A in octoscanner: {missing_octo_a}")

        consensus_matches = len(bucket_a_expected & octo_findings)
        if three_way and bucket_a_expected:
            missing_sg = sorted(bucket_a_expected - sg_findings)
            missing_og = sorted(bucket_a_expected - og_findings)
            if missing_sg:
                errors.append(f"missing Bucket A in semgrep: {missing_sg}")
            if missing_og:
                errors.append(f"missing Bucket A in opengrep: {missing_og}")
            consensus_matches = len(bucket_a_expected & octo_findings & sg_findings & og_findings)
            if scan.get("expect_parity_3way"):
                extra_octo = sorted(octo_findings - bucket_a_expected)
                extra_sg = sorted(sg_findings - bucket_a_expected)
                extra_og = sorted(og_findings - bucket_a_expected)
                if extra_octo:
                    errors.append(f"unexpected extra findings in octoscanner: {extra_octo}")
                if extra_sg:
                    errors.append(f"unexpected extra findings in semgrep: {extra_sg}")
                if extra_og:
                    errors.append(f"unexpected extra findings in opengrep: {extra_og}")

        # Bucket B checks
        bucket_b_expected = {
            resolve_anchor_span(target_dir, s)
            for s in scan.get("required_bucket_b_octo_advantage", [])
        }
        missing_octo_b = sorted(bucket_b_expected - octo_findings)
        if missing_octo_b:
            errors.append(f"missing Bucket B in octoscanner: {missing_octo_b}")
        octo_adv_matches = len(bucket_b_expected & octo_findings)

        if "exact_octo_count" in scan and len(octo_findings) != scan["exact_octo_count"]:
            errors.append(
                f"expected exact octo count {scan['exact_octo_count']}, got {len(octo_findings)}: {sorted(octo_findings)}"
            )
        if three_way and "expect_ref_count" in scan:
            if len(sg_findings) != scan["expect_ref_count"]:
                errors.append(
                    f"expected semgrep count {scan['expect_ref_count']}, got {len(sg_findings)}"
                )
            if len(og_findings) != scan["expect_ref_count"]:
                errors.append(
                    f"expected opengrep count {scan['expect_ref_count']}, got {len(og_findings)}"
                )

        # Safe counterpart checks
        for forbidden in scan.get("forbidden_files", []):
            hits = sorted(f for f in octo_findings if f[1] == forbidden)
            if hits:
                errors.append(f"unexpected finding(s) in safe file {forbidden}: {hits}")
        for fl in scan.get("forbidden_lines", []):
            if fl["line"] in octo_lines.get(fl["file"], set()):
                errors.append(
                    f"unexpected finding at safe line {fl['file']}:{fl['line']} ({fl['reason']})"
                )

        # Bucket C diagnostic probes
        diags = completeness.get("diagnostics", [])
        diag_passed = 0
        for probe in scan.get("required_incomplete_diagnostics", []):
            hit = any(
                d.get("code") == probe["code"]
                and d.get("file", "").endswith(probe["file_suffix"])
                for d in diags
            )
            if hit:
                diag_passed += 1
            else:
                errors.append(
                    f"missing required Incomplete analysis diagnostic {probe['code']} in *{probe['file_suffix']}"
                )

        row = {
            "id": scan["id"],
            "bucket": scan["bucket"],
            "track": scan["track"],
            "octo_count": len(octo_findings),
            "semgrep_count": len(sg_findings) if sg_findings is not None else None,
            "opengrep_count": len(og_findings) if og_findings is not None else None,
            "consensus_matches": consensus_matches,
            "octo_advantage_matches": octo_adv_matches,
            "diagnostic_probes_passed": diag_passed,
            "has_degradation": bool(completeness.get("has_degradation")),
            "passed": not errors,
            "errors": errors,
            "octo_findings": [format_finding(f) for f in sorted(octo_findings)],
        }
        rows.append(row)
        for err in errors:
            all_errors.append(f"[{scan['id']}] {err}")

    report = {
        "schema_version": "1.0",
        "mode": "three_way" if three_way else "octoscanner_only",
        "manifest_files_verified": checked_files,
        "manifest_errors": manifest_errors,
        "rule_validation_errors": rule_errors,
        "adr_0001_exactness_reference": expectations["adr_0001_exactness_reference"],
        "scans": rows,
        "summary": {
            "total_scans": len(rows),
            "passed_scans": sum(1 for r in rows if r["passed"]),
            "total_consensus_matches": sum(r["consensus_matches"] for r in rows),
            "total_octo_advantage_matches": sum(r["octo_advantage_matches"] for r in rows),
            "total_diagnostic_probes_passed": sum(r["diagnostic_probes_passed"] for r in rows),
            "error_count": len(all_errors),
        },
        "passed": not all_errors,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")

    print(render_table(rows, three_way))
    print(
        f"\nSummary ({report['mode']}): "
        f"{report['summary']['passed_scans']}/{report['summary']['total_scans']} scans passed | "
        f"manifest={checked_files} files | "
        f"consensus={report['summary']['total_consensus_matches']} | "
        f"octo-advantage={report['summary']['total_octo_advantage_matches']} | "
        f"diag-probes={report['summary']['total_diagnostic_probes_passed']} | "
        f"errors={report['summary']['error_count']}"
    )
    print(f"ADR 0001 note: {expectations['adr_0001_exactness_reference']['note']}")
    if all_errors:
        print("\nFailures:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
