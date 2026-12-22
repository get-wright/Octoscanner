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
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_rule_conformance as conformance  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
DIFF_DIR = ROOT / "tests/differential"
CONFORMANCE_DIR = ROOT / "tests/conformance"
MANIFEST_PATH = DIFF_DIR / "manifest.json"
EXPECTATIONS_PATH = DIFF_DIR / "expectations.json"


class Finding(NamedTuple):
    rule: str
    file: str
    start_byte: int
    end_byte: int

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "file": self.file,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
        }


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_manifest(manifest: dict) -> tuple[int, list[str]]:
    errors: list[str] = []
    checked = 0
    for section in ("rule_tracks", "targets"):
        for name, entry in sorted(manifest[section].items()):
            lic_file = entry.get("license_file")
            if lic_file and not (ROOT / lic_file).is_file():
                errors.append(
                    f"missing retained license file for {section}.{name}: {lic_file}"
                )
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


def resolve_anchor_span(target_dir: Path, spec: dict) -> Finding:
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
    return Finding(spec["rule"], spec["file"], start, start + len(focus))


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


def run_octoscanner(
    exe: str, rules_rel: str, target_rel: str, extra_args: list[str]
) -> tuple[set[Finding], dict[str, set[int]], dict]:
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
    findings: set[Finding] = set()
    lines_by_file: dict[str, set[int]] = {}
    for f in payload.get("findings", []):
        raw = Path(f["file"])
        abs_path = raw.resolve() if raw.is_absolute() else (target_root / raw).resolve()
        rel = abs_path.relative_to(target_root).as_posix()
        findings.add(Finding(f["rule"], rel, f["start_byte"], f["end_byte"]))
        lines_by_file.setdefault(rel, set()).add(f["start_line"])
    return findings, lines_by_file, payload.get("completeness", {})


def run_ref_engine(
    tool: str,
    exe: str,
    expected_version: str,
    engine_flags: list[str],
    rules_rel: str,
    target_rel: str,
) -> set[Finding]:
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
        if payload.get("version") != expected_version:
            raise RuntimeError(
                f"{tool} JSON output version mismatch: expected {expected_version}, got {payload.get('version')!r}"
            )
        if payload.get("errors"):
            raise RuntimeError(f"{tool} reported errors on {target_rel}: {payload['errors']}")
        if payload.get("skipped_rules"):
            raise RuntimeError(
                f"{tool} skipped compatible rules on {target_rel}: {payload['skipped_rules']}"
            )
        findings: set[Finding] = set()
        for r in payload.get("results", []):
            rel = Path(r["path"]).as_posix().lstrip("./")
            findings.add(Finding(r["check_id"], rel, r["start"]["offset"], r["end"]["offset"]))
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
                f"out-of-subset probe {probe['rule_file']} exited {proc.returncode}, "
                f"expected {probe['expected_exit_code']}"
            )
        if probe["expected_error_code"] not in proc.stderr:
            errors.append(
                f"out-of-subset probe {probe['rule_file']} missing {probe['expected_error_code']}: "
                f"{proc.stderr.strip()}"
            )
        if probe["operator"] not in proc.stderr:
            errors.append(
                f"out-of-subset probe {probe['rule_file']} missing operator `{probe['operator']}`: "
                f"{proc.stderr.strip()}"
            )
    return errors


def check_adr_0001_exactness_delta(
    octo_exe: str, sg_exe: str | None, og_exe: str | None
) -> dict:
    """Execute the live ADR 0001 reference conformance suite to record exact-sanitizer deltas."""
    octo_report = conformance.check("octoscanner", octo_exe)
    result = {
        "suite": "tests/conformance/reference",
        "octoscanner_passed": octo_report["passed"],
        "octoscanner_unexpected": octo_report["unexpected"],
        "octoscanner_missing": octo_report["missing"],
        "semgrep_unexpected": None,
        "opengrep_unexpected": None,
        "exact_sanitizer_delta_reproduced": None,
    }
    if sg_exe and og_exe:
        sg_report = conformance.check("semgrep", sg_exe)
        og_report = conformance.check("opengrep", og_exe)
        result["semgrep_unexpected"] = sg_report["unexpected"]
        result["opengrep_unexpected"] = og_report["unexpected"]
        sg_rules = {u["rule"] for u in sg_report["unexpected"]}
        result["exact_sanitizer_delta_reproduced"] = (
            octo_report["passed"]
            and og_report["passed"]
            and not sg_report["missing"]
            and sg_rules == {"exact-sanitizer"}
        )
    return result


def render_table(rows: list[dict], three_way: bool) -> str:
    cols = [("Scan ID", 34, "<"), ("Bkt", 5, "<"), ("Octo", 4, ">")]
    if three_way:
        cols.extend([("SG", 4, ">"), ("OG", 4, ">")])
    cols.extend([("Cons", 4, ">"), ("Adv", 4, ">"), ("Diag", 4, ">"), ("Status", 0, "")])
    header = " ".join(f"{name:{align}{width}}" if width else name for name, width, align in cols)
    lines = [header, "-" * len(header)]
    for r in rows:
        status = "PASS" if r["passed"] else f"FAIL ({len(r['errors'])})"
        vals = [
            (r["id"], 34, "<"),
            (r["bucket"], 5, "<"),
            (str(r["octo_count"]), 4, ">"),
        ]
        if three_way:
            vals.extend(
                [
                    (str(r["semgrep_count"]), 4, ">"),
                    (str(r["opengrep_count"]), 4, ">"),
                ]
            )
        vals.extend(
            [
                (str(r["consensus_matches"]), 4, ">"),
                (str(r["octo_advantage_matches"]), 4, ">"),
                (str(r["diagnostic_probes_passed"]), 4, ">"),
                (status, 0, ""),
            ]
        )
        lines.append(" ".join(f"{v:{a}{w}}" if w else v for v, w, a in vals))
    return "\n".join(lines)


def _line_of_offset(path: Path, offset: int) -> int:
    return path.read_bytes()[:offset].count(b"\n") + 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--octoscanner",
        "--octoscanner-bin",
        dest="octoscanner",
        default="target/debug/octoscanner",
    )
    parser.add_argument("--semgrep", default="semgrep")
    parser.add_argument("--opengrep", default="opengrep")
    parser.add_argument(
        "--octoscanner-only",
        action="store_true",
        help="Run offline manifest/rule/Bucket A+B+C checks using only octoscanner",
    )
    parser.add_argument("--output", type=Path, help="Write deterministic JSON report")
    parser.add_argument("--expectations", type=Path, default=EXPECTATIONS_PATH)
    args = parser.parse_args()

    if args.output:
        resolved_out = args.output.resolve()
        if resolved_out.is_relative_to(DIFF_DIR) or resolved_out.is_relative_to(CONFORMANCE_DIR):
            print(
                f"error: --output must not overwrite files under tests/differential/ or tests/conformance/: {args.output}",
                file=sys.stderr,
            )
            return 2

    octo_exe = shutil.which(args.octoscanner) or str(Path(args.octoscanner).resolve())
    if not Path(octo_exe).is_file():
        print(f"error: octoscanner executable not found: {args.octoscanner}", file=sys.stderr)
        return 2

    manifest = json.loads(MANIFEST_PATH.read_text())
    expectations = json.loads(args.expectations.read_text())
    three_way = not args.octoscanner_only

    checked_files, manifest_errors = verify_manifest(manifest)
    # Fail fast on any invalid manual expectation anchor before invoking scanners.
    for scan in expectations["scans"]:
        td = ROOT / scan["target"]
        for key in (
            "expected_findings",
            "required_bucket_a",
            "required_bucket_b_octo_advantage",
            "documented_non_vuln_matches",
            "documented_octo_extra",
            "known_false_positives",
        ):
            for s in scan.get(key, []):
                resolve_anchor_span(td, s)
        for key in ("documented_octo_extra", "known_false_positives", "expected_degradation"):
            for s in scan.get(key, []):
                if not s.get("reason"):
                    raise ValueError(f"{scan['id']}: every {key} entry needs a reason: {s}")
    rule_errors = validate_rule_tracks(octo_exe, expectations)

    sg_exe = og_exe = None
    sg_ver = manifest["reference_tools"]["semgrep"]["version"]
    og_ver = manifest["reference_tools"]["opengrep"]["version"]
    if three_way:
        sg_exe = shutil.which(args.semgrep)
        og_exe = shutil.which(args.opengrep)
        if not sg_exe or not og_exe:
            print(
                "error: --semgrep and --opengrep must exist unless --octoscanner-only is set",
                file=sys.stderr,
            )
            return 2
        sg_exe = str(Path(sg_exe).resolve())
        og_exe = str(Path(og_exe).resolve())
        check_ref_version("semgrep", sg_exe, sg_ver)
        check_ref_version("opengrep", og_exe, og_ver)

    rows: list[dict] = []
    all_errors: list[str] = [*manifest_errors, *rule_errors]

    for scan in expectations["scans"]:
        target_dir = ROOT / scan["target"]
        octo_findings, octo_lines, completeness = run_octoscanner(
            octo_exe, scan["rules"], scan["target"], scan.get("octo_extra_args", [])
        )
        sg_findings: set[Finding] | None = None
        og_findings: set[Finding] | None = None
        if three_way:
            sg_findings = run_ref_engine(
                "semgrep",
                sg_exe,
                sg_ver,
                manifest["reference_tools"]["semgrep"]["engine_flags"],
                scan["rules"],
                scan["target"],
            )
            og_findings = run_ref_engine(
                "opengrep",
                og_exe,
                og_ver,
                manifest["reference_tools"]["opengrep"]["engine_flags"],
                scan["rules"],
                scan["target"],
            )

        errors: list[str] = []
        listed_degradation = {
            (d["code"], d["file"]) for d in scan.get("expected_degradation", [])
        }
        degradation = {
            (d.get("code"), d.get("file"))
            for d in completeness.get("diagnostics", [])
            if d.get("class") == "analysis_degradation"
        }
        if degradation - listed_degradation:
            errors.append(
                f"unlisted analysis degradation: {sorted(degradation - listed_degradation)}"
            )

        # Resolve curated expectations
        bucket_a_specs = scan.get("expected_findings", []) + scan.get("required_bucket_a", [])
        bucket_a_expected = {resolve_anchor_span(target_dir, s) for s in bucket_a_specs}
        bucket_b_expected = {
            resolve_anchor_span(target_dir, s)
            for s in scan.get("required_bucket_b_octo_advantage", [])
        }
        doc_non_vuln = {
            resolve_anchor_span(target_dir, s)
            for s in scan.get("documented_non_vuln_matches", [])
        }
        doc_extra = {
            resolve_anchor_span(target_dir, s) for s in scan.get("documented_octo_extra", [])
        }
        known_false = {
            resolve_anchor_span(target_dir, s) for s in scan.get("known_false_positives", [])
        }
        # A listed entry that no longer occurs would hide its return.
        for key, stale in (
            ("documented_octo_extra", doc_extra - octo_findings),
            ("known_false_positives", known_false - octo_findings),
            ("expected_degradation", listed_degradation - degradation),
        ):
            if stale:
                errors.append(f"listed {key} no longer reported: {sorted(stale)}")

        allowed_for_parity = bucket_a_expected | doc_non_vuln
        # Scans expecting no parity may report more than the buckets, but only judged findings.
        listed = allowed_for_parity | bucket_b_expected | doc_extra | known_false
        unlisted = (
            [] if scan.get("expect_parity_3way") else sorted(octo_findings - listed)
        )

        # Bucket A checks (always enforce unexpected-FP checks when expect_parity_3way is set)
        def _norm_ref(fset: set[Finding]) -> set[Finding]:
            if not scan.get("allow_ref_trailing_semicolon"):
                return fset
            out: set[Finding] = set()
            for f in fset:
                data = (target_dir / f.file).read_bytes()
                if f.end_byte > f.start_byte and data[f.end_byte - 1 : f.end_byte] == b";":
                    out.add(Finding(f.rule, f.file, f.start_byte, f.end_byte - 1))
                else:
                    out.add(f)
            return out

        sg_cmp = _norm_ref(sg_findings) if sg_findings is not None else None
        og_cmp = _norm_ref(og_findings) if og_findings is not None else None

        missing_octo_a = sorted(bucket_a_expected - octo_findings)
        if missing_octo_a:
            errors.append(f"missing Bucket A in octoscanner: {missing_octo_a}")
        if scan.get("expect_parity_3way"):
            extra_octo = sorted(octo_findings - allowed_for_parity)
            if extra_octo:
                errors.append(f"unexpected extra findings in octoscanner: {extra_octo}")
        if unlisted:
            errors.append(
                f"unlisted extra findings in octoscanner (judge each, then list it in "
                f"expectations.json): {unlisted}"
            )

        consensus_set = bucket_a_expected & octo_findings
        if three_way and bucket_a_expected:
            missing_sg = sorted(bucket_a_expected - sg_cmp)
            missing_og = sorted(bucket_a_expected - og_cmp)
            if missing_sg:
                errors.append(f"missing Bucket A in semgrep: {missing_sg}")
            if missing_og:
                errors.append(f"missing Bucket A in opengrep: {missing_og}")
            consensus_set = bucket_a_expected & octo_findings & sg_cmp & og_cmp
            if scan.get("expect_parity_3way"):
                extra_sg = sorted(sg_cmp - allowed_for_parity)
                extra_og = sorted(og_cmp - allowed_for_parity)
                if extra_sg:
                    errors.append(f"unexpected extra findings in semgrep: {extra_sg}")
                if extra_og:
                    errors.append(f"unexpected extra findings in opengrep: {extra_og}")

        # Bucket B checks: in 3-way mode, verify Semgrep & OpenGrep genuinely miss each advantage item.
        missing_octo_b = sorted(bucket_b_expected - octo_findings)
        if missing_octo_b:
            errors.append(f"missing Bucket B in octoscanner: {missing_octo_b}")
        octo_adv_set = bucket_b_expected & octo_findings
        if three_way and bucket_b_expected:
            overlap_ref = sorted(bucket_b_expected & (sg_findings | og_findings))
            if overlap_ref:
                errors.append(
                    f"Bucket B item also found by Semgrep/OpenGrep (reclassify as consensus/Bucket A): {overlap_ref}"
                )
            octo_adv_set = (bucket_b_expected & octo_findings) - sg_findings - og_findings

        if "exact_octo_count" in scan and len(octo_findings) != scan["exact_octo_count"]:
            errors.append(
                f"expected exact octo count {scan['exact_octo_count']}, got {len(octo_findings)}: {sorted(octo_findings)}"
            )

        # Safe counterpart checks across ALL engines (fail on octoscanner; record ref FPs).
        ref_safe_file_hits: dict[str, list[dict]] = {"semgrep": [], "opengrep": []}
        for forbidden in scan.get("forbidden_files", []):
            hits = sorted(f for f in octo_findings if f.file == forbidden)
            if hits:
                errors.append(f"unexpected finding(s) in safe file {forbidden}: {hits}")
            if three_way:
                for tool_name, tset in (("semgrep", sg_findings), ("opengrep", og_findings)):
                    for hit in sorted(f for f in tset if f.file == forbidden):
                        ref_safe_file_hits[tool_name].append(hit.to_dict())
        for fl in scan.get("forbidden_lines", []):
            if fl["line"] in octo_lines.get(fl["file"], set()):
                errors.append(
                    f"unexpected finding at safe line {fl['file']}:{fl['line']} ({fl['reason']})"
                )
            if three_way:
                fpath = target_dir / fl["file"]
                for tool_name, tset in (("semgrep", sg_findings), ("opengrep", og_findings)):
                    for hit in sorted(f for f in tset if f.file == fl["file"]):
                        if _line_of_offset(fpath, hit.start_byte) == fl["line"]:
                            ref_safe_file_hits[tool_name].append(hit.to_dict())

        # Skipped-scope checks (e.g. default vendor/ exclusion counter)
        skipped_scope = completeness.get("summary", {}).get("skipped_scope", {})
        for code, min_count in scan.get("required_skipped_scope", {}).items():
            actual = skipped_scope.get(code, 0)
            if actual < min_count:
                errors.append(
                    f"expected skipped_scope.{code} >= {min_count}, got {actual}"
                )

        # Bucket C diagnostic probes + strict site-deduplication check
        diags = completeness.get("diagnostics", [])
        seen_sites: set[tuple[str, int, int, str]] = set()
        dup_sites: list[tuple[str, int, int, str]] = []
        for d in diags:
            key = (
                d.get("file", ""),
                d.get("start_byte", -1),
                d.get("end_byte", -1),
                d.get("code", ""),
            )
            if key in seen_sites:
                dup_sites.append(key)
            else:
                seen_sites.add(key)
        if dup_sites:
            errors.append(
                f"duplicate Incomplete analysis diagnostic site(s): {dup_sites[:5]}"
            )

        diag_passed = 0
        for probe in scan.get("required_incomplete_diagnostics", []):
            hit = any(
                d.get("code") == probe["code"]
                and d.get("file", "").endswith(probe["file_suffix"])
                and isinstance(d.get("start_byte"), int)
                and isinstance(d.get("end_byte"), int)
                and 0 <= d["start_byte"] < d["end_byte"]
                for d in diags
            )
            if hit:
                diag_passed += 1
            else:
                errors.append(
                    f"missing required Incomplete analysis diagnostic {probe['code']} with valid span in *{probe['file_suffix']}"
                )

        # Per-finding classifications
        unexpected_fn = sorted((bucket_a_expected | bucket_b_expected) - octo_findings)
        unexpected_fp = (
            sorted(octo_findings - allowed_for_parity)
            if scan.get("expect_parity_3way")
            else unlisted
        )
        classified_findings = []
        for f in sorted(octo_findings):
            if f in consensus_set:
                cls = "consensus"
            elif f in octo_adv_set:
                cls = "octo_advantage"
            elif f in known_false:
                cls = "known_false_positive"
            elif f in doc_non_vuln or f in doc_extra:
                cls = "documented_delta"
            else:
                cls = "unexpected_fp"
            classified_findings.append({**f.to_dict(), "classification": cls})

        row = {
            "id": scan["id"],
            "bucket": scan["bucket"],
            "track": scan["track"],
            "octo_count": len(octo_findings),
            "semgrep_count": len(sg_findings) if sg_findings is not None else None,
            "opengrep_count": len(og_findings) if og_findings is not None else None,
            "consensus_matches": len(consensus_set),
            "octo_advantage_matches": len(octo_adv_set),
            "diagnostic_probes_passed": diag_passed,
            "has_degradation": bool(completeness.get("has_degradation")),
            "skipped_scope": skipped_scope,
            "ref_safe_file_hits": ref_safe_file_hits,
            "passed": not errors,
            "errors": errors,
            "octo_findings": classified_findings,
            "semgrep_findings": [f.to_dict() for f in sorted(sg_findings)]
            if sg_findings is not None
            else None,
            "opengrep_findings": [f.to_dict() for f in sorted(og_findings)]
            if og_findings is not None
            else None,
            "unexpected_fn": [f.to_dict() for f in unexpected_fn],
            "unexpected_fp": [f.to_dict() for f in unexpected_fp],
        }
        rows.append(row)
        for err in errors:
            all_errors.append(f"[{scan['id']}] {err}")

    adr_0001 = check_adr_0001_exactness_delta(octo_exe, sg_exe, og_exe)
    if not adr_0001["octoscanner_passed"]:
        all_errors.append(f"[adr_0001] octoscanner failed reference conformance: {adr_0001}")

    report = {
        "schema_version": "1.0",
        "mode": "three_way" if three_way else "octoscanner_only",
        "manifest_files_verified": checked_files,
        "manifest_errors": manifest_errors,
        "rule_validation_errors": rule_errors,
        "adr_0001_exactness_delta": adr_0001,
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
    print(
        f"ADR 0001 live check: octoscanner_passed={adr_0001['octoscanner_passed']}, "
        f"delta_reproduced={adr_0001['exact_sanitizer_delta_reproduced']}"
    )
    if all_errors:
        print("\nFailures:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
