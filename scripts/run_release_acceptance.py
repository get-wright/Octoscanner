#!/usr/bin/env python3
"""Reproducible v1 release acceptance and benchmark harness for Octoscanner (Issue #15).

Modes:
  --offline-only   Run CI-safe offline gates (conformance, 3-way differential, cargo test,
                   cargo-deny, dependency/fixture license audit, OASIS SARIF 2.1.0 schema
                   validation, and air-gapped offline execution check).
  --full           Run all offline gates plus equal-resource Django-scale cold-batch and
                   watch-mode latency/RSS benchmarks against pinned Semgrep CE 1.178.0.
  --benchmark-django <dir>
                   Run Django-scale cold-batch and watch-mode benchmarks using <dir>
                   (cloning django stable/5.1.x if absent; must be outside the git repo).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REF_TOOLS = Path("/home/agent/.local/share/octo-ref-tools")
SEMGREP_VENV_PY = REF_TOOLS / "venv-semgrep-1.178.0/bin/python"
SEMGREP_BIN_DIR = REF_TOOLS / "venv-semgrep-1.178.0/bin"
OPENGREP_BIN = REF_TOOLS / "bin/opengrep"
CARGO_DENY_BIN = REF_TOOLS / "bin/cargo-deny"
SARIF_SCHEMA_PATH = REF_TOOLS / "sarif-schema-2.1.0.json"
DEFAULT_DJANGO_DIR = Path("/tmp/django-release-bench")


def cargo_env(extra_path: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    parts = [str(Path.home() / ".cargo/bin")]
    if extra_path is not None:
        parts.insert(0, str(extra_path))
    parts.append(env.get("PATH", ""))
    env["PATH"] = ":".join(p for p in parts if p)
    return env


def run_step(label: str, cmd: list[str], *, env: dict[str, str] | None = None, ok_codes: tuple[int, ...] = (0,), timeout: int = 600) -> subprocess.CompletedProcess[str]:
    print(f"\n==> {label}")
    print("    cmd:", " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    dt = time.monotonic() - t0
    if proc.returncode not in ok_codes:
        print(f"FAIL ({proc.returncode}) in {dt:.2f}s", file=sys.stderr)
        if proc.stdout:
            print("--- stdout ---\n" + proc.stdout[-4000:], file=sys.stderr)
        if proc.stderr:
            print("--- stderr ---\n" + proc.stderr[-4000:], file=sys.stderr)
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")
    print(f"OK ({proc.returncode}) in {dt:.2f}s")
    return proc


def build_release_binary() -> Path:
    run_step("Build release octoscanner binary", ["cargo", "build", "--release", "-p", "octo-cli"], env=cargo_env())
    exe = ROOT / "target/release/octoscanner"
    if not exe.is_file():
        raise RuntimeError(f"release binary missing at {exe}")
    return exe


def validate_sarif_schema(exe: Path) -> dict[str, Any]:
    if not SARIF_SCHEMA_PATH.is_file():
        raise RuntimeError(
            f"OASIS SARIF 2.1.0 schema missing at {SARIF_SCHEMA_PATH}; "
            "download from https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
        )
    if not SEMGREP_VENV_PY.is_file():
        raise RuntimeError(f"jsonschema Python interpreter missing at {SEMGREP_VENV_PY}")

    print("\n==> Official OASIS SARIF 2.1.0 schema validation (Python, Go, C, C++ + codeFlows + invocations)")
    with tempfile.TemporaryDirectory(prefix="octo_sarif_val_") as td:
        tmp = Path(td)
        rules = tmp / "rules.yaml"
        rules.write_text(
            """
rules:
  - id: py-cross-cmdi
    languages: [python]
    mode: taint
    severity: ERROR
    message: Python cross-file command injection
    pattern-sources: [{ pattern: get_input() }]
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
  - id: go-cross-cmdi
    languages: [go]
    mode: taint
    severity: ERROR
    message: Go cross-file command injection
    pattern-sources: [{ pattern: $REQ.URL.Query().Get(...) }]
    pattern-sinks: [{ pattern: exec.Command(...) }]
  - id: c-cross-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: C cross-file command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
  - id: cpp-cross-cmdi
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: C++ cross-file command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
""".lstrip()
        )
        src = tmp / "src"
        src.mkdir()
        (src / "go.mod").write_text("module example.com/sarif\ngo 1.24\n")
        (src / "compile_flags.txt").write_text("-I.\n")
        (src / "py_helper.py").write_text("import os\ndef run_py(x):\n    os.system(x)\n")
        (src / "py_main.py").write_text(
            "from py_helper import run_py\ndef handle(obj):\n    _ = getattr(obj, 'x')\n    run_py(get_input())\n"
        )
        (src / "go_helper.go").write_text("package main\nimport \"os/exec\"\nfunc runGo(c string) { _ = exec.Command(\"sh\", \"-c\", c) }\n")
        (src / "go_main.go").write_text("package main\nimport \"net/http\"\nfunc h(r *http.Request) { runGo(r.URL.Query().Get(\"c\")) }\n")
        (src / "c_helper.h").write_text("void run_c(const char *s);\n")
        (src / "c_helper.c").write_text("#include <stdlib.h>\n#include \"c_helper.h\"\nvoid run_c(const char *s) { system(s); }\n")
        (src / "c_main.c").write_text("#include <stdlib.h>\n#include \"c_helper.h\"\nint main(void) { run_c(getenv(\"X\")); return 0; }\n")
        (src / "cpp_helper.hpp").write_text("void run_cpp(const char *s);\n")
        (src / "cpp_helper.cpp").write_text("#include <cstdlib>\n#include \"cpp_helper.hpp\"\nvoid run_cpp(const char *s) { system(s); }\n")
        (src / "cpp_main.cpp").write_text("#include <cstdlib>\n#include \"cpp_helper.hpp\"\nint f() { run_cpp(getenv(\"X\")); return 0; }\n")
        # Also include a broken file to exercise hard AnalysisDegradation notifications in invocations[0].
        (src / "broken.c").write_text("int broken( {\n")

        cases = [
            ("default", [str(exe), "scan", "--rules", str(rules), "--format", "sarif", "--python-root", str(src), str(src)]),
            ("verbose-incomplete", [str(exe), "scan", "--rules", str(rules), "--format", "sarif", "--verbose-incomplete", "--python-root", str(src), str(src)]),
        ]
        sarif_files: list[str] = []
        stats: dict[str, Any] = {}
        for name, cmd in cases:
            out_path = tmp / f"{name}.sarif"
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
            if proc.returncode not in (0, 1, 3):
                raise RuntimeError(f"SARIF scan ({name}) failed ({proc.returncode}): {proc.stderr}")
            out_path.write_text(proc.stdout)
            sarif_files.append(str(out_path))
            doc = json.loads(proc.stdout)
            run0 = doc["runs"][0]
            stats[name] = {
                "rules": len(run0["tool"]["driver"]["rules"]),
                "results": len(run0["results"]),
                "codeFlows": sum(1 for r in run0["results"] if r.get("codeFlows")),
                "notifications": len(run0["invocations"][0].get("toolExecutionNotifications", [])),
                "executionSuccessful": run0["invocations"][0]["executionSuccessful"],
            }
            if stats[name]["results"] != 4:
                raise RuntimeError(f"expected 4 cross-file findings in {name}, got {stats[name]}")
            if stats[name]["codeFlows"] != 4:
                raise RuntimeError(f"expected 4 stitched codeFlows in {name}, got {stats[name]}")
            if stats[name]["executionSuccessful"] is not False:
                raise RuntimeError(f"expected executionSuccessful=false for broken.c degradation in {name}")

        validator = tmp / "validate.py"
        validator.write_text(
            """
import json, sys
from pathlib import Path
from jsonschema import Draft7Validator

schema = json.loads(Path(sys.argv[1]).read_text())
validator = Draft7Validator(schema)
for p in sys.argv[2:]:
    doc = json.loads(Path(p).read_text())
    errs = list(validator.iter_errors(doc))
    if errs:
        for e in errs[:20]:
            print(f"{p}: {list(e.absolute_path)}: {e.message}", file=sys.stderr)
        sys.exit(1)
print("SARIF_SCHEMA_OK")
""".lstrip()
        )
        vproc = subprocess.run(
            [str(SEMGREP_VENV_PY), str(validator), str(SARIF_SCHEMA_PATH), *sarif_files],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if vproc.returncode != 0:
            raise RuntimeError(f"OASIS SARIF 2.1.0 schema validation failed:\n{vproc.stderr}")
    print(f"OK: validated against OASIS SARIF 2.1.0 schema ({stats})")
    return stats


def check_offline_airgapped(exe: Path) -> dict[str, Any]:
    print("\n==> Air-gapped offline execution check (validate-rules, scan, watch)")
    with tempfile.TemporaryDirectory(prefix="octo_offline_") as td:
        tmp = Path(td)
        rules = tmp / "rules.yaml"
        rules.write_text(
            "rules:\n  - id: py-eval\n    languages: [python]\n    mode: search\n    severity: ERROR\n    message: eval\n    pattern: eval($X)\n"
        )
        src = tmp / "src"
        src.mkdir()
        (src / "app.py").write_text("eval(x)\n")

        # Prefer `unshare -r -n` (strict kernel network namespace isolation); fall back to strace.
        use_unshare = False
        if shutil.which("unshare"):
            probe = subprocess.run(["unshare", "-r", "-n", "true"], capture_output=True, check=False)
            use_unshare = probe.returncode == 0

        if use_unshare:
            mode = "unshare -r -n"
            cmds = [
                ["unshare", "-r", "-n", str(exe), "validate-rules", "--rules", str(rules)],
                ["unshare", "-r", "-n", str(exe), "scan", "--rules", str(rules), "--format", "json", str(src)],
                ["unshare", "-r", "-n", str(exe), "watch", "--rules", str(rules), "--format", "json", "--timeout", "0.3", str(src)],
            ]
            for cmd, ok in zip(cmds, [(0,), (1,), (0,)]):
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
                if p.returncode not in ok:
                    raise RuntimeError(f"air-gapped command failed ({p.returncode}): {cmd}\n{p.stderr}")
        elif shutil.which("strace"):
            mode = "strace -f -e trace=network"
            for cmd, ok in [
                ([str(exe), "validate-rules", "--rules", str(rules)], (0,)),
                ([str(exe), "scan", "--rules", str(rules), "--format", "json", str(src)], (1,)),
                ([str(exe), "watch", "--rules", str(rules), "--format", "json", "--timeout", "0.3", str(src)], (0,)),
            ]:
                p = subprocess.run(["strace", "-f", "-e", "trace=network", *cmd], capture_output=True, text=True, timeout=30, check=False)
                if p.returncode not in ok:
                    raise RuntimeError(f"strace command failed ({p.returncode}): {cmd}\n{p.stderr}")
                for line in p.stderr.splitlines():
                    if any(tok in line for tok in ("AF_INET", "AF_INET6", "connect(", "sendto(", "recvfrom(")):
                        raise RuntimeError(f"unexpected network syscall detected: {line}")
        else:
            raise RuntimeError("neither `unshare -r -n` nor `strace` is available for offline verification")

    print(f"OK: zero network calls verified via {mode}")
    return {"method": mode, "passed": True}


def check_licenses_and_provenance() -> dict[str, Any]:
    run_step("cargo-deny check licenses bans", [str(CARGO_DENY_BIN), "check", "licenses", "bans"], env=cargo_env())
    run_step("check_dependency_licenses.py", [sys.executable, "scripts/check_dependency_licenses.py"])

    print("\n==> OSS fixture license & semgrep-rules isolation audit")
    manifest = json.loads((ROOT / "tests/differential/manifest.json").read_text())
    checked_licenses = 0
    for section in ("rule_tracks", "targets"):
        for name, entry in sorted(manifest[section].items()):
            lf = entry.get("license_file")
            if lf:
                p = ROOT / lf
                if not p.is_file():
                    raise RuntimeError(f"missing license file for {section}.{name}: {lf}")
                checked_licenses += 1

    for oss_lic in ("tests/fixtures/python/oss/licenses/Django-BSD.txt", "tests/fixtures/python/oss/licenses/PyGoat-MIT.txt"):
        if not (ROOT / oss_lic).is_file():
            raise RuntimeError(f"missing OSS fixture license: {oss_lic}")
        checked_licenses += 1

    for p in (ROOT / "crates").rglob("*"):
        if p.is_file() and "semgrep-rules" in p.read_text(errors="ignore"):
            raise RuntimeError(f"found forbidden semgrep-rules reference in crate source: {p}")

    print(f"OK: {checked_licenses} license/provenance files intact; zero semgrep-rules in crates/")
    return {"license_files_verified": checked_licenses, "semgrep_rules_in_crates": False}


def run_correctness_matrix(exe: Path) -> None:
    run_step("cargo test --workspace", ["cargo", "test", "--workspace"], env=cargo_env(), timeout=900)
    run_step(
        "Rule conformance (reference 24/24)",
        [sys.executable, "scripts/check_rule_conformance.py", "--tool", "octoscanner", "--executable", str(exe)],
    )
    run_step(
        "Rule conformance (OSS 7/7)",
        [
            sys.executable, "scripts/check_rule_conformance.py", "--tool", "octoscanner",
            "--executable", str(exe), "--suite", "tests/fixtures/python/oss",
        ],
    )
    run_step(
        "Three-way differential (25/25)",
        [
            sys.executable, "scripts/run_three_way_differential.py",
            "--octoscanner", str(exe),
            "--semgrep", str(SEMGREP_BIN_DIR / "semgrep"),
            "--opengrep", str(OPENGREP_BIN),
        ],
        env=cargo_env(SEMGREP_BIN_DIR),
        timeout=600,
    )


def generate_python_bench_rules(count: int, out_path: Path) -> None:
    """Generates `count` supported-subset Python structural rules for equal-resource benchmarking."""
    templates = [
        ("search-eval", "eval($X)", "Avoid eval"),
        ("search-exec", "exec($X)", "Avoid exec"),
        ("search-os-system", "os.system($X)", "Avoid os.system"),
        ("search-os-popen", "os.popen($X)", "Avoid os.popen"),
        ("search-pickle-loads", "pickle.loads($X)", "Avoid pickle.loads"),
        ("search-pickle-load", "pickle.load($X)", "Avoid pickle.load"),
        ("search-yaml-load", "yaml.load($X)", "Avoid yaml.load"),
        ("search-marshal-loads", "marshal.loads($X)", "Avoid marshal.loads"),
        ("search-subprocess-call", "subprocess.call($X, shell=True)", "Avoid shell=True"),
        ("search-subprocess-run", "subprocess.run($X, shell=True)", "Avoid shell=True"),
        ("search-subprocess-popen", "subprocess.Popen($X, shell=True)", "Avoid shell=True"),
        ("search-subprocess-check", "subprocess.check_output($X, shell=True)", "Avoid shell=True"),
        ("search-md5", "hashlib.md5($X)", "Weak hash MD5"),
        ("search-sha1", "hashlib.sha1($X)", "Weak hash SHA1"),
        ("search-mktemp", "tempfile.mktemp(...)", "Insecure mktemp"),
        ("search-xml-etree", "xml.etree.ElementTree.fromstring($X)", "Untrusted XML"),
        ("search-mark-safe", "mark_safe($X)", "Review mark_safe"),
        ("search-raw-sql", "$QS.raw($X)", "Review raw SQL"),
        ("search-extra-sql", "$QS.extra(...)", "Review QuerySet.extra"),
        ("search-cursor-exec", "cursor.execute($X)", "Review cursor.execute"),
    ]
    lines = ["rules:"]
    for i in range(count):
        base_id, pat, msg = templates[i % len(templates)]
        suffix = f"-{i:03d}"
        lines.extend([
            f"  - id: bench-{base_id}{suffix}",
            "    languages: [python]",
            "    mode: search",
            "    severity: WARNING",
            f"    message: {msg} ({i})",
            f"    pattern: {pat}",
        ])
    out_path.write_text("\n".join(lines) + "\n")


def run_timed_with_rss(cmd: list[str], *, cwd: Path, env: dict[str, str], ok_codes: tuple[int, ...]) -> tuple[float, float]:
    """Runs `cmd` and returns `(wall_seconds, peak_rss_mib)` measured via `os.wait4`."""
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    _, status, ru = os.wait4(proc.pid, 0)
    wall = time.monotonic() - t0
    rc = os.waitstatus_to_exitcode(status)
    stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    if rc not in ok_codes:
        raise RuntimeError(f"benchmark command failed ({rc}): {' '.join(cmd)}\n{stderr[-3000:]}")
    # On Linux `ru_maxrss` is in KiB.
    rss_mib = ru.ru_maxrss / 1024.0
    return wall, rss_mib


def run_django_benchmark(exe: Path, django_dir: Path) -> dict[str, Any]:
    repo_root_resolved = ROOT.resolve()
    dj = django_dir.resolve()
    if dj.is_relative_to(repo_root_resolved):
        raise RuntimeError(f"Django benchmark directory must be outside the git repo: {dj}")

    if not (dj / "django").is_dir():
        print(f"\n==> Cloning django stable/5.1.x into {dj}")
        dj.parent.mkdir(parents=True, exist_ok=True)
        run_step(
            "Clone Django stable/5.1.x",
            ["git", "clone", "--depth", "1", "--branch", "stable/5.1.x", "https://github.com/django/django.git", str(dj)],
            timeout=300,
        )

    semgrep_exe = SEMGREP_BIN_DIR / "semgrep"
    if not semgrep_exe.is_file():
        raise RuntimeError(f"Semgrep executable missing at {semgrep_exe}")

    results: dict[str, Any] = {"django_dir": str(dj), "cold_batch": {}, "watch": {}}
    target = dj / "django"

    with tempfile.TemporaryDirectory(prefix="octo_bench_rules_") as td:
        rdir = Path(td)
        for n_rules in (20, 100):
            rpath = rdir / f"rules_{n_rules}.yaml"
            generate_python_bench_rules(n_rules, rpath)
            for jobs in (1, 4):
                key = f"{n_rules}r_j{jobs}"
                octo_cmd = [str(exe), "scan", "--rules", str(rpath), "--format", "json", "--no-gitignore", "--jobs", str(jobs), str(target)]
                sg_cmd = [
                    str(semgrep_exe), "scan", "--oss-only", "--metrics=off", "--disable-version-check",
                    "--no-git-ignore", "--json", f"--jobs={jobs}", "--config", str(rpath), str(target),
                ]
                octo_env = cargo_env()
                sg_env = cargo_env(SEMGREP_BIN_DIR)
                sg_env["SEMGREP_SEND_METRICS"] = "off"

                print(f"\n==> Cold batch benchmark: {n_rules} rules, --jobs {jobs} (3 runs each)")
                octo_runs = [run_timed_with_rss(octo_cmd, cwd=ROOT, env=octo_env, ok_codes=(0, 1, 3)) for _ in range(3)]
                sg_runs = [run_timed_with_rss(sg_cmd, cwd=ROOT, env=sg_env, ok_codes=(0, 1)) for _ in range(3)]

                octo_med = statistics.median(w for w, _ in octo_runs)
                octo_rss = max(r for _, r in octo_runs)
                sg_med = statistics.median(w for w, _ in sg_runs)
                sg_rss = max(r for _, r in sg_runs)
                ratio = octo_med / sg_med if sg_med > 0 else float("inf")
                passed = ratio <= 1.0 and octo_rss <= 1024.0
                print(f"    octoscanner: median={octo_med:.2f}s peak_rss={octo_rss:.1f} MiB")
                print(f"    semgrep:     median={sg_med:.2f}s peak_rss={sg_rss:.1f} MiB")
                print(f"    ratio: {ratio:.3f}x  pass={passed}")
                results["cold_batch"][key] = {
                    "octoscanner_median_s": round(octo_med, 3),
                    "octoscanner_peak_rss_mib": round(octo_rss, 1),
                    "semgrep_median_s": round(sg_med, 3),
                    "semgrep_peak_rss_mib": round(sg_rss, 1),
                    "ratio_vs_semgrep": round(ratio, 3),
                    "passed": passed,
                }

        # Watch-mode latency benchmark (20 local single-file edits + 10 cross-file signature edits).
        print("\n==> Watch-mode latency benchmark on Django (20 local + 10 cross-file edits)")
        watch_rules = rdir / "watch_rules.yaml"
        watch_rules.write_text(
            """
rules:
  - id: py-django-cmdi
    languages: [python]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: $REQ.GET.get(...)
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
""".lstrip()
        )
        local_file = target / "utils/functional.py"
        xfile_target = target / "utils/safestring.py"
        orig_local = local_file.read_text()
        orig_xfile = xfile_target.read_text()

        proc = subprocess.Popen(
            [str(exe), "watch", "--rules", str(watch_rules), "--format", "json", "--no-gitignore", "--debounce-ms", "10", str(target)],
            cwd=ROOT, env=cargo_env(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        assert proc.stdout is not None
        stderr_lines: list[str] = []

        def drain_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                stderr_lines.append(line)

        t_err = threading.Thread(target=drain_stderr, daemon=True)
        t_err.start()

        def read_cycle(timeout_s: float = 120.0) -> str:
            t_start = time.monotonic()
            line = proc.stdout.readline()  # type: ignore[union-attr]
            if not line:
                raise RuntimeError(f"watch exited early; stderr={''.join(stderr_lines[-30:])}")
            if time.monotonic() - t_start > timeout_s:
                raise RuntimeError("watch cycle timed out")
            json.loads(line)
            return line

        def read_proc_vm_hwm_mib(pid: int) -> float:
            try:
                for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                    if line.startswith("VmHWM:"):
                        return int(line.split()[1]) / 1024.0
            except OSError:
                pass
            return 0.0

        try:
            # Wait for cycle 0 (initial cold index).
            read_cycle(180.0)
            # Let watcher attach settle briefly.
            time.sleep(0.15)

            local_latencies_ms: list[float] = []
            for i in range(20):
                updated = orig_local + f"\n# local_bench_edit_{i}\n"
                t0 = time.monotonic()
                local_file.write_text(updated)
                read_cycle(30.0)
                local_latencies_ms.append((time.monotonic() - t0) * 1000.0)

            xfile_latencies_ms: list[float] = []
            for i in range(10):
                updated = orig_xfile + f"\ndef _octo_bench_sig_{i}(arg_{i}):\n    return arg_{i}\n"
                t0 = time.monotonic()
                xfile_target.write_text(updated)
                read_cycle(30.0)
                xfile_latencies_ms.append((time.monotonic() - t0) * 1000.0)

            watch_rss_mib = read_proc_vm_hwm_mib(proc.pid)
        finally:
            local_file.write_text(orig_local)
            xfile_target.write_text(orig_xfile)
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t_err.join(timeout=2)

        def p95(vals: list[float]) -> float:
            s = sorted(vals)
            idx = max(0, min(len(s) - 1, int(round(0.95 * (len(s) - 1)))))
            return s[idx]

        local_p95 = p95(local_latencies_ms)
        xfile_p95 = p95(xfile_latencies_ms)
        local_med = statistics.median(local_latencies_ms)
        xfile_med = statistics.median(xfile_latencies_ms)
        watch_ok = local_p95 <= 250.0 and xfile_p95 <= 1500.0 and watch_rss_mib <= 1024.0
        print(f"    local edits (20):      median={local_med:.1f}ms p95={local_p95:.1f}ms (budget <= 250 ms)")
        print(f"    cross-file edits (10): median={xfile_med:.1f}ms p95={xfile_p95:.1f}ms (budget <= 1500 ms)")
        print(f"    watch peak VmHWM:      {watch_rss_mib:.1f} MiB (budget <= 1024 MiB) pass={watch_ok}")
        results["watch"] = {
            "local_median_ms": round(local_med, 1),
            "local_p95_ms": round(local_p95, 1),
            "cross_file_median_ms": round(xfile_med, 1),
            "cross_file_p95_ms": round(xfile_p95, 1),
            "peak_vm_hwm_mib": round(watch_rss_mib, 1),
            "passed": watch_ok,
        }

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-only", action="store_true", help="Run CI-safe offline gates only")
    parser.add_argument("--full", action="store_true", help="Run all offline gates + Django benchmarks")
    parser.add_argument("--benchmark-django", type=Path, help="Path to Django checkout (clones if absent; must be outside repo)")
    parser.add_argument("--output-json", type=Path, help="Optional path to write structured summary JSON")
    args = parser.parse_args()

    if not args.offline_only and not args.full and args.benchmark_django is None:
        args.offline_only = True

    summary: dict[str, Any] = {}
    exe = build_release_binary()
    summary["sarif"] = validate_sarif_schema(exe)
    summary["offline"] = check_offline_airgapped(exe)
    summary["licenses"] = check_licenses_and_provenance()
    run_correctness_matrix(exe)

    django_dir = args.benchmark_django or (DEFAULT_DJANGO_DIR if args.full else None)
    if django_dir is not None:
        summary["django_benchmark"] = run_django_benchmark(exe, django_dir)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(summary, indent=2) + "\n")

    failed = False
    if "django_benchmark" in summary:
        cb = summary["django_benchmark"]["cold_batch"]
        for k, v in cb.items():
            if not v["passed"]:
                print(f"BENCHMARK BUDGET MISSED: cold_batch.{k}: {v}", file=sys.stderr)
                failed = True
        if not summary["django_benchmark"]["watch"]["passed"]:
            print(f"BENCHMARK BUDGET MISSED: watch: {summary['django_benchmark']['watch']}", file=sys.stderr)
            failed = True

    print("\n=== RELEASE ACCEPTANCE SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
