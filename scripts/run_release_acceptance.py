#!/usr/bin/env python3
"""Reproducible v1 release acceptance and benchmark harness for Octoscanner (Issue #15).

Modes:
  --offline-only   Run CI-safe offline gates (conformance, octoscanner-only differential,
                   cargo test, cargo-deny, dependency/OSS/differential SHA-256 license audit,
                   OASIS SARIF 2.1.0 schema validation with FormatChecker, and air-gapped
                   4-language offline execution check).
  --full           Run all offline gates + full 3-way differential against pinned Semgrep/OpenGrep
                   + equal-resource full-Django cold-batch and watch-mode benchmarks.
  --benchmark-django <dir>
                   Run Django-scale cold-batch and watch-mode benchmarks using <dir>
                   (cloning pinned Django 5.1.15 if absent; must be outside the git repo).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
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
BASELINES_PATH = ROOT / "tests/conformance/reference/baselines.json"
DEFAULT_REF_TOOLS = Path(
    os.environ.get("OCTO_REF_TOOLS_DIR", "/home/agent/.local/share/octo-ref-tools")
)
DEFAULT_DJANGO_DIR = Path("/tmp/django-release-bench")
DJANGO_TAG = "5.1.15"
DJANGO_COMMIT = "6ef1f6fbe33e9882f82dae026b527800ecb78c36"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cargo_env(extra_path: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    parts = [str(Path.home() / ".cargo/bin")]
    if extra_path is not None:
        parts.insert(0, str(extra_path))
    parts.append(env.get("PATH", ""))
    env["PATH"] = ":".join(p for p in parts if p)
    return env


def isolated_semgrep_env(semgrep_bin: Path, tmp_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEMGREP_")}
    xdg = tmp_home / "xdg"
    xdg.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(tmp_home)
    env["XDG_CONFIG_HOME"] = str(xdg)
    env["SEMGREP_SETTINGS_FILE"] = str(xdg / "semgrep_settings.yml")
    env["SEMGREP_SEND_METRICS"] = "off"
    env["PATH"] = f"{semgrep_bin.parent}:{env.get('PATH', '')}"
    return env


def run_step(
    label: str,
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    ok_codes: tuple[int, ...] = (0,),
    timeout: int = 900,
) -> subprocess.CompletedProcess[str]:
    print(f"\n==> {label}")
    print("    cmd:", " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout, check=False
    )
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
    run_step(
        "Build release octoscanner binary",
        ["cargo", "build", "--release", "-p", "octo-cli"],
        env=cargo_env(),
    )
    exe = ROOT / "target/release/octoscanner"
    if not exe.is_file():
        raise RuntimeError(f"release binary missing at {exe}")
    return exe


def validate_sarif_schema(exe: Path, sarif_schema: Path, schema_py: Path) -> dict[str, Any]:
    if not sarif_schema.is_file():
        raise RuntimeError(
            f"OASIS SARIF 2.1.0 schema missing at {sarif_schema}; "
            "download from https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
        )
    if not schema_py.is_file():
        raise RuntimeError(f"jsonschema Python interpreter missing at {schema_py}")

    print("\n==> Official OASIS SARIF 2.1.0 schema validation (FormatChecker; clean + 4-lang degraded)")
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
        (src / "go_helper.go").write_text(
            'package main\nimport "os/exec"\nfunc runGo(c string) { _ = exec.Command("sh", "-c", c) }\n'
        )
        (src / "go_main.go").write_text(
            'package main\nimport "net/http"\nfunc h(r *http.Request) { runGo(r.URL.Query().Get("c")) }\n'
        )
        (src / "c_helper.h").write_text("void run_c(const char *s);\n")
        (src / "c_helper.c").write_text(
            '#include <stdlib.h>\n#include "c_helper.h"\nvoid run_c(const char *s) { system(s); }\n'
        )
        (src / "c_main.c").write_text(
            '#include <stdlib.h>\n#include "c_helper.h"\nint main(void) { run_c(getenv("X")); return 0; }\n'
        )
        (src / "cpp_helper.hpp").write_text("void run_cpp(const char *s);\n")
        (src / "cpp_helper.cpp").write_text(
            '#include <cstdlib>\n#include "cpp_helper.hpp"\nvoid run_cpp(const char *s) { system(s); }\n'
        )
        (src / "cpp_main.cpp").write_text(
            '#include <cstdlib>\n#include "cpp_helper.hpp"\nint f() { run_cpp(getenv("X")); return 0; }\n'
        )
        (src / "broken.c").write_text("int broken( {\n")

        clean_src = tmp / "clean"
        clean_src.mkdir()
        (clean_src / "ok.py").write_text("x = 1\n")

        cases = [
            ("clean", (0,), True, [str(exe), "scan", "--rules", str(rules), "--format", "sarif", str(clean_src)]),
            ("default", (1,), False, [str(exe), "scan", "--rules", str(rules), "--format", "sarif", "--python-root", str(src), str(src)]),
            ("verbose-incomplete", (1,), False, [str(exe), "scan", "--rules", str(rules), "--format", "sarif", "--verbose-incomplete", "--python-root", str(src), str(src)]),
        ]
        sarif_files: list[str] = []
        stats: dict[str, Any] = {}
        for name, ok_codes, expect_ok, cmd in cases:
            out_path = tmp / f"{name}.sarif"
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
            if proc.returncode not in ok_codes:
                raise RuntimeError(f"SARIF scan ({name}) exited {proc.returncode}, expected {ok_codes}: {proc.stderr}")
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
            if stats[name]["executionSuccessful"] is not expect_ok:
                raise RuntimeError(f"SARIF {name} executionSuccessful mismatch: {stats[name]}")
            if not expect_ok:
                if stats[name]["results"] != 4 or stats[name]["codeFlows"] != 4:
                    raise RuntimeError(f"expected 4 findings + 4 codeFlows in {name}, got {stats[name]}")
                if stats[name]["notifications"] <= 0:
                    raise RuntimeError(f"expected >0 notifications in {name}, got {stats[name]}")

        if stats["verbose-incomplete"]["notifications"] <= stats["default"]["notifications"]:
            raise RuntimeError(
                f"expected verbose-incomplete notifications > default: {stats}"
            )

        validator = tmp / "validate.py"
        validator.write_text(
            """
import json, sys
from pathlib import Path
from jsonschema import Draft7Validator, FormatChecker

schema = json.loads(Path(sys.argv[1]).read_text())
validator = Draft7Validator(schema, format_checker=FormatChecker())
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
            [str(schema_py), str(validator), str(sarif_schema), *sarif_files],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if vproc.returncode != 0:
            raise RuntimeError(f"OASIS SARIF 2.1.0 schema validation failed:\n{vproc.stderr}")
    print(f"OK: validated against OASIS SARIF 2.1.0 schema with FormatChecker ({stats})")
    return stats


def check_offline_airgapped(exe: Path) -> dict[str, Any]:
    print("\n==> Air-gapped offline execution check (validate-rules, 4-language taint scan, watch)")
    with tempfile.TemporaryDirectory(prefix="octo_offline_") as td:
        tmp = Path(td)
        rules = tmp / "rules.yaml"
        rules.write_text(
            """
rules:
  - id: py-taint
    languages: [python]
    mode: taint
    severity: ERROR
    message: py taint
    pattern-sources: [{ pattern: get_input() }]
    pattern-sinks: [{ pattern: os.system($CMD), exact: true }]
  - id: go-taint
    languages: [go]
    mode: taint
    severity: ERROR
    message: go taint
    pattern-sources: [{ pattern: $R.URL.Query().Get(...) }]
    pattern-sinks: [{ pattern: exec.Command(...) }]
  - id: c-taint
    languages: [c]
    mode: taint
    severity: ERROR
    message: c taint
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks: [{ pattern: system($CMD), exact: true }]
  - id: cpp-taint
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: cpp taint
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks: [{ pattern: system($CMD), exact: true }]
""".lstrip()
        )
        src = tmp / "src"
        src.mkdir()
        (src / "go.mod").write_text("module example.com/off\ngo 1.24\n")
        (src / "compile_flags.txt").write_text("-I.\n")
        (src / "a.py").write_text("import os\ndef f():\n    os.system(get_input())\n")
        (src / "a.go").write_text('package main\nimport ("net/http"; "os/exec")\nfunc f(r *http.Request) { _ = exec.Command(r.URL.Query().Get("c")) }\n')
        (src / "a.c").write_text('#include <stdlib.h>\nint f(void) { return system(getenv("C")); }\n')
        (src / "a.cpp").write_text('#include <cstdlib>\nint g() { return system(getenv("C")); }\n')

        has_unshare = False
        if shutil.which("unshare"):
            has_unshare = subprocess.run(["unshare", "-r", "-n", "true"], capture_output=True, check=False).returncode == 0
        has_strace = shutil.which("strace") is not None
        if not has_unshare and not has_strace:
            raise RuntimeError("neither `unshare -r -n` nor `strace` is available for offline verification")

        methods = []
        if has_unshare:
            methods.append("unshare -r -n")
        if has_strace:
            methods.append("strace -f -e trace=network")

        net_tokens = ("AF_INET", "AF_INET6", "connect(", "sendto(", "sendmsg(")
        commands = [
            ("validate-rules", [str(exe), "validate-rules", "--rules", str(rules)], (0,)),
            ("scan-4lang-taint", [str(exe), "scan", "--rules", str(rules), "--format", "json", str(src)], (1,)),
            ("watch-4lang-taint", [str(exe), "watch", "--rules", str(rules), "--format", "json", "--timeout", "0.4", str(src)], (0,)),
        ]
        for label, inner, ok_codes in commands:
            cmd = list(inner)
            trace_file = tmp / f"{label}.strace"
            if has_strace:
                cmd = ["strace", "-f", "-e", "trace=network", "-o", str(trace_file), *cmd]
            if has_unshare:
                cmd = ["unshare", "-r", "-n", *cmd]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
            if p.returncode not in ok_codes:
                raise RuntimeError(f"air-gapped {label} failed ({p.returncode}): {p.stderr[-2000:]}")
            if has_strace:
                trace = trace_file.read_text(errors="replace")
                for line in trace.splitlines():
                    if any(tok in line for tok in net_tokens):
                        raise RuntimeError(f"unexpected network syscall in {label}: {line}")

    mode = " + ".join(methods)
    print(f"OK: zero network calls across validate-rules, 4-lang taint scan, and watch ({mode})")
    return {"method": mode, "passed": True}


def check_licenses_and_provenance(cargo_deny_bin: Path) -> dict[str, Any]:
    run_step("cargo-deny check licenses bans", [str(cargo_deny_bin), "check", "licenses", "bans"], env=cargo_env())
    run_step("check_dependency_licenses.py", [sys.executable, "scripts/check_dependency_licenses.py"])

    print("\n==> OSS fixture SHA-256 provenance, differential licenses & semgrep-rules isolation audit")
    diff_manifest = json.loads((ROOT / "tests/differential/manifest.json").read_text())
    checked_licenses = 0
    for name, entry in sorted(diff_manifest["targets"].items()):
        lf = entry.get("license_file")
        if lf:
            p = ROOT / lf
            if not p.is_file():
                raise RuntimeError(f"missing license file for targets.{name}: {lf}")
            checked_licenses += 1

    oss_dir = ROOT / "tests/fixtures/python/oss"
    oss_manifest = json.loads((oss_dir / "manifest.json").read_text())
    checked_digests = 0
    if sha256_file(oss_dir / oss_manifest["rules_file"]) != oss_manifest["rules_sha256"]:
        raise RuntimeError("SHA-256 mismatch for tests/fixtures/python/oss rules_file")
    checked_digests += 1
    for name, up in sorted(oss_manifest["upstreams"].items()):
        lp = oss_dir / up["license_file"]
        if not lp.is_file():
            raise RuntimeError(f"missing OSS upstream license for {name}: {lp}")
        if sha256_file(lp) != up["license_sha256"]:
            raise RuntimeError(f"SHA-256 mismatch for OSS upstream license {lp}")
        checked_licenses += 1
        checked_digests += 1
    for case in oss_manifest["cases"]:
        cp = oss_dir / case["file"]
        if not cp.is_file():
            raise RuntimeError(f"missing OSS fixture file: {cp}")
        if sha256_file(cp) != case["sha256"]:
            raise RuntimeError(f"SHA-256 mismatch for OSS fixture {cp}")
        checked_digests += 1

    for p in (ROOT / "crates").rglob("*"):
        if p.is_file() and "semgrep-rules" in p.read_text(errors="ignore"):
            raise RuntimeError(f"found forbidden semgrep-rules reference in crate source: {p}")

    print(f"OK: {checked_licenses} license files & {checked_digests} OSS SHA-256 digests intact; zero semgrep-rules in crates/")
    return {
        "license_files_verified": checked_licenses,
        "oss_sha256_verified": checked_digests,
        "semgrep_rules_in_crates": False,
    }


def run_correctness_matrix(exe: Path, *, offline_only: bool, semgrep_bin: Path, opengrep_bin: Path) -> None:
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
    if offline_only:
        run_step(
            "Differential harness (--octoscanner-only)",
            [sys.executable, "scripts/run_three_way_differential.py", "--octoscanner", str(exe), "--octoscanner-only"],
            timeout=600,
        )
    else:
        run_step(
            "Three-way differential (25/25)",
            [
                sys.executable, "scripts/run_three_way_differential.py",
                "--octoscanner", str(exe),
                "--semgrep", str(semgrep_bin),
                "--opengrep", str(opengrep_bin),
            ],
            env=cargo_env(semgrep_bin.parent),
            timeout=600,
        )


def _distinct_python_rules() -> list[tuple[str, str, list[str]]]:
    """Returns 100 distinct realistic Python rules (search, multi-clause conjunctions, and taint)."""
    rules: list[tuple[str, str, list[str]]] = []

    def add_search(rid: str, msg: str, pat: str) -> None:
        rules.append((rid, msg, ["mode: search", f"pattern: {pat}"]))

    def add_patterns(rid: str, msg: str, clauses: list[str]) -> None:
        body = ["mode: search", "patterns:"] + [f"  - {c}" for c in clauses]
        rules.append((rid, msg, body))

    def add_taint(rid: str, msg: str, src: str, san: str, sink: str, focus: str) -> None:
        rules.append((
            rid,
            msg,
            [
                "mode: taint",
                "pattern-sources:",
                f"  - pattern: {src}",
                "pattern-sanitizers:",
                f"  - pattern: {san}",
                "pattern-sinks:",
                "  - patterns:",
                f"      - pattern: {sink}",
                f"      - focus-metavariable: {focus}",
            ],
        ))

    # 1..20: Core search + conjunction + taint pack (used as the 20-rule pack AND first 20 of 100).
    core_taints = [
        ("taint-req-get-os-system", "Request GET to os.system", "$R.GET.get(...)", "shlex.quote($X)", "os.system($C)", "$C"),
        ("taint-req-post-popen", "Request POST to os.popen", "$R.POST.get(...)", "shlex.quote($X)", "os.popen($C)", "$C"),
        ("taint-req-get-subproc-call", "Request GET to subprocess.call", "$R.GET.get(...)", "shlex.quote($X)", "subprocess.call($C, shell=True)", "$C"),
        ("taint-req-post-subproc-run", "Request POST to subprocess.run", "$R.POST.get(...)", "shlex.quote($X)", "subprocess.run($C, shell=True)", "$C"),
        ("taint-req-get-sql-raw", "Request GET to QuerySet.raw", "$R.GET.get(...)", "escape_sql($X)", "$QS.raw($Q)", "$Q"),
        ("taint-req-post-cursor-exec", "Request POST to cursor.execute", "$R.POST.get(...)", "escape_sql($X)", "cursor.execute($Q)", "$Q"),
        ("taint-req-get-open-path", "Request GET to open()", "$R.GET.get(...)", "os.path.basename($X)", "open($P)", "$P"),
        ("taint-req-post-eval", "Request POST to eval()", "$R.POST.get(...)", "ast.literal_eval($X)", "eval($E)", "$E"),
    ]
    for args in core_taints:
        add_taint(*args)

    core_conjunctions = [
        ("conj-subproc-popen-shell", "subprocess.Popen with shell=True", ["pattern: subprocess.Popen($CMD, ..., shell=True, ...)", "pattern-not: subprocess.Popen(\"...\")"]),
        ("conj-yaml-load-unsafe", "yaml.load without SafeLoader", ["pattern: yaml.load($DATA)", "pattern-not: yaml.load($DATA, Loader=yaml.SafeLoader)"]),
        ("conj-django-mark-safe-fmt", "mark_safe on formatted string", ["pattern: mark_safe($S)", "pattern-not: mark_safe(\"...\")"]),
        ("conj-cursor-execute-fstring", "cursor.execute inside view", ["pattern-inside: |\n          def $VIEW(request, ...):\n            ...", "pattern: cursor.execute($Q)", "pattern-not: cursor.execute($Q, $PARAMS)"]),
        ("conj-pickle-loads-not-const", "pickle.loads on variable", ["pattern: pickle.loads($X)", "pattern-not: pickle.loads(b\"...\")"]),
        ("conj-xml-parse-untrusted", "xml.etree parse call", ["pattern: ET.fromstring($X)", "pattern-not: ET.fromstring(\"...\")"]),
    ]
    for args in core_conjunctions:
        add_patterns(*args)

    core_searches = [
        ("search-builtin-eval", "Builtin eval()", "eval($X)"),
        ("search-builtin-exec", "Builtin exec()", "exec($X)"),
        ("search-os-system", "os.system()", "os.system($X)"),
        ("search-marshal-loads", "marshal.loads()", "marshal.loads($X)"),
        ("search-hashlib-md5", "hashlib.md5()", "hashlib.md5($X)"),
        ("search-tempfile-mktemp", "tempfile.mktemp()", "tempfile.mktemp(...)"),
    ]
    for args in core_searches:
        add_search(*args)

    # 21..100: 80 additional distinct Python security/audit rules.
    extra_calls = [
        ("os.popen", "os.popen($X)"), ("os.execv", "os.execv($P, $A)"), ("os.execl", "os.execl($P, ...)"),
        ("os.spawnl", "os.spawnl($M, $P, ...)"), ("os.spawnv", "os.spawnv($M, $P, $A)"),
        ("os.startfile", "os.startfile($P)"), ("os.chmod", "os.chmod($P, $M)"),
        ("os.chown", "os.chown($P, $U, $G)"), ("os.symlink", "os.symlink($S, $D)"),
        ("os.link", "os.link($S, $D)"), ("os.remove", "os.remove($P)"),
        ("os.unlink", "os.unlink($P)"), ("os.rmdir", "os.rmdir($P)"),
        ("os.makedirs", "os.makedirs($P, ...)"), ("os.putenv", "os.putenv($K, $V)"),
        ("subprocess.check_output", "subprocess.check_output($C, ...)"),
        ("subprocess.check_call", "subprocess.check_call($C, ...)"),
        ("subprocess.getoutput", "subprocess.getoutput($C)"),
        ("subprocess.getstatusoutput", "subprocess.getstatusoutput($C)"),
        ("pickle.load", "pickle.load($F)"), ("pickle.Unpickler", "pickle.Unpickler($F)"),
        ("cPickle.loads", "cPickle.loads($X)"), ("cPickle.load", "cPickle.load($F)"),
        ("dill.loads", "dill.loads($X)"), ("shelve.open", "shelve.open($P)"),
        ("marshal.load", "marshal.load($F)"), ("yaml.unsafe_load", "yaml.unsafe_load($X)"),
        ("yaml.full_load", "yaml.full_load($X)"), ("yaml.load_all", "yaml.load_all($X)"),
        ("hashlib.sha1", "hashlib.sha1($X)"), ("hashlib.new", "hashlib.new($ALG, ...)"),
        ("random.random", "random.random()"), ("random.randint", "random.randint($A, $B)"),
        ("random.choice", "random.choice($S)"), ("random.randrange", "random.randrange(...)"),
        ("ssl.wrap_socket", "ssl.wrap_socket($S, ...)"),
        ("ssl._create_unverified_context", "ssl._create_unverified_context()"),
        ("urllib.urlopen", "urllib.request.urlopen($U, ...)"),
        ("requests.get", "requests.get($U, ...)"), ("requests.post", "requests.post($U, ...)"),
        ("requests.put", "requests.put($U, ...)"), ("requests.delete", "requests.delete($U, ...)"),
        ("http.HTTPConnection", "http.client.HTTPConnection($H, ...)"),
        ("ftplib.FTP", "ftplib.FTP($H, ...)"), ("telnetlib.Telnet", "telnetlib.Telnet($H, ...)"),
        ("smtplib.SMTP", "smtplib.SMTP($H, ...)"), ("sqlite3.connect", "sqlite3.connect($D, ...)"),
        ("psycopg2.connect", "psycopg2.connect(...)"), ("tarfile.open", "tarfile.open($P, ...)"),
        ("zipfile.ZipFile", "zipfile.ZipFile($P, ...)"), ("shutil.rmtree", "shutil.rmtree($P, ...)"),
        ("shutil.copy", "shutil.copy($S, $D)"), ("shutil.move", "shutil.move($S, $D)"),
        ("codecs.open", "codecs.open($P, ...)"), ("importlib.import_module", "importlib.import_module($M)"),
        ("builtins.__import__", "__import__($M, ...)"), ("getattr-call", "getattr($O, $N)"),
        ("setattr-call", "setattr($O, $N, $V)"), ("delattr-call", "delattr($O, $N)"),
        ("compile-call", "compile($SRC, $FN, $M)"), ("input-call", "input($P)"),
        ("logging.warning", "logging.warning($M, ...)"), ("logging.error", "logging.error($M, ...)"),
        ("warnings.warn", "warnings.warn($M, ...)"), ("json.loads", "json.loads($S)"),
        ("json.load", "json.load($F)"), ("base64.b64decode", "base64.b64decode($S)"),
        ("base64.b64encode", "base64.b64encode($S)"), ("hmac.new", "hmac.new($K, ...)"),
        ("secrets.token_hex", "secrets.token_hex($N)"), ("re.compile", "re.compile($P, ...)"),
        ("re.match", "re.match($P, $S)"), ("re.search", "re.search($P, $S)"),
        ("re.sub", "re.sub($P, $R, $S)"), ("pathlib.Path", "Path($P)"),
        ("django.escape", "escape($X)"), ("django.format_html", "format_html($F, ...)"),
        ("django.raw", "$QS.raw($Q)"), ("django.extra", "$QS.extra(...)"),
        ("django.cursor", "connection.cursor()"),
    ]
    for name, pat in extra_calls:
        slug = name.replace(".", "-").replace("_", "-").lower()
        add_search(f"audit-{slug}", f"Audit call {name}", pat)

    assert len(rules) == 100, f"expected 100 distinct rules, got {len(rules)}"
    ids = [r[0] for r in rules]
    assert len(set(ids)) == 100, "duplicate rule IDs generated"
    return rules


def write_python_bench_rules(count: int, out_path: Path) -> None:
    selected = _distinct_python_rules()[:count]
    lines = ["rules:"]
    for rid, msg, body in selected:
        lines.append(f"  - id: {rid}")
        lines.append("    languages: [python]")
        lines.append("    severity: WARNING")
        lines.append(f"    message: {msg}")
        for line in body:
            lines.append(f"    {line}")
    out_path.write_text("\n".join(lines) + "\n")


def run_timed_with_rss(
    cmd: list[str], *, cwd: Path, env: dict[str, str], ok_codes: tuple[int, ...]
) -> tuple[float, float]:
    """Runs `cmd` and returns `(wall_seconds, peak_rss_mib)` via `os.wait4`, draining stderr to a temp file."""
    with tempfile.TemporaryFile() as err_file:
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=err_file)
        _, status, ru = os.wait4(proc.pid, 0)
        wall = time.monotonic() - t0
        rc = os.waitstatus_to_exitcode(status)
        if rc not in ok_codes:
            err_file.seek(0)
            stderr = err_file.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"benchmark command failed ({rc}): {' '.join(cmd)}\n{stderr[-3000:]}")
        return wall, ru.ru_maxrss / 1024.0


def count_py_files_and_loc(root: Path) -> tuple[int, int]:
    files = 0
    loc = 0
    for p in root.rglob("*.py"):
        if ".git" in p.parts or p.is_dir():
            continue
        files += 1
        with p.open("rb") as fh:
            loc += sum(1 for _ in fh)
    return files, loc


def run_django_benchmark(exe: Path, django_dir: Path, semgrep_bin: Path) -> dict[str, Any]:
    repo_root_resolved = ROOT.resolve()
    dj = django_dir.resolve()
    if dj.is_relative_to(repo_root_resolved):
        raise RuntimeError(f"Django benchmark directory must be outside the git repo: {dj}")

    if not (dj / "django").is_dir():
        dj.parent.mkdir(parents=True, exist_ok=True)
        run_step(
            f"Clone pinned Django {DJANGO_TAG}",
            ["git", "clone", "--depth", "1", "--branch", DJANGO_TAG, "https://github.com/django/django.git", str(dj)],
            timeout=300,
        )
    rev = subprocess.run(["git", "-C", str(dj), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if rev != DJANGO_COMMIT:
        print(f"note: Django checkout HEAD is {rev} (expected pinned {DJANGO_TAG} = {DJANGO_COMMIT})")

    baselines = json.loads(BASELINES_PATH.read_text())
    pinned_sg_ver = baselines["semgrep"]["version"]
    if not semgrep_bin.is_file():
        raise RuntimeError(f"Semgrep executable missing at {semgrep_bin}")

    py_files, py_loc = count_py_files_and_loc(dj)
    print(f"\n==> Full Django target: {dj} ({py_files} .py files, {py_loc} LOC)")

    default_jobs = os.cpu_count() or 1
    job_configs = [1, default_jobs] if default_jobs > 1 else [1]
    results: dict[str, Any] = {
        "django_dir": str(dj),
        "django_tag": DJANGO_TAG,
        "django_commit": rev,
        "py_files": py_files,
        "py_loc": py_loc,
        "semgrep_version": pinned_sg_ver,
        "cold_batch": {},
        "watch": {},
    }

    with tempfile.TemporaryDirectory(prefix="octo_bench_") as td:
        tmp = Path(td)
        sg_home = tmp / "sg_home"
        sg_home.mkdir()
        sg_env = isolated_semgrep_env(semgrep_bin, sg_home)
        octo_env = cargo_env()

        # Verify pinned Semgrep CLI version.
        sg_ver_out = subprocess.run(
            [str(semgrep_bin), "--version"], env=sg_env, capture_output=True, text=True, check=True
        ).stdout.strip()
        if sg_ver_out != pinned_sg_ver:
            raise RuntimeError(f"pinned Semgrep mismatch: expected {pinned_sg_ver}, got {sg_ver_out!r}")

        for n_rules in (20, 100):
            rpath = tmp / f"rules_{n_rules}.yaml"
            write_python_bench_rules(n_rules, rpath)

            # Verify Semgrep JSON output version matches pinned baseline.
            sg_check = subprocess.run(
                [
                    str(semgrep_bin), "scan", *baselines["semgrep"]["engine_flags"],
                    "--disable-version-check", "--no-git-ignore", "--json", "--jobs=1",
                    "--config", str(rpath), str(dj / "django/utils/safestring.py"),
                ],
                cwd=ROOT, env=sg_env, capture_output=True, text=True, timeout=60, check=True,
            )
            sg_json_ver = json.loads(sg_check.stdout).get("version")
            if sg_json_ver != pinned_sg_ver:
                raise RuntimeError(f"Semgrep JSON version mismatch: expected {pinned_sg_ver}, got {sg_json_ver!r}")

            for jobs in job_configs:
                key = f"{n_rules}r_j{jobs}"
                octo_cmd = [
                    str(exe), "scan", "--rules", str(rpath), "--format", "json",
                    "--no-gitignore", "--jobs", str(jobs), str(dj),
                ]
                sg_cmd = [
                    str(semgrep_bin), "scan", *baselines["semgrep"]["engine_flags"],
                    "--disable-version-check", "--no-git-ignore", "--json",
                    f"--jobs={jobs}", "--config", str(rpath), str(dj),
                ]
                print(f"\n==> Cold batch (full Django, {n_rules} distinct rules, --jobs {jobs}, interleaved ×3)")
                octo_runs: list[tuple[float, float]] = []
                sg_runs: list[tuple[float, float]] = []
                for _ in range(3):
                    octo_runs.append(run_timed_with_rss(octo_cmd, cwd=ROOT, env=octo_env, ok_codes=(0, 1)))
                    sg_runs.append(run_timed_with_rss(sg_cmd, cwd=ROOT, env=sg_env, ok_codes=(0, 1)))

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

        # Watch-mode latency benchmark on FULL Django with default --debounce-ms 100 and realistic rules.
        print("\n==> Watch-mode latency benchmark (full Django, 20 distinct rules, default --debounce-ms 100)")
        watch_rules = tmp / "watch_rules_20.yaml"
        write_python_bench_rules(20, watch_rules)

        local_file = dj / "django/utils/functional.py"
        xfile_target = dj / "django/utils/safestring.py"
        orig_local = local_file.read_text()
        orig_xfile = xfile_target.read_text()

        # Verify real anchors exist for real code edits (not comments!).
        local_anchor = "def new_method_proxy(func):"
        xfile_anchor = "def mark_safe(s):"
        if local_anchor not in orig_local:
            raise RuntimeError(f"missing local anchor `{local_anchor}` in {local_file}")
        if xfile_anchor not in orig_xfile:
            raise RuntimeError(f"missing cross-file anchor `{xfile_anchor}` in {xfile_target}")

        proc = subprocess.Popen(
            [
                str(exe), "watch", "--rules", str(watch_rules),
                "--format", "json", "--no-gitignore", "--debounce-ms", "100", str(dj),
            ],
            cwd=ROOT, env=octo_env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        )
        assert proc.stdout is not None
        stderr_lines: list[str] = []

        def drain_stderr() -> None:
            assert proc.stderr is not None
            for raw in proc.stderr:
                stderr_lines.append(raw.decode("utf-8", errors="replace"))

        t_err = threading.Thread(target=drain_stderr, daemon=True)
        t_err.start()

        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        stdout_buf = bytearray()

        def read_cycle(timeout_s: float) -> str:
            deadline = time.monotonic() + timeout_s
            # A report has many megabytes: look for its end only in what is new, or the search
            # counts as time of the scanner.
            searched = 0
            while True:
                nl = stdout_buf.find(b"\n", searched)
                searched = len(stdout_buf)
                if nl != -1:
                    raw = bytes(stdout_buf[:nl])
                    del stdout_buf[: nl + 1]
                    searched = 0
                    if not raw.strip():
                        continue
                    line = raw.decode("utf-8")
                    return line
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise RuntimeError(
                        f"watch cycle timed out after {timeout_s}s; stderr={''.join(stderr_lines[-30:])}"
                    )
                events = sel.select(timeout=rem)
                if not events:
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)  # type: ignore[union-attr]
                if not chunk:
                    raise RuntimeError(f"watch exited early; stderr={''.join(stderr_lines[-30:])}")
                stdout_buf.extend(chunk)

        def read_proc_vm_hwm_mib(pid: int) -> float:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
            return 0.0

        try:
            read_cycle(180.0)
            time.sleep(0.2)

            local_latencies_ms: list[float] = []
            for i in range(20):
                updated = orig_local.replace(
                    local_anchor,
                    f"{local_anchor}\n    _octo_local_tmp = {i}",
                    1,
                )
                t0 = time.monotonic()
                local_file.write_text(updated)
                raw_line = read_cycle(30.0)
                local_latencies_ms.append((time.monotonic() - t0) * 1000.0)
                json.loads(raw_line)

            xfile_latencies_ms: list[float] = []
            for i in range(10):
                updated = orig_xfile.replace(
                    xfile_anchor,
                    f"def mark_safe(s, _octo_sig_{i}=None):",
                    1,
                )
                t0 = time.monotonic()
                xfile_target.write_text(updated)
                raw_line = read_cycle(30.0)
                xfile_latencies_ms.append((time.monotonic() - t0) * 1000.0)
                json.loads(raw_line)

            watch_rss_mib = read_proc_vm_hwm_mib(proc.pid)
        finally:
            sel.close()
            local_file.write_text(orig_local)
            xfile_target.write_text(orig_xfile)
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t_err.join(timeout=2)

        if watch_rss_mib <= 0.0:
            raise RuntimeError("failed to read non-zero VmHWM RSS for watch process")

        def p95(vals: list[float]) -> float:
            s = sorted(vals)
            idx = max(0, min(len(s) - 1, int(round(0.95 * (len(s) - 1)))))
            return s[idx]

        local_p95 = p95(local_latencies_ms)
        xfile_p95 = p95(xfile_latencies_ms)
        local_med = statistics.median(local_latencies_ms)
        xfile_med = statistics.median(xfile_latencies_ms)
        watch_ok = local_p95 <= 250.0 and xfile_p95 <= 1500.0 and watch_rss_mib <= 1024.0
        print(f"    local code edits (20):      median={local_med:.1f}ms p95={local_p95:.1f}ms (budget <= 250 ms)")
        print(f"    cross-file sig edits (10):  median={xfile_med:.1f}ms p95={xfile_p95:.1f}ms (budget <= 1500 ms)")
        print(f"    watch peak VmHWM:           {watch_rss_mib:.1f} MiB (budget <= 1024 MiB) pass={watch_ok}")
        results["watch"] = {
            "debounce_ms": 100,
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
    parser.add_argument("--full", action="store_true", help="Run all offline gates + 3-way diff + Django benchmarks")
    parser.add_argument("--benchmark-django", type=Path, help="Path to Django checkout (clones pinned 5.1.15 if absent)")
    parser.add_argument("--semgrep", type=Path, default=DEFAULT_REF_TOOLS / "venv-semgrep-1.178.0/bin/semgrep")
    parser.add_argument("--opengrep", type=Path, default=DEFAULT_REF_TOOLS / "bin/opengrep")
    parser.add_argument("--cargo-deny", type=Path)
    parser.add_argument("--sarif-schema", type=Path, default=DEFAULT_REF_TOOLS / "sarif-schema-2.1.0.json")
    parser.add_argument("--schema-python", type=Path, default=DEFAULT_REF_TOOLS / "venv-semgrep-1.178.0/bin/python")
    parser.add_argument("--output-json", type=Path, help="Optional path to write structured summary JSON")
    args = parser.parse_args()

    if not args.offline_only and not args.full and args.benchmark_django is None:
        args.offline_only = True

    cargo_deny_bin = args.cargo_deny
    if cargo_deny_bin is None:
        candidate = DEFAULT_REF_TOOLS / "bin/cargo-deny"
        which_deny = shutil.which("cargo-deny")
        cargo_deny_bin = candidate if candidate.is_file() else (Path(which_deny) if which_deny else candidate)

    schema_py = args.schema_python if args.schema_python.is_file() else Path(sys.executable)

    summary: dict[str, Any] = {}
    exe = build_release_binary()
    summary["sarif"] = validate_sarif_schema(exe, args.sarif_schema, schema_py)
    summary["offline"] = check_offline_airgapped(exe)
    summary["licenses"] = check_licenses_and_provenance(cargo_deny_bin)
    run_correctness_matrix(exe, offline_only=args.offline_only and not args.full, semgrep_bin=args.semgrep, opengrep_bin=args.opengrep)

    django_dir = args.benchmark_django or (DEFAULT_DJANGO_DIR if args.full else None)
    if django_dir is not None:
        summary["django_benchmark"] = run_django_benchmark(exe, django_dir, args.semgrep)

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
