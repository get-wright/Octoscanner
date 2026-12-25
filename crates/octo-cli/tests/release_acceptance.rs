//! Full v1 release acceptance integration tests (Ticket 14 / GitHub Issue #15):
//!
//! 1. Multi-language watch-vs-batch equivalence across Python, Go, C, and C++
//!    (including `go.mod`/build-tag edits, C/C++ header `#define` & `compile_commands.json`
//!    edits, local header shadowing of `-I` headers, atomic renames, and forced
//!    `heavy_budget_bytes = 0` cache eviction), asserting **byte-for-byte identical JSON**
//!    against fresh cold `octoscanner scan`.
//! 2. Paired vulnerable & safe cases across all four v1 core vulnerability classes
//!    (command injection, SQL injection, path traversal, unsafe C/C++ format-string /
//!    memory-copy sinks) plus explicit HTML-escape context isolation.
//! 3. Four-language `--jobs 1` vs `--jobs 4` byte-for-byte JSON `1.0` and OASIS SARIF 2.1.0
//!    determinism, ADR 0003 exit codes `0`/`1`/`2`/`3` + `--strict-complete`, and graceful
//!    `SIGTERM` cancellation without truncated JSON/SARIF output.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{CacheConfig, EngineConfig, WatchEvent, WorkspaceEngine, WorkspaceSource};
use octo_core::{ExitCode, IncompleteCode, ScanReport, render_json};
use octo_match::RuleSource;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octo_v1_accept_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let canon = fs::canonicalize(&dir).unwrap_or(dir);
        Self(canon)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn rename(&self, from: &str, to: &str) {
        let dest = self.0.join(to);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::rename(self.0.join(from), dest).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Filesystem-backed `WorkspaceSource` matching `octoscanner watch` for C/C++ tests
/// whose `compile_commands.json` references real directories on disk.
struct DiskSource {
    root: PathBuf,
}

impl DiskSource {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    fn collect_recursive(base: &Path, cur: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                Self::collect_recursive(base, &p, out);
            } else if p.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

impl WorkspaceSource for DiskSource {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        let abs = self.root.join(rel_path);
        let meta = fs::metadata(&abs).map_err(|e| e.to_string())?;
        if meta.len() > max_bytes {
            return Ok(None);
        }
        fs::read_to_string(&abs)
            .map(|s| Some(Arc::<str>::from(s)))
            .map_err(|e| e.to_string())
    }

    fn list_files(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        Self::collect_recursive(&self.root, &self.root, &mut out);
        out.sort();
        Ok(out)
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        if rel_path.is_empty() {
            return true;
        }
        self.root.join(rel_path).exists()
    }

    fn root_dir(&self) -> &Path {
        &self.root
    }
}

fn render_report_bytes(report: &ScanReport) -> Vec<u8> {
    let mut buf = Vec::new();
    render_json(report, &mut buf).unwrap();
    buf
}

fn cold_scan_dir(
    target_dir: &Path,
    rules_yaml: &str,
    extra_args: &[&str],
) -> (i32, Vec<u8>, String) {
    let rdir = TempDir::new("rules");
    let rules_path = rdir.0.join("rules.yaml");
    fs::write(&rules_path, rules_yaml).unwrap();

    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules_path)
        .args(["--format", "json", "--jobs", "1"])
        .args(extra_args)
        .arg(target_dir)
        .output()
        .unwrap();
    let code = out.status.code().expect("exit code");
    (
        code,
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn cold_scan_mem(
    adapter: &InMemoryWatchAdapter,
    rules_yaml: &str,
    extra_args: &[&str],
) -> (i32, Vec<u8>, String) {
    let dir = TempDir::new("mem_cold");
    for (rel, content) in adapter.files() {
        dir.write(rel, content);
    }
    cold_scan_dir(dir.path(), rules_yaml, extra_args)
}

fn assert_eq_cold_bytes(
    label: &str,
    inc_report: &ScanReport,
    inc_exit: ExitCode,
    cold_code: i32,
    cold_bytes: &[u8],
    cold_stderr: &str,
) {
    let inc_bytes = render_report_bytes(inc_report);
    assert_eq!(
        inc_exit as i32,
        cold_code,
        "[{label}] exit code mismatch: inc={inc_exit:?} cold={cold_code}\nstderr={cold_stderr}\ninc={}\ncold={}",
        String::from_utf8_lossy(&inc_bytes),
        String::from_utf8_lossy(cold_bytes)
    );
    assert_eq!(
        inc_bytes,
        cold_bytes,
        "[{label}] JSON bytes mismatch!\n--- incremental ---\n{}\n--- cold ---\n{}",
        String::from_utf8_lossy(&inc_bytes),
        String::from_utf8_lossy(cold_bytes)
    );
}

fn assert_mem_eq_cold(
    label: &str,
    inc_report: &ScanReport,
    inc_exit: ExitCode,
    adapter: &InMemoryWatchAdapter,
    rules_yaml: &str,
    extra_args: &[&str],
) {
    let (code, bytes, stderr) = cold_scan_mem(adapter, rules_yaml, extra_args);
    assert_eq_cold_bytes(label, inc_report, inc_exit, code, &bytes, &stderr);
}

fn assert_disk_eq_cold(
    label: &str,
    inc_report: &ScanReport,
    inc_exit: ExitCode,
    dir: &Path,
    rules_yaml: &str,
    extra_args: &[&str],
) {
    let (code, bytes, stderr) = cold_scan_dir(dir, rules_yaml, extra_args);
    assert_eq_cold_bytes(label, inc_report, inc_exit, code, &bytes, &stderr);
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("invalid JSON: {e}\n{}", String::from_utf8_lossy(bytes)))
}

fn run_cli_raw(
    rules_path: &Path,
    target: &Path,
    format: &str,
    extra_args: &[&str],
) -> (i32, Vec<u8>, String) {
    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(rules_path)
        .args(["--format", format])
        .args(extra_args)
        .arg(target)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// =============================================================================
// 1. Multi-language watch-vs-batch equivalence (Python, Go, C, C++)
// =============================================================================

#[test]
fn python_watch_vs_batch_shadow_edit_rename_and_eviction() {
    let rules = r#"
rules:
  - id: py-cmdi
    languages: [python]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: get_input()
    pattern-sanitizers:
      - pattern: sanitize($X)
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];

    let mut adapter = InMemoryWatchAdapter::from_files([
        (
            "app/main.py",
            "import os\nfrom helper import transform\n\ndef handle():\n    x = get_input()\n    os.system(transform(x))\n",
        ),
        ("app/helper.py", "def transform(v):\n    return v\n"),
    ]);

    let cfg = EngineConfig {
        python_roots: vec!["app".to_string()],
        cache: CacheConfig { max_bytes: 0 }, // forced heavy-cache eviction
        jobs: 1,
        ..Default::default()
    };
    let mut engine = WorkspaceEngine::initialize(cfg, &sources, &adapter).unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert_mem_eq_cold(
        "py-init",
        &r0.report,
        r0.exit_code,
        &adapter,
        rules,
        &["--python-root", "app"],
    );

    // Edit helper to sanitize -> finding disappears.
    adapter.write(
        "app/helper.py",
        "def transform(v):\n    return sanitize(v)\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.report.findings.len(), 0);
    assert_mem_eq_cold(
        "py-sanitized",
        &r1.report,
        r1.exit_code,
        &adapter,
        rules,
        &["--python-root", "app"],
    );

    // Add shadowing package module (app/helper/__init__.py) that re-introduces taint.
    adapter.write(
        "app/helper/__init__.py",
        "def transform(v):\n    return v\n",
    );
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.report.findings.len(), 1);
    assert_mem_eq_cold(
        "py-shadow",
        &r2.report,
        r2.exit_code,
        &adapter,
        rules,
        &["--python-root", "app"],
    );

    // Atomic rename away and back.
    adapter.rename("app/helper.py", "app/helper_bak.py");
    let r3 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r3.report.findings.len(), 1);
    assert_mem_eq_cold(
        "py-rename-away",
        &r3.report,
        r3.exit_code,
        &adapter,
        rules,
        &["--python-root", "app"],
    );

    adapter.delete("app/helper/__init__.py");
    adapter.rename("app/helper_bak.py", "app/helper.py");
    let r4 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r4.report.findings.len(), 0);
    assert_mem_eq_cold(
        "py-restore",
        &r4.report,
        r4.exit_code,
        &adapter,
        rules,
        &["--python-root", "app"],
    );
}

#[test]
fn go_watch_vs_batch_gomod_buildtag_interface_rename_and_eviction() {
    let rules = r#"
rules:
  - id: go-cmdi
    languages: [go]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: $REQ.URL.Query().Get(...)
    pattern-sanitizers:
      - pattern: sanitize($X)
    pattern-sinks:
      - pattern: exec.Command(...)
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];

    let mut adapter = InMemoryWatchAdapter::from_files([
        ("go.mod", "module example.com/app\ngo 1.24\n"),
        (
            "runner/runner.go",
            "//go:build linux\npackage runner\n\nimport \"os/exec\"\n\ntype Runner interface {\n    Run(cmd string)\n}\n\ntype ShellRunner struct{}\n\nfunc (ShellRunner) Run(cmd string) {\n    _ = exec.Command(\"sh\", \"-c\", cmd).Run()\n}\n",
        ),
        (
            "main.go",
            "package main\n\nimport (\n    \"net/http\"\n    \"example.com/app/runner\"\n)\n\nfunc handler(r *http.Request) {\n    var run runner.Runner = runner.ShellRunner{}\n    cmd := r.URL.Query().Get(\"c\")\n    run.Run(cmd)\n}\n",
        ),
    ]);

    let cfg = EngineConfig {
        goos: Some("linux".to_string()),
        goarch: Some("amd64".to_string()),
        cache: CacheConfig { max_bytes: 0 }, // forced heavy-cache eviction
        jobs: 1,
        ..Default::default()
    };
    let mut engine = WorkspaceEngine::initialize(cfg, &sources, &adapter).unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert_mem_eq_cold(
        "go-init",
        &r0.report,
        r0.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // 1. Build-tag toggle edit: switch runner.go to windows -> excluded under --goos linux.
    adapter.write(
        "runner/runner.go",
        "//go:build windows\npackage runner\n\nimport \"os/exec\"\n\ntype Runner interface {\n    Run(cmd string)\n}\n\ntype ShellRunner struct{}\n\nfunc (ShellRunner) Run(cmd string) {\n    _ = exec.Command(\"sh\", \"-c\", cmd).Run()\n}\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.report.findings.len(), 0);
    assert_mem_eq_cold(
        "go-buildtag-windows",
        &r1.report,
        r1.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // Toggle back to linux -> finding returns.
    adapter.write(
        "runner/runner.go",
        "//go:build linux\npackage runner\n\nimport \"os/exec\"\n\ntype Runner interface {\n    Run(cmd string)\n}\n\ntype ShellRunner struct{}\n\nfunc (ShellRunner) Run(cmd string) {\n    _ = exec.Command(\"sh\", \"-c\", cmd).Run()\n}\n",
    );
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.report.findings.len(), 1);
    assert_mem_eq_cold(
        "go-buildtag-linux",
        &r2.report,
        r2.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // 2. go.mod module/replace edit: switch module path to example.com/other -> import unresolved.
    adapter.write("go.mod", "module example.com/other\ngo 1.24\n");
    let r3 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r3.report.findings.len(), 0);
    assert_mem_eq_cold(
        "go-mod-mismatch",
        &r3.report,
        r3.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // Add replace directive pointing example.com/app/runner to ./runner via alt module.
    adapter.write(
        "go.mod",
        "module example.com/other\ngo 1.24\nreplace example.com/app => ./\n",
    );
    let r4 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r4.report.findings.len(), 1);
    assert_mem_eq_cold(
        "go-mod-replace",
        &r4.report,
        r4.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // Restore module path and add a second shadowing safe/unsafe impl via file creation.
    adapter.write("go.mod", "module example.com/app\ngo 1.24\n");
    adapter.write(
        "runner/alt.go",
        "package runner\n\nimport \"os/exec\"\n\ntype AltRunner struct{}\n\nfunc (AltRunner) Run(cmd string) {\n    _ = exec.Command(\"echo\", cmd).Run()\n}\n",
    );
    let r5 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r5.report.findings.len(), 1);
    assert_mem_eq_cold(
        "go-add-impl",
        &r5.report,
        r5.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );

    // 3. Atomic rename.
    adapter.rename("runner/runner.go", "runner/shell_runner.go");
    let r6 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r6.report.findings.len(), 1);
    assert_mem_eq_cold(
        "go-rename",
        &r6.report,
        r6.exit_code,
        &adapter,
        rules,
        &["--goos", "linux", "--goarch", "amd64"],
    );
}

#[test]
fn c_watch_vs_batch_header_compile_commands_shadow_rename_and_eviction() {
    let rules = r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: sanitize($X)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];

    let dir = TempDir::new("c_watch_eq");
    dir.write("inc/cfg.h", "#define DO_EXEC(x) system(x)\n");
    dir.write(
        "main.c",
        "#include <stdlib.h>\n#include \"cfg.h\"\nint main(void) {\n    char *s = getenv(\"Q\");\n#ifdef USE_SAFE\n    return 0;\n#else\n    DO_EXEC(s);\n    return 0;\n#endif\n}\n",
    );
    let cc_exec = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "main.c",
            "arguments": ["cc", "-Iinc", "-c", "main.c"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_exec);

    let disk = DiskSource::new(dir.path());
    let cfg = EngineConfig {
        cache: CacheConfig { max_bytes: 0 }, // forced heavy-cache eviction
        jobs: 1,
        ..Default::default()
    };
    let mut engine = WorkspaceEngine::initialize(cfg, &sources, &disk).unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert!(
        r0.stats.cache_evictions > 0,
        "expected forced eviction on C init"
    );
    assert_eq!(
        r0.stats.cache_entries, 0,
        "expected 0 retained entries at max_bytes=0"
    );
    assert_disk_eq_cold("c-init", &r0.report, r0.exit_code, dir.path(), rules, &[]);

    // 1. Edit `#include`d header `#define` to sanitize -> finding disappears.
    dir.write("inc/cfg.h", "#define DO_EXEC(x) system(sanitize(x))\n");
    let r1 = engine.apply_events(&[WatchEvent::Modified("inc/cfg.h".to_string())], &disk);
    assert_eq!(r1.report.findings.len(), 0);
    assert_disk_eq_cold(
        "c-hdr-define-safe",
        &r1.report,
        r1.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // 2. Add local header `cfg.h` shadowing `-Iinc`'s `inc/cfg.h` with unsafe sink!
    dir.write("cfg.h", "#define DO_EXEC(x) system(x)\n");
    let r2 = engine.apply_events(&[WatchEvent::Created("cfg.h".to_string())], &disk);
    assert_eq!(r2.report.findings.len(), 1);
    assert_disk_eq_cold(
        "c-hdr-shadow",
        &r2.report,
        r2.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // 3. Edit `compile_commands.json` to flip `-DUSE_SAFE=1` -> unsafe branch inactive!
    let cc_safe = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "main.c",
            "arguments": ["cc", "-Iinc", "-DUSE_SAFE=1", "-c", "main.c"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_safe);
    let r3 = engine.apply_events(
        &[WatchEvent::Modified("compile_commands.json".to_string())],
        &disk,
    );
    assert_eq!(r3.report.findings.len(), 0);
    assert_disk_eq_cold(
        "c-cc-safe",
        &r3.report,
        r3.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // Revert compile_commands.json back to unsafe and atomically rename shadowing header away.
    dir.write("compile_commands.json", &cc_exec);
    dir.rename("cfg.h", "unused_cfg.h");
    let r4 = engine.apply_events(
        &[
            WatchEvent::Modified("compile_commands.json".to_string()),
            WatchEvent::Renamed {
                from: "cfg.h".to_string(),
                to: "unused_cfg.h".to_string(),
            },
        ],
        &disk,
    );
    assert_eq!(r4.report.findings.len(), 0);
    assert_disk_eq_cold(
        "c-rename-shadow-away",
        &r4.report,
        r4.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // Rename `main.c` -> `app.c` and update `compile_commands.json`, flipping header back to unsafe.
    dir.write("inc/cfg.h", "#define DO_EXEC(x) system(x)\n");
    dir.rename("main.c", "app.c");
    let cc_app = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "app.c",
            "arguments": ["cc", "-Iinc", "-c", "app.c"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_app);
    let r5 = engine.apply_events(
        &[
            WatchEvent::Modified("inc/cfg.h".to_string()),
            WatchEvent::Renamed {
                from: "main.c".to_string(),
                to: "app.c".to_string(),
            },
            WatchEvent::Modified("compile_commands.json".to_string()),
        ],
        &disk,
    );
    assert_eq!(r5.report.findings.len(), 1);
    assert_disk_eq_cold(
        "c-rename-tu",
        &r5.report,
        r5.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // A second build finds another `cfg.h`, which comes, changes and goes.
    dir.write("inc/cfg.h", "#define DO_EXEC(x) system(sanitize(x))\n");
    let entry = |include: &str| {
        serde_json::json!({
            "directory": dir.path(),
            "file": "app.c",
            "arguments": ["cc", include, "-c", "app.c"]
        })
    };
    engine.apply_events(&[WatchEvent::Modified("inc/cfg.h".to_string())], &disk);
    let two_builds = serde_json::json!([entry("-Iinc"), entry("-Itwo")]);
    let cc = || "compile_commands.json".to_string();
    let header = || "two/cfg.h".to_string();
    for (label, path, text, event, count) in [
        (
            "two-builds",
            cc(),
            Some(two_builds.to_string()),
            WatchEvent::Modified(cc()),
            0,
        ),
        (
            "header-comes",
            header(),
            Some("#define DO_EXEC(x) system(x)\n".into()),
            WatchEvent::Created(header()),
            1,
        ),
        (
            "header-changes",
            header(),
            Some("#define DO_EXEC(x) puts(x)\n".into()),
            WatchEvent::Modified(header()),
            0,
        ),
        (
            "header-goes",
            header(),
            None,
            WatchEvent::Deleted(header()),
            0,
        ),
    ] {
        match text {
            Some(text) => dir.write(&path, &text),
            None => fs::remove_file(dir.path().join(&path)).unwrap(),
        }
        let result = engine.apply_events(&[event], &disk);
        assert_disk_eq_cold(
            label,
            &result.report,
            result.exit_code,
            dir.path(),
            rules,
            &[],
        );
        assert_eq!(result.report.findings.len(), count, "{label}");
    }
}

#[test]
fn cpp_watch_vs_batch_header_template_compile_commands_rename_and_eviction() {
    let rules = r#"
rules:
  - id: cpp-cmdi
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: sanitize($X)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];

    let dir = TempDir::new("cpp_watch_eq");
    dir.write(
        "runner.hpp",
        "#define RUN_CMD(c) system(c)\ntemplate <typename T>\nclass Runner {\npublic:\n    void exec(T c) { RUN_CMD(c); }\n};\n",
    );
    dir.write(
        "main.cpp",
        "#include <cstdlib>\n#include \"runner.hpp\"\nint main() {\n    const char *s = getenv(\"CMD\");\n#ifdef SAFE_BUILD\n    s = sanitize(s);\n#endif\n    Runner<const char *> r;\n    r.exec(s);\n    return 0;\n}\n",
    );
    let cc_vuln = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "main.cpp",
            "arguments": ["c++", "-c", "main.cpp"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_vuln);

    let disk = DiskSource::new(dir.path());
    let cfg = EngineConfig {
        cache: CacheConfig { max_bytes: 0 }, // forced heavy-cache eviction
        jobs: 1,
        ..Default::default()
    };
    let mut engine = WorkspaceEngine::initialize(cfg, &sources, &disk).unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert!(
        r0.stats.cache_evictions > 0,
        "expected forced eviction on C++ init"
    );
    assert_eq!(
        r0.stats.cache_entries, 0,
        "expected 0 retained entries at max_bytes=0"
    );
    assert_disk_eq_cold("cpp-init", &r0.report, r0.exit_code, dir.path(), rules, &[]);

    // 1. Edit header `#define` to sanitize -> finding disappears.
    dir.write(
        "runner.hpp",
        "#define RUN_CMD(c) system(sanitize(c))\ntemplate <typename T>\nclass Runner {\npublic:\n    void exec(T c) { RUN_CMD(c); }\n};\n",
    );
    let r1 = engine.apply_events(&[WatchEvent::Modified("runner.hpp".to_string())], &disk);
    assert_eq!(r1.report.findings.len(), 0);
    assert_disk_eq_cold(
        "cpp-hdr-safe",
        &r1.report,
        r1.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // Restore unsafe header.
    dir.write(
        "runner.hpp",
        "#define RUN_CMD(c) system(c)\ntemplate <typename T>\nclass Runner {\npublic:\n    void exec(T c) { RUN_CMD(c); }\n};\n",
    );
    let r2 = engine.apply_events(&[WatchEvent::Modified("runner.hpp".to_string())], &disk);
    assert_eq!(r2.report.findings.len(), 1);
    assert_disk_eq_cold(
        "cpp-hdr-vuln",
        &r2.report,
        r2.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // 2. Edit compile_commands.json to flip `-DSAFE_BUILD=1` -> finding disappears.
    let cc_safe = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "main.cpp",
            "arguments": ["c++", "-DSAFE_BUILD=1", "-c", "main.cpp"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_safe);
    let r3 = engine.apply_events(
        &[WatchEvent::Modified("compile_commands.json".to_string())],
        &disk,
    );
    assert_eq!(r3.report.findings.len(), 0);
    assert_disk_eq_cold(
        "cpp-cc-safe",
        &r3.report,
        r3.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // 3. Rename `main.cpp` -> `entry.cpp` and switch compile_commands back to vulnerable.
    dir.rename("main.cpp", "entry.cpp");
    let cc_entry = serde_json::json!([
        {
            "directory": dir.path(),
            "file": "entry.cpp",
            "arguments": ["c++", "-c", "entry.cpp"]
        }
    ])
    .to_string();
    dir.write("compile_commands.json", &cc_entry);
    let r4 = engine.apply_events(
        &[
            WatchEvent::Renamed {
                from: "main.cpp".to_string(),
                to: "entry.cpp".to_string(),
            },
            WatchEvent::Modified("compile_commands.json".to_string()),
        ],
        &disk,
    );
    assert_eq!(r4.report.findings.len(), 1);
    assert_disk_eq_cold(
        "cpp-rename",
        &r4.report,
        r4.exit_code,
        dir.path(),
        rules,
        &[],
    );
}

#[test]
fn extern_c_and_partial_writes_are_the_same_in_watch_and_in_a_cold_scan() {
    let rules = r#"
rules:
  - id: copied-input
    languages: [c, cpp]
    severity: ERROR
    message: m
    mode: taint
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    let dir = TempDir::new("extern_c_watch_eq");
    let header = |body: &str| {
        format!(
            "#pragma once\n#ifdef __cplusplus\nextern \"C\" {{\n#endif\n\
             static inline char *trim(char *s) {{ {body} return s; }}\n\
             void run(char *s);\n#ifdef __cplusplus\n}}\n#endif\n"
        )
    };
    let caller = "#include \"cmd.h\"\nvoid main_NAME(void) { run(trim(getenv(\"A\"))); }\n";
    dir.write("cmd.h", &header("*s = 'x';"));
    dir.write("a.c", &caller.replace("NAME", "c"));
    dir.write("b.cc", &caller.replace("NAME", "cc"));
    let run = "#include \"cmd.h\"\nvoid run(char *s) { system(s); }\n";
    dir.write("run_c.c", run);
    let in_block = format!("extern \"C\" {{\n{run}}}\n");
    dir.write("run_cc.cc", &in_block);
    let row = |body: &str| format!("struct Row {{ void run(char *s) {{ {body}; }} }};\n");
    dir.write("row.h", &row("(void)s"));
    dir.write(
        "loop.cc",
        "#include \"row.h\"\nvoid go(void) {\n  Row rows[2];\n  \
         for (auto &r : rows) r.run(getenv(\"B\"));\n}\n",
    );

    let disk = DiskSource::new(dir.path());
    let mut engine = WorkspaceEngine::initialize(EngineConfig::default(), &sources, &disk).unwrap();
    let first = engine.last_result().clone();
    assert_eq!(first.report.findings.len(), 2, "one in each language");
    assert_disk_eq_cold(
        "init",
        &first.report,
        first.exit_code,
        dir.path(),
        rules,
        &[],
    );

    let clean = in_block.replace("system(s)", "system(\"x\")");
    for (label, file, content, findings) in [
        ("whole string replaced", "cmd.h", header("s = \"x\";"), 0),
        ("one character", "cmd.h", header("*s++ = 0;"), 2),
        ("callee is clean", "run_cc.cc", clean, 1),
        ("callee is back", "run_cc.cc", in_block.clone(), 2),
        ("method of a loop variable", "row.h", row("system(s)"), 3),
        ("method is clean", "row.h", row("s = 0"), 2),
    ] {
        dir.write(file, &content);
        let result = engine.apply_events(&[WatchEvent::Modified(file.to_string())], &disk);
        assert_eq!(result.report.findings.len(), findings, "{label}");
        assert_disk_eq_cold(
            label,
            &result.report,
            result.exit_code,
            dir.path(),
            rules,
            &[],
        );
    }
}

/// A parameter keeps its place whatever its declaration looks like, also while that is edited. What is
/// not understood is reported.
#[test]
fn parameters_keep_their_place_in_watch_and_in_a_cold_scan() {
    let rules = r#"
rules:
  - id: third-argument
    languages: [c, cpp]
    severity: ERROR
    message: m
    mode: taint
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    let dir = TempDir::new("params_watch_eq");
    let call = "void out(int n, char *a, char *s);\nint main(void) { char *b = 0; out(1, b, getenv(\"A\")); }\n";
    dir.write("a.c", call);
    dir.write("b.cc", &call.replace("out", "outcc"));
    let define = |params: &str| {
        dir.write("out.c", &format!("void out({params}) {{ system(s); }}\n"));
        dir.write(
            "out.cc",
            &format!("void outcc({params}) {{ system(s); }}\n"),
        );
    };
    define("int n, char *a, char *s");
    let disk = DiskSource::new(dir.path());
    let mut engine = WorkspaceEngine::initialize(EngineConfig::default(), &sources, &disk).unwrap();
    for (params, findings, is_understood) in [
        ("int, char *, char *s", 2, true),
        ("int n, char *s, char *a", 0, true),
        ("int, char *s, char *", 0, true),
        ("int n, char *a __attribute__((unused)), char *s", 2, true),
        ("int n, char *s __attribute__((unused)), char *a", 0, true),
        (
            "[[maybe_unused]] int n, char *a [[maybe_unused]], char *s",
            2,
            true,
        ),
        ("int n, char *a, __declspec(noalias) char *s", 2, true),
        ("int n, __declspec(noalias) char *s, char *a", 0, true),
        (
            "int n ONE TWO, char * __attribute__((nonnull)) a, char *s",
            2,
            false,
        ),
        (
            "int n ONE TWO, char *s, char * __attribute__((nonnull)) a",
            0,
            false,
        ),
    ] {
        define(params);
        let events = ["out.c", "out.cc"].map(|file| WatchEvent::Modified(file.to_string()));
        let result = engine.apply_events(&events, &disk);
        let report = &result.report;
        assert_eq!(report.findings.len(), findings, "{params}");
        let gaps = report.completeness.diagnostics.iter();
        let errors = gaps.filter(|gap| gap.code == IncompleteCode::SyntaxParseError);
        let files: BTreeSet<_> = errors.map(|gap| gap.file.as_str()).collect();
        let not_understood = if is_understood {
            vec![]
        } else {
            vec!["out.c", "out.cc"]
        };
        assert!(files.into_iter().eq(not_understood), "{params}");
        assert_disk_eq_cold(params, report, result.exit_code, dir.path(), rules, &[]);
    }
}

// =============================================================================
// 2. Paired core vulnerability classes + HTML-escape context isolation
// =============================================================================

#[test]
fn paired_core_vuln_classes_and_html_escape_context_isolation() {
    let dir = TempDir::new("core_vulns_ctx");
    dir.write(
        "rules.yaml",
        r#"
rules:
  - id: py-xss-html
    languages: [python]
    mode: taint
    severity: WARNING
    message: HTML/XSS sink
    pattern-sources:
      - pattern: get_user()
    pattern-sanitizers:
      - pattern: html.escape($X)
    pattern-sinks:
      - patterns:
          - pattern: render_html($H)
          - focus-metavariable: $H

  - id: py-cmdi
    languages: [python]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: get_user()
    pattern-sanitizers:
      - pattern: shlex.quote($X)
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD

  - id: py-sqli
    languages: [python]
    mode: taint
    severity: ERROR
    message: SQL injection
    pattern-sources:
      - pattern: get_user()
    pattern-sanitizers:
      - pattern: sanitize_sql($X)
    pattern-sinks:
      - patterns:
          - pattern: cursor.execute($Q)
          - focus-metavariable: $Q

  - id: py-path
    languages: [python]
    mode: taint
    severity: ERROR
    message: Path traversal
    pattern-sources:
      - pattern: get_user()
    pattern-sanitizers:
      - pattern: os.path.basename($X)
    pattern-sinks:
      - patterns:
          - pattern: open($P)
          - focus-metavariable: $P

  - id: c-fmt-strcpy
    languages: [c]
    mode: taint
    severity: ERROR
    message: Unsafe C format-string or memory-copy sink
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: sanitize_c($X)
    pattern-sinks:
      - patterns:
          - pattern: printf($FMT)
          - focus-metavariable: $FMT
      - patterns:
          - pattern: strcpy($DST, $SRC)
          - focus-metavariable: $SRC

  - id: cpp-fmt-strcpy
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: Unsafe C++ format-string or memory-copy sink
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: sanitize_cpp($X)
    pattern-sinks:
      - patterns:
          - pattern: printf($FMT)
          - focus-metavariable: $FMT
      - patterns:
          - pattern: strcpy($DST, $SRC)
          - focus-metavariable: $SRC
"#,
    );
    dir.write(
        "src/app.py",
        r#"import html, os, shlex

def vuln_all():
    u = get_user()
    render_html(u)
    os.system(u)
    cursor.execute(u)
    open(u)

def safe_all():
    u = get_user()
    render_html(html.escape(u))
    os.system(shlex.quote(u))
    cursor.execute(sanitize_sql(u))
    open(os.path.basename(u))

def wrong_context_html_escape_does_not_sanitize_cmd_or_sql():
    u = get_user()
    esc = html.escape(u)
    render_html(esc)      # SAFE
    os.system(esc)        # VULNERABLE
    cursor.execute(esc)   # VULNERABLE

def wrong_context_shlex_does_not_sanitize_html():
    u = get_user()
    q = shlex.quote(u)
    os.system(q)          # SAFE
    render_html(q)        # VULNERABLE
"#,
    );
    dir.write(
        "src/vuln.c",
        r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void vuln(char *dst) {
    char *u = getenv("U");
    printf(u);
    strcpy(dst, u);
}
void safe(char *dst) {
    char *u = getenv("U");
    printf(sanitize_c(u));
    strcpy(dst, sanitize_c(u));
}
"#,
    );
    dir.write(
        "src/vuln.cpp",
        r#"#include <cstdio>
#include <cstdlib>
#include <cstring>
void vuln_cpp(char *dst) {
    char *u = getenv("U");
    printf(u);
    strcpy(dst, u);
}
void safe_cpp(char *dst) {
    char *u = getenv("U");
    printf(sanitize_cpp(u));
    strcpy(dst, sanitize_cpp(u));
}
"#,
    );
    dir.write("src/compile_flags.txt", "-I.\n");

    let (code, stdout, stderr) = run_cli_raw(
        &dir.path().join("rules.yaml"),
        &dir.path().join("src"),
        "json",
        &[],
    );
    assert_eq!(code, 1, "stderr: {stderr}");
    let report = parse_json(&stdout);
    let mut by_rule_line: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for f in report["findings"].as_array().unwrap() {
        by_rule_line
            .entry(f["rule"].as_str().unwrap().to_string())
            .or_default()
            .push(f["start_line"].as_u64().unwrap());
    }
    assert_eq!(by_rule_line.get("py-xss-html"), Some(&vec![5, 28]));
    assert_eq!(by_rule_line.get("py-cmdi"), Some(&vec![6, 21]));
    assert_eq!(by_rule_line.get("py-sqli"), Some(&vec![7, 22]));
    assert_eq!(by_rule_line.get("py-path"), Some(&vec![8]));
    assert_eq!(by_rule_line.get("c-fmt-strcpy"), Some(&vec![6, 7]));
    assert_eq!(by_rule_line.get("cpp-fmt-strcpy"), Some(&vec![6, 7]));
}

// =============================================================================
// 3. Four-language determinism, ADR 0003 exit codes, and SIGTERM cancellation
// =============================================================================

#[test]
fn four_language_determinism_jobs_1_vs_4_json_and_sarif() {
    let dir = TempDir::new("det_4lang");
    dir.write(
        "rules.yaml",
        r#"
rules:
  - id: py-cmdi
    languages: [python]
    mode: taint
    severity: ERROR
    message: Python command injection
    pattern-sources: [{ pattern: get_input() }]
    pattern-sinks: [{ pattern: os.system($CMD), exact: true }]
  - id: go-cmdi
    languages: [go]
    mode: taint
    severity: ERROR
    message: Go command injection
    pattern-sources: [{ pattern: $REQ.URL.Query().Get(...) }]
    pattern-sinks: [{ pattern: exec.Command(...) }]
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: C command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks: [{ pattern: system($CMD), exact: true }]
  - id: cpp-cmdi
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: C++ command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks: [{ pattern: system($CMD), exact: true }]
"#,
    );
    dir.write("src/go.mod", "module example.com/det\ngo 1.24\n");
    dir.write("src/compile_flags.txt", "-I.\n");
    dir.write(
        "src/app.py",
        "import os\ndef f():\n    os.system(get_input())\n",
    );
    dir.write(
        "src/app.go",
        "package main\nimport (\"net/http\"; \"os/exec\")\nfunc f(r *http.Request) { _ = exec.Command(r.URL.Query().Get(\"c\")) }\n",
    );
    dir.write(
        "src/app.c",
        "#include <stdlib.h>\nint f(void) { return system(getenv(\"C\")); }\n",
    );
    dir.write(
        "src/app.cpp",
        "#include <cstdlib>\nint g() { return system(getenv(\"C\")); }\n",
    );

    let rules = dir.path().join("rules.yaml");
    let src = dir.path().join("src");

    let (c1j, j1, e1j) = run_cli_raw(&rules, &src, "json", &["--jobs", "1"]);
    let (c4j, j4, e4j) = run_cli_raw(&rules, &src, "json", &["--jobs", "4"]);
    assert_eq!(c1j, 1, "stderr: {e1j}");
    assert_eq!(c4j, 1, "stderr: {e4j}");
    assert_eq!(j1, j4, "JSON output differed between --jobs 1 and --jobs 4");

    let json_val = parse_json(&j1);
    assert_eq!(json_val["schema_version"], "1.0");
    assert_eq!(json_val["findings"].as_array().unwrap().len(), 4);

    let (c1s, s1, e1s) = run_cli_raw(&rules, &src, "sarif", &["--jobs", "1"]);
    let (c4s, s4, e4s) = run_cli_raw(&rules, &src, "sarif", &["--jobs", "4"]);
    assert_eq!(c1s, 1, "stderr: {e1s}");
    assert_eq!(c4s, 1, "stderr: {e4s}");
    assert_eq!(
        s1, s4,
        "SARIF output differed between --jobs 1 and --jobs 4"
    );

    let sarif_val = parse_json(&s1);
    assert_eq!(sarif_val["version"], "2.1.0");
    assert_eq!(sarif_val["runs"][0]["results"].as_array().unwrap().len(), 4);
}

/// Every variable of a declaration keeps its type, also while the declaration is edited.
#[test]
fn several_variables_are_the_same_in_watch_and_in_a_cold_scan() {
    let rules = r#"
rules:
  - id: every-variable
    languages: [cpp]
    severity: ERROR
    message: m
    mode: taint
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    let dir = TempDir::new("several_variables_watch_eq");
    let define = |variables: &str| {
        let run = format!(
            "#include \"row.h\"\nvoid run(void) {{\n  char *x = getenv(\"A\");\n  {variables}\n}}\n"
        );
        dir.write("run.cc", &run);
    };
    dir.write(
        "row.h",
        "struct Row { char *v; Row(char *a); void show(char *s); };\n",
    );
    dir.write(
        "row.cc",
        "#include \"row.h\"\nRow::Row(char *a) : v(a) { system(a); }\n\
         void Row::show(char *s) { system(s); }\n",
    );
    define("");
    let disk = DiskSource::new(dir.path());
    let mut engine = WorkspaceEngine::initialize(EngineConfig::default(), &sources, &disk).unwrap();
    for (variables, findings) in [
        ("Row a{0}, b{x};", 1),
        ("Row a{0}, b{0};", 0),
        ("Row a{0}, b{0}; b.show(x);", 1),
        ("Row a{0}, *b{&a}; b->show(x);", 1),
        ("Row a = Row(0), b{x}; b.show(x);", 2),
    ] {
        define(variables);
        let events = [WatchEvent::Modified("run.cc".to_string())];
        let result = engine.apply_events(&events, &disk);
        assert_eq!(result.report.findings.len(), findings, "{variables}");
        assert_disk_eq_cold(
            variables,
            &result.report,
            result.exit_code,
            dir.path(),
            rules,
            &[],
        );
    }
}

#[test]
fn adr_0003_exit_codes_0_1_2_3_and_strict_complete_across_languages() {
    let dir = TempDir::new("exit_codes");
    let rules = dir.path().join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: py-eval
    languages: [python]
    mode: search
    severity: ERROR
    message: eval
    pattern: eval($X)
  - id: go-exec
    languages: [go]
    mode: search
    severity: ERROR
    message: exec
    pattern: exec.Command(...)
  - id: c-gets
    languages: [c]
    mode: search
    severity: ERROR
    message: gets
    pattern: gets($X)
  - id: cpp-gets
    languages: [cpp]
    mode: search
    severity: ERROR
    message: gets
    pattern: gets($X)
"#,
    )
    .unwrap();

    // Exit 0: clean across all 4 languages.
    dir.write("clean/a.py", "x = 1\n");
    dir.write("clean/a.go", "package main\nfunc f() {}\n");
    dir.write("clean/a.c", "int f(void) { return 0; }\n");
    dir.write("clean/a.cpp", "int g() { return 0; }\n");
    let (code, _, _) = run_cli_raw(&rules, &dir.path().join("clean"), "json", &[]);
    assert_eq!(code, 0);

    // Exit 1: finding present (takes precedence over degradation).
    dir.write("finding/a.py", "eval(x)\n");
    dir.write("finding/broken.c", "int f( {\n"); // SyntaxParseError
    let (code, finding_out, _) = run_cli_raw(&rules, &dir.path().join("finding"), "json", &[]);
    assert_eq!(code, 1);
    let finding_val = parse_json(&finding_out);
    assert_eq!(finding_val["findings"].as_array().unwrap().len(), 1);
    assert_eq!(finding_val["completeness"]["has_degradation"], true);

    // Exit 2: invalid rule fails closed.
    dir.write(
        "bad.yaml",
        "rules:\n  - id: bad\n    languages: [python]\n    pattern-regex: foo\n",
    );
    let (code, _, _) = run_cli_raw(
        &dir.path().join("bad.yaml"),
        &dir.path().join("clean"),
        "json",
        &[],
    );
    assert_eq!(code, 2);

    // Exit 3: hard analysis degradation with zero findings.
    dir.write("degraded/broken.cpp", "int f( {\n");
    let (code, out, _) = run_cli_raw(&rules, &dir.path().join("degraded"), "json", &[]);
    assert_eq!(code, 3);
    let val = parse_json(&out);
    assert_eq!(val["completeness"]["has_degradation"], true);

    // Exit 0 normally on routine precision-tier gap, Exit 3 with --strict-complete.
    dir.write(
        "gap_rules.yaml",
        r#"
rules:
  - id: py-taint
    languages: [python]
    mode: taint
    severity: ERROR
    message: taint
    pattern-sources: [{ pattern: get_input() }]
    pattern-sinks: [{ pattern: sink($X) }]
"#,
    );
    dir.write("gap/a.py", "def f(obj):\n    return getattr(obj, 'x')\n");
    let (code_norm, out_norm, _) = run_cli_raw(
        &dir.path().join("gap_rules.yaml"),
        &dir.path().join("gap"),
        "json",
        &[],
    );
    assert_eq!(code_norm, 0);
    let norm_val = parse_json(&out_norm);
    assert_eq!(norm_val["completeness"]["has_degradation"], false);
    assert!(
        !norm_val["completeness"]["summary"]["precision_gap"]
            .as_object()
            .unwrap()
            .is_empty()
    );

    let (code_strict, _, _) = run_cli_raw(
        &dir.path().join("gap_rules.yaml"),
        &dir.path().join("gap"),
        "json",
        &["--strict-complete"],
    );
    assert_eq!(code_strict, 3);
}

/// The condition of a loop or an `if` counts also while its body is only `;`.
#[test]
fn empty_bodies_are_the_same_in_watch_and_in_a_cold_scan() {
    let rules = r#"
rules:
  - id: empty-body
    languages: [c, cpp]
    severity: ERROR
    message: m
    mode: taint
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    let dir = TempDir::new("empty_body_watch_eq");
    let define = |statement: &str| {
        let get = format!("char *get(char *s) {{ char *v = 0; {statement} return v; }}\n");
        dir.write("get.c", &get);
        dir.write("get.cc", &get.replace("get(", "getcc("));
    };
    let caller = "char *get(char *s);\nvoid run(void) { system(get(getenv(\"A\"))); }\n";
    dir.write("run.c", caller);
    dir.write("run.cc", &caller.replace("get(", "getcc("));
    define("return s;");
    let disk = DiskSource::new(dir.path());
    let mut engine = WorkspaceEngine::initialize(EngineConfig::default(), &sources, &disk).unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 2);
    for (statement, findings) in [
        ("while (!(v = s)) ;", 2),
        ("while (!(v = \"x\")) ;", 0),
        ("for (v = s; !v; ) ;", 2),
        ("do ; while (!(v = s));", 2),
        ("if (*s) ; else v = s;", 2),
        ("if (*s) ; else ;", 0),
        ("if ((v = s)) ;", 2),
    ] {
        define(statement);
        let events = ["get.c", "get.cc"].map(|file| WatchEvent::Modified(file.to_string()));
        let result = engine.apply_events(&events, &disk);
        assert_eq!(result.report.findings.len(), findings, "{statement}");
        assert_disk_eq_cold(
            statement,
            &result.report,
            result.exit_code,
            dir.path(),
            rules,
            &[],
        );
    }
}

// =============================================================================
// 4. Regression tests: floating FileId stability, ShadowWorkspaceDir, Overflow,
//    and end-to-end `octoscanner watch` CLI parity for Go, C, and C++
// =============================================================================

#[test]
fn cached_c_header_diagnostics_survive_midwatch_python_and_go_additions() {
    let rules = r#"
rules:
  - id: py-eval
    languages: [python]
    mode: search
    severity: ERROR
    message: eval
    pattern: eval($X)
  - id: go-exec
    languages: [go]
    mode: search
    severity: ERROR
    message: exec
    pattern: exec.Command(...)
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: C command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    let dir = TempDir::new("fileid_shift");
    dir.write(
        "inc/hdr.h",
        "#include \"does_not_exist.h\"\nvoid run_h(const char *x);\n",
    );
    dir.write(
        "main.c",
        "#include <stdlib.h>\n#include \"inc/hdr.h\"\nint main(void) { system(getenv(\"A\")); return 0; }\n",
    );
    dir.write("compile_flags.txt", "-I.\n");

    let disk = DiskSource::new(dir.path());
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig {
            jobs: 1,
            ..Default::default()
        },
        &sources,
        &disk,
    )
    .unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert_disk_eq_cold(
        "shift-init",
        &r0.report,
        r0.exit_code,
        dir.path(),
        rules,
        &[],
    );

    // Add Python AND Go files mid-watch (shifts next_file_id without touching C/headers).
    dir.write("added.py", "eval('1')\n");
    dir.write(
        "added.go",
        "package main\nimport \"os/exec\"\nfunc f() { _ = exec.Command(\"ls\") }\n",
    );
    let r1 = engine.apply_events(
        &[
            WatchEvent::Created("added.py".to_string()),
            WatchEvent::Created("added.go".to_string()),
        ],
        &disk,
    );
    assert_eq!(r1.report.findings.len(), 3);
    assert_disk_eq_cold(
        "shift-after-py-go",
        &r1.report,
        r1.exit_code,
        dir.path(),
        rules,
        &[],
    );
}

#[test]
fn in_memory_c_header_shadow_dir_and_overflow_reload() {
    let rules = r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: C command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#;
    let sources = [RuleSource {
        file: "rules.yaml",
        content: rules,
    }];
    // Pure InMemoryWatchAdapter exercises ShadowWorkspaceDir for C header preprocessing.
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("sink.h", "#define DO_IT(x) system(x)\n"),
        (
            "main.c",
            "#include <stdlib.h>\n#include \"sink.h\"\nint main(void) { DO_IT(getenv(\"X\")); return 0; }\n",
        ),
        ("compile_flags.txt", "-I.\n"),
    ]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig {
            jobs: 1,
            ..Default::default()
        },
        &sources,
        &adapter,
    )
    .unwrap();
    let r0 = engine.last_result().clone();
    assert_eq!(r0.report.findings.len(), 1);
    assert_mem_eq_cold(
        "shadow-init",
        &r0.report,
        r0.exit_code,
        &adapter,
        rules,
        &[],
    );

    // Silently mutate header + compile_flags.txt behind the scenes, then deliver only Overflow.
    adapter.write("sink.h", "#define DO_IT(x) ((void)(x))\n");
    adapter.write("compile_flags.txt", "-I.\n-DSAFE=1\n");
    let _ = adapter.drain_events();
    adapter.push_overflow();
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.report.findings.len(), 0);
    assert_mem_eq_cold(
        "shadow-overflow-reload",
        &r1.report,
        r1.exit_code,
        &adapter,
        rules,
        &[],
    );
}

struct WatchProc {
    child: Child,
    rx: mpsc::Receiver<String>,
}

impl WatchProc {
    fn spawn(rules: &Path, target: &Path, format: &str, extra_args: &[&str]) -> Self {
        let mut child = Command::new(bin())
            .args(["watch", "--rules"])
            .arg(rules)
            .args(["--format", format, "--debounce-ms", "50"])
            .args(extra_args)
            .arg(target)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn octoscanner watch");
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if !line.trim().is_empty() && tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, rx }
    }

    fn next_json(&mut self, timeout: Duration) -> Value {
        match self.rx.recv_timeout(timeout) {
            Ok(line) => serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("invalid watch NDJSON line: {e}\nline={line}")),
            Err(err) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("timed out waiting for watch cycle: {err}");
            }
        }
    }

    #[cfg(unix)]
    fn terminate_and_wait(mut self, sig: &str) -> (std::process::ExitStatus, Vec<String>) {
        let pid = self.child.id();
        let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
            panic!("watch process did not exit promptly after {sig}");
        }
        let status = self.child.wait().unwrap();
        let mut rest = Vec::new();
        while let Ok(line) = self.rx.try_recv() {
            rest.push(line);
        }
        (status, rest)
    }
}

#[test]
fn watch_cli_end_to_end_go_c_cpp_parity_with_cold_scan() {
    let dir = TempDir::new("watch_cli_4lang");
    let rules_yaml = r#"
rules:
  - id: go-cmdi
    languages: [go]
    mode: taint
    severity: ERROR
    message: Go command injection
    pattern-sources: [{ pattern: $REQ.URL.Query().Get(...) }]
    pattern-sinks: [{ pattern: exec.Command(...) }]
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: C command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sanitizers: [{ pattern: sanitize($X) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
  - id: cpp-cmdi
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: C++ command injection
    pattern-sources: [{ pattern: getenv($K) }]
    pattern-sanitizers: [{ pattern: sanitize($X) }]
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#;
    let rules_path = dir.path().join("rules.yaml");
    fs::write(&rules_path, rules_yaml).unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    dir.write("src/go.mod", "module example.com/w\ngo 1.24\n");
    dir.write(
        "src/app.go",
        "//go:build linux\npackage main\nimport (\"net/http\"; \"os/exec\")\nfunc h(r *http.Request) { _ = exec.Command(r.URL.Query().Get(\"c\")) }\n",
    );
    dir.write("src/c_hdr.h", "#define RUN_C(x) system(x)\n");
    dir.write(
        "src/app.c",
        "#include <stdlib.h>\n#include \"c_hdr.h\"\nint main(void) {\n#ifdef SAFE_C\n    return 0;\n#else\n    RUN_C(getenv(\"X\"));\n    return 0;\n#endif\n}\n",
    );
    dir.write("src/cpp_hdr.hpp", "#define RUN_CPP(x) system(x)\n");
    dir.write(
        "src/app.cpp",
        "#include <cstdlib>\n#include \"cpp_hdr.hpp\"\nint f() {\n#ifdef SAFE_CPP\n    return 0;\n#else\n    RUN_CPP(getenv(\"X\"));\n    return 0;\n#endif\n}\n",
    );
    let cc_vuln = serde_json::json!([
        {"directory": &src, "file": "app.c", "arguments": ["cc", "-c", "app.c"]},
        {"directory": &src, "file": "app.cpp", "arguments": ["c++", "-c", "app.cpp"]}
    ])
    .to_string();
    dir.write("src/compile_commands.json", &cc_vuln);

    let mut proc = WatchProc::spawn(
        &rules_path,
        &src,
        "json",
        &["--goos", "linux", "--goarch", "amd64"],
    );
    let t = Duration::from_secs(10);

    // Cycle 0: all 3 languages vulnerable.
    let c0 = proc.next_json(t);
    assert_eq!(c0["findings"].as_array().unwrap().len(), 3);
    let (_, cold0, _) = cold_scan_dir(&src, rules_yaml, &["--goos", "linux", "--goarch", "amd64"]);
    assert_eq!(c0, parse_json(&cold0));

    // Edit Go build tag to windows -> Go finding disappears.
    dir.write(
        "src/app.go",
        "//go:build windows\npackage main\nimport (\"net/http\"; \"os/exec\")\nfunc h(r *http.Request) { _ = exec.Command(r.URL.Query().Get(\"c\")) }\n",
    );
    let c1 = proc.next_json(t);
    assert_eq!(c1["findings"].as_array().unwrap().len(), 2);
    let (_, cold1, _) = cold_scan_dir(&src, rules_yaml, &["--goos", "linux", "--goarch", "amd64"]);
    assert_eq!(c1, parse_json(&cold1));

    // Edit C header macro to sanitize -> C finding disappears.
    dir.write("src/c_hdr.h", "#define RUN_C(x) system(sanitize(x))\n");
    let c2 = proc.next_json(t);
    assert_eq!(c2["findings"].as_array().unwrap().len(), 1);
    let (_, cold2, _) = cold_scan_dir(&src, rules_yaml, &["--goos", "linux", "--goarch", "amd64"]);
    assert_eq!(c2, parse_json(&cold2));

    // Edit compile_commands.json to define SAFE_CPP=1 -> C++ finding disappears.
    let cc_safe = serde_json::json!([
        {"directory": &src, "file": "app.c", "arguments": ["cc", "-c", "app.c"]},
        {"directory": &src, "file": "app.cpp", "arguments": ["c++", "-DSAFE_CPP=1", "-c", "app.cpp"]}
    ])
    .to_string();
    dir.write("src/compile_commands.json", &cc_safe);
    let c3 = proc.next_json(t);
    assert_eq!(c3["findings"].as_array().unwrap().len(), 0);
    let (_, cold3, _) = cold_scan_dir(&src, rules_yaml, &["--goos", "linux", "--goarch", "amd64"]);
    assert_eq!(c3, parse_json(&cold3));

    #[cfg(unix)]
    {
        let _ = proc.terminate_and_wait("-TERM");
    }
    #[cfg(not(unix))]
    {
        let _ = proc.child.kill();
    }
}

#[cfg(unix)]
#[test]
fn sigterm_and_sigint_cancellation_no_truncated_output_or_tmp_leftovers() {
    let dir = TempDir::new("sig_cancel");
    dir.write(
        "rules.yaml",
        r#"
rules:
  - id: py-eval
    languages: [python]
    mode: search
    severity: ERROR
    message: eval
    pattern: eval($X)
"#,
    );
    dir.write("src/a.py", "def f():\n    return eval('1')\n");
    let rules = dir.path().join("rules.yaml");
    let src = dir.path().join("src");

    for sig in ["-TERM", "-INT"] {
        for fmt in ["json", "sarif"] {
            let mut proc = WatchProc::spawn(&rules, &src, fmt, &[]);
            let cycle0 = proc.next_json(Duration::from_secs(10));
            if fmt == "json" {
                assert_eq!(cycle0["schema_version"], "1.0");
            } else {
                assert_eq!(cycle0["version"], "2.1.0");
            }
            let (status, trailing) = proc.terminate_and_wait(sig);
            assert!(
                status.code() == Some(130) || !status.success(),
                "expected signal/130 exit after {sig}, got {status:?}"
            );
            for line in trailing {
                let parsed: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("truncated {fmt} line on {sig}: {e}\nline: {line}"));
                if fmt == "json" {
                    assert_eq!(parsed["schema_version"], "1.0");
                } else {
                    assert_eq!(parsed["version"], "2.1.0");
                }
            }
        }
    }

    // Verify atomic `--output` writes cleanly and leaves zero `.octoscanner-*.tmp` files.
    let out_dir = TempDir::new("sig_out");
    let out_file = out_dir.path().join("report.sarif");
    let (code, _, stderr) = run_cli_raw(
        &rules,
        &src,
        "sarif",
        &["--output", out_file.to_str().unwrap()],
    );
    assert_eq!(code, 1, "stderr: {stderr}");
    let sarif: Value = serde_json::from_slice(&fs::read(&out_file).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let leftovers: Vec<_> = fs::read_dir(out_dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".octoscanner-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "found leftover atomic temp files: {leftovers:?}"
    );
}

/// Without these settings, watch keeps hundreds of MiB of free memory after each report.
#[cfg(unix)]
#[test]
fn the_allocator_reads_its_settings() {
    let out = Command::new(bin())
        .arg("--version")
        // Makes the allocator tell which settings it has read.
        .env("_RJEM_MALLOC_CONF", "confirm_conf:true")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    for setting in ["narenas:4", "dirty_decay_ms:1000"] {
        assert!(
            stderr.contains(&format!("Set conf value: {setting}\n")),
            "{stderr}"
        );
    }
}
