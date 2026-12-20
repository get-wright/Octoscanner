//! Differential batch-equivalence tests for `WorkspaceEngine` (Ticket 07 / Issue #8).
//!
//! Drives `WorkspaceEngine` through `InMemoryWatchAdapter` and asserts exact equivalence
//! (findings, exact UTF-8 byte spans, line/column spans, stitched traces, completeness
//! summaries/diagnostics, and ADR 0003 exit classification) against cold `octoscanner scan`.

use octo_cli::engine::{
    CacheConfig, EngineConfig, EngineUpdateError, InMemoryWatchAdapter, WatchEvent, WorkspaceEngine,
};
use octo_core::{ExitCode, ScanReport, render_json};
use octo_match::RuleSource;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octo_ws_engine_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cold_scan(
    adapter: &InMemoryWatchAdapter,
    rules_yaml: &str,
    extra_args: &[&str],
) -> (i32, Value) {
    let dir = TempDir::new("cold");
    let rules_path = dir.0.join("rules.yaml");
    fs::write(&rules_path, rules_yaml).unwrap();

    let src_dir = dir.0.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    for (rel, content) in adapter.files() {
        let p = src_dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content.as_bytes()).unwrap();
    }

    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules_path)
        .args(["--format", "json", "--jobs", "1"])
        .args(extra_args)
        .arg(&src_dir)
        .output()
        .unwrap();
    let code = out.status.code().expect("exit code");
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "cold scan produced invalid JSON (exit {code}): {e}\nstderr: {}\nstdout: {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout),
        )
    });
    (code, val)
}

fn report_to_json(report: &ScanReport) -> Value {
    let mut buf = Vec::new();
    render_json(report, &mut buf).unwrap();
    serde_json::from_slice(&buf).unwrap()
}

/// Asserts exact equivalence between incremental `WorkspaceEngine` output and cold `octoscanner scan`.
fn assert_matches_cold(
    label: &str,
    inc_report: &ScanReport,
    inc_exit: ExitCode,
    adapter: &InMemoryWatchAdapter,
    rules_yaml: &str,
    extra_args: &[&str],
) {
    let (cold_code, cold_json) = cold_scan(adapter, rules_yaml, extra_args);
    let inc_json = report_to_json(inc_report);

    assert_eq!(
        inc_exit as i32, cold_code,
        "[{label}] exit code mismatch: inc={:?} cold={cold_code}\ninc={inc_json}\ncold={cold_json}",
        inc_exit
    );
    assert_eq!(
        inc_json["findings"],
        cold_json["findings"],
        "[{label}] findings mismatch:\ninc={}\ncold={}",
        serde_json::to_string_pretty(&inc_json["findings"]).unwrap(),
        serde_json::to_string_pretty(&cold_json["findings"]).unwrap()
    );
    assert_eq!(
        inc_json["completeness"],
        cold_json["completeness"],
        "[{label}] completeness mismatch:\ninc={}\ncold={}",
        serde_json::to_string_pretty(&inc_json["completeness"]).unwrap(),
        serde_json::to_string_pretty(&cold_json["completeness"]).unwrap()
    );
    assert_eq!(
        inc_json["rules"], cold_json["rules"],
        "[{label}] rules metadata mismatch"
    );
    assert_eq!(
        inc_json["rule_count"], cold_json["rule_count"],
        "[{label}] rule_count mismatch"
    );
}

const MULTI_RULES: &str = r#"
rules:
  - id: cmd-injection
    languages: [python]
    mode: taint
    message: Untrusted input reaches os.system
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
    pattern-sanitizers:
      - pattern: shlex.quote(...)
        exact: true

  - id: no-eval-call
    languages: [python]
    message: Avoid eval call
    severity: WARNING
    pattern: eval($X)
"#;

const SAME_LEN_RULES: &str = r#"
rules:
  - id: hit-omega
    languages: [python]
    message: Found omega binding
    severity: WARNING
    pattern: value = omega
"#;

#[test]
fn local_same_length_identifier_edit_matches_cold_scan() {
    // Same-length identifier edit (`alpha` -> `omega`) yields empty tree-sitter `changed_ranges`
    // (proven by tools/parser-probe); WorkspaceEngine MUST invalidate via content hash.
    let mut adapter = InMemoryWatchAdapter::from_files([("app.py", "value = alpha\n")]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SAME_LEN_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    assert_matches_cold(
        "initial-alpha",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        SAME_LEN_RULES,
        &[],
    );
    assert_eq!(engine.last_result().report.findings.len(), 0);

    adapter.write("app.py", "value = omega\n");
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.stats.files_reparsed, 1);
    assert_eq!(r1.stats.files_rematched, 1);
    assert_eq!(r1.report.findings.len(), 1);
    assert_matches_cold(
        "edited-omega",
        &r1.report,
        r1.exit_code,
        &adapter,
        SAME_LEN_RULES,
        &[],
    );

    // Edit back `omega` -> `alpha` (same length again) clears the finding.
    adapter.write("app.py", "value = alpha\n");
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.stats.files_reparsed, 1);
    assert_eq!(r2.report.findings.len(), 0);
    assert_matches_cold(
        "reverted-alpha",
        &r2.report,
        r2.exit_code,
        &adapter,
        SAME_LEN_RULES,
        &[],
    );
}

#[test]
fn whitespace_and_sibling_edits_trigger_early_cutoffs_with_exact_updated_spans() {
    let mut adapter = InMemoryWatchAdapter::from_files([
        (
            "helpers.py",
            "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n\ndef sibling():\n    return 1\n",
        ),
        (
            "entry.py",
            "from helpers import run_cmd\ndef handle():\n    u = get_user_input()\n    run_cmd(u)\n",
        ),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: MULTI_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    assert_matches_cold(
        "initial",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
    let init_line = engine.last_result().report.findings[0].start_line;
    assert_eq!(init_line, 3);

    // 1. Whitespace shift: insert 4 blank lines and a comment at top of helpers.py.
    adapter.write(
        "helpers.py",
        "\n\n\n\n# shifted header comment\nimport os\ndef run_cmd(cmd):\n    os.system(cmd)\n\ndef sibling():\n    return 1\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.stats.files_reparsed, 1);
    assert_eq!(
        r1.stats.index_rebuilds, 0,
        "Early Cutoff #1 should skip ProgramIndex rebuild"
    );
    assert_eq!(r1.stats.early_cutoff_1_hits, 1);
    assert!(
        r1.stats.early_cutoff_2_hits >= 1,
        "Early Cutoff #2 should halt caller cascade"
    );
    assert!(
        r1.stats.spans_rematerialized >= 1,
        "Stage 5 should rematerialize updated UTF-8 byte spans for un-solved caller"
    );
    assert_eq!(r1.report.findings[0].start_line, 8);
    assert_matches_cold(
        "whitespace-shift-1",
        &r1.report,
        r1.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 2. Second whitespace shift confirms FileSpanMap stays synchronized across repeated shifts.
    adapter.write(
        "helpers.py",
        "\n\n# another shift\n\n\n\n# shifted header comment\nimport os\ndef run_cmd(cmd):\n    os.system(cmd)\n\ndef sibling():\n    return 2\n",
    );
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.stats.index_rebuilds, 0);
    assert_eq!(r2.stats.early_cutoff_1_hits, 1);
    assert!(r2.stats.early_cutoff_2_hits >= 1);
    assert_eq!(r2.report.findings[0].start_line, 10);
    assert_matches_cold(
        "whitespace-shift-2",
        &r2.report,
        r2.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 3. Edit sibling function body only (shifts nothing above run_cmd).
    adapter.write(
        "helpers.py",
        "\n\n# another shift\n\n\n\n# shifted header comment\nimport os\ndef run_cmd(cmd):\n    os.system(cmd)\n\ndef sibling():\n    x = 42\n    return x\n",
    );
    let r3 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r3.stats.index_rebuilds, 0);
    assert_eq!(r3.stats.early_cutoff_1_hits, 1);
    assert!(r3.stats.early_cutoff_2_hits >= 1);
    assert_matches_cold(
        "sibling-edit",
        &r3.report,
        r3.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}

#[test]
fn in_body_line_insertion_shifting_il_node_ids_matches_cold_scan() {
    let mut adapter = InMemoryWatchAdapter::from_files([
        (
            "callee.py",
            "import os\ndef exec_it(cmd):\n    os.system(cmd)\n",
        ),
        (
            "caller.py",
            "from callee import exec_it\ndef run():\n    u = get_user_input()\n    exec_it(u)\n",
        ),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: MULTI_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    assert_matches_cold(
        "initial",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // Insert local statements inside caller BEFORE exec_it(u) (shifts IlNodeId inside caller).
    adapter.write(
        "caller.py",
        "from callee import exec_it\ndef run():\n    a = 1\n    b = a + 2\n    u = get_user_input()\n    exec_it(u)\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.report.findings.len(), 1);
    assert_matches_cold(
        "shifted-il-ids",
        &r1.report,
        r1.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}

#[test]
fn cross_file_signature_import_add_shadow_delete_and_atomic_rename() {
    let mut adapter = InMemoryWatchAdapter::from_files([(
        "entry.py",
        "from missing_mod import exec_cmd\ndef handle():\n    u = get_user_input()\n    exec_cmd(u)\n",
    )]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: MULTI_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 0);
    assert!(
        engine
            .program_model()
            .probed_missing_paths
            .contains("missing_mod.py"),
        "expected missing_mod.py in probed_missing_paths, got {:?}",
        engine.program_model().probed_missing_paths
    );
    assert_matches_cold(
        "before-shadow",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 1. Create file shadowing previously missing module (`probed_missing_paths`).
    adapter.write(
        "missing_mod.py",
        "import os\ndef exec_cmd(cmd):\n    os.system(cmd)\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r1.stats.shadowed_missing_path_invalidations, 1);
    assert!(r1.stats.index_rebuilds >= 1);
    assert_eq!(r1.report.findings.len(), 1);
    assert_matches_cold(
        "after-shadow",
        &r1.report,
        r1.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 2. Signature edit: sanitize parameter inside callee -> stale finding MUST disappear.
    adapter.write(
        "missing_mod.py",
        "import os\nimport shlex\ndef exec_cmd(cmd, safe=True):\n    os.system(shlex.quote(cmd))\n",
    );
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.report.findings.len(), 0);
    assert_matches_cold(
        "signature-sanitized",
        &r2.report,
        r2.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 3. Re-introduce unsafe sink & add second entry file.
    adapter.write(
        "missing_mod.py",
        "import os\ndef exec_cmd(cmd):\n    os.system(cmd)\n",
    );
    adapter.write(
        "entry2.py",
        "from missing_mod import exec_cmd\ndef handle2():\n    x = get_user_input()\n    exec_cmd(x)\n",
    );
    let r3 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r3.report.findings.len(), 2);
    assert_matches_cold(
        "added-entry2",
        &r3.report,
        r3.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 4. Atomic rename: rename missing_mod.py -> sink_mod.py and update entry.py in one revision.
    adapter.rename("missing_mod.py", "sink_mod.py");
    adapter.write(
        "entry.py",
        "from sink_mod import exec_cmd\ndef handle():\n    u = get_user_input()\n    exec_cmd(u)\n",
    );
    let r4 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r4.report.findings.len(), 1);
    assert_eq!(r4.report.findings[0].file, "sink_mod.py");
    assert_matches_cold(
        "atomic-rename",
        &r4.report,
        r4.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 5. Delete sink_mod.py -> finding disappears cleanly.
    adapter.delete("sink_mod.py");
    let r5 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r5.report.findings.len(), 0);
    assert_matches_cold(
        "deleted-sink-mod",
        &r5.report,
        r5.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}

#[test]
fn rule_presentation_only_pattern_edit_and_invalid_edit_recovery() {
    let adapter = InMemoryWatchAdapter::from_files([(
        "app.py",
        "import os\ndef run():\n    u = get_user_input()\n    os.system(u)\n    eval(u)\n",
    )]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: MULTI_RULES,
        }],
        &adapter,
    )
    .unwrap();
    assert_matches_cold(
        "initial",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 1. Presentation-only rule edit (message + severity) MUST skip re-matching and re-solving.
    let pres_rules = r#"
rules:
  - id: cmd-injection
    languages: [python]
    mode: taint
    message: UPDATED command injection message
    severity: WARNING
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
    pattern-sanitizers:
      - pattern: shlex.quote(...)
        exact: true

  - id: no-eval-call
    languages: [python]
    message: UPDATED eval warning
    severity: ERROR
    pattern: eval($X)
"#;
    let r_pres = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: pres_rules,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(r_pres.stats.presentation_only_updates, 2);
    assert_eq!(r_pres.stats.files_rematched, 0);
    assert_eq!(r_pres.stats.files_reparsed, 0);
    assert_eq!(r_pres.stats.index_rebuilds, 0);
    assert_eq!(r_pres.stats.scc_solves, 0);
    assert_matches_cold(
        "presentation-only",
        &r_pres.report,
        r_pres.exit_code,
        &adapter,
        pres_rules,
        &[],
    );

    // 2. Invalid mid-watch rule edit MUST fail cleanly without corrupting resident state.
    let bad_rules = r#"
rules:
  - id: bad-rule
    languages: [python]
    metavariable-comparison:
      metavariable: $X
      comparison: $X > 1
    pattern: foo($X)
"#;
    let err = engine.apply_rule_update(
        &[RuleSource {
            file: "rules.yaml",
            content: bad_rules,
        }],
        &adapter,
    );
    assert!(matches!(err, Err(EngineUpdateError::InvalidRules(_))));
    assert_eq!(engine.last_result().stats.invalid_rule_rejections, 1);
    assert_matches_cold(
        "after-invalid-rule",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        pres_rules,
        &[],
    );

    // 3. Pattern edit affecting ONLY `no-eval-call` recompiles & re-matches only that rule.
    let changed_one = r#"
rules:
  - id: cmd-injection
    languages: [python]
    mode: taint
    message: UPDATED command injection message
    severity: WARNING
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
    pattern-sanitizers:
      - pattern: shlex.quote(...)
        exact: true

  - id: no-eval-call
    languages: [python]
    message: Avoid exec call
    severity: ERROR
    pattern: exec($X)
"#;
    let r_one = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: changed_one,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(r_one.stats.rules_recompiled, 1);
    assert_eq!(r_one.stats.rules_rematched, 1);
    assert_eq!(
        r_one.stats.scc_solves, 0,
        "untouched taint rule must not re-solve"
    );
    assert_eq!(r_one.report.findings.len(), 1);
    assert_eq!(r_one.report.findings[0].rule, "cmd-injection");
    assert_matches_cold(
        "pattern-change-single-rule",
        &r_one.report,
        r_one.exit_code,
        &adapter,
        changed_one,
        &[],
    );
}

#[test]
fn invalid_metadata_edit_recovers_cleanly_on_valid_root() {
    // `custom_src` has `__init__.py`, so heuristic non-package root discovery does not treat it as
    // an import root automatically; `entry.py` can only resolve `from sink_mod import run` once
    // `--python-root custom_src` is configured.
    let adapter = InMemoryWatchAdapter::from_files([
        ("custom_src/__init__.py", ""),
        (
            "custom_src/sink_mod.py",
            "import os\ndef run(cmd):\n    os.system(cmd)\n",
        ),
        (
            "entry.py",
            "from sink_mod import run\ndef main():\n    u = get_user_input()\n    run(u)\n",
        ),
    ]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: MULTI_RULES,
        }],
        &adapter,
    )
    .unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 0);
    assert_matches_cold(
        "no-root",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    let err = engine.apply_metadata_update(vec!["../escape".to_string()], &adapter);
    assert!(matches!(err, Err(EngineUpdateError::InvalidMetadata(_))));
    assert_eq!(engine.last_result().stats.invalid_metadata_rejections, 1);
    assert_eq!(engine.last_result().report.findings.len(), 0);

    let r_ok = engine
        .apply_metadata_update(vec!["custom_src".to_string()], &adapter)
        .unwrap();
    assert_eq!(r_ok.report.findings.len(), 1);
    assert_matches_cold(
        "with-python-root",
        &r_ok.report,
        r_ok.exit_code,
        &adapter,
        MULTI_RULES,
        &["--python-root", "custom_src"],
    );
}

#[test]
fn forced_cache_eviction_zero_and_tiny_caps_match_cold_scan() {
    for cap in [0usize, 512usize] {
        let mut adapter = InMemoryWatchAdapter::from_files([
            (
                "helpers.py",
                "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
            ),
            (
                "entry.py",
                "from helpers import run_cmd\ndef handle():\n    u = get_user_input()\n    run_cmd(u)\n",
            ),
        ]);
        let cfg = EngineConfig {
            cache: CacheConfig { max_bytes: cap },
            ..EngineConfig::default()
        };
        let mut engine = WorkspaceEngine::initialize(
            cfg,
            &[RuleSource {
                file: "rules.yaml",
                content: MULTI_RULES,
            }],
            &adapter,
        )
        .unwrap();
        assert!(engine.last_result().stats.cache_evictions > 0);
        assert!(engine.last_result().stats.cache_bytes <= cap);
        assert_matches_cold(
            &format!("cap-{cap}-init"),
            &engine.last_result().report,
            engine.last_result().exit_code,
            &adapter,
            MULTI_RULES,
            &[],
        );

        // Whitespace shift under forced eviction.
        adapter.write(
            "helpers.py",
            "\n\n# comment\nimport os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
        );
        let r1 = engine.poll_and_apply(&mut adapter);
        assert!(r1.stats.cache_bytes <= cap);
        assert_matches_cold(
            &format!("cap-{cap}-shift"),
            &r1.report,
            r1.exit_code,
            &adapter,
            MULTI_RULES,
            &[],
        );

        // Cross-file signature change to sanitize under forced eviction.
        adapter.write(
            "helpers.py",
            "import os\nimport shlex\ndef run_cmd(cmd):\n    os.system(shlex.quote(cmd))\n",
        );
        let r2 = engine.poll_and_apply(&mut adapter);
        assert!(r2.stats.cache_bytes <= cap);
        assert_eq!(r2.report.findings.len(), 0);
        assert_matches_cold(
            &format!("cap-{cap}-sanitize"),
            &r2.report,
            r2.exit_code,
            &adapter,
            MULTI_RULES,
            &[],
        );

        // Restore vulnerability + rename atomically.
        adapter.write(
            "helpers.py",
            "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
        );
        adapter.rename("helpers.py", "exec_helpers.py");
        adapter.write(
            "entry.py",
            "from exec_helpers import run_cmd\ndef handle():\n    u = get_user_input()\n    run_cmd(u)\n",
        );
        let r3 = engine.poll_and_apply(&mut adapter);
        assert_eq!(r3.report.findings.len(), 1);
        assert!(r3.stats.cache_bytes <= cap);
        assert_matches_cold(
            &format!("cap-{cap}-rename"),
            &r3.report,
            r3.exit_code,
            &adapter,
            MULTI_RULES,
            &[],
        );
    }
}

#[test]
fn overflow_and_syntax_error_exit_code_3_match_cold_scan() {
    let mut adapter = InMemoryWatchAdapter::from_files([("clean.py", "x = 1\n")]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: MULTI_RULES,
        }],
        &adapter,
    )
    .unwrap();
    assert_eq!(engine.last_result().exit_code, ExitCode::Clean);
    assert_matches_cold(
        "clean",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // Introduce syntax error -> ADR 0003 exit code 3 (AnalysisDegradation).
    adapter.write("clean.py", "def broken(:\n");
    let r_bad = engine.poll_and_apply(&mut adapter);
    assert_eq!(r_bad.exit_code, ExitCode::AnalysisDegradation);
    assert_matches_cold(
        "syntax-error",
        &r_bad.report,
        r_bad.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // Fix out-of-band + trigger Overflow event to reconcile.
    adapter.write("clean.py", "def fixed():\n    return eval(1)\n");
    let _ = engine.apply_events(&[WatchEvent::Overflow], &adapter);
    assert_eq!(engine.last_result().exit_code, ExitCode::Findings);
    assert_matches_cold(
        "after-overflow",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}
