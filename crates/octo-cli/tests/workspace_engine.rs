//! Differential batch-equivalence tests for `WorkspaceEngine` (Ticket 07 / Issue #8).
//!
//! Drives `WorkspaceEngine` through `InMemoryWatchAdapter` and asserts exact equivalence
//! (findings, exact UTF-8 byte spans, line/column spans, stitched traces, completeness
//! summaries/diagnostics, and ADR 0003 exit classification) against cold `octoscanner scan`.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{
    CacheConfig, EngineConfig, EngineUpdateError, RevisionAbort, WatchEvent, WorkspaceEngine,
    WorkspaceSource,
};
use octo_core::LanguageId;
use octo_core::{ExitCode, ScanReport, render_json};
use octo_lang::vocab::{self, Author, Vocabs};
use octo_match::RuleSource;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

#[test]
fn changing_library_methods_reuses_parsed_source_in_python_and_go() {
    check_library_methods(CacheConfig::default());
}

#[test]
fn changing_library_methods_matches_a_scan_even_after_forced_eviction() {
    check_library_methods(CacheConfig { max_bytes: 0 });
}

fn check_library_methods(cache: CacheConfig) {
    let yaml = "version: 1
models:
  - {package: lib, function: Make, returns: lib.Box, flows: []}
  - {package: lib, type: Box, function: Put, flows: [{from: arg0, to: receiver}]}
  - {package: lib, type: Box, function: Get, flows: [{from: receiver, to: result}]}
";
    let dir = TempDir::new("vocab");
    for lang in ["python", "go"] {
        let folder = dir.0.join(lang);
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("box.yaml"), yaml).unwrap();
    }
    let rules = [RuleSource {
        file: "rules.yaml",
        content: "rules:
  - id: flow
    languages: [python, go]
    mode: taint
    message: flow
    severity: ERROR
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
",
    }];
    let adapter = InMemoryWatchAdapter::from_files([
        (
            "app.py",
            "import lib\nb = lib.Make()\nb.Put(src())\nsink(b.Get())\nsink(lib.Make().Get())\n",
        ),
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        (
            "app.go",
            "package app\nimport \"lib\"\nfunc f() {\n b := lib.Make()\n b.Put(src())\n sink(b.Get())\n sink(lib.Make().Get())\n}\n",
        ),
    ]);
    let config = EngineConfig {
        watch_vocab: true,
        cache,
        ..reporting()
    };
    let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
    let mut models = Vocabs::default();
    for (lang, entries) in [
        (LanguageId::Python, &mut models.python),
        (LanguageId::Go, &mut models.go),
    ] {
        vocab::read(Author::User(lang), entries, "box.yaml", yaml).unwrap();
    }
    for (vocabs, expected) in [(models, 2), (Vocabs::default(), 0)] {
        let result = engine.apply_vocab_update(vocabs, &adapter);
        if cache.max_bytes > 0 {
            assert_eq!(result.stats.files_reparsed, 0);
        }
        assert_eq!(result.report.findings.len(), expected);
        let mut args = vec!["--report-lost-taint"];
        if expected > 0 {
            args.extend(["--vocab", dir.0.to_str().unwrap()]);
        }
        assert_matches_cold(
            "library methods",
            &result.report,
            result.exit_code,
            &adapter,
            rules[0].content,
            &args,
        );
    }
}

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

    // 1. Insert local statements inside caller BEFORE exec_it(u) (shifts IlNodeId inside caller).
    adapter.write(
        "caller.py",
        "from callee import exec_it\ndef run():\n    a = 1\n    b = a + 2\n    u = get_user_input()\n    exec_it(u)\n",
    );
    let r1 = engine.poll_and_apply(&mut adapter);
    assert_eq!(
        r1.stats.index_rebuilds, 0,
        "in-body statement insertion must hit Early Cutoff #1 without rebuilding ProgramIndex"
    );
    assert_eq!(r1.stats.early_cutoff_1_hits, 1);
    assert_eq!(r1.report.findings.len(), 1);
    assert_matches_cold(
        "shifted-il-ids",
        &r1.report,
        r1.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 2. Insert a new call inside caller BEFORE exec_it(u) -> still hits Early Cutoff #1.
    adapter.write(
        "caller.py",
        "from callee import exec_it\ndef run():\n    a = 1\n    print(a)\n    b = a + 2\n    u = get_user_input()\n    exec_it(u)\n",
    );
    let r2 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r2.stats.index_rebuilds, 0);
    assert_eq!(r2.stats.early_cutoff_1_hits, 1);
    assert_eq!(r2.report.findings.len(), 1);
    assert_matches_cold(
        "inserted-call-in-body",
        &r2.report,
        r2.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // 3. Insert a statement inside callee BEFORE os.system(cmd): hits Early Cutoff #1,
    // and caller re-solves cleanly with the exact updated sink span.
    adapter.write(
        "callee.py",
        "import os\ndef exec_it(cmd):\n    tag = 'run'\n    os.system(cmd)\n",
    );
    let r3 = engine.poll_and_apply(&mut adapter);
    assert_eq!(r3.stats.index_rebuilds, 0);
    assert_eq!(r3.stats.early_cutoff_1_hits, 1);
    assert_eq!(r3.report.findings.len(), 1);
    assert_eq!(r3.report.findings[0].start_line, 4);
    assert_matches_cold(
        "inserted-stmt-in-callee",
        &r3.report,
        r3.exit_code,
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
fn an_explicit_python_root_matches_cold_scan() {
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
    let engine = WorkspaceEngine::initialize(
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

    let engine = WorkspaceEngine::initialize(
        EngineConfig {
            python_roots: vec!["custom_src".to_string()],
            ..EngineConfig::default()
        },
        &[RuleSource {
            file: "rules.yaml",
            content: MULTI_RULES,
        }],
        &adapter,
    )
    .unwrap();
    let r_ok = engine.last_result();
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
        if cap == 0 {
            assert_eq!(r3.stats.cache_entries, 0);
            assert!(r3.stats.cache_misses > 0);
            assert!(r3.stats.cache_evictions > 0);
        }
        assert_matches_cold(
            &format!("cap-{cap}-rename"),
            &r3.report,
            r3.exit_code,
            &adapter,
            MULTI_RULES,
            &[],
        );

        // Rule edit under forced eviction must recompute evicted RawSpecs on cache miss.
        let edited_rules = r#"
rules:
  - id: cmd-injection
    languages: [python]
    mode: taint
    message: Untrusted input reaches os.system
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: false
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
    pattern-sanitizers:
      - pattern: shlex.quote(...)
        exact: true
"#;
        let r4 = engine
            .apply_rule_update(
                &[RuleSource {
                    file: "rules.yaml",
                    content: edited_rules,
                }],
                &adapter,
            )
            .unwrap();
        assert_eq!(r4.report.findings.len(), 1);
        assert!(r4.stats.cache_bytes <= cap);
        if cap == 0 {
            assert_eq!(r4.stats.cache_entries, 0);
            assert!(r4.stats.cache_misses > 0);
        }
        assert_matches_cold(
            &format!("cap-{cap}-rule-update"),
            &r4.report,
            r4.exit_code,
            &adapter,
            edited_rules,
            &[],
        );
    }
}

#[test]
fn adding_python_taint_rule_to_search_only_engine_matches_cold_scan() {
    let search_only = r#"
rules:
  - id: no-eval-call
    languages: [python]
    message: Avoid eval call
    severity: WARNING
    pattern: eval($X)
"#;
    let mut adapter = InMemoryWatchAdapter::from_files([
        (
            "helpers.py",
            "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
        ),
        (
            "entry.py",
            "from helpers import run_cmd\ndef handle():\n    u = get_user_input()\n    run_cmd(u)\n    eval(u)\n",
        ),
    ]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: search_only,
        }],
        &adapter,
    )
    .unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 1);
    assert_eq!(engine.last_result().report.findings[0].rule, "no-eval-call");
    assert_matches_cold(
        "search-only-init",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        search_only,
        &[],
    );

    // Add a Python taint rule to the previously search-only engine.
    let r_taint = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: MULTI_RULES,
            }],
            &adapter,
        )
        .unwrap();
    assert!(r_taint.stats.index_rebuilds >= 1);
    assert_eq!(r_taint.report.findings.len(), 2);
    assert_matches_cold(
        "taint-added-to-search-only",
        &r_taint.report,
        r_taint.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );

    // Follow-up whitespace shift proves py_summary + FileSpanMap were properly populated.
    adapter.write(
        "helpers.py",
        "\n\n# shifted\nimport os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
    );
    let r_shift = engine.poll_and_apply(&mut adapter);
    assert_eq!(r_shift.stats.index_rebuilds, 0);
    assert_eq!(r_shift.stats.early_cutoff_1_hits, 1);
    assert!(r_shift.stats.early_cutoff_2_hits >= 1);
    assert_matches_cold(
        "shift-after-taint-added",
        &r_shift.report,
        r_shift.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}

#[test]
fn reordering_and_deleting_rules_remaps_rule_ids_for_untouched_files() {
    let three_rules = r#"
rules:
  - id: rule-first
    languages: [python]
    message: First rule
    severity: WARNING
    pattern: eval($X)

  - id: rule-second-taint
    languages: [python]
    mode: taint
    message: Command injection
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD

  - id: rule-third-taint
    languages: [python]
    mode: taint
    message: Subprocess injection
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: subprocess.call($CMD)
          - focus-metavariable: $CMD
"#;
    let reordered_rules = r#"
rules:
  - id: rule-third-taint
    languages: [python]
    mode: taint
    message: Subprocess injection
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: subprocess.call($CMD)
          - focus-metavariable: $CMD

  - id: rule-first
    languages: [python]
    message: First rule
    severity: WARNING
    pattern: eval($X)

  - id: rule-second-taint
    languages: [python]
    mode: taint
    message: Command injection
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
"#;
    let only_second_taint = r#"
rules:
  - id: rule-second-taint
    languages: [python]
    mode: taint
    message: Command injection
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
"#;

    let mut adapter = InMemoryWatchAdapter::from_files([
        (
            "helpers.py",
            "import os\nimport subprocess\ndef run_cmd(cmd):\n    os.system(cmd)\n    subprocess.call(cmd)\n",
        ),
        (
            "entry.py",
            "from helpers import run_cmd\ndef handle():\n    u = get_user_input()\n    run_cmd(u)\n    eval(u)\n",
        ),
    ]);

    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: three_rules,
        }],
        &adapter,
    )
    .unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 3);
    assert_matches_cold(
        "three-rules-init",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        three_rules,
        &[],
    );

    // 1. Reorder rules (shifts RuleIds for all three rules without changing rule logic).
    let r_reord = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: reordered_rules,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(r_reord.stats.files_rematched, 0);
    assert_eq!(r_reord.stats.scc_solves, 0);
    assert_eq!(r_reord.report.findings.len(), 3);
    assert_matches_cold(
        "reordered",
        &r_reord.report,
        r_reord.exit_code,
        &adapter,
        reordered_rules,
        &[],
    );

    // 2. Delete rule-first and rule-third-taint, shifting rule-second-taint from RuleId(2) -> RuleId(0).
    let r_del = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: only_second_taint,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(r_del.report.findings.len(), 1);
    assert_eq!(r_del.report.findings[0].rule, "rule-second-taint");
    assert_matches_cold(
        "deleted-two-rules",
        &r_del.report,
        r_del.exit_code,
        &adapter,
        only_second_taint,
        &[],
    );

    // 3. Edit entry.py ONLY so untouched helpers.py relies on its cached RawSpecs having been
    // remapped to the new RuleId(0) (without remapping, os.system sink specs would be dropped!).
    adapter.write(
        "entry.py",
        "from helpers import run_cmd\ndef handle():\n    x = 1\n    u = get_user_input()\n    run_cmd(u)\n",
    );
    let r_after = engine.poll_and_apply(&mut adapter);
    assert_eq!(r_after.report.findings.len(), 1);
    assert_eq!(r_after.report.findings[0].rule, "rule-second-taint");
    assert_matches_cold(
        "edit-after-ruleid-shift",
        &r_after.report,
        r_after.exit_code,
        &adapter,
        only_second_taint,
        &[],
    );
}

const BASE_READ_RULES: &str = r#"
rules:
  - id: base-read
    languages: [python, c]
    mode: taint
    message: tainted value reaches sink
    severity: ERROR
    pattern-sources:
      - pattern: event
        exact: true
    pattern-sinks:
      - pattern: sink(...)
"#;

#[test]
fn reads_through_a_source_base_match_cold_scan_after_edits() {
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("h.py", "def helper(x):\n    sink(x)\n"),
        ("m.py", "def g(event):\n    pass\n"),
        ("c.c", "void f(char **event) {\n}\n"),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: BASE_READ_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    for (label, path, content, findings) in [
        (
            "subscript across files",
            "m.py",
            "from h import helper\n\ndef g(event):\n    helper(event[\"a\"])\n",
            1,
        ),
        (
            "attribute in C",
            "c.c",
            "void f(struct E *event) {\n\tsink(event->a);\n}\n",
            2,
        ),
        (
            "helper loses its sink",
            "h.py",
            "def helper(x):\n    pass\n",
            1,
        ),
    ] {
        adapter.write(path, content);
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            BASE_READ_RULES,
            &[],
        );
        assert_eq!(result.report.findings.len(), findings, "[{label}]");
    }
}

fn reporting() -> EngineConfig {
    EngineConfig {
        report_lost_taint: true,
        ..EngineConfig::default()
    }
}

const GAP_RULES: &str = r#"
rules:
  - id: lost-call
    languages: [python, c]
    mode: taint
    message: tainted value reaches sink
    severity: ERROR
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

#[test]
fn unresolved_call_gaps_match_cold_scan_across_edits() {
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("h.py", "def helper(value):\n    mystery(value)\n"),
        ("m.py", "def g():\n    pass\n"),
        ("c.c", "void f(void) {\n}\n"),
        ("s.py", "def s():\n    sink(1)\n"),
        ("s.c", "void s(void) {\n\tsink(1);\n}\n"),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: GAP_RULES,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();

    for (label, path, content, gaps) in [
        (
            "taint reaches a helper",
            "m.py",
            "from h import helper\n\ndef g():\n    helper(src())\n",
            1,
        ),
        (
            "helper moves without changing",
            "h.py",
            "# moved\n\n\ndef helper(value):\n    mystery(value)\n",
            1,
        ),
        (
            "unresolved call in C",
            "c.c",
            "void f(void) {\n\tmystery(src());\n}\n",
            2,
        ),
        (
            "helper moves again",
            "h.py",
            "def other():\n    pass\n\ndef helper(value):\n\n    mystery(value)\n",
            2,
        ),
        (
            "source removed",
            "m.py",
            "from h import helper\n\ndef g():\n    helper(1)\n",
            1,
        ),
        (
            "new file calls the helper with taint",
            "n.py",
            "from h import helper\n\ndef k():\n    helper(src())\n",
            2,
        ),
        (
            "helper drops the call without touching specs",
            "h.py",
            "def helper(value):\n    pass\n",
            1,
        ),
        (
            "helper gains a closure without touching specs",
            "h.py",
            "def helper(value):\n    def inner():\n        return value\n",
            1,
        ),
        ("unrelated file", "u.py", "def u():\n    pass\n", 1),
        (
            "helper forwards to a second file",
            "h.py",
            "from i import inner\n\ndef helper(value):\n    inner(value)\n",
            2,
        ),
        (
            "second file appears",
            "i.py",
            "def inner(value):\n    mystery(value)\n",
            2,
        ),
    ] {
        adapter.write(path, content);
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            GAP_RULES,
            &["--report-lost-taint"],
        );
        let json = report_to_json(&result.report);
        let found =
            json["completeness"]["summary"]["precision_gap"]["UNSUPPORTED_LANGUAGE_CONSTRUCT"]
                .as_u64()
                .unwrap_or(0);
        assert_eq!(found, gaps, "[{label}] {json}");
    }
}

/// Lost taint is only reported while the program has a sink, so the edit that adds the first
/// one, or removes the last one, changes the gaps of files it did not touch.
#[test]
fn lost_taint_gaps_follow_the_first_and_last_sink_across_edits() {
    for cap in [CacheConfig::default().max_bytes, 0] {
        let mut adapter = InMemoryWatchAdapter::from_files([
            ("h.py", "def helper(value):\n    mystery(value)\n"),
            (
                "m.py",
                "from h import helper\n\ndef g():\n    helper(src())\n",
            ),
            ("u.py", "def u():\n    pass\n"),
            ("c.c", "void f(void) {\n\tmystery(src());\n}\n"),
        ]);
        let cfg = EngineConfig {
            cache: CacheConfig { max_bytes: cap },
            ..reporting()
        };
        let rules = [RuleSource {
            file: "rules.yaml",
            content: GAP_RULES,
        }];
        let mut engine = WorkspaceEngine::initialize(cfg, &rules, &adapter).unwrap();

        let check = |label: &str, report: &ScanReport, exit, adapter: &_, gaps: u64| {
            let label = format!("cap-{cap}: {label}");
            assert_matches_cold(
                &label,
                report,
                exit,
                adapter,
                GAP_RULES,
                &["--report-lost-taint"],
            );
            let json = report_to_json(report);
            let found =
                json["completeness"]["summary"]["precision_gap"]["UNSUPPORTED_LANGUAGE_CONSTRUCT"]
                    .as_u64()
                    .unwrap_or(0);
            assert_eq!(found, gaps, "[{label}] {json}");
        };
        check(
            "no sink",
            &engine.last_result().report,
            engine.last_result().exit_code,
            &adapter,
            0,
        );

        let no_sink = "def u():\n    pass\n";
        let sink = "def u():\n    sink(1)\n";
        for (label, path, content, gaps) in [
            ("unconnected file gains a sink", "u.py", Some(sink), 1),
            ("unrelated edit keeps the gap", "n.py", Some(no_sink), 1),
            ("last sink removed", "u.py", Some(no_sink), 0),
            ("new file has a sink", "s.py", Some(sink), 1),
            ("file with the last sink deleted", "s.py", None, 0),
            (
                "the source file gains a sink",
                "m.py",
                Some(
                    "from h import helper\n\ndef g():\n    helper(src())\n\ndef s():\n    sink(1)\n",
                ),
                1,
            ),
            (
                "and loses it",
                "m.py",
                Some("from h import helper\n\ndef g():\n    helper(src())\n"),
                0,
            ),
            (
                "first sink in C",
                "s.c",
                Some("void s(void) {\n\tsink(1);\n}\n"),
                1,
            ),
            (
                "last sink in C removed",
                "s.c",
                Some("void s(void) {\n}\n"),
                0,
            ),
        ] {
            match content {
                Some(content) => adapter.write(path, content),
                None => adapter.delete(path),
            }
            let result = engine.poll_and_apply(&mut adapter);
            check(label, &result.report, result.exit_code, &adapter, gaps);
        }
    }
}

/// Watch revisits lost taint only where an edit can change it. What an untouched caller gets
/// from an edited callee, and what a call cycle passes around, must still match a cold scan.
#[test]
fn revisited_lost_taint_matches_cold_scan_when_callees_change() {
    for cap in [CacheConfig::default().max_bytes, 0] {
        let pass_on = "def keep(x):\n    return x\n";
        let drop = "def keep(x):\n    return \"c\"\n";
        let ping_taints = "from pong import pong\n\ndef ping(out, n):\n    if n:\n        pong(out, n)\n    else:\n        out.append(src())\n";
        let ping_clean = "from pong import pong\n\ndef ping(out, n):\n    if n:\n        pong(out, n)\n    else:\n        out.append(1)\n";
        let mut adapter = InMemoryWatchAdapter::from_files([
            ("s.py", "def s():\n    sink(1)\n"),
            ("keep.py", pass_on),
            (
                "a.py",
                "from wrap import wrap\nfrom far import lose\n\ndef a():\n    lose(wrap(src()))\n",
            ),
            // Untouched throughout, and what it returns depends on the file that is edited.
            (
                "wrap.py",
                "from keep import keep\n\ndef wrap(y):\n    return keep(y)\n",
            ),
            ("far.py", "def lose(x):\n    mystery(x)\n"),
            ("ping.py", ping_taints),
            (
                "pong.py",
                "from ping import ping\n\ndef pong(out, n):\n    ping(out, n - 1)\n",
            ),
            (
                "b.py",
                "from pong import pong\n\ndef b():\n    got = []\n    pong(got, 3)\n    mystery_b(got)\n",
            ),
            (
                "n.py",
                "from late import late\n\ndef n():\n    late(value=src())\n",
            ),
        ]);
        let cfg = EngineConfig {
            cache: CacheConfig { max_bytes: cap },
            ..reporting()
        };
        let rules = [RuleSource {
            file: "rules.yaml",
            content: GAP_RULES,
        }];
        let mut engine = WorkspaceEngine::initialize(cfg, &rules, &adapter).unwrap();

        let check = |label: &str, report: &ScanReport, exit, adapter: &_, lost: &[&str]| {
            let label = format!("cap-{cap}: {label}");
            assert_matches_cold(
                &label,
                report,
                exit,
                adapter,
                GAP_RULES,
                &["--report-lost-taint"],
            );
            let json = report_to_json(report);
            let found: BTreeSet<&str> = json["completeness"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT")
                .map(|d| d["file"].as_str().unwrap())
                .collect();
            assert_eq!(found, lost.iter().copied().collect(), "[{label}] {json}");
        };
        check(
            "start",
            &engine.last_result().report,
            engine.last_result().exit_code,
            &adapter,
            &["b.py", "far.py", "n.py"],
        );

        for (label, path, content, lost) in [
            (
                "callee stops returning its argument",
                "keep.py",
                drop,
                &["b.py", "n.py"][..],
            ),
            (
                "and returns it again",
                "keep.py",
                pass_on,
                &["b.py", "far.py", "n.py"],
            ),
            (
                "far callee moves",
                "far.py",
                "# moved\ndef lose(x):\n    mystery(x)\n",
                &["b.py", "far.py", "n.py"],
            ),
            (
                "callee gains a parameter before the used one",
                "far.py",
                "def lose(flag, x=None):\n    mystery(x)\n",
                &["b.py", "n.py"],
            ),
            (
                "and loses it",
                "far.py",
                "def lose(x):\n    mystery(x)\n",
                &["b.py", "far.py", "n.py"],
            ),
            (
                "the source leaves a call cycle",
                "ping.py",
                ping_clean,
                &["far.py", "n.py"],
            ),
            (
                "and comes back",
                "ping.py",
                ping_taints,
                &["b.py", "far.py", "n.py"],
            ),
            (
                "the cycle is broken",
                "pong.py",
                "def pong(out, n):\n    pass\n",
                &["far.py", "n.py"],
            ),
            (
                "and closed again",
                "pong.py",
                "from ping import ping\n\ndef pong(out, n):\n    ping(out, n - 1)\n",
                &["b.py", "far.py", "n.py"],
            ),
            (
                "the missing module appears, which resolves an untouched call",
                "late.py",
                "def late(value):\n    pass\n",
                &["b.py", "far.py"],
            ),
            (
                "its parameter is renamed, so the keyword binds nothing",
                "late.py",
                "def late(other):\n    pass\n",
                &["b.py", "far.py", "n.py"],
            ),
        ] {
            adapter.write(path, content);
            let result = engine.poll_and_apply(&mut adapter);
            check(label, &result.report, result.exit_code, &adapter, lost);
        }
    }
}

#[test]
fn toggling_taint_exactness_on_sanitizer_and_source_matches_cold_scan() {
    let make_rules = |src_exact: bool, san_exact: bool| {
        format!(
            r#"
rules:
  - id: exactness-toggle
    languages: [python]
    mode: taint
    message: Taint reaches sink
    severity: ERROR
    pattern-sources:
      - pattern: source_wrap(...)
        exact: {src_exact}
    pattern-sinks:
      - patterns:
          - pattern: sink($X)
          - focus-metavariable: $X
    pattern-sanitizers:
      - pattern: san_wrap(...)
        exact: {san_exact}
"#
        )
    };

    // - `san_wrap(sink(u))`: with `san_exact=true`, only `san_wrap(...)` is sanitized so `sink(u)`
    //   still fires; with `san_exact=false`, contained `sink(u)` is sanitized and does not fire.
    // - `source_wrap(sink(clean))`: with `src_exact=true`, only `source_wrap(...)`'s return value
    //   is tainted so `sink(clean)` does not fire; with `src_exact=false`, contained `clean` is
    //   tainted and `sink(clean)` fires.
    let adapter = InMemoryWatchAdapter::from_files([(
        "app.py",
        "def test_san():\n    u = source_wrap()\n    san_wrap(sink(u))\n\ndef test_src():\n    clean = 1\n    source_wrap(sink(clean))\n",
    )]);

    let r_tt = make_rules(true, true);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig::default(),
        &[RuleSource {
            file: "rules.yaml",
            content: &r_tt,
        }],
        &adapter,
    )
    .unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 1);
    assert_matches_cold(
        "src-true-san-true",
        &engine.last_result().report,
        engine.last_result().exit_code,
        &adapter,
        &r_tt,
        &[],
    );

    // Toggle sanitizer exact: true -> false (finding in test_san disappears).
    let r_tf = make_rules(true, false);
    let res_tf = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: &r_tf,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(res_tf.report.findings.len(), 0);
    assert_matches_cold(
        "src-true-san-false",
        &res_tf.report,
        res_tf.exit_code,
        &adapter,
        &r_tf,
        &[],
    );

    // Toggle source exact: true -> false (finding in test_src appears).
    let r_ff = make_rules(false, false);
    let res_ff = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: &r_ff,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(res_ff.report.findings.len(), 1);
    assert_matches_cold(
        "src-false-san-false",
        &res_ff.report,
        res_ff.exit_code,
        &adapter,
        &r_ff,
        &[],
    );

    // Toggle sanitizer exact: false -> true (both findings now fire).
    let r_ft = make_rules(false, true);
    let res_ft = engine
        .apply_rule_update(
            &[RuleSource {
                file: "rules.yaml",
                content: &r_ft,
            }],
            &adapter,
        )
        .unwrap();
    assert_eq!(res_ft.report.findings.len(), 2);
    assert_matches_cold(
        "src-false-san-true",
        &res_ft.report,
        res_ft.exit_code,
        &adapter,
        &r_ft,
        &[],
    );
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

// =============================================================================
// Watch must equal a cold scan (PR #17 review)
// =============================================================================

const SRC_SINK_RULES: &str = r#"
rules:
  - id: src-to-sink
    languages: [python]
    mode: taint
    message: tainted value reaches sink
    severity: ERROR
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

/// A sink file that no source reaches yet must still be remembered when a later edit adds the
/// source.
#[test]
fn sink_in_newly_added_file_is_found_once_a_later_edit_calls_it() {
    let mut adapter =
        InMemoryWatchAdapter::from_files([("m.py", "import missing\n\ndef g():\n    pass\n")]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    let steps: [(&str, &str, &str); 3] = [
        ("add helper", "h.py", "def helper(x):\n    sink(x)\n"),
        (
            "call helper",
            "m.py",
            "from h import helper\n\ndef g():\n    helper(src())\n",
        ),
        (
            "edit again",
            "m.py",
            "from h import helper\n\ndef g():\n    value = src()\n    helper(value)\n",
        ),
    ];
    for (label, path, content) in steps {
        adapter.write(path, content);
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            SRC_SINK_RULES,
            &[],
        );
    }
    assert_eq!(engine.last_result().report.findings.len(), 1);
}

#[test]
fn watch_follows_go_select_cases_as_a_cold_scan_does() {
    let helper = |body: &str| {
        format!(
            "package main\n\nfunc helper(x string, c, e chan string) string {{\n{body}\n\treturn x\n}}\n"
        )
    };
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("go.mod", "module example.com/m\n\ngo 1.22\n"),
        ("h.go", &helper("")),
        (
            "m.go",
            "package main\n\nfunc g(c, e chan string) {\n\tsink(helper(src(), c, e))\n}\n",
        ),
    ]);
    let rules_yaml = SRC_SINK_RULES.replace("python", "go");
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    for (label, body, findings) in [
        (
            "one case cleans",
            "\tselect {\n\tcase x = <-c:\n\tcase <-e:\n\t}",
            1,
        ),
        (
            "every case cleans",
            "\tselect {\n\tcase x = <-c:\n\tcase <-e:\n\t\tx = \"a\"\n\t}",
            0,
        ),
        (
            "a default that does nothing",
            "\tselect {\n\tcase x = <-c:\n\tdefault:\n\t}",
            1,
        ),
        (
            "a sink in a case",
            "\tselect {\n\tcase <-c:\n\t\tsink(x)\n\t\treturn \"a\"\n\t}",
            1,
        ),
        ("waits for ever", "\tselect {}", 0),
    ] {
        adapter.write("h.go", helper(body));
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &[],
        );
        assert_eq!(result.report.findings.len(), findings, "{label}");
    }
}

/// An in-memory workspace in which chosen files can stop being readable without any event.
struct LockableSource {
    files: InMemoryWatchAdapter,
    locked: BTreeSet<String>,
}

impl WorkspaceSource for LockableSource {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        if self.locked.contains(rel_path) {
            return Err(format!("permission denied: {rel_path}"));
        }
        self.files.read_file(rel_path, max_bytes)
    }

    fn list_files(&self) -> Result<Vec<String>, String> {
        self.files.list_files()
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        self.files.path_exists(rel_path)
    }

    fn root_dir(&self) -> &Path {
        self.files.root_dir()
    }
}

/// Cold scan of the same workspace with the locked files made unreadable on disk.
#[cfg(unix)]
fn cold_scan_locked(source: &LockableSource, rules_yaml: &str) -> Option<(i32, Value)> {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("cold_locked");
    let rules_path = dir.0.join("rules.yaml");
    fs::write(&rules_path, rules_yaml).unwrap();
    let src_dir = dir.0.join("src");
    for (rel, content) in source.files.files() {
        let path = src_dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content.as_bytes()).unwrap();
        if source.locked.contains(rel) {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::File::open(&path).is_ok() {
                // Privileged users read anything; the scenario cannot be set up for them.
                return None;
            }
        }
    }
    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules_path)
        .args(["--format", "json"])
        .arg(&src_dir)
        .output()
        .unwrap();
    Some((
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap(),
    ))
}

/// Locks `locked` behind the engine's back, edits `edited`, and requires the result of a cold
/// scan of the same tree: the lost file is recorded, never silently skipped.
#[cfg(unix)]
fn assert_reread_failure_is_recorded(
    files: &[(&str, &str)],
    rules_yaml: &str,
    locked: &str,
    edited: (&str, &str),
) {
    let mut source = LockableSource {
        files: InMemoryWatchAdapter::from_files(files.iter().copied()),
        locked: BTreeSet::new(),
    };
    let rules = [RuleSource {
        file: "rules.yaml",
        content: rules_yaml,
    }];
    let config = EngineConfig {
        cache: CacheConfig { max_bytes: 0 },
        ..EngineConfig::default()
    };
    let mut engine = WorkspaceEngine::initialize(config, &rules, &source).unwrap();
    assert!(!engine.last_result().report.findings.is_empty());

    source.locked.insert(locked.to_string());
    source.files.write(edited.0, edited.1);
    let events = source.files.drain_events();
    let result = engine.apply_events(&events, &source);

    let Some((cold_code, cold)) = cold_scan_locked(&source, rules_yaml) else {
        return;
    };
    let inc = report_to_json(&result.report);
    assert_eq!(inc["completeness"], cold["completeness"], "{locked}");
    assert_eq!(inc["findings"], cold["findings"], "{locked}");
    assert_eq!(result.exit_code as i32, cold_code, "{locked}");
}

#[cfg(unix)]
#[test]
fn unreadable_python_file_is_recorded_when_it_has_to_be_reread() {
    assert_reread_failure_is_recorded(
        &[
            ("h.py", "def helper(x):\n    sink(x)\n"),
            (
                "m.py",
                "from h import helper\n\ndef g():\n    helper(src())\n",
            ),
        ],
        SRC_SINK_RULES,
        "h.py",
        (
            "m.py",
            "from h import helper\n\ndef g():\n    value = src()\n    helper(value)\n",
        ),
    );
}

#[cfg(unix)]
#[test]
fn unreadable_go_file_is_recorded_when_it_has_to_be_reread() {
    assert_reread_failure_is_recorded(
        &[
            ("go.mod", "module example.com/m\n\ngo 1.22\n"),
            (
                "h.go",
                "package main\n\nfunc helper(x string) {\n\tsink(x)\n}\n",
            ),
            ("m.go", "package main\n\nfunc g() {\n\thelper(src())\n}\n"),
        ],
        &SRC_SINK_RULES.replace("python", "go"),
        "h.go",
        (
            "m.go",
            "package main\n\nfunc g() {\n\tvalue := src()\n\thelper(value)\n}\n",
        ),
    );
}

#[cfg(unix)]
#[test]
fn unreadable_c_file_is_recorded_when_it_has_to_be_reread() {
    assert_reread_failure_is_recorded(
        &[
            ("h.c", "void helper(char *x) {\n    sink(x);\n}\n"),
            (
                "m.c",
                "void helper(char *x);\nvoid g(void) {\n    helper(src());\n}\n",
            ),
        ],
        &SRC_SINK_RULES.replace("python", "c"),
        "h.c",
        (
            "m.c",
            "void helper(char *x);\nvoid g(void) {\n    char *v = src();\n    helper(v);\n}\n",
        ),
    );
}

#[cfg(unix)]
#[test]
fn unreadable_file_with_search_findings_is_recorded_when_its_text_is_needed() {
    assert_reread_failure_is_recorded(
        &[("h.py", "eval(x)\n"), ("m.py", "clean()\n")],
        MULTI_RULES,
        "h.py",
        ("m.py", "clean(1)\n"),
    );
}

const C_AND_CPP_RULES: &str = r#"
rules:
  - id: c-gets
    languages: [c]
    severity: ERROR
    message: gets
    pattern: gets(...)
  - id: cpp-gets
    languages: [cpp]
    severity: ERROR
    message: gets
    pattern: gets(...)
  - id: c-flow
    languages: [c]
    mode: taint
    severity: ERROR
    message: flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
  - id: cpp-flow
    languages: [cpp]
    mode: taint
    severity: ERROR
    message: flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

/// A header's language follows its includers as they come and go, as in a cold scan.
#[test]
fn header_language_follows_includers_across_edits() {
    let header = "static void h(char *b) {\n    gets(b);\n    sink(src());\n}\n";
    let rules = [RuleSource {
        file: "rules.yaml",
        content: C_AND_CPP_RULES,
    }];
    let config = EngineConfig {
        cache: CacheConfig { max_bytes: 0 },
        ..EngineConfig::default()
    };
    for config in [EngineConfig::default(), config] {
        let mut adapter = InMemoryWatchAdapter::from_files([("shared.h", header)]);
        let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
        let check = |label: &str, engine: &WorkspaceEngine, adapter: &InMemoryWatchAdapter| {
            let result = engine.last_result();
            assert_matches_cold(
                label,
                &result.report,
                result.exit_code,
                adapter,
                C_AND_CPP_RULES,
                &[],
            );
        };
        check("header only", &engine, &adapter);
        assert_eq!(engine.last_result().report.findings.len(), 4);

        let unit = "#include \"shared.h\"\nint main(void) { return 0; }\n";
        for (label, path, content) in [
            ("c unit", "lib.c", Some(unit)),
            ("cpp unit", "app.cpp", Some(unit)),
            ("c unit stops including", "lib.c", Some("int x;\n")),
            ("c unit removed", "lib.c", None),
            ("header edited", "shared.h", Some("class A {};\n")),
            ("header restored", "shared.h", Some(header)),
            ("cpp unit removed", "app.cpp", None),
        ] {
            match content {
                Some(content) => adapter.write(path, content),
                None => adapter.delete(path),
            }
            engine.poll_and_apply(&mut adapter);
            check(label, &engine, &adapter);
        }
    }
}

/// A header analyzed in both C and C++ is solved again in both after each kind of change.
#[test]
fn a_header_analyzed_as_c_and_cpp_is_solved_again_in_both() {
    let header = "static void h(void) {\n    sink(src());\n}\n";
    let emptied = "static void h(void) {\n}\n";
    let oversized = format!("{header}/* {} */\n", "x".repeat(200));
    let rules = [RuleSource {
        file: "rules.yaml",
        content: C_AND_CPP_RULES,
    }];
    let config = EngineConfig {
        max_file_bytes: 150,
        ..EngineConfig::default()
    };
    let mut adapter = InMemoryWatchAdapter::from_files([("d.h", header)]);
    let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 2);

    for (label, content, findings) in [
        ("body emptied", Some(emptied), 0),
        ("body restored", Some(header), 2),
        ("over the size limit", Some(oversized.as_str()), 0),
        ("under the size limit again", Some(header), 2),
        (
            "C++ only",
            Some("class K {};\nstatic void h(void) {\n    sink(src());\n}\n"),
            1,
        ),
        ("both again", Some(header), 2),
        ("deleted", None, 0),
    ] {
        match content {
            Some(content) => adapter.write("d.h", content),
            None => adapter.delete("d.h"),
        }
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            C_AND_CPP_RULES,
            &["--max-file-bytes", "150"],
        );
        assert_eq!(result.report.findings.len(), findings, "{label}");
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_header_analyzed_as_c_and_cpp_keeps_no_findings() {
    let header = "static void h(void) {\n    sink(src());\n}\n";
    assert_reread_failure_is_recorded(
        &[("d.h", header)],
        C_AND_CPP_RULES,
        "d.h",
        ("d.h", "static void h(void) {\n}\n"),
    );
}

/// A cancelled revision is not a completed one: the last report stands, and the next revision
/// redoes the work.
#[test]
fn cancelled_revision_keeps_the_last_report_and_is_redone() {
    let mut adapter = InMemoryWatchAdapter::from_files([("app.py", "eval(x)\n")]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: MULTI_RULES,
    }];
    let cancel = Arc::new(AtomicBool::new(true));
    let config = EngineConfig {
        cancel: Some(Arc::clone(&cancel)),
        ..EngineConfig::default()
    };
    let initial = WorkspaceEngine::initialize(config.clone(), &rules, &adapter);
    assert!(matches!(initial, Err(EngineUpdateError::Cancelled)));

    cancel.store(false, Ordering::Relaxed);
    let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
    let before = report_to_json(&engine.last_result().report);

    cancel.store(true, Ordering::Relaxed);
    adapter.write("app.py", "eval(x)\neval(y)\n");
    adapter.write("new.py", "eval(z)\n");
    let cancelled = engine.poll_and_apply(&mut adapter);
    assert_eq!(cancelled.aborted, Some(RevisionAbort::Cancelled));
    assert_eq!(report_to_json(&cancelled.report), before);
    assert_eq!(report_to_json(&engine.last_result().report), before);

    cancel.store(false, Ordering::Relaxed);
    adapter.write("other.py", "clean()\n");
    let result = engine.poll_and_apply(&mut adapter);
    assert_eq!(result.aborted, None);
    assert_eq!(result.report.findings.len(), 3);
    assert_matches_cold(
        "after cancellation",
        &result.report,
        result.exit_code,
        &adapter,
        MULTI_RULES,
        &[],
    );
}

#[test]
fn a_new_module_that_changes_import_resolution_matches_cold_scan() {
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("sub/d.py", "from a import h\n\ndef g():\n    h(src())\n"),
        ("sub/deep/a.py", "def other():\n    pass\n"),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    for (label, content, findings) in [
        ("module appears", Some("def h(x):\n    sink(x)\n"), 1),
        ("module changes", Some("def h(x):\n    pass\n"), 0),
        ("and back", Some("def h(x):\n    sink(x)\n"), 1),
        ("module goes", None, 0),
    ] {
        match content {
            Some(content) => adapter.write("a.py", content),
            None => adapter.delete("a.py"),
        }
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            SRC_SINK_RULES,
            &[],
        );
        assert_eq!(result.report.findings.len(), findings, "[{label}]");
    }
}

/// A directory renamed soon after a file in it was written arrives as the write of the old path
/// followed by a request to reconcile with the listing.
#[test]
fn a_file_written_and_moved_away_in_one_batch_matches_cold_scan() {
    let mut adapter = InMemoryWatchAdapter::from_files([("m.py", "def g():\n    pass\n")]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    adapter.write("sub2/d.py", "def g():\n    sink(src())\n");
    adapter.drain_events();
    let result = engine.apply_events(
        &[
            WatchEvent::Created("sub/d.py".to_string()),
            WatchEvent::Modified("sub/d.py".to_string()),
            WatchEvent::Created("sub2/d.py".to_string()),
            WatchEvent::Overflow,
        ],
        &adapter,
    );
    assert_matches_cold(
        "written then moved",
        &result.report,
        result.exit_code,
        &adapter,
        SRC_SINK_RULES,
        &[],
    );
    assert_eq!(result.report.findings.len(), 1);
}

/// Two translation units define the callee, so two traces tie. Which one is shown must not
/// depend on the order in which watch first saw the files.
#[test]
fn a_tie_between_two_traces_matches_cold_scan_after_files_are_recreated() {
    let rules_yaml = SRC_SINK_RULES.replace("[python]", "[c]");
    let first = "\n\n\nchar *g(char *x) {\n    return x;\n}\n";
    let second = "char *g(char *x) {\n    return x;\n}\n";
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("a.c", first),
        (
            "m.c",
            "char *src(void);\nchar *g(char *x);\nvoid m(void) {\n    sink(g(src()));\n}\n",
        ),
        ("z.c", second),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();

    adapter.delete("a.c");
    engine.poll_and_apply(&mut adapter);
    adapter.write("a.c", first);
    let result = engine.poll_and_apply(&mut adapter);
    assert_matches_cold(
        "recreated",
        &result.report,
        result.exit_code,
        &adapter,
        &rules_yaml,
        &[],
    );
    assert_eq!(result.report.findings.len(), 1);
}

/// Functions that call each other are solved in rounds. Watch repeats them after an edit, and must
/// keep the sinks of one function apart as a cold scan does.
#[test]
fn an_edited_recursion_matches_cold_scan() {
    let source = |path: &str| format!("def main(t):\n    t.{path} = src()\n    name(t)\n");
    let mut adapter = InMemoryWatchAdapter::from_files([(
        "a.py",
        format!(
            "def show(n):\n    sink(name(n))\n    sink(n.x)\ndef name(n):\n    show(n.b.c)\n    \
             return n.y\n{}",
            source("z")
        ),
    )]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    let base = adapter.files()["a.py"].to_string();

    for (path, sink_lines) in [("b.c.y", &[2][..]), ("b.c.x", &[3]), ("b.c.z", &[])] {
        adapter.write("a.py", base.replace(&source("z"), &source(path)));
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            path,
            &result.report,
            result.exit_code,
            &adapter,
            SRC_SINK_RULES,
            &[],
        );
        let found: Vec<u32> = result
            .report
            .findings
            .iter()
            .map(|f| f.start_line)
            .collect();
        assert_eq!(found, sink_lines, "{path}");
    }
}

/// A label, the files edited at once, and the lines of the findings after that.
type Batch<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [u32]);

/// Applies each batch of edits to a fresh copy of a Python project, and compares the report with a
/// cold scan and with the lines of the findings that are expected.
fn assert_batches_match_cold(project: &str, files: &[(&str, &str)], batches: &[Batch<'_>]) {
    for &(label, edits, expected) in batches {
        let label = &format!("{project}: {label}");
        let mut adapter = InMemoryWatchAdapter::from_files(files.iter().copied());
        let rules = [RuleSource {
            file: "rules.yaml",
            content: SRC_SINK_RULES,
        }];
        let mut engine =
            WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
        for &(path, content) in edits {
            adapter.write(path, content);
        }
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            SRC_SINK_RULES,
            &[],
        );
        let lines: Vec<u32> = result
            .report
            .findings
            .iter()
            .map(|f| f.start_line)
            .collect();
        assert_eq!(lines, expected, "[{label}]");
    }
}

/// The callers of a recursive function follow what it reaches in another file.
#[test]
fn callers_of_a_recursion_follow_a_sink_that_moves() {
    let run = "def run(a):\n    show(a)\ndef show(a):\n";
    let first = &format!("{run}    sink(a)\n    other(a)\n");
    let longer = &format!("{run}    x = 1\n    y = 2\n    sink(a)\n    other(a)\n");
    let start = "import main\ndef begin():\n    main.start(src())\n";
    let batches: &[Batch<'_>] = &[
        (
            "statements above the sink",
            &[("helper.py", longer)],
            &[6, 6],
        ),
        (
            "another caller is edited too",
            &[
                ("helper.py", longer),
                ("begin.py", &format!("x = 1\n{start}")),
            ],
            &[6, 6],
        ),
        (
            "the sink changes places with another call",
            &[("helper.py", &format!("{run}    other(a)\n    sink(a)\n"))],
            &[5, 5],
        ),
        (
            "the sink moves up into the function called",
            &[("helper.py", "def run(a):\n    x = 1\n    sink(a)\n")],
            &[3, 3],
        ),
        (
            "only a comment",
            &[("helper.py", &format!("# moved\n{first}"))],
            &[5, 5],
        ),
        (
            "the sink is gone",
            &[("helper.py", &format!("{run}    other(a)\n"))],
            &[],
        ),
    ];
    for (project, functions) in [
        (
            "calls itself",
            "def start(p):\n    start(p)\n    helper.run(p)\n",
        ),
        (
            "call each other",
            "def start(p):\n    odd(p)\ndef odd(p):\n    start(p)\n    helper.run(p)\n",
        ),
        ("no recursion", "def start(p):\n    helper.run(p)\n"),
    ] {
        let main = format!("import helper\n{functions}def main():\n    start(src())\n");
        assert_batches_match_cold(
            project,
            &[
                ("main.py", &main),
                ("begin.py", start),
                ("helper.py", first),
            ],
            batches,
        );
    }
}

/// A function that is solved again may call one that is not, which goes on into the edited file.
/// The steps it takes over from there have to be where the edit moved them.
#[test]
fn steps_behind_an_untouched_function_follow_an_edit() {
    let show = "def show(a):\n    sink(a)\n";
    let get = "def get():\n    return src()\n";
    let walk = "import a\ndef walk(p):\n    a.show(p)\ndef fetch():\n    return a.get()\n";
    // The value reaches `show` in a function that is passed to another file.
    let inner = "import a\nimport run\ndef walk(p):\n    def back():\n        a.show(p)\n    \
                 run.later(back)\ndef fetch():\n    return a.get()\n";
    let start = "import b\ndef start():\n    b.walk(src())\n    other(b.fetch())\n";
    let one_file = &format!("{start}{show}{get}");
    let sink_file = &format!("{show}{get}");
    let run = ("run.py", "def later(f):\n    f()\n");
    for (project, between) in [("a call", walk), ("an inner function", inner)] {
        assert_batches_match_cold(
            project,
            &[("a.py", one_file), ("b.py", between), run],
            &[
                (
                    "comment",
                    &[("a.py", &format!("# moved\n{one_file}"))],
                    &[7],
                ),
                (
                    "the file in between moves too",
                    &[
                        ("a.py", &format!("# moved\n{one_file}")),
                        ("b.py", &format!("# moved\n{between}")),
                    ],
                    &[7],
                ),
                (
                    "the source comes back that way",
                    &[(
                        "a.py",
                        &format!("# moved\n{}", one_file.replace("other(", "sink(")),
                    )],
                    &[5, 7],
                ),
            ],
        );
        assert_batches_match_cold(
            project,
            &[("a.py", sink_file), ("b.py", between), ("c.py", start), run],
            &[
                (
                    "the caller stays",
                    &[("a.py", &format!("# moved\n{sink_file}"))],
                    &[3],
                ),
                (
                    "the caller moves",
                    &[
                        ("a.py", &format!("# moved\n{sink_file}")),
                        ("c.py", &format!("# moved\n{start}")),
                    ],
                    &[3],
                ),
                (
                    "only the caller moves",
                    &[("c.py", &format!("# moved\n{start}"))],
                    &[2],
                ),
            ],
        );
    }
}

/// A trace names the variable that an inner function captures, also to callers in other files.
#[test]
fn a_renamed_captured_variable_is_shown_to_callers_in_other_files() {
    let code = "def run(a):\n    data = a\n    def inner():\n        sink(data)\n    inner()\n";
    let renamed = |name: &str| code.replace("data", name);
    assert_batches_match_cold(
        "renamed",
        &[
            (
                "main.py",
                "import helper\ndef main():\n    helper.run(src())\n",
            ),
            ("helper.py", code),
        ],
        &[
            ("same length", &[("helper.py", &renamed("text"))], &[4]),
            ("longer", &[("helper.py", &renamed("content"))], &[4]),
            (
                "with a new statement",
                &[(
                    "helper.py",
                    &renamed("text").replace("    inner()", "    x = 1\n    inner()"),
                )],
                &[4],
            ),
            (
                "only the parameter",
                &[(
                    "helper.py",
                    &code.replace("run(a)", "run(b)").replace("= a", "= b"),
                )],
                &[4],
            ),
        ],
    );
}

/// Keyword arguments find their parameter by its name, which the summary of the function does not
/// hold: swapping two names changes what reaches the sink, and nothing else.
#[test]
fn a_renamed_parameter_is_noticed_by_callers_in_other_files() {
    for (project, functions) in [
        ("a call", "def main():\n    helper.run(a=src(), b=1)\n"),
        (
            "a recursion",
            "def walk(p):\n    walk(p)\n    helper.run(a=p, b=1)\ndef main():\n    walk(src())\n",
        ),
    ] {
        let main = &format!("import helper\n{functions}");
        assert_batches_match_cold(
            project,
            &[
                ("main.py", main),
                ("helper.py", "def run(a, b):\n    sink(a)\n"),
            ],
            &[
                (
                    "swapped",
                    &[("helper.py", "def run(b, a):\n    sink(b)\n")],
                    &[],
                ),
                (
                    "another name",
                    &[("helper.py", "def run(x, b):\n    sink(x)\n")],
                    &[],
                ),
                (
                    "the other name",
                    &[("helper.py", "def run(a, x):\n    sink(a)\n")],
                    &[2],
                ),
            ],
        );
        assert_batches_match_cold(
            project,
            &[
                ("main.py", main),
                ("helper.py", "def run(x, b):\n    sink(x)\n"),
            ],
            &[(
                "now it fits",
                &[("helper.py", "def run(a, b):\n    sink(a)\n")],
                &[2],
            )],
        );
    }
}

/// Two functions that call each other, and a sink in another file that moves. These languages are
/// solved again as a whole after an edit.
#[test]
fn a_recursion_in_go_c_and_cpp_matches_cold_scan_across_edits() {
    let c_helper = "void show(char *a) {\n\tsink(a);\n}\nvoid run(char *a) {\n\tshow(a);\n}\n";
    let c_main = "void run(char *a);\nvoid odd(char *p);\nvoid even(char *p) {\n\todd(p);\n}\n\
                  void odd(char *p) {\n\teven(p);\n\trun(p);\n}\n\
                  void start(void) {\n\teven(src());\n}\n";
    let go_helper =
        "package p\nfunc show(a string) {\n\tsink(a)\n}\nfunc run(a string) {\n\tshow(a)\n}\n";
    let go_main = "package p\nfunc even(p string) {\n\todd(p)\n}\n\
                   func odd(p string) {\n\teven(p)\n\trun(p)\n}\n\
                   func start() {\n\teven(src())\n}\n";
    for (language, helper, main, code, user) in [
        ("go", "helper.go", "main.go", go_helper, go_main),
        ("c", "helper.c", "main.c", c_helper, c_main),
        ("cpp", "helper.cc", "main.cc", c_helper, c_main),
    ] {
        assert_edits_match_cold(
            language,
            helper,
            (main, user),
            &[
                ("first", code, 1),
                (
                    "moved",
                    &format!("{code}\n").replace("\tsink", "\n\tsink"),
                    1,
                ),
                (
                    "a statement",
                    &code.replace("\tsink", "\tsink(1);\n\tsink"),
                    1,
                ),
                ("no sink", &code.replace("sink(a)", "other(a)"), 0),
            ],
        );
    }
}

/// Six rules find six different things, so a result under the wrong rule would be seen.
#[test]
fn several_rules_match_cold_scan_with_one_job_and_with_four() {
    let c_helper = |calls: &str| format!("void helper(char *a) {{\n{calls}}}\n");
    let c_main = "void helper(char *a);\nvoid start(void) {\n\thelper(src());\n}\n";
    let go_helper = |calls: &str| format!("package p\nfunc helper(a string) {{\n{calls}}}\n");
    let go_main = "package p\nfunc start() {\n\thelper(src())\n}\n";
    let calls = |rules: std::ops::Range<usize>| -> String {
        rules
            .map(|i| format!("\tsink{i}(a);\n\tlost{i}(a);\n"))
            .collect()
    };
    for (language, helper_file, helper, main_file, main) in [
        (
            "go",
            "helper.go",
            &go_helper as &dyn Fn(&str) -> String,
            "main.go",
            go_main,
        ),
        ("c", "helper.c", &c_helper, "main.c", c_main),
        ("cpp", "helper.cc", &c_helper, "main.cc", c_main),
    ] {
        let mut rules_yaml = String::from("rules:\n");
        for i in 0..6 {
            rules_yaml += &format!(
                "  - {{id: rule{i}, languages: [{language}], mode: taint, message: m, severity: ERROR, \
                 pattern-sources: [{{pattern: src()}}], pattern-sinks: [{{pattern: sink{i}(...)}}]}}\n"
            );
        }
        let rules = [RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }];
        for jobs in [1, 4] {
            let config = EngineConfig {
                jobs,
                ..reporting()
            };
            let mut adapter = InMemoryWatchAdapter::from_files([
                (helper_file, helper("").as_str()),
                (main_file, main),
            ]);
            let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
            for sinks in [0..6, 1..4, 5..5, 2..6] {
                adapter.write(helper_file, helper(&calls(sinks.clone())));
                let result = engine.poll_and_apply(&mut adapter);
                let label = format!("{language}, {jobs} jobs, sinks {sinks:?}");
                assert_matches_cold(
                    &label,
                    &result.report,
                    result.exit_code,
                    &adapter,
                    &rules_yaml,
                    &["--report-lost-taint"],
                );
                assert_eq!(result.report.findings.len(), sinks.len(), "[{label}]");
            }
        }
    }
}

#[derive(Clone)]
struct RandomFunction {
    param: &'static str,
    /// Statements, in which `$` stands for the parameter.
    body: Vec<String>,
}

/// A Python project of functions `f0`, `f1` and so on that call each other across files, most of
/// them in one direction.
struct RandomProject {
    /// State of a linear congruential generator: the same start gives the same project and edits.
    random: u64,
    functions: Vec<RandomFunction>,
}

impl RandomProject {
    const FILES: usize = 3;
    const FUNCTIONS: usize = 9;

    fn new(seed: u64) -> Self {
        let empty = RandomFunction {
            param: "p",
            body: Vec::new(),
        };
        let mut project = Self {
            random: seed,
            functions: vec![empty; Self::FUNCTIONS],
        };
        for f in 0..Self::FUNCTIONS {
            for _ in 0..2 {
                let from = if project.below(6) == 0 { 0 } else { f + 1 };
                let to = from + project.below(Self::FUNCTIONS);
                let call = format!("m{}.f{to}($)", to % Self::FILES);
                let statement = if to >= Self::FUNCTIONS {
                    "def inner():\n        sink($)\n    inner()".to_string()
                } else if project.below(3) == 0 {
                    format!("$ = {call}")
                } else {
                    call
                };
                project.functions[f].body.push(statement);
            }
        }
        project
    }

    fn below(&mut self, limit: usize) -> usize {
        self.random = self
            .random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.random >> 33) as usize % limit
    }

    /// Changes one function without changing what it does.
    fn edit(&mut self) {
        let f = self.below(Self::FUNCTIONS);
        let at = self.below(3);
        let change = self.below(3);
        let function = &mut self.functions[f];
        match change {
            0 => function.param = if function.param == "p" { "value" } else { "p" },
            1 => function.body.insert(at, "# note".to_string()),
            _ => function.body.insert(at, "x = 1".to_string()),
        }
    }

    fn file(&self, file: usize) -> String {
        let mut code: String = (0..Self::FILES).map(|m| format!("import m{m}\n")).collect();
        for (f, RandomFunction { param, body }) in self.functions.iter().enumerate() {
            if f % Self::FILES == file {
                code += &format!("def f{f}({param}):\n");
                for statement in body {
                    code += &format!("    {}\n", statement.replace('$', param));
                }
                code += &format!("    return {param}\n");
            }
        }
        code + &format!("def start():\n    m{file}.f{file}(src())\n")
    }
}

#[test]
fn random_edits_that_change_no_flow_match_cold_scan() {
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut findings = 0;
    for seed in 0..8 {
        let mut project = RandomProject::new(seed);
        let names: Vec<String> = (0..RandomProject::FILES)
            .map(|m| format!("m{m}.py"))
            .collect();
        let mut adapter = InMemoryWatchAdapter::from_files(
            names
                .iter()
                .enumerate()
                .map(|(m, name)| (name.as_str(), project.file(m))),
        );
        let mut engine =
            WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
        for step in 0..6 {
            project.edit();
            for (m, name) in names.iter().enumerate() {
                let code = project.file(m);
                if *adapter.files()[name] != *code {
                    adapter.write(name.as_str(), code);
                }
            }
            let result = engine.poll_and_apply(&mut adapter);
            assert_matches_cold(
                &format!("seed {seed}, edit {step}"),
                &result.report,
                result.exit_code,
                &adapter,
                SRC_SINK_RULES,
                &[],
            );
            findings += result.report.findings.len();
        }
    }
    assert!(findings > 100, "only {findings} findings");
}

/// A function that passes very many fields of its parameter to one sink gets a shortened summary.
/// The finding stays, and watch says so as a cold scan does, also when only a caller was edited.
#[test]
fn a_shortened_summary_is_reported_like_a_cold_scan() {
    let mut code = String::from("def forward(s):\n    sink(s)\ndef helper(p):\n");
    for i in 0..129 {
        code += &format!("    forward(p.f{i})\n");
    }
    // Only one of the fields leads to this sink, and only that one is reported.
    code += "    sink(p.f3)\n";
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("helper.py", code.as_str()),
        ("main.py", "from helper import helper\n"),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: SRC_SINK_RULES,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    for (label, body, findings) in [
        ("first caller", "p.f7 = src()", 1),
        ("edited caller", "p.f8 = src()", 1),
        ("both sinks", "p.f3 = src()", 2),
    ] {
        adapter.write(
            "main.py",
            format!("from helper import helper\ndef main(p):\n    {body}\n    helper(p)\n"),
        );
        let result = engine.poll_and_apply(&mut adapter);
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            SRC_SINK_RULES,
            &[],
        );
        assert_eq!(result.report.findings.len(), findings, "[{label}]");
        assert_eq!(
            report_to_json(&result.report)["completeness"]["summary"]["degradation"],
            serde_json::json!({ "SHAPE_DEPTH_BUDGET_EXCEEDED": 1 }),
            "[{label}]"
        );
    }
}

/// A header analyzed only through the file that includes it is not re-parsed on its own, but
/// its text is still reread for the report.
#[test]
fn an_edited_header_analyzed_through_its_includer_matches_cold_scan() {
    let rules_yaml = SRC_SINK_RULES.replace("[python]", "[c]");
    // The `class` makes this a C++ header, so only the C includer reads it as C.
    let body = "class K {};\nstatic void m(void) { sink(src()); }\n";
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("b.h", format!("int k;\n{body}").as_str()),
        ("c.c", "#include \"b.h\"\n"),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine =
        WorkspaceEngine::initialize(EngineConfig::default(), &rules, &adapter).unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 1);

    adapter.write("b.h", format!("int longer_name;\n{body}"));
    let result = engine.poll_and_apply(&mut adapter);
    assert_matches_cold(
        "header edited",
        &result.report,
        result.exit_code,
        &adapter,
        &rules_yaml,
        &[],
    );
}

/// Edits of how a helper writes to its buffer, which change what a caller in another file sees.
#[test]
fn an_edited_buffer_write_matches_cold_scan() {
    let rules_yaml = SRC_SINK_RULES.replace("python", "c");
    let helper =
        |write: &str| format!("char *cat(char *s, char *t) {{\n    {write};\n    return s;\n}}\n");
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("cat.c", helper("strcpy(s, t)").as_str()),
        (
            "main.c",
            "char *cat(char *s, char *t);\nvoid f(void) {\n    char *p = cat(src(), \"/n\");\n    sink(p);\n    mystery(p);\n}\n",
        ),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    assert!(engine.last_result().report.findings.is_empty());

    for (write, findings) in [
        ("strcpy(s + 3, t)", 1),
        ("strcpy(s, t)", 0),
        ("memcpy(s, t, 3)", 1),
        ("strcpy(s, \"x\")", 0),
    ] {
        adapter.write("cat.c", helper(write));
        let result = engine.poll_and_apply(&mut adapter);
        assert_eq!(result.report.findings.len(), findings, "{write}");
        assert_matches_cold(
            write,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits that decide whether a pointer surely points to one variable, so that a write through it
/// cleans that.
#[test]
fn an_edited_pointer_matches_cold_scan() {
    let code = |second: &str| {
        let start = "void f(char *y, int c) {\n    char *x = \"x\", **p = &x;\n";
        format!("{start}    {second}\n    *p = \"ok\";\n    sink(y);\n}}\n")
    };
    let [sure, one_of_two, in_a_loop] = [
        code("p = &y;"),
        code("if (c) p = &y;"),
        code("while (c--) p = &y;"),
    ];
    let edits: Edits = &[
        ("sure", &sure, 0),
        ("one of two", &one_of_two, 1),
        ("in a loop", &in_a_loop, 1),
    ];
    let user = (
        "main.c",
        "void f(char *y, int c);\nvoid g(int c) {\n    f(src(), c);\n}\n",
    );
    assert_edits_match_cold("c", "helper.c", user, edits);
}

/// Edits that decide whether `strcpy` is the library function or one of the project.
#[test]
fn an_edited_function_with_a_library_name_matches_cold_scan() {
    let main = "void f() {\n    char b[9];\n    strcpy(b, src());\n    sink(b);\n}\n";
    let own = "char *strcpy(char *a, char *b) { sink(b); return a; }";
    let hidden = "static char *strcpy(char *a, char *b) { return a; }";
    let unfit = "void strcpy(int a, int b) {}";
    // Either function may be meant.
    let converting = "void strcpy(const std::string &a, const std::string &b) {}";
    let edits = [
        // Defined in another file: the call may mean either, so both sinks report.
        (own, 2, 0),
        (hidden, 1, 0),
        (unfit, 1, 1),
        (converting, 1, 0),
        ("", 1, 0),
    ];
    for (language, ext, edits) in [("c", "c", &edits[..2]), ("cpp", "cpp", &edits[..])] {
        let rules_yaml = SRC_SINK_RULES.replace("python", language);
        let (own_file, main_file) = (format!("own.{ext}"), format!("main.{ext}"));
        let main = main.replace("strcpy", if ext == "c" { "strcpy" } else { "::strcpy" });
        let mut adapter = InMemoryWatchAdapter::from_files([
            (own_file.as_str(), ""),
            (main_file.as_str(), main.as_str()),
        ]);
        let rules = [RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }];
        let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
        assert_eq!(engine.last_result().report.findings.len(), 1);

        for &(own, findings, gaps) in edits {
            adapter.write(&own_file, own);
            let result = engine.poll_and_apply(&mut adapter);
            assert_eq!(result.report.findings.len(), findings, "{language}: {own}");
            let json = report_to_json(&result.report);
            let summary = &json["completeness"]["summary"]["precision_gap"];
            let found = summary["UNSUPPORTED_LANGUAGE_CONSTRUCT"].as_u64();
            assert_eq!(found.unwrap_or(0), gaps, "{language}: {own}");
            assert_matches_cold(
                own,
                &result.report,
                result.exit_code,
                &adapter,
                &rules_yaml,
                &["--report-lost-taint"],
            );
        }
        // Defined in the file of the call: that one alone, which does nothing.
        adapter.write(&own_file, "");
        adapter.write(&main_file, format!("{hidden}\n{main}"));
        let result = engine.poll_and_apply(&mut adapter);
        assert_eq!(
            result.report.findings.len(),
            0,
            "{language}: in the same file"
        );
        assert_matches_cold(
            hidden,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits of one file that decide which overload a call in another one means.
#[test]
fn edited_overloads_match_cold_scan() {
    let main = "void f() {\n    f(\"x\", src());\n    D d;\n    d.g(1, src());\n}\n";
    let converts = "void f(const std::string &a, const char *b) { sink(b); }\n";
    let exact = "void f(const char *a, const char *b) {}\n";
    let default = "void f(const std::string &a, const char *b, int n = 0) { sink(b); }\n";
    let class = "struct A { void g(int n, char *b) { sink(b); } };\n";
    let hides = "struct D : A { void g(double n, char *b) {} };\n";
    let shows = "struct D : A { using A::g; void g(double n, char *b) {} };\n";
    let virtual_base = "struct D { virtual void g(int n, char *b, int k = 0) {} };\n";
    let overrides = "struct E : D { void g(int n, char *b, int k) override { sink(b); } };\n";
    let overloads = "struct E : D { void g(int n, char *b) { sink(b); } };\n";
    let edits = [
        (converts.to_string(), 1),
        (format!("{converts}{exact}"), 0),
        (format!("{default}{exact}"), 0),
        (default.to_string(), 1),
        (format!("{class}{hides}"), 0),
        (format!("{class}{shows}"), 1),
        (format!("{class}{hides}"), 0),
        (format!("{virtual_base}{overrides}"), 1),
        (format!("{virtual_base}{overloads}"), 0),
        (String::new(), 0),
    ];
    let rules_yaml = SRC_SINK_RULES.replace("python", "cpp");
    let mut adapter = InMemoryWatchAdapter::from_files([("own.cpp", ""), ("main.cpp", main)]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    for (own, findings) in edits {
        adapter.write("own.cpp", own.as_str());
        let result = engine.poll_and_apply(&mut adapter);
        assert_eq!(result.report.findings.len(), findings, "{own}");
        assert_matches_cold(
            &own,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits of a header that decide whether `Row a(b);` after its `#include` declares an object.
#[test]
fn an_edited_type_name_matches_cold_scan() {
    let main = "#include \"own.h\"\nvoid f() {\n    Row a(Text);\n}\n";
    let edits = [("", 1), ("struct Text {};\n", 0), ("", 1)];
    let rules_yaml = SRC_SINK_RULES.replace("python", "cpp");
    let mut adapter = InMemoryWatchAdapter::from_files([("own.h", ""), ("main.cpp", main)]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    for (own, guesses) in edits {
        adapter.write("own.h", own);
        let result = engine.poll_and_apply(&mut adapter);
        let gaps = &report_to_json(&result.report)["completeness"]["summary"]["precision_gap"];
        let guessed = gaps["UNSUPPORTED_LANGUAGE_CONSTRUCT"].as_u64();
        assert_eq!(guessed.unwrap_or(0), guesses, "{own}");
        assert_matches_cold(
            own,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits of an `#ifdef` that decide whether the code after it can be reached.
#[test]
fn an_edited_ifdef_around_an_else_matches_cold_scan() {
    let rules_yaml = SRC_SINK_RULES.replace("python", "c");
    let helper = |group: &str| {
        format!(
            "void use(char *p, int n) {{\n    if (n) {{\n        return;\n{group}\n    }}\n}}\n"
        )
    };
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("use.c", helper("").as_str()),
        (
            "main.c",
            "void use(char *p, int n);\nvoid f(void) {\n    use(src(), 1);\n}\n",
        ),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    assert!(engine.last_result().report.findings.is_empty());

    for (group, findings) in [
        ("#ifdef A\n    } else {\n        sink(p);\n#endif", 1),
        ("#ifdef A\n        sink(p);\n#endif", 0),
        (
            "#ifdef A\n    } else {\n        return;\n#else\n    } else {\n        sink(p);\n#endif",
            1,
        ),
        ("#if 0\n    } else {\n        sink(p);\n#endif", 0),
    ] {
        adapter.write("use.c", helper(group));
        let result = engine.poll_and_apply(&mut adapter);
        assert_eq!(result.report.findings.len(), findings, "{group}");
        assert_matches_cold(
            group,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits of a header whose macros differ per branch, in the places of a type and of a call.
#[test]
fn edited_macros_per_branch_match_cold_scan() {
    let rules_yaml = SRC_SINK_RULES.replace("python", "c");
    let header = |body: &str| format!("#ifndef M_H\n#define M_H\n{body}\n#endif\n");
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("m.h", header("").as_str()),
        (
            "use.c",
            "#include \"m.h\"\nvoid use(char *p, size n) {\n    out(p);\n}\n",
        ),
        (
            "main.c",
            "#include \"m.h\"\nvoid use(char *p, size n);\nvoid f(void) {\n    use(src(), 1);\n}\n",
        ),
    ]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    assert!(engine.last_result().report.findings.is_empty());

    let size = "#ifdef A\n#define size long\n#else\n#define size int\n#endif\n";
    let out = |a: &str, b: &str| {
        format!("{size}#ifdef A\n#define out(x) {a}\n#else\n#define out(x) {b}\n#endif")
    };
    for (body, findings) in [
        (out("sink(x)", "(void)(x)"), 1),
        (out("(void)(x)", "do { } while (0)"), 0),
        (out("(void)(x)", "do { sink(x); } while (0)"), 1),
        (format!("{size}#ifdef A\n#define out sink\n#endif"), 1),
        (size.to_string(), 0),
    ] {
        adapter.write("m.h", header(&body));
        let result = engine.poll_and_apply(&mut adapter);
        assert_eq!(result.report.findings.len(), findings, "{body}");
        assert_matches_cold(
            &body,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
    }
}

/// Edits of whether a helper returns its argument or only the size of its type.
#[test]
fn an_edited_type_property_matches_cold_scan() {
    let c = |value: &str| format!("int size(int x) {{\n    return {value};\n}}\n");
    let go = |value: &str| {
        format!(
            "package m\n\nimport u \"unsafe\"\n\nfunc size(x int) int {{\n\treturn int({value})\n}}\n"
        )
    };
    let c_main = "int size(int x);\nvoid f(void) {\n    sink(size(src()));\n}\n";
    let go_main = "package m\n\nfunc f() {\n\tsink(size(src()))\n}\n";
    for (language, path, main, before, after) in [
        ("c", "size.c", ("main.c", c_main), c("sizeof(x)"), c("x")),
        (
            "cpp",
            "size.cpp",
            ("main.cpp", c_main),
            c("noexcept(x)"),
            c("x"),
        ),
        (
            "go",
            "size.go",
            ("main.go", go_main),
            go("u.Sizeof(x)"),
            go("x"),
        ),
    ] {
        let rules_yaml = SRC_SINK_RULES.replace("python", language);
        let mut adapter = InMemoryWatchAdapter::from_files([
            ("go.mod", "module m\n\ngo 1.22\n"),
            (path, before.as_str()),
            main,
        ]);
        let rules = [RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }];
        let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
        assert!(engine.last_result().report.findings.is_empty());

        for (content, findings) in [(&after, 1), (&before, 0)] {
            adapter.write(path, content.as_str());
            let result = engine.poll_and_apply(&mut adapter);
            assert_eq!(result.report.findings.len(), findings, "{content}");
            assert_matches_cold(
                content,
                &result.report,
                result.exit_code,
                &adapter,
                &rules_yaml,
                &["--report-lost-taint"],
            );
        }
    }
}

/// Everything that changes which scanned header an unresolved include may mean, or what is in it.
#[test]
fn a_header_found_by_its_path_follows_edits_like_a_cold_scan() {
    const PASSES: &str = "static char *pick(char *s) { return s; }\n";
    const DROPS: &str = "static char *pick(char *s) { return \"x\"; }\n";
    // The include stays unresolved, so an unknown `pick`, which passes its argument on, gives one
    // finding.
    let main =
        |include: &str| format!("#include \"{include}\"\nvoid f(void) {{ sink(pick(src())); }}\n");
    type Edit = fn(&mut InMemoryWatchAdapter);
    let steps: [(&str, Edit, usize); 13] = [
        ("add a header", |a| a.write("a/lib/pick.h", DROPS), 0),
        ("edit it", |a| a.write("a/lib/pick.h", PASSES), 1),
        ("edit it back", |a| a.write("a/lib/pick.h", DROPS), 0),
        ("add a second one", |a| a.write("b/lib/pick.h", PASSES), 1),
        ("edit the second one", |a| a.write("b/lib/pick.h", DROPS), 0),
        (
            "rename the first one",
            |a| a.rename("a/lib/pick.h", "a/lib2/pick.h"),
            0,
        ),
        (
            "rename the second one",
            |a| a.rename("b/lib/pick.h", "b/lib2/pick.h"),
            1,
        ),
        (
            "rename one back",
            |a| a.rename("a/lib2/pick.h", "a/lib/pick.h"),
            0,
        ),
        (
            "move the function on",
            |a| a.write("a/lib/pick.h", "#include \"deep/pick.h\"\n"),
            1,
        ),
        (
            "add the header it is in",
            |a| a.write("c/deep/pick.h", DROPS),
            0,
        ),
        ("delete the one between", |a| a.delete("a/lib/pick.h"), 1),
        (
            "add one that the include finds",
            |a| a.write("src/lib/pick.h", DROPS),
            0,
        ),
        ("delete that one", |a| a.delete("src/lib/pick.h"), 1),
    ];
    for (language, file) in [("c", "src/main.c"), ("cpp", "src/main.cpp")] {
        // Without a cache, what a revision does not parse again is lowered again to solve it.
        for cache in [CacheConfig::default().max_bytes, 0] {
            let rules_yaml = SRC_SINK_RULES.replace("python", language);
            let mut adapter =
                InMemoryWatchAdapter::from_files([(file, main("lib/pick.h").as_str())]);
            let rules = [RuleSource {
                file: "rules.yaml",
                content: &rules_yaml,
            }];
            let config = EngineConfig {
                cache: CacheConfig { max_bytes: cache },
                ..reporting()
            };
            let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
            assert_eq!(engine.last_result().report.findings.len(), 1);

            let mut check = |label: &str, adapter: &mut InMemoryWatchAdapter, findings: usize| {
                let label = format!("{language}, cache {cache}: {label}");
                let result = engine.poll_and_apply(adapter);
                assert_eq!(result.report.findings.len(), findings, "{label}");
                assert_matches_cold(
                    &label,
                    &result.report,
                    result.exit_code,
                    adapter,
                    &rules_yaml,
                    &["--report-lost-taint"],
                );
            };
            for (label, edit, findings) in steps {
                edit(&mut adapter);
                check(label, &mut adapter, findings);
            }
            adapter.write(file, main("deep/pick.h"));
            check("include another header", &mut adapter, 0);
            adapter.write(file.replace("main", "other"), "int other;\n");
            check("add a file that has nothing to do with it", &mut adapter, 0);
            adapter.write(file, main("lib/pick.h"));
            check("include the old one again", &mut adapter, 1);
            adapter.write("a/lib/pick.h", DROPS);
            check("add its header again", &mut adapter, 0);
            // The name may now be a function that the project does not have.
            let declared = format!("char *pick(char *s);\n{}", main("lib/pick.h"));
            adapter.write(file, declared);
            check("declare the function without `static`", &mut adapter, 1);
            adapter.write(file, main("lib/pick.h"));
            check("remove the declaration", &mut adapter, 0);
        }
    }
}

/// The name an include asks for may come from a macro.
#[test]
fn a_file_included_through_a_macro_is_noticed_when_it_appears() {
    let rules_yaml = SRC_SINK_RULES.replace("python", "c");
    let main = "#define IMPL \"pick.inc\"\n#include IMPL\nvoid f(void) { sink(pick(src())); }\n";
    let mut adapter = InMemoryWatchAdapter::from_files([("src/main.c", main)]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    assert!(!engine.is_dependency("src/other.inc"));
    assert!(engine.is_dependency("src/pick.inc"));

    let drops = "static char *pick(char *s) { return \"x\"; }\n";
    adapter.write("src/pick.inc", drops);
    let result = engine.poll_and_apply(&mut adapter);
    assert!(result.report.findings.is_empty());
    assert_matches_cold(
        "included file added",
        &result.report,
        result.exit_code,
        &adapter,
        &rules_yaml,
        &["--report-lost-taint"],
    );
}

/// Matches in code that is not analyzed, across edits of the code and of the rules.
#[test]
fn unanalyzed_matches_match_cold_scan_across_edits() {
    // A fragment that only `use.c` gives a function, and a match that no file takes up.
    let whole = "static char *g = src();\nstatic void h(void) { sink(src()); }\n";
    let c_use = "#include \"whole.h\"\nvoid f(void) {\n#include \"part.h\"\n}\n";
    let c_files = [("whole.h", whole), ("part.h", "sink(src());\n")];
    type Files<'a> = &'a [(&'a str, &'a str)];
    // Language, edited file, other files, its two contents, and how many matches are lost with each.
    type Case<'a> = (&'a str, &'a str, Files<'a>, &'a str, &'a str, [usize; 2]);
    let cases: [Case<'_>; 4] = [
        (
            "python",
            "a.py",
            &[("b.py", "class B:\n    y = sink(1)\n")],
            "def f():\n    sink(src())\n",
            "class A:\n    x = sink(src())\ndef f():\n    sink(src())\n",
            [1, 3],
        ),
        (
            "go",
            "a.go",
            &[("go.mod", "module m\n\ngo 1.22\n")],
            "package m\n\nfunc f() {\n\tsink(src())\n}\n",
            "package m\n\nfunc f() {\n\tvar a [src()]int\n\tsink(src())\n}\n",
            [0, 1],
        ),
        (
            "c",
            "use.c",
            &c_files,
            c_use,
            "#include \"whole.h\"\n",
            [1, 3],
        ),
        (
            "cpp",
            "use.cpp",
            &c_files,
            c_use,
            "#include \"whole.h\"\n",
            [1, 3],
        ),
    ];
    for (language, path, others, before, after, lost) in cases {
        for cache in [CacheConfig::default().max_bytes, 0] {
            let one = SRC_SINK_RULES.replace("python", language);
            // The same rule under another number, next to one that matches elsewhere.
            let first = one.replace("src-to-sink", "first").replace("src()", "g()");
            let two = format!("{first}{}", one.trim_start().trim_start_matches("rules:\n"));
            let swapped = format!("{one}{}", first.trim_start().trim_start_matches("rules:\n"));
            let none = one
                .replace("sink(...)", "other(...)")
                .replace("src()", "g()");
            let mut adapter = InMemoryWatchAdapter::from_files(others.iter().copied());
            adapter.write(path, before);
            let source = |content| {
                [RuleSource {
                    file: "rules.yaml",
                    content,
                }]
            };
            let config = EngineConfig {
                cache: CacheConfig { max_bytes: cache },
                ..EngineConfig::default()
            };
            let mut engine = WorkspaceEngine::initialize(config, &source(&one), &adapter).unwrap();
            let check = |label: &str, engine: &WorkspaceEngine, adapter: &_, rules: &str| {
                let label = format!("{language}, cache {cache}: {label}");
                let result = engine.last_result();
                let args = &[];
                assert_matches_cold(
                    &label,
                    &result.report,
                    result.exit_code,
                    adapter,
                    rules,
                    args,
                );
                let gaps = &result.report.completeness.diagnostics;
                gaps.iter()
                    .filter(|gap| gap.rule.as_deref() == Some("src-to-sink"))
                    .count()
            };
            assert_eq!(check("start", &engine, &adapter, &one), lost[0]);
            for (label, content, count) in [("add", after, lost[1]), ("remove", before, lost[0])] {
                adapter.write(path, content);
                engine.poll_and_apply(&mut adapter);
                assert_eq!(check(label, &engine, &adapter, &one), count);
            }
            for (label, rules, count) in [
                ("add a rule", &two, lost[0]),
                ("put it last", &swapped, lost[0]),
                ("edit the patterns", &none, 0),
                ("edit them back", &one, lost[0]),
            ] {
                engine.apply_rule_update(&source(rules), &adapter).unwrap();
                assert_eq!(check(label, &engine, &adapter, rules), count);
                // The other files are not parsed again.
                adapter.write(path, format!("{before}\n"));
                engine.poll_and_apply(&mut adapter);
                assert_eq!(check(label, &engine, &adapter, rules), count);
                adapter.write(path, before);
                engine.poll_and_apply(&mut adapter);
            }
        }
    }
}

/// A sink whose focus is in a nested call, in a function that another file calls.
#[test]
fn a_focus_in_a_nested_call_matches_cold_scan_across_edits() {
    let cases = [
        (
            "python",
            ["use.py", "lib.py"],
            "from lib import h\ndef f():\n    h(src())\n",
            "def h(x):\n    BODY\n",
            "",
        ),
        (
            "go",
            ["use.go", "lib.go"],
            "package m\n\nfunc f() {\n\th(src())\n}\n",
            "package m\n\nfunc h(x []int) {\n\tBODY\n}\n",
            "module m\n\ngo 1.22\n",
        ),
        (
            "c",
            ["use.c", "lib.h"],
            "#include \"lib.h\"\nvoid f(void) { h(src()); }\n",
            "static void h(char *x) { BODY; }\n",
            "",
        ),
        (
            "cpp",
            ["use.cpp", "lib.h"],
            "#include \"lib.h\"\nvoid f() { h(src()); }\n",
            "static void h(char *x) { BODY; }\n",
            "",
        ),
    ];
    for (language, [user, library], calls, defines, module) in cases {
        let rules_yaml = SRC_SINK_RULES.replace("python", language).replace(
            "- pattern: sink(...)",
            "- patterns: [{pattern: 'sink(g($X), $Y)'}, {focus-metavariable: $X}]",
        );
        for cache in [CacheConfig::default().max_bytes, 0] {
            let body = |statement| defines.replace("BODY", statement);
            let mut adapter = InMemoryWatchAdapter::from_files([
                (user, calls),
                (library, body("sink(g(x), 1)").as_str()),
                ("go.mod", module),
            ]);
            let rules = [RuleSource {
                file: "rules.yaml",
                content: &rules_yaml,
            }];
            let config = EngineConfig {
                cache: CacheConfig { max_bytes: cache },
                ..reporting()
            };
            let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
            assert_eq!(engine.last_result().report.findings.len(), 1, "{language}");
            for (statement, findings) in [
                ("sink(g(1), x)", 0),
                ("sink(g(x.name), 1)", 1),
                ("sink(x[g(1)], g(x))", 0),
                ("sink(g(x), 1)", 1),
            ] {
                let label = format!("{language}, cache {cache}: {statement}");
                adapter.write(library, body(statement));
                let result = engine.poll_and_apply(&mut adapter);
                assert_eq!(result.report.findings.len(), findings, "{label}");
                assert_matches_cold(
                    &label,
                    &result.report,
                    result.exit_code,
                    &adapter,
                    &rules_yaml,
                    &["--report-lost-taint"],
                );
            }
        }
    }
}

/// Two matches at the place of one macro call in a header that two files include.
#[test]
fn a_match_in_a_macro_that_is_not_analyzed_matches_cold_scan_across_edits() {
    for language in ["c", "cpp"] {
        let rules_yaml = SRC_SINK_RULES.replace("python", language).replace(
            "- pattern: sink(...)",
            "- patterns: [{pattern: 'sink($X ? $Y : $Z, $B)'}, {focus-metavariable: $X}]
      - patterns: [{pattern: 'sink($A, g($X))'}, {focus-metavariable: $X}]",
        );
        let header =
            |body| format!("#define RUN(a) {body}\nstatic void h(char **v) {{\n  RUN(v);\n}}\n");
        let (one, two) = (format!("one.{language}"), format!("two.{language}"));
        let (checked, both) = ("sink(a, g(src()))", "sink(f() ? 1 : 2, g(src()))");
        for cache in [CacheConfig::default().max_bytes, 0] {
            let mut adapter = InMemoryWatchAdapter::from_files([
                ("run.h", header(checked).as_str()),
                (&one, "#include \"run.h\"\n"),
                (&two, "#include \"run.h\"\n"),
            ]);
            let rules = [RuleSource {
                file: "rules.yaml",
                content: &rules_yaml,
            }];
            let config = EngineConfig {
                cache: CacheConfig { max_bytes: cache },
                ..reporting()
            };
            let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
            for (path, content, lost) in [
                ("run.h", header(both), 1),
                (&one, "int x;\n".to_string(), 1),
                (&one, "#include \"run.h\"\n".to_string(), 1),
                ("run.h", header(checked), 0),
            ] {
                adapter.write(path, &content);
                let result = engine.poll_and_apply(&mut adapter);
                let label = format!("{language}, cache {cache}: {path}: {content}");
                assert_eq!(result.report.findings.len(), 1, "{label}");
                let gaps = result.report.completeness.diagnostics.iter();
                let gaps = gaps.filter(|gap| gap.rule.as_deref() == Some("src-to-sink"));
                assert_eq!(gaps.count(), lost, "{label}");
                assert_matches_cold(
                    &label,
                    &result.report,
                    result.exit_code,
                    &adapter,
                    &rules_yaml,
                    &["--report-lost-taint"],
                );
            }
        }
    }
}

/// Edits of one file, each with the code and the number of findings it has together with the file
/// that uses it.
type Edits<'a> = &'a [(&'a str, &'a str, usize)];

/// Applies `edits` to `file`, and compares the report after each with a cold scan.
fn assert_edits_match_cold(language: &str, file: &str, user: (&str, &str), edits: Edits) {
    let rules_yaml = GAP_RULES.replace("[python, c]", &format!("[{language}]"));
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let mut adapter = InMemoryWatchAdapter::from_files([(file, edits[0].1), user]);
    let mut engine = WorkspaceEngine::initialize(reporting(), &rules, &adapter).unwrap();
    // The last edit goes back to the first text.
    for &(label, content, findings) in edits.iter().skip(1).chain(&edits[..1]) {
        adapter.write(file, content);
        let result = engine.poll_and_apply(&mut adapter);
        let label = format!("{language}: {label}");
        assert_matches_cold(
            &label,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &["--report-lost-taint"],
        );
        assert_eq!(result.report.findings.len(), findings, "[{label}]");
    }
}

/// The callers of a function hold the sinks it leads to, grouped by path. Each has to come and go on
/// its own, whether other sinks share its path or not.
#[test]
fn sinks_that_share_a_path_match_cold_scan_across_edits() {
    let edits: Edits = &[
        ("one", "def f(p):\n    sink(p.a)\n", 1),
        (
            "two of one path",
            "def f(p):\n    sink(p.a)\n    sink(p.a)\n",
            2,
        ),
        (
            "and one of another path",
            "def f(p):\n    sink(p.a)\n    sink(p.b)\n    sink(p.a)\n",
            3,
        ),
        (
            "moved",
            "# note\ndef f(p):\n    sink(p.a)\n    sink(p.b)\n    sink(p.a)\n",
            3,
        ),
        (
            "only the first gone",
            "# note\ndef f(p):\n    x = 1\n    sink(p.b)\n    sink(p.a)\n",
            2,
        ),
        ("a path gone", "def f(p):\n    sink(p.b)\n", 1),
        ("none", "def f(p):\n    p.a\n", 0),
    ];
    let user = (
        "user.py",
        "from helper import f\ndef g(q):\n    f(q)\ndef start():\n    g(src())\n",
    );
    assert_edits_match_cold("python", "helper.py", user, edits);
}

/// What a function changes in one part of an object decides what its callers find in the others.
#[test]
fn changed_parts_match_cold_scan_across_edits() {
    let edits: Edits = &[
        ("another part", "def f(q):\n    q.n.seen = 1\n", 2),
        ("nothing", "def f(q):\n    pass\n", 2),
        (
            "the part",
            "def f(q):\n    q.n.host = 1\n    sink(q.n.host)\n",
            2,
        ),
        (
            "the part in one branch",
            "def f(q):\n    if q.a:\n        q.n.host = 1\n    sink(q.n.host)\n",
            3,
        ),
        (
            "the part in both branches",
            "def f(q):\n    if q.a:\n        q.n.host = 1\n    else:\n        q.n.host = 2\n    sink(q.n.host)\n",
            2,
        ),
        (
            "of the next object",
            "def f(q):\n    q = q.next\n    q.n.seen = 1\n    sink(q.n.host)\n",
            3,
        ),
    ];
    let user = (
        "user.py",
        "from helper import f\ndef g(q, o):\n    f(q)\n    o.n.seen = 1\n    sink(q.n.host)\n    sink(o.n.host)\n    sink(o.n.seen)\ndef start():\n    g(src(), src())\n",
    );
    assert_edits_match_cold("python", "helper.py", user, edits);
}

/// Captured variables tie an inner function to the one around it, so an edit to one of them
/// changes what is found in the other, and in the files that call them.
#[test]
fn captured_variables_match_cold_scan_across_edits() {
    let python: Edits = &[
        ("capture", "def f(d):\n    run(lambda: sink(d))\n", 1),
        (
            "the inner function moves",
            "\n\ndef f(d):\n    run(lambda: sink(d))\n",
            1,
        ),
        (
            "the outer variable is cleaned",
            "def f(d):\n    d = ''\n    run(lambda: sink(d))\n",
            0,
        ),
        (
            "it is a parameter instead",
            "def f(d):\n    run(lambda d: sink(d))\n",
            0,
        ),
        ("no capture", "def f(d):\n    run(lambda: sink(1))\n", 0),
        (
            "the inner function loses the value",
            "def f(d):\n    run(lambda: mystery(d))\n",
            0,
        ),
        (
            "an inner definition",
            "def f(d):\n    def g():\n        sink(d)\n    g()\n",
            1,
        ),
        (
            "its variable is its own",
            "def f(d):\n    def g():\n        d = ''\n        sink(d)\n    g()\n",
            0,
        ),
        (
            "it writes",
            "def f(d):\n    x = ''\n    def g():\n        nonlocal x\n        x = d\n    g()\n    sink(x)\n",
            1,
        ),
        (
            "it writes to its own",
            "def f(d):\n    x = ''\n    def g():\n        x = d\n    g()\n    sink(x)\n",
            0,
        ),
        ("no inner function", "def f(d):\n    sink(d)\n", 1),
        (
            "a second one before it",
            "def f(d):\n    run(lambda: 1)\n    run(lambda: sink(d))\n",
            1,
        ),
    ];
    let go: Edits = &[
        (
            "capture",
            "package m\nfunc f(d string) {\n\trun(func() { sink(d) })\n}\n",
            1,
        ),
        (
            "the outer variable is cleaned",
            "package m\nfunc f(d string) {\n\td = \"\"\n\trun(func() { sink(d) })\n}\n",
            0,
        ),
        (
            "the inner one hides it",
            "package m\nfunc f(d string) {\n\trun(func() { d := \"\"; sink(d) })\n}\n",
            0,
        ),
        (
            "the outer one is hidden",
            "package m\nfunc f(d string) {\n\t{\n\t\td := \"\"\n\t\trun(func() { sink(d) })\n\t}\n}\n",
            0,
        ),
        (
            "it loses the value",
            "package m\nfunc f(d string) {\n\trun(func() { mystery(d) })\n}\n",
            0,
        ),
        (
            "it writes",
            "package m\nfunc f(d string) {\n\tx := \"\"\n\tfunc() { x = d }()\n\tsink(x)\n}\n",
            1,
        ),
        (
            "no inner function",
            "package m\nfunc f(d string) {\n\tsink(1)\n}\n",
            0,
        ),
        (
            "captured again",
            "package m\nfunc f(d string) {\n\tg := func() { sink(d) }\n\tg()\n}\n",
            1,
        ),
    ];
    let cpp: Edits = &[
        (
            "capture",
            "void f(const char *d) {\n\trun([&]{ sink(d); });\n}\n",
            1,
        ),
        (
            "cleaned before",
            "void f(const char *d) {\n\td = \"\";\n\trun([&]{ sink(d); });\n}\n",
            0,
        ),
        (
            "tainted after a copy",
            "void f(const char *d) {\n\tconst char *x = \"\";\n\trun([=]{ sink(x); });\n\tx = d;\n}\n",
            0,
        ),
        (
            "tainted after a reference",
            "void f(const char *d) {\n\tconst char *x = \"\";\n\trun([&]{ sink(x); });\n\tx = d;\n}\n",
            1,
        ),
        (
            "a new variable",
            "void f(const char *d) {\n\trun([d = \"\"]{ sink(d); });\n}\n",
            0,
        ),
        (
            "it loses the value",
            "void f(const char *d) {\n\trun([=]{ mystery(d); });\n}\n",
            0,
        ),
        ("no lambda", "void f(const char *d) {\n\tsink(d);\n}\n", 1),
    ];
    // Each language: the file with the inner function, a file that uses it, and the edits.
    for (language, file, user, edits) in [
        (
            "python",
            "inner.py",
            ("user.py", "from inner import f\n\ndef k():\n    f(src())\n"),
            python,
        ),
        (
            "go",
            "inner.go",
            ("user.go", "package m\nfunc k() { f(src()) }\n"),
            go,
        ),
        (
            "cpp",
            "inner.cpp",
            (
                "user.cpp",
                "void f(const char *d);\nvoid k() { f(src()); }\n",
            ),
            cpp,
        ),
    ] {
        assert_edits_match_cold(language, file, user, edits);
    }
}

/// Edits inside a Python function that change which states of a variable are seen, or which
/// function a name means.
#[test]
fn small_python_statements_match_cold_scan_across_edits() {
    let edits: Edits = &[
        (
            "a handler sees the value",
            "def f(d):\n    try:\n        x = d\n        g()\n        x = ''\n    except E:\n        sink(x)\n",
            1,
        ),
        (
            "it is replaced before anything is raised",
            "def f(d):\n    try:\n        x = d\n        x = ''\n        g()\n    except E:\n        sink(x)\n",
            0,
        ),
        (
            "a finally sees it",
            "def f(d):\n    try:\n        x = d\n        return\n    finally:\n        sink(x)\n",
            1,
        ),
        (
            "a function",
            "def g(x):\n    sink(x)\ndef f(d):\n    g(d)\n",
            1,
        ),
        (
            "a variable hides it",
            "def g(x):\n    sink(x)\ndef f(d):\n    g = h\n    g(d)\n",
            0,
        ),
        (
            "`global` shows it",
            "def g(x):\n    sink(x)\ndef f(d):\n    global g\n    g(d)\n    g = h\n",
            1,
        ),
        (
            "a method of the same name",
            "def g(x):\n    sink(x)\ndef f(d):\n    h().g(d)\n",
            0,
        ),
        (
            "a second target",
            "def f(d):\n    a = b = d\n    sink(b)\n",
            1,
        ),
        (
            "a continued line",
            "def f(d):\n    sink('' + \\\n        d)\n",
            1,
        ),
    ];
    let user = ("user.py", "from inner import f\ndef k():\n    f(src())\n");
    assert_edits_match_cold("python", "inner.py", user, edits);
}

/// Functions kept in module variables, bodies of classes in functions, and C++ pointers that a
/// lambda copies.
#[test]
fn functions_and_objects_with_two_names_match_cold_scan_across_edits() {
    let lambdas: Edits = &[
        ("returns taint", "g = lambda: src()\n", 1),
        ("returns none", "g = lambda: 1\n", 0),
        ("moves", "\n\ng = lambda: src()\n", 1),
        ("has another name", "h = lambda: src()\n", 0),
        ("is an alias", "h = lambda: src()\ng = h\n", 1),
        ("may be something else", "g = lambda: 1\ng = src()\n", 0),
        ("is a function", "def g():\n    return src()\n", 1),
        ("loses the value", "g = lambda: mystery(src())\n", 1),
    ];
    for user in ["from m import g\nsink(g())\n", "import m\nsink(m.g())\n"] {
        assert_edits_match_cold("python", "m.py", ("user.py", user), lambdas);
    }
    let own_file: Edits = &[
        (
            "returns its argument",
            "g = lambda x: x\ndef f(d):\n    sink(g(d))\n",
            1,
        ),
        (
            "returns another",
            "g = lambda x: 1\ndef f(d):\n    sink(g(d))\n",
            0,
        ),
        (
            "is hidden",
            "g = lambda x: x\ndef f(d):\n    g = lambda x: 1\n    sink(g(d))\n",
            0,
        ),
        (
            "has the sink",
            "g = lambda x: sink(x)\ndef f(d):\n    g(d)\n",
            1,
        ),
    ];
    let classes: Edits = &[
        (
            "uses the variable",
            "def f(d):\n    class A:\n        sink(d)\n",
            1,
        ),
        (
            "has its own",
            "def f(d):\n    class A:\n        d = ''\n        sink(d)\n",
            0,
        ),
        (
            "in a method",
            "def f(d):\n    class A:\n        def m(self):\n            sink(d)\n    run(A())\n",
            1,
        ),
        (
            "a field is not seen",
            "def f(d):\n    class A:\n        d = ''\n        def m(self):\n            sink(d)\n    run(A())\n",
            1,
        ),
        ("no use", "def f(d):\n    class A:\n        sink(1)\n", 0),
    ];
    let user = ("user.py", "from inner import f\n\ndef k():\n    f(src())\n");
    for edits in [own_file, classes] {
        assert_edits_match_cold("python", "inner.py", user, edits);
    }
    let pointers: Edits = &[
        (
            "written inside",
            "struct T;\nvoid f(T *t, const char *d) {\n\trun([t, d]{ t->v = d; });\n\tsink(t->v);\n}\n",
            1,
        ),
        (
            "written outside",
            "struct T;\nvoid f(T *t, const char *d) {\n\trun([t]{ sink(t->v); });\n\tt->v = d;\n}\n",
            1,
        ),
        (
            "a copy of the object",
            "struct T;\nvoid f(T *t, const char *d) {\n\trun([c = *t]{ sink(c.v); });\n\tt->v = d;\n}\n",
            0,
        ),
        (
            "of unknown type",
            "struct T;\nvoid f(X t, const char *d) {\n\trun([t]{ sink(t->v); });\n\tt->v = d;\n}\n",
            0,
        ),
        (
            "written by a call",
            "struct T;\nvoid f(X t, const char *d) {\n\trun([t, d]{ strcpy(t, d); });\n\tsink(t);\n}\n",
            1,
        ),
        (
            "the pointer moves",
            "struct T;\nvoid f(T *t, const char *d) {\n\trun([t]{ sink(t->v); });\n\tt = other(d);\n}\n",
            0,
        ),
        (
            "in a loop",
            "struct T;\nvoid f(X l, const char *d) {\n\tfor (auto &t : l) { t = d; break; }\n\tsink(l[0]);\n}\n",
            1,
        ),
    ];
    let user = (
        "user.cpp",
        "struct T;\nvoid f(T *t, const char *d);\nvoid k() { f(get(), src()); }\n",
    );
    assert_edits_match_cold("cpp", "inner.cpp", user, pointers);
}

/// A function of the package hides a builtin, also when it is written later in another file.
#[test]
fn a_go_function_that_hides_a_builtin_matches_cold_scan() {
    let edits: Edits = &[
        ("the builtin", "package m\n", 1),
        ("a function", "package m\nfunc copy(b, s string) {}\n", 0),
        (
            "a method",
            "package m\nfunc (t T) copy(b, s string) {}\n",
            1,
        ),
        (
            "one that writes",
            "package m\nfunc copy(b *string, s string) { *b = s }\n",
            1,
        ),
    ];
    let user = (
        "user.go",
        "package m\nfunc k() {\n\tvar b string\n\tcopy(b, src())\n\tsink(b)\n}\n",
    );
    assert_edits_match_cold("go", "copy.go", user, edits);
}

/// Which result of a function is tainted decides what its callers in other files report.
#[test]
fn go_results_and_writes_through_pointers_match_cold_scan_across_edits() {
    let edits: Edits = &[
        (
            "the second",
            "package m\nfunc get(s string) (string, string) { return \"x\", s }\n",
            1,
        ),
        (
            "the first",
            "package m\nfunc get(s string) (string, string) { return s, \"x\" }\n",
            0,
        ),
        (
            "results with names",
            "package m\nfunc both(s string) (string, string) { return \"x\", s }\n\
             func get(s string) (a, _ string) { defer done(); return both(s) }\n",
            1,
        ),
        ("an unknown function", "package m\n", 1),
        (
            "written through a pointer",
            "package m\nfunc get(s string) (string, string) {\n\
             \tb := \"\"\n\tp := &b\n\t*p += s\n\treturn \"x\", b\n}\n",
            1,
        ),
        (
            "replaced through a pointer",
            "package m\nfunc get(s string) (string, string) {\n\
             \tb := s\n\tp := &b\n\t*p = \"x\"\n\treturn s, b\n}\n",
            0,
        ),
    ];
    let user = (
        "user.go",
        "package m\nfunc k() {\n\t_, b := get(src())\n\tsink(b)\n}\n",
    );
    assert_edits_match_cold("go", "get.go", user, edits);
}

#[test]
fn a_database_that_starts_and_stops_matching_is_like_in_a_cold_scan() {
    let rules_yaml = SRC_SINK_RULES.replace("python", "c");
    let dir = TempDir::new("db_match");
    let db = dir.0.join("db.json");
    let entry = r#"[{"directory": ".", "file": "built.c", "arguments": ["cc", "-DRUN=sink"]}]"#;
    fs::write(&db, entry).unwrap();
    let main = "void f(void) { RUN(src()); }\n";
    let mut adapter = InMemoryWatchAdapter::from_files([("other.c", main)]);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let config = EngineConfig {
        compile_commands: Some(db.clone()),
        ..reporting()
    };
    let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
    let args = [
        "--report-lost-taint",
        "--compile-commands",
        db.to_str().unwrap(),
    ];
    for (label, found) in [("added", true), ("removed", false), ("added again", true)] {
        if found {
            adapter.write("built.c", main);
        } else {
            adapter.delete("built.c");
        }
        let result = engine.poll_and_apply(&mut adapter);
        let expected = if found { 1 } else { 3 };
        assert_eq!(result.exit_code as i32, expected, "{label}");
        assert_matches_cold(
            label,
            &result.report,
            result.exit_code,
            &adapter,
            &rules_yaml,
            &args,
        );
    }
}
