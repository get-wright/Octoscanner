use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_scan_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct ExpectedSuite {
    findings: Vec<ExpectedFinding>,
}

#[derive(Deserialize)]
struct ExpectedFinding {
    rule: String,
    file: String,
    anchor: String,
    focus: Option<String>,
}

fn expected_span(text: &str, anchor: &str, focus: Option<&str>) -> (u32, u32) {
    let start = text
        .find(anchor)
        .unwrap_or_else(|| panic!("anchor not found: {anchor:?}"));
    if let Some(focus_text) = focus {
        let rel = anchor.find(focus_text).unwrap();
        let fs_pos = start + rel;
        (fs_pos as u32, (fs_pos + focus_text.len()) as u32)
    } else {
        (start as u32, (start + anchor.len()) as u32)
    }
}

#[test]
fn cli_passes_reference_structural_and_oss_oracles_exact_byte_spans() {
    let root = workspace_root();

    // 1. Reference structural suite (15/15).
    let ref_rules = root.join("tests/conformance/reference/rules.yaml");
    let ref_file = root.join("tests/conformance/reference/structural.py");
    let ref_src = fs::read_to_string(&ref_file).unwrap();
    let ref_expected: ExpectedSuite = serde_json::from_str(
        &fs::read_to_string(root.join("tests/conformance/reference/expected.json")).unwrap(),
    )
    .unwrap();

    let output = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "json"])
        .arg(&ref_file)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["completeness"]["complete"], true);
    assert_eq!(report["completeness"]["has_degradation"], false);

    let actual: BTreeSet<(String, String, u32, u32)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["file"].as_str().unwrap().to_string(),
                f["start_byte"].as_u64().unwrap() as u32,
                f["end_byte"].as_u64().unwrap() as u32,
            )
        })
        .collect();

    let want: BTreeSet<(String, String, u32, u32)> = ref_expected
        .findings
        .into_iter()
        .filter(|f| f.file == "structural.py")
        .map(|f| {
            let (s, e) = expected_span(&ref_src, &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(want.len(), 15);
    assert_eq!(actual, want);

    // 2. Python OSS fixture (oss-shell-enabled).
    let oss_rules = root.join("tests/fixtures/python/oss/rules.yaml");
    let oss_file = root.join("tests/fixtures/python/oss/pygoat_command.py");
    let oss_src = fs::read_to_string(&oss_file).unwrap();
    let oss_expected: ExpectedSuite = serde_json::from_str(
        &fs::read_to_string(root.join("tests/fixtures/python/oss/expected.json")).unwrap(),
    )
    .unwrap();

    let oss_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&oss_rules)
        .args(["--format", "json"])
        .arg(&oss_file)
        .output()
        .unwrap();
    assert_eq!(oss_out.status.code(), Some(1));

    let oss_report: Value = serde_json::from_slice(&oss_out.stdout).unwrap();
    let oss_findings = oss_report["findings"].as_array().unwrap();
    assert_eq!(oss_findings.len(), 1);
    let exp = oss_expected
        .findings
        .iter()
        .find(|f| f.file == "pygoat_command.py" && f.rule == "oss-shell-enabled")
        .unwrap();
    let (ws, we) = expected_span(&oss_src, &exp.anchor, None);
    assert_eq!(oss_findings[0]["rule"], "oss-shell-enabled");
    assert_eq!(oss_findings[0]["file"], "pygoat_command.py");
    assert_eq!(oss_findings[0]["start_byte"], ws);
    assert_eq!(oss_findings[0]["end_byte"], we);
}

#[test]
fn json_output_is_byte_for_byte_identical_between_jobs_1_and_4() {
    let dir = TempDir::new("determinism");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: dangerous-eval
    languages: [python]
    message: Avoid eval
    severity: WARNING
    pattern: eval($X)
"#,
    );
    for i in 0..24 {
        dir.write(
            &format!("pkg/mod_{i:02}.py"),
            &format!("def f_{i}(x):\n    eval(x)\n    return eval(x + {i})\n"),
        );
    }

    let j1 = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--jobs", "1"])
        .arg(dir.path().join("pkg"))
        .output()
        .unwrap();
    let j4 = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--jobs", "4"])
        .arg(dir.path().join("pkg"))
        .output()
        .unwrap();

    assert_eq!(j1.status.code(), Some(1));
    assert_eq!(j4.status.code(), Some(1));
    assert_eq!(j1.stdout, j4.stdout);
}

#[test]
fn respects_gitignore_octoscannerignore_globs_and_default_exclusions() {
    let dir = TempDir::new("ignore");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [python]
    message: Hit
    severity: INFO
    pattern: boom()
"#,
    );
    let src_dir = dir.path().join("proj");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("proj/.gitignore", "ignored_git.py\n");
    dir.write("proj/.octoscannerignore", "ignored_octo.py\n");
    dir.write("proj/keep.py", "boom()\n");
    dir.write("proj/ignored_git.py", "boom()\n");
    dir.write("proj/ignored_octo.py", "boom()\n");
    dir.write("proj/site-packages/dep.py", "boom()\n");
    dir.write("proj/vendor/lib.py", "boom()\n");
    dir.write("proj/testdata/case.py", "boom()\n");

    let files_in = |extra: &[&str]| -> BTreeSet<String> {
        let mut cmd = Command::new(bin());
        cmd.args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", "json"])
            .args(extra)
            .arg(&src_dir);
        let out = cmd.output().unwrap();
        let val: Value = serde_json::from_slice(&out.stdout).unwrap();
        val["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_string())
            .collect()
    };

    assert_eq!(files_in(&[]), BTreeSet::from(["keep.py".to_string()]));
    assert_eq!(
        files_in(&["--no-gitignore"]),
        BTreeSet::from(["ignored_git.py".to_string(), "keep.py".to_string()])
    );
    assert_eq!(
        files_in(&["--include-tests"]),
        BTreeSet::from(["keep.py".to_string(), "testdata/case.py".to_string()])
    );
    assert_eq!(
        files_in(&["--include-tests", "--exclude", "testdata/**"]),
        BTreeSet::from(["keep.py".to_string()])
    );
    assert_eq!(
        files_in(&["--no-gitignore", "--include", "ignored_git.py"]),
        BTreeSet::from(["ignored_git.py".to_string()])
    );
}

#[test]
fn enforces_completeness_adr_0003_exit_codes_and_verbose_incomplete() {
    let dir = TempDir::new("completeness");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [python]
    message: Hit
    severity: INFO
    pattern: boom()
"#,
    );

    // 1. Clean file -> exit 0.
    let clean = dir.write("clean.py", "x = 1\n");
    let out_clean = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json"])
        .arg(&clean)
        .output()
        .unwrap();
    assert_eq!(out_clean.status.code(), Some(0));
    let val_clean: Value = serde_json::from_slice(&out_clean.stdout).unwrap();
    assert_eq!(val_clean["completeness"]["complete"], true);

    // 2. Syntax error with zero findings -> exit 3 + AnalysisDegradation.
    let syntax_err = dir.write("broken.py", "def bad(:\n    pass\n");
    let out_deg = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json"])
        .arg(&syntax_err)
        .output()
        .unwrap();
    assert_eq!(out_deg.status.code(), Some(3));
    let val_deg: Value = serde_json::from_slice(&out_deg.stdout).unwrap();
    assert_eq!(val_deg["completeness"]["has_degradation"], true);
    assert_eq!(val_deg["completeness"]["summary"]["degradation"], 1);

    // 3. Syntax error WITH a finding -> exit 1 takes precedence over 3.
    let mixed = dir.write("mixed.py", "boom()\ndef bad(:\n    pass\n");
    let out_mixed = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json"])
        .arg(&mixed)
        .output()
        .unwrap();
    assert_eq!(out_mixed.status.code(), Some(1));

    // 4. Routine Precision-tier gap (Python match/case unmodeled) -> exit 0 by default, exit 3 with --strict-complete.
    let gap = dir.write(
        "gap.py",
        "def f(x):\n    match x:\n        case 1:\n            return 1\n",
    );
    let out_gap_text = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .arg(&gap)
        .output()
        .unwrap();
    assert_eq!(out_gap_text.status.code(), Some(0));
    let compact_txt = String::from_utf8(out_gap_text.stdout).unwrap();
    assert!(compact_txt.contains("Precision-tier gap:"));
    assert!(!compact_txt.contains("[precision_tier_gap]"));

    let out_gap_verbose = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--verbose-incomplete"])
        .arg(&gap)
        .output()
        .unwrap();
    assert_eq!(out_gap_verbose.status.code(), Some(0));
    let verbose_txt = String::from_utf8(out_gap_verbose.stdout).unwrap();
    assert!(verbose_txt.contains("[precision_tier_gap] UNSUPPORTED_LANGUAGE_CONSTRUCT"));

    let out_gap_strict = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--strict-complete"])
        .arg(&gap)
        .output()
        .unwrap();
    assert_eq!(out_gap_strict.status.code(), Some(3));

    // 5. Forced low --max-states -> MatchStateBudgetExceeded (AnalysisDegradation) -> exit 3.
    let out_budget = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-states", "2"])
        .arg(&clean)
        .output()
        .unwrap();
    assert_eq!(out_budget.status.code(), Some(3));
    let val_budget: Value = serde_json::from_slice(&out_budget.stdout).unwrap();
    assert_eq!(
        val_budget["completeness"]["diagnostics"][0]["code"],
        "MATCH_STATE_BUDGET_EXCEEDED"
    );

    // 6. Fail-closed invalid rule exits 2 even when target path does not exist.
    let bad_rules = dir.write("bad.yaml", "rules:\n  - id: bad\n");
    let out_bad = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&bad_rules)
        .arg(dir.path().join("does_not_exist.py"))
        .output()
        .unwrap();
    assert_eq!(out_bad.status.code(), Some(2));
    assert!(out_bad.stdout.is_empty());
}
