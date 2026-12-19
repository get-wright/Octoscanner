use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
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
    inputs: Vec<String>,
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
fn cli_passes_full_reference_structural_and_all_nine_oss_files() {
    let root = workspace_root();

    // 1. Reference suite (both structural.py and taint.py -> 15/15 structural findings).
    let ref_base = root.join("tests/conformance/reference");
    let ref_rules = ref_base.join("rules.yaml");
    let ref_expected: ExpectedSuite =
        serde_json::from_str(&fs::read_to_string(ref_base.join("expected.json")).unwrap()).unwrap();
    let mut ref_texts = BTreeMap::new();
    for fname in &ref_expected.inputs {
        ref_texts.insert(
            fname.clone(),
            fs::read_to_string(ref_base.join(fname)).unwrap(),
        );
    }

    let output = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "json"])
        .arg(&ref_base)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["completeness"]["complete"], true);
    assert_eq!(report["completeness"]["has_degradation"], false);
    assert_eq!(
        report["completeness"]["summary"]["degradation"],
        serde_json::json!({})
    );
    assert_eq!(
        report["completeness"]["summary"]["precision_gap"],
        serde_json::json!({})
    );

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

    let structural_rules: BTreeSet<&str> = [
        "repeated-argument",
        "argument-ellipsis",
        "alternative-calls",
        "inside-binding",
        "exclude-trusted",
        "focused-argument",
        "statement-gap",
        "exclusion-range",
        "nested-alternatives",
    ]
    .into_iter()
    .collect();

    let want: BTreeSet<(String, String, u32, u32)> = ref_expected
        .findings
        .into_iter()
        .filter(|f| structural_rules.contains(f.rule.as_str()))
        .map(|f| {
            let (s, e) = expected_span(&ref_texts[&f.file], &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(want.len(), 15);
    assert_eq!(actual, want);

    // 2. Python OSS fixture corpus (all 9 files -> all 3 oss-shell-enabled findings, zero FPs).
    let oss_base = root.join("tests/fixtures/python/oss");
    let oss_rules = oss_base.join("rules.yaml");
    let oss_expected: ExpectedSuite =
        serde_json::from_str(&fs::read_to_string(oss_base.join("expected.json")).unwrap()).unwrap();
    assert_eq!(oss_expected.inputs.len(), 9);
    let mut oss_texts = BTreeMap::new();
    for fname in &oss_expected.inputs {
        oss_texts.insert(
            fname.clone(),
            fs::read_to_string(oss_base.join(fname)).unwrap(),
        );
    }

    let oss_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&oss_rules)
        .args(["--format", "json"])
        .arg(&oss_base)
        .output()
        .unwrap();
    assert_eq!(oss_out.status.code(), Some(1));

    let oss_report: Value = serde_json::from_slice(&oss_out.stdout).unwrap();
    let oss_actual: BTreeSet<(String, String, u32, u32)> = oss_report["findings"]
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
    let oss_want: BTreeSet<(String, String, u32, u32)> = oss_expected
        .findings
        .into_iter()
        .filter(|f| f.rule == "oss-shell-enabled")
        .map(|f| {
            let (s, e) = expected_span(&oss_texts[&f.file], &f.anchor, None);
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(oss_want.len(), 3);
    assert_eq!(oss_actual, oss_want);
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
fn respects_gitignore_octoscannerignore_globs_default_exclusions_and_multi_roots() {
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

    let run = |extra: &[&str]| -> Value {
        let mut cmd = Command::new(bin());
        cmd.args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", "json"])
            .args(extra)
            .arg(&src_dir);
        let out = cmd.output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let files_from = |val: &Value| -> BTreeSet<String> {
        val["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_string())
            .collect()
    };

    let default_val = run(&[]);
    assert_eq!(
        files_from(&default_val),
        BTreeSet::from(["keep.py".to_string()])
    );
    assert_eq!(
        default_val["completeness"]["summary"]["skipped_scope"]["EXCLUDED_BY_IGNORE_OR_VENDOR"],
        3
    );

    assert_eq!(
        files_from(&run(&["--no-gitignore"])),
        BTreeSet::from(["ignored_git.py".to_string(), "keep.py".to_string()])
    );
    assert_eq!(
        files_from(&run(&["--include-tests"])),
        BTreeSet::from(["keep.py".to_string(), "testdata/case.py".to_string()])
    );
    assert_eq!(
        files_from(&run(&["--include-tests", "--exclude", "testdata/**"])),
        BTreeSet::from(["keep.py".to_string()])
    );
    assert_eq!(
        files_from(&run(&["--no-gitignore", "--include", "ignored_git.py"])),
        BTreeSet::from(["ignored_git.py".to_string()])
    );

    // Multi-root scan preserves distinct relative paths instead of colliding on `a.py`.
    dir.write("root1/a.py", "boom()\n");
    dir.write("root2/a.py", "boom()\n");
    let multi_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json"])
        .arg(dir.path().join("root1"))
        .arg(dir.path().join("root2"))
        .output()
        .unwrap();
    let multi_val: Value = serde_json::from_slice(&multi_out.stdout).unwrap();
    assert_eq!(
        files_from(&multi_val),
        BTreeSet::from(["root1/a.py".to_string(), "root2/a.py".to_string()])
    );

    // `--include "pkg/*.py"` works on relative single-file CLI argument `pkg/a.py`.
    dir.write("pkg/a.py", "boom()\n");
    let single_inc = Command::new(bin())
        .current_dir(dir.path())
        .args([
            "scan",
            "--rules",
            "rules.yaml",
            "--format",
            "json",
            "--include",
            "pkg/*.py",
            "pkg/a.py",
        ])
        .output()
        .unwrap();
    assert_eq!(single_inc.status.code(), Some(1));
    let single_val: Value = serde_json::from_slice(&single_inc.stdout).unwrap();
    assert_eq!(
        files_from(&single_val),
        BTreeSet::from(["pkg/a.py".to_string()])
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

    // 2. Syntax error with zero findings -> exit 3 + AnalysisDegradation map count.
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
    assert_eq!(
        val_deg["completeness"]["summary"]["degradation"]["SYNTAX_PARSE_ERROR"],
        1
    );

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

    // 5. Fail-closed invalid rule exits 2 even when target path does not exist.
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
