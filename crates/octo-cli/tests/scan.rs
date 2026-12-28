use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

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

    // 1. Reference suite (both structural.py and taint.py -> all 24/24 findings).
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
    // `taint.py` passes tainted values to functions no rule describes: each is a lost call.
    let reported = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "json", "--report-lost-taint"])
        .arg(&ref_base)
        .output()
        .unwrap();
    let reported: Value = serde_json::from_slice(&reported.stdout).unwrap();
    assert_eq!(
        reported["completeness"]["summary"]["precision_gap"],
        serde_json::json!({ "UNSUPPORTED_LANGUAGE_CONSTRUCT": 7 })
    );
    assert_eq!(reported["findings"], report["findings"]);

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
        .map(|f| {
            let (s, e) = expected_span(&ref_texts[&f.file], &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(want.len(), 24);
    assert_eq!(actual, want);

    // 2. Python OSS fixture corpus (all 9 files -> all 7/7 findings, zero FPs).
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
        .map(|f| {
            let (s, e) = expected_span(&oss_texts[&f.file], &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(oss_want.len(), 7);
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

// =============================================================================
// C/C++ header languages and extensions (PR #17 review)
// =============================================================================

const GETS_RULES: &str = r#"rules:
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
"#;

const CPP_GETS_RULE: &str = r#"rules:
  - id: cpp-gets
    languages: [cpp]
    severity: ERROR
    message: gets
    pattern: gets(...)
"#;

const C_GETS_RULE: &str = r#"rules:
  - id: c-gets
    languages: [c]
    severity: ERROR
    message: gets
    pattern: gets(...)
"#;

fn scan_tree(rules: &str, files: &[(&str, &str)]) -> (Option<i32>, Value) {
    let dir = TempDir::new("headers");
    let rules_path = dir.write("rules.yaml", rules);
    let src = dir.path().join("src");
    for (rel, content) in files {
        dir.write(&format!("src/{rel}"), content);
    }
    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules_path)
        .args(["--format", "json"])
        .arg(&src)
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code(), json)
}

/// `(rule, file)` of every finding, in report order.
fn rule_files(report: &Value) -> Vec<(String, String)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["file"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(r, f)| (r.to_string(), f.to_string()))
        .collect()
}

fn assert_no_degradation(report: &Value) {
    assert_eq!(
        report["completeness"]["has_degradation"], false,
        "{}",
        report["completeness"]
    );
}

const CPP_HEADER: &str =
    "namespace io {\nclass Reader {\npublic:\n    void read(char *b) { gets(b); }\n};\n}\n";
const C_HEADER: &str = "static void read_c(char *b) { gets(b); }\n";

#[test]
fn header_only_project_is_scanned_as_cpp_under_cpp_rules() {
    let (code, report) = scan_tree(CPP_GETS_RULE, &[("reader.h", CPP_HEADER)]);
    assert_eq!(rule_files(&report), pairs(&[("cpp-gets", "reader.h")]));
    assert_no_degradation(&report);
    assert_eq!(code, Some(1));

    // Also when the header reads as C, and when C rules are loaded as well.
    let (_, report) = scan_tree(CPP_GETS_RULE, &[("plain.h", C_HEADER)]);
    assert_eq!(rule_files(&report), pairs(&[("cpp-gets", "plain.h")]));
    let (_, report) = scan_tree(GETS_RULES, &[("plain.h", C_HEADER)]);
    assert_eq!(
        rule_files(&report),
        pairs(&[("c-gets", "plain.h"), ("cpp-gets", "plain.h")])
    );
}

#[test]
fn cpp_header_next_to_c_sources_is_not_parsed_as_c() {
    let files = [
        ("reader.h", CPP_HEADER),
        (
            "main.cpp",
            "#include \"reader.h\"\nint main() { return 0; }\n",
        ),
        ("legacy.c", "int legacy(void) { return 0; }\n"),
    ];
    let (_, report) = scan_tree(GETS_RULES, &files);
    assert_no_degradation(&report);
    assert_eq!(rule_files(&report), pairs(&[("cpp-gets", "reader.h")]));

    // With only C rules the C++ header is out of their reach, not a syntax error.
    let (code, report) = scan_tree(C_GETS_RULE, &files);
    assert_no_degradation(&report);
    assert_eq!(rule_files(&report), pairs(&[]));
    assert_eq!(code, Some(0));
}

#[test]
fn header_is_analyzed_in_the_language_of_each_including_unit() {
    let files = [
        ("shared.h", C_HEADER),
        ("c_only.h", "static void other(char *b) { gets(b); }\n"),
        ("wrap.h", "#include \"shared.h\"\n"),
        ("app.cpp", "#include \"wrap.h\"\nint main() { return 0; }\n"),
        (
            "lib.c",
            "#include \"shared.h\"\n#include <c_only.h>\nint lib(void) { return 0; }\n",
        ),
    ];
    let (_, report) = scan_tree(GETS_RULES, &files);
    assert_eq!(
        rule_files(&report),
        pairs(&[
            ("c-gets", "c_only.h"),
            ("c-gets", "shared.h"),
            ("cpp-gets", "shared.h"),
        ])
    );
    // A C++ unit's header is scanned even though `.c` files are around but no C rule is loaded.
    let (_, report) = scan_tree(CPP_GETS_RULE, &files);
    assert_eq!(rule_files(&report), pairs(&[("cpp-gets", "shared.h")]));
}

#[test]
fn further_cpp_extensions_are_scanned_and_modules_report_a_gap() {
    for ext in ["cppm", "ixx", "ipp", "inl", "tpp"] {
        let name = format!("unit.{ext}");
        let (_, report) = scan_tree(CPP_GETS_RULE, &[(name.as_str(), C_HEADER)]);
        assert_eq!(rule_files(&report), pairs(&[("cpp-gets", name.as_str())]));
    }
    for name in ["m.cppm", "m.ixx"] {
        let module = "export module geo;\nimport std.core;\nint area(int w) { return w; }\n";
        let (_, report) = scan_tree(CPP_GETS_RULE, &[(name, module)]);
        assert!(
            report["completeness"]["summary"]["precision_gap"]["UNSUPPORTED_LANGUAGE_CONSTRUCT"]
                .as_u64()
                .is_some(),
            "{name}: {}",
            report["completeness"]
        );
        assert_no_degradation(&report);
    }
}

// =============================================================================
// Lost analysis is reported (PR #17 review)
// =============================================================================

const GO_EXEC_RULE: &str = r#"rules:
  - id: go-exec
    languages: [go]
    severity: ERROR
    message: exec
    pattern: exec.Command(...)
"#;

/// `(file, code)` of every diagnostic with the given code.
fn diagnostics(report: &Value, code: &str) -> Vec<String> {
    report["completeness"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == code)
        .map(|d| d["file"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn malformed_go_metadata_is_an_analysis_degradation() {
    let main = ("main.go", "package main\n\nfunc main() {}\n");
    for (name, content) in [
        ("go.mod", "modul example.com/m\n"),
        ("go.mod", "go 1.22\n"),
        ("go.mod", "module example.com/m\n\nrequire (\n"),
        ("go.work", "go 1.22\n\nuse (\n\t./a\n"),
        ("sub/go.mod", "module \"unterminated\n"),
        ("go.work", "go 1.22\n\nuse ./absent\n"),
    ] {
        let (code, report) = scan_tree(GO_EXEC_RULE, &[main, (name, content)]);
        assert_eq!(
            diagnostics(&report, "BUILD_METADATA_ERROR").len(),
            1,
            "{name} {content:?}: {}",
            report["completeness"]
        );
        assert_eq!(code, Some(3), "{name} {content:?}");
    }

    // Valid files using every current directive, and the empty go.mod that carves a
    // directory out of its parent module, are fine.
    let (code, report) = scan_tree(
        GO_EXEC_RULE,
        &[
            main,
            (
                "go.mod",
                "module example.com/m\n\ngo 1.25\n\ntool example.com/x/cmd\n\nignore ./node_modules\n",
            ),
            ("carved/go.mod", ""),
        ],
    );
    assert_eq!(diagnostics(&report, "BUILD_METADATA_ERROR").len(), 0);
    assert_eq!(code, Some(0));
}

#[cfg(unix)]
#[test]
fn unreadable_go_metadata_and_walk_errors_are_analysis_degradations() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("go_unreadable");
    let rules = dir.write("rules.yaml", GO_EXEC_RULE);
    dir.write("src/main.go", "package main\n\nfunc main() {}\n");
    let go_mod = dir.write("src/go.mod", "module example.com/m\n");
    // Ignored for targets, but still searched for module files.
    dir.write("src/.gitignore", "data/\n");
    dir.write("src/data/keep", "");
    let data = dir.path().join("src/data");
    let lock = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };

    for (path, restore) in [(&go_mod, 0o644), (&data, 0o755)] {
        lock(path, 0o000);
        let privileged = fs::File::open(&go_mod).is_ok() && fs::read_dir(&data).is_ok();
        let out = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", "json"])
            .arg(dir.path().join("src"))
            .output()
            .unwrap();
        lock(path, restore);
        if privileged {
            return;
        }
        let report: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(
            diagnostics(&report, "BUILD_METADATA_ERROR").len(),
            1,
            "{}: {}",
            path.display(),
            report["completeness"]
        );
        assert_eq!(out.status.code(), Some(3));
    }
}

#[test]
fn file_timeout_in_the_preprocessed_view_keeps_search_findings() {
    let dir = TempDir::new("timeout_findings");
    let rules = dir.write(
        "rules.yaml",
        r#"rules:
  - id: c-gets
    languages: [c]
    severity: ERROR
    message: gets
    pattern: gets(...)
  - id: c-flow
    languages: [c]
    mode: taint
    severity: ERROR
    message: flow
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#,
    );
    // Small as written, far too large to preprocess within the limit once included.
    dir.write(
        "inc/big.h",
        &"int declared_in_a_big_header;\n".repeat(60_000),
    );
    dir.write(
        "src/main.c",
        "#include <big.h>\nvoid f(char *b) { gets(b); }\n",
    );
    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--file-timeout", "0.05", "-I"])
        .arg(dir.path().join("inc"))
        .arg(dir.path().join("src"))
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !diagnostics(&report, "FILE_TIMEOUT_EXCEEDED").is_empty(),
        "{}",
        report["completeness"]
    );
    assert_eq!(rule_files(&report), pairs(&[("c-gets", "main.c")]));
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn build_constrained_files_are_named_but_ignored_ones_are_only_counted() {
    let dir = TempDir::new("named_skips");
    let rules = dir.write("rules.yaml", GO_EXEC_RULE);
    dir.write("src/go.mod", "module example.com/m\n");
    dir.write("src/main.go", "package main\n\nfunc main() {}\n");
    dir.write("src/shell_windows.go", "package main\n");
    dir.write("src/tagged.go", "//go:build never\n\npackage main\n");
    dir.write("src/vendor/dep/dep.go", "package dep\n");

    let render = |args: &[&str]| {
        let out = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&rules)
            .args(["--goos", "linux"])
            .args(args)
            .arg(dir.path().join("src"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8(out.stdout).unwrap()
    };
    let named = ["shell_windows.go", "tagged.go"];

    let json: Value = serde_json::from_str(&render(&["--format", "json"])).unwrap();
    assert_eq!(diagnostics(&json, "EXCLUDED_BY_BUILD_CONSTRAINT"), named);
    assert_eq!(json["completeness"]["complete"], true);
    assert_eq!(
        json["completeness"]["summary"]["skipped_scope"]["EXCLUDED_BY_IGNORE_OR_VENDOR"],
        1
    );
    assert!(diagnostics(&json, "EXCLUDED_BY_IGNORE_OR_VENDOR").is_empty());

    let sarif = render(&["--format", "sarif"]);
    let text = render(&["--verbose-incomplete"]);
    for name in named {
        assert!(sarif.contains(&format!("\"uri\": \"{name}\"")), "{sarif}");
        assert!(text.contains(name), "{text}");
    }
    assert!(!sarif.contains("vendor/dep") && !text.contains("vendor"));
    assert!(!text.contains("Incomplete analysis"), "{text}");
    assert!(!render(&[]).contains("tagged.go"));
}

/// `--timeout` expiring between the search matching and the taint solve: the report keeps the
/// search findings and says the scan was cut short.
///
/// The moment does not depend on how fast the machine is. Once every file is matched, and before
/// the solve, the scan writes the Python import roots it inferred (here from `lib/`) to stderr.
/// The test hands it a full stderr pipe, so it waits there until the deadline has passed. All
/// that must happen within the timeout is reading and matching one four-line file.
#[cfg(unix)]
#[test]
fn scan_timeout_keeps_search_findings_and_is_reported() {
    const TIMEOUT: Duration = Duration::from_secs(3);
    const FLOW: &str = r#"  - id: flow
    languages: [python]
    mode: taint
    severity: ERROR
    message: flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;
    const SEARCH: &str = r#"  - id: no-eval
    languages: [python]
    severity: ERROR
    message: eval
    pattern: eval(...)
"#;
    let dir = TempDir::new("scan_timeout");
    dir.write(
        "src/lib/app.py",
        "def run():\n    data = src()\n    sink(data)\n    eval(data)\n",
    );
    let both = dir.write("both.yaml", &format!("rules:\n{SEARCH}{FLOW}"));
    let flow = dir.write("flow.yaml", &format!("rules:\n{FLOW}"));

    let runs: Vec<_> = [both, flow]
        .iter()
        .map(|rules| {
            let (stderr, full) = std::io::pipe().unwrap();
            // Write whole pages until the pipe takes no more.
            let (wrote, written) = std::sync::mpsc::channel();
            let mut filler = full.try_clone().unwrap();
            std::thread::spawn(move || {
                while filler.write_all(&[b'.'; 4096]).is_ok() && wrote.send(()).is_ok() {}
            });
            while written.recv_timeout(Duration::from_millis(200)).is_ok() {}
            let child = Command::new(bin())
                .args(["scan", "--format", "json", "--jobs", "1", "--timeout"])
                .arg(TIMEOUT.as_secs().to_string())
                .arg("--rules")
                .arg(rules)
                .arg(dir.path().join("src"))
                .stdout(Stdio::piped())
                .stderr(full)
                .spawn()
                .unwrap();
            (child, stderr, written)
        })
        .collect();
    std::thread::sleep(2 * TIMEOUT);

    let outcomes: Vec<(Option<i32>, Value)> = runs
        .into_iter()
        .map(|(child, mut stderr, written)| {
            // Draining stderr lets the scan go on. The filler stops at its next write.
            drop(written);
            let drain = std::thread::spawn(move || {
                let mut log = Vec::new();
                stderr.read_to_end(&mut log).unwrap();
                String::from_utf8_lossy(&log).into_owned()
            });
            let out = child.wait_with_output().unwrap();
            let log = drain.join().unwrap();
            assert!(log.contains("inferred Python import roots"), "{log}");
            let report = serde_json::from_slice(&out.stdout)
                .unwrap_or_else(|e| panic!("invalid JSON ({e}): {log}"));
            (out.status.code(), report)
        })
        .collect();

    for (_, report) in &outcomes {
        assert_eq!(report["completeness"]["complete"], false);
        assert_eq!(report["completeness"]["has_degradation"], true);
        assert!(
            !diagnostics(report, "SCAN_TIMEOUT_EXCEEDED").is_empty(),
            "{}",
            report["completeness"]
        );
    }
    // ADR 0003: findings take precedence; a degradation without any is exit 3.
    let [(with_search, kept), (without, nothing)] = &outcomes[..] else {
        unreachable!("two runs");
    };
    assert_eq!(rule_files(kept), pairs(&[("no-eval", "lib/app.py")]));
    assert_eq!(*with_search, Some(1));
    assert_eq!(rule_files(nothing), pairs(&[]));
    assert_eq!(*without, Some(3));
}

/// Three rules, two of them with a fix, and one more thing to say in a text report.
const RULES_WITH_FIXES: &str = "\
rules:
  - id: with-fix
    languages: [python]
    severity: ERROR
    message: m
    pattern: load($X)
    fix: safe_load($X)
  - id: with-fix-by-regex
    languages: [python]
    severity: ERROR
    message: m
    pattern: read(...)
    fix-regex:
      regex: read
      replacement: safe_read
      count: 1
  - id: without
    languages: [python]
    severity: ERROR
    message: m
    pattern: run(...)
";

#[test]
fn a_scan_says_once_for_how_many_rules_fixes_are_not_applied() {
    let dir = TempDir::new("fixes");
    let with = dir.write("with.yaml", RULES_WITH_FIXES);
    let bare = RULES_WITH_FIXES
        .replace("    fix: safe_load($X)\n", "")
        .replace(
            "    fix-regex:\n      regex: read\n      replacement: safe_read\n      count: 1\n",
            "",
        );
    let without = dir.write("without.yaml", &bare);
    let bad = dir.write("bad/a.py", "load(1)\nsafe_load(1)\nread(1)\nrun(1)\n");
    let clean = dir.write("clean/a.py", "safe_load(1)\n");
    let scan = |rules: &Path, target: &Path, format: &str| {
        let out = Command::new(bin())
            .args(["scan", "--format", format, "--rules"])
            .arg(rules)
            .arg(target)
            .output()
            .unwrap();
        assert!(out.stderr.is_empty(), "{out:?}");
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };
    let note = "fixes are not applied. 2 rule(s) have a `fix` or `fix-regex`.";

    for (target, code) in [(&bad, 1), (&clean, 0)] {
        let json = |rules| {
            let (exit, out) = scan(rules, target, "json");
            assert_eq!(exit, Some(code));
            serde_json::from_str::<Value>(&out).unwrap()
        };
        let (mut fixes, no_fixes) = (json(&with), json(&without));
        let header = fixes["header"].as_object_mut().unwrap();
        assert_eq!(header.remove("rules_with_unapplied_fix"), Some(2.into()));
        assert_eq!(fixes, no_fixes, "only the notice differs");

        let (exit, text) = scan(&with, target, "text");
        assert_eq!(exit, Some(code));
        assert_eq!(text.matches(&format!("Note: {note}\n")).count(), 1);
        assert!(!scan(&without, target, "text").1.contains("Note:"));

        let (exit, sarif) = scan(&with, target, "sarif");
        assert_eq!(exit, Some(code));
        let sarif: Value = serde_json::from_str(&sarif).unwrap();
        let run = &sarif["runs"][0]["invocations"][0];
        assert_eq!(run["executionSuccessful"], true);
        assert_eq!(
            run["toolExecutionNotifications"],
            serde_json::json!([{
                "descriptor": { "id": "FIXES_NOT_APPLIED" },
                "level": "note",
                "message": { "text": note },
            }])
        );
    }

    let out = Command::new(bin())
        .args(["validate-rules", "--rules"])
        .arg(&with)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.ends_with(&format!("Note: {note}\n")), "{stderr}");
}
