//! Integration tests proving byte-for-byte JSON parity between single-pass and
//! two-pass demand-driven CFG lowering for multi-file Python and Go taint scans.

use octo_cli::scan::{OutputFormat, ScanConfig, run_scan_with_cfg_threshold};
use octo_lang::LanguageRegistry;
use octo_match::{RuleSource, compile_rules};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("octo_two_pass_{label}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn run_json(root: &Path, rules_yaml: &str, threshold: usize, jobs: usize) -> (ExitCode, String) {
    run_json_reporting(root, rules_yaml, threshold, jobs, true)
}

fn run_json_reporting(
    root: &Path,
    rules_yaml: &str,
    threshold: usize,
    jobs: usize,
    report_lost_taint: bool,
) -> (ExitCode, String) {
    let out_path = root.join(format!("out_{threshold}_{jobs}_{report_lost_taint}.json"));
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: rules_yaml,
        }],
        &host,
    )
    .expect("rules must compile");
    let cfg = ScanConfig {
        paths: vec![root.to_path_buf()],
        vocab: Vec::new(),
        list_unused_vocab: false,
        format: OutputFormat::Json,
        output: Some(out_path.clone()),
        jobs,
        include: Vec::new(),
        exclude: Vec::new(),
        no_gitignore: true,
        include_tests: false,
        verbose_incomplete: false,
        strict_complete: false,
        report_lost_taint,
        max_file_bytes: 2_097_152,
        max_syntax_depth: 256,
        max_syntax_nodes: 250_000,
        max_match_states: 200_000,
        max_cfg_iters: 100,
        python_roots: Vec::new(),
        goos: None,
        goarch: None,
        compile_commands: None,
        include_dirs: Vec::new(),
        defines: Vec::new(),
        max_scc_rounds: 16,
        max_shape_depth: 8,
        max_polymorphic_targets: 32,
        max_trace_hops: 32,
        file_timeout: 30.0,
        timeout: None,
    };
    let code = run_scan_with_cfg_threshold(cfg, compiled, &host, threshold);
    let json = fs::read_to_string(&out_path).expect("output json must be written");
    (code, json)
}

#[test]
fn python_two_pass_matches_single_pass_byte_for_byte() {
    let dir = temp_dir("py");
    write_file(
        &dir,
        "pkg/sources.py",
        "def read_user(req):\n    return req.GET['q']\n",
    );
    write_file(&dir, "pkg/helper.py", "def passthrough(v):\n    return v\n");
    write_file(
        &dir,
        "pkg/views.py",
        "from pkg.sources import read_user\nfrom pkg.helper import passthrough\nimport os\n\ndef handle(req):\n    data = passthrough(read_user(req))\n    os.system(data)\n",
    );
    // Unrelated file with a dynamic dispatch call that should produce identical incomplete info.
    write_file(
        &dir,
        "pkg/unrelated.py",
        "def orphan(cb, x):\n    return cb.run(x)\n",
    );
    // Rule with ONLY source (no sink) + rule with ONLY sink (no source) + cross-file rule.
    write_file(
        &dir,
        "pkg/only_source.py",
        "def make_src(req):\n    return only_src(req)\nclass A:\n    x = only_src(1)\n",
    );
    let rules = r#"
rules:
  - id: py-cross-file-cmdi
    languages: [python]
    severity: ERROR
    mode: taint
    message: Cross-file command injection
    pattern-sources:
      - pattern: $REQ.GET[$KEY]
    pattern-sinks:
      - pattern: os.system($CMD)
  - id: py-source-only
    languages: [python]
    severity: WARNING
    mode: taint
    message: Source only rule
    pattern-sources:
      - pattern: only_src($X)
    pattern-sinks:
      - pattern: never_called_sink($Y)
"#;

    let (c_single, j_single) = run_json(&dir, rules, usize::MAX, 1);
    let (c_two_j1, j_two_j1) = run_json(&dir, rules, 0, 1);
    let (c_two_j4, j_two_j4) = run_json(&dir, rules, 0, 4);

    assert_eq!(c_single, ExitCode::from(1));
    // The match in the class body, which no function takes up.
    assert!(j_single.contains("\"rule\": \"py-source-only\""));
    assert_eq!(c_two_j1, c_single);
    assert_eq!(c_two_j4, c_single);
    assert_eq!(
        j_two_j1, j_single,
        "two-pass (j=1) must match single-pass byte-for-byte"
    );
    assert_eq!(
        j_two_j4, j_single,
        "two-pass (j=4) must match single-pass byte-for-byte"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_two_pass_matches_single_pass_byte_for_byte() {
    let dir = temp_dir("go");
    write_file(&dir, "go.mod", "module example.com/app\n\ngo 1.22\n");
    write_file(
        &dir,
        "srcpkg/src.go",
        "package srcpkg\n\nimport \"net/http\"\n\nfunc Input(r *http.Request) string {\n\treturn r.URL.Query().Get(\"q\")\n}\n",
    );
    write_file(
        &dir,
        "helper/pass.go",
        "package helper\n\nfunc Id(s string) string {\n\treturn s\n}\n",
    );
    write_file(
        &dir,
        "main.go",
        "package main\n\nimport (\n\t\"example.com/app/helper\"\n\t\"example.com/app/srcpkg\"\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tcmd := helper.Id(srcpkg.Input(r))\n\texec.Command(\"sh\", \"-c\", cmd).Run()\n}\n",
    );
    write_file(
        &dir,
        "unrelated/orphan.go",
        "package unrelated\n\nfunc Unused(a string) string {\n\treturn a + \"x\"\n}\n",
    );
    let rules = r#"
rules:
  - id: go-cross-pkg-cmdi
    languages: [go]
    severity: ERROR
    mode: taint
    message: Cross-package command injection
    pattern-sources:
      - pattern: $R.URL.Query().Get($K)
    pattern-sinks:
      - pattern: exec.Command("sh", "-c", $CMD)
"#;

    let (c_single, j_single) = run_json(&dir, rules, usize::MAX, 1);
    let (c_two_j1, j_two_j1) = run_json(&dir, rules, 0, 1);
    let (c_two_j4, j_two_j4) = run_json(&dir, rules, 0, 4);

    assert_eq!(c_single, ExitCode::from(1));
    assert_eq!(c_two_j1, c_single);
    assert_eq!(c_two_j4, c_single);
    assert_eq!(
        j_two_j1, j_single,
        "Go two-pass (j=1) must match single-pass byte-for-byte"
    );
    assert_eq!(
        j_two_j4, j_single,
        "Go two-pass (j=4) must match single-pass byte-for-byte"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_pass_reports_lost_taint_when_the_sink_is_in_an_unconnected_file() {
    let dir = temp_dir("lost");
    write_file(&dir, "a.py", "def a():\n    mystery(src())\n");
    write_file(&dir, "b.py", "def b():\n    sink(1)\n");
    write_file(
        &dir,
        "a.go",
        "package m\n\nfunc a() {\n\tmystery(src())\n}\n",
    );
    write_file(&dir, "b.go", "package m\n\nfunc b() {\n\tsink(1)\n}\n");
    let rules = r#"
rules:
  - id: flow
    languages: [python, go]
    severity: ERROR
    mode: taint
    message: flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

    let (c_single, j_single) = run_json(&dir, rules, usize::MAX, 1);
    let (c_two, j_two) = run_json(&dir, rules, 0, 1);

    assert!(
        j_single.contains("UNSUPPORTED_LANGUAGE_CONSTRUCT"),
        "{j_single}"
    );
    assert_eq!(c_two, c_single);
    assert_eq!(j_two, j_single);

    let (c_single, j_single) = run_json_reporting(&dir, rules, usize::MAX, 1, false);
    let (c_two, j_two) = run_json_reporting(&dir, rules, 0, 1, false);
    assert!(
        j_single.contains("lost_taint_not_checked")
            && !j_single.contains("UNSUPPORTED_LANGUAGE_CONSTRUCT"),
        "{j_single}"
    );
    assert_eq!(c_two, c_single);
    assert_eq!(j_two, j_single);

    let _ = fs::remove_dir_all(&dir);
}

/// Two-pass scans find lost taint a few files at a time, so what a file gets from its callees
/// must be known by the time it is visited, including through files that call each other.
#[test]
fn two_pass_reports_the_same_lost_taint_across_files() {
    let dir = temp_dir("lost_chain");
    // Taint comes back from `get`, goes down through `mid` and `far`, and is lost there.
    write_file(&dir, "get.py", "def fetch():\n    return src()\n");
    write_file(
        &dir,
        "a.py",
        "from get import fetch\nfrom mid import forward\n\ndef a():\n    forward(fetch())\n",
    );
    write_file(
        &dir,
        "mid.py",
        "from far import lose\n\ndef forward(x):\n    lose(x)\n",
    );
    write_file(&dir, "far.py", "def lose(x):\n    mystery(x)\n");
    // Two files that call each other, with the value written back through an argument.
    write_file(
        &dir,
        "ping.py",
        "from pong import pong\n\ndef ping(out, n):\n    if n:\n        pong(out, n)\n    else:\n        out.append(src())\n",
    );
    write_file(
        &dir,
        "pong.py",
        "from ping import ping\n\ndef pong(out, n):\n    ping(out, n - 1)\n",
    );
    write_file(
        &dir,
        "b.py",
        "from pong import pong\n\ndef b():\n    got = []\n    pong(got, 3)\n    mystery_b(got)\n",
    );
    write_file(&dir, "s.py", "def s():\n    sink(1)\n");
    let rules = r#"
rules:
  - id: flow
    languages: [python]
    severity: ERROR
    mode: taint
    message: flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
  - id: other
    languages: [python]
    severity: ERROR
    mode: taint
    message: other
    pattern-sources:
      - pattern: fetch()
    pattern-sinks:
      - pattern: sink(...)
"#;

    let (c_single, j_single) = run_json(&dir, rules, usize::MAX, 1);
    let report: serde_json::Value = serde_json::from_str(&j_single).unwrap();
    let lost: Vec<&str> = report["completeness"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT")
        .map(|d| d["file"].as_str().unwrap())
        .collect();
    assert!(
        lost.contains(&"far.py") && lost.contains(&"b.py"),
        "{j_single}"
    );
    for (threshold, jobs) in [(0, 1), (0, 4), (2, 1)] {
        let (code, json) = run_json(&dir, rules, threshold, jobs);
        assert_eq!(code, c_single, "threshold {threshold}, jobs {jobs}");
        assert_eq!(json, j_single, "threshold {threshold}, jobs {jobs}");
    }

    let _ = fs::remove_dir_all(&dir);
}
