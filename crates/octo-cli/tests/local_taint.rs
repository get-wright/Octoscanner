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
            "octoscanner_local_taint_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

const BASIC_TAINT_RULES: &str = r#"
rules:
  - id: local-taint
    languages: [python]
    mode: taint
    message: Tainted data reaches sink
    severity: ERROR
    pattern-sources:
      - pattern: src()
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: sink($X)
          - focus-metavariable: $X
    pattern-sanitizers:
      - pattern: exact_sanitize(...)
        exact: true
"#;

fn scan_json(rules: &Path, target: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let mut cmd = Command::new(bin());
    cmd.args(["scan", "--rules"])
        .arg(rules)
        .args(["--format", "json"])
        .args(extra)
        .arg(target);
    let out = cmd.output().unwrap();
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    (out.status.code(), val)
}

#[test]
fn oss_pygoat_sql_reports_both_request_origins_and_collapses_default_text_trace() {
    let root = workspace_root();
    let oss_base = root.join("tests/fixtures/python/oss");
    let oss_rules = oss_base.join("rules.yaml");
    let pygoat_sql = oss_base.join("pygoat_sql.py");

    let (code, val) = scan_json(&oss_rules, &pygoat_sql, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "oss-request-to-sql");

    let trace = findings[0]["trace"].as_array().unwrap();
    let source_msgs: BTreeSet<&str> = trace
        .iter()
        .filter(|s| s["kind"] == "source")
        .map(|s| s["message"].as_str().unwrap())
        .collect();
    assert!(source_msgs.contains("request.POST.get('name')"));
    assert!(source_msgs.contains("request.POST.get('pass')"));

    // Chained string concat collapses to a single propagation step on `sql_query = ...`.
    let sql_props: Vec<&Value> = trace
        .iter()
        .filter(|s| {
            s["kind"] == "propagation" && s["message"].as_str().unwrap().contains("sql_query =")
        })
        .collect();
    assert_eq!(sql_props.len(), 1);

    // Default `--format text` omits raw byte offsets and prints clean collapsed trace lines.
    let txt_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&oss_rules)
        .arg(&pygoat_sql)
        .output()
        .unwrap();
    assert_eq!(txt_out.status.code(), Some(1));
    let text = String::from_utf8(txt_out.stdout).unwrap();
    assert!(text.contains("trace:"));
    assert!(text.contains("source at"));
    assert!(text.contains("request.POST.get('name')"));
    assert!(text.contains("request.POST.get('pass')"));
    assert!(text.contains("propagation at"));
    assert!(text.contains("sink at"));
    assert!(!text.contains("bytes ["));
}

#[test]
fn tracks_field_and_container_shapes_without_whole_env_contamination() {
    let dir = TempDir::new("shapes");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "shapes.py",
        r#"
def field_sensitive(req):
    req.body = src()
    sink(req.safe)       # clean: distinct field
    sink(req.body)       # finding: tainted field

def container_and_unrelated(d, lst):
    other_local = "safe"
    d[k] = src()
    sink(d[other_k])     # finding: container-level taint
    lst.append(src())
    sink(lst)            # finding: mutating receiver method taints receiver
    sink(other_local)    # clean: zero whole-env mutation contamination

def field_kill(req):
    req.body = src()
    req.body = "safe"
    sink(req.body)       # clean: strong field kill
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(1));
    let src_text = fs::read_to_string(&target).unwrap();
    let hit_texts: Vec<&str> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = f["start_byte"].as_u64().unwrap() as usize;
            let e = f["end_byte"].as_u64().unwrap() as usize;
            &src_text[s..e]
        })
        .collect();
    assert_eq!(hit_texts, vec!["req.body", "d[other_k]", "lst"]);
}

#[test]
fn handles_with_as_except_as_elif_walrus_try_finally_and_kills() {
    let dir = TempDir::new("control_flow");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "cf.py",
        r#"
def with_binding():
    with open(src()) as f:
        sink(f)          # finding: f bound by as_pattern

def except_binding():
    e = src()
    try:
        risky()
    except ValueError as e:
        sink(e)          # clean: except rebinds e

def elif_walrus(flag):
    if flag:
        x = "safe"
    elif (x := src()):
        sink(x)          # finding: walrus in elif condition persists
    else:
        x = "also_safe"

def try_return_finally():
    x = src()
    try:
        return x
    finally:
        sink(x)          # finding: finally runs on early return

def reassignment_kill():
    x = src()
    x = "safe"
    sink(x)              # clean

def exact_sanitizer_cases():
    exact_sanitize(sink(src()))  # finding: ADR 0001 nested sink not masked
    y = exact_sanitize(src())
    sink(y)                      # clean: returned value sanitized
    z = src()
    exact_sanitize(z)
    sink(z)                      # finding: discarded sanitizer does not mutate z
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(1));
    let src_text = fs::read_to_string(&target).unwrap();
    let hit_lines: Vec<u64> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["start_line"].as_u64().unwrap())
        .collect();
    let line_of = |needle: &str| -> u64 {
        let pos = src_text.find(needle).unwrap();
        src_text[..pos].bytes().filter(|&b| b == b'\n').count() as u64 + 1
    };
    assert_eq!(
        hit_lines,
        vec![
            line_of("sink(f)"),
            line_of("sink(x)          # finding: walrus"),
            line_of("sink(x)          # finding: finally"),
            line_of("sink(src())"),
            line_of("sink(z)"),
        ]
    );
}

#[test]
fn loop_fixpoint_converges_and_forced_budget_reports_degradation() {
    let dir = TempDir::new("loop_budget");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "loop.py",
        r#"
def loop_flow(cond):
    x = src()
    while cond:
        y = x
        x = y
        sink(x)
    sink(x)
"#,
    );

    // Default budget (100) converges cleanly without degradation.
    let (code_ok, val_ok) = scan_json(&rules, &target, &[]);
    assert_eq!(code_ok, Some(1));
    assert_eq!(val_ok["completeness"]["has_degradation"], false);
    assert_eq!(val_ok["findings"].as_array().unwrap().len(), 2);

    // Forced `--max-cfg-iters 1` hits LOCAL_FIXPOINT_BUDGET_EXCEEDED while retaining findings.
    let (code_b, val_b) = scan_json(&rules, &target, &["--max-cfg-iters", "1"]);
    // Findings take precedence over degradation -> exit 1 per ADR 0003.
    assert_eq!(code_b, Some(1));
    assert_eq!(val_b["completeness"]["has_degradation"], true);
    assert_eq!(
        val_b["completeness"]["summary"]["degradation"]["LOCAL_FIXPOINT_BUDGET_EXCEEDED"],
        1
    );
    assert!(!val_b["findings"].as_array().unwrap().is_empty());

    // Zero findings + forced `--max-cfg-iters 1` -> exit 3 (AnalysisDegradation).
    let no_sink = dir.write(
        "loop_no_sink.py",
        r#"
def loop_no_sink(cond):
    x = src()
    while cond:
        x = transform(x)
        x = src()
    never_called("safe")
    return x
"#,
    );
    let rules_no_sink_hit = dir.write(
        "rules_unused_sink.yaml",
        r#"
rules:
  - id: unused-sink
    languages: [python]
    mode: taint
    message: Unused sink
    severity: WARNING
    pattern-sources:
      - pattern: src()
        exact: true
    pattern-sinks:
      - pattern: never_called($X)
"#,
    );
    let (code_3, val_3) = scan_json(&rules_no_sink_hit, &no_sink, &["--max-cfg-iters", "1"]);
    assert_eq!(code_3, Some(3));
    assert_eq!(val_3["completeness"]["has_degradation"], true);
    assert_eq!(
        val_3["completeness"]["summary"]["degradation"]["LOCAL_FIXPOINT_BUDGET_EXCEEDED"],
        1
    );

    // `--max-cfg-iters 0` fails closed with exit 2.
    let bad = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--max-cfg-iters", "0"])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn multi_container_python_emits_zero_per_literal_warning_spam() {
    let dir = TempDir::new("no_spam");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "containers.py",
        r#"
def build_payload():
    a = [1, 2, 3, 4]
    b = (5, 6, 7)
    c = {"k1": a, "k2": b, "k3": {"nested": [10, 20]}}
    d = {1, 2, 3}
    return {"a": a, "b": b, "c": c, "d": d}
"#,
    );
    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(val["completeness"]["complete"], true);
    assert_eq!(val["completeness"]["has_degradation"], false);
    assert_eq!(
        val["completeness"]["diagnostics"].as_array().unwrap().len(),
        0
    );
}

#[test]
fn oss_taint_json_and_sarif_are_deterministic_across_worker_counts() {
    let root = workspace_root();
    let oss_base = root.join("tests/fixtures/python/oss");
    let oss_rules = oss_base.join("rules.yaml");

    for format in ["json", "sarif"] {
        let j1 = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&oss_rules)
            .args(["--format", format, "--jobs", "1"])
            .arg(&oss_base)
            .output()
            .unwrap();
        let j4 = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&oss_rules)
            .args(["--format", format, "--jobs", "4"])
            .arg(&oss_base)
            .output()
            .unwrap();
        assert_eq!(j1.status.code(), Some(1));
        assert_eq!(j4.status.code(), Some(1));
        assert_eq!(j1.stdout, j4.stdout);
    }
}

#[test]
fn oss_all_four_taint_findings_verify_required_source_anchors() {
    let root = workspace_root();
    let oss_base = root.join("tests/fixtures/python/oss");
    let oss_rules = oss_base.join("rules.yaml");
    let expected: Value =
        serde_json::from_str(&fs::read_to_string(oss_base.join("expected.json")).unwrap()).unwrap();

    let (code, val) = scan_json(&oss_rules, &oss_base, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 7);

    for exp in expected["findings"].as_array().unwrap() {
        let rule = exp["rule"].as_str().unwrap();
        let file = exp["file"].as_str().unwrap();
        let mut required: Vec<&str> = Vec::new();
        if let Some(one) = exp.get("required_source_anchor").and_then(Value::as_str) {
            required.push(one);
        }
        if let Some(many) = exp.get("required_source_anchors").and_then(Value::as_array) {
            required.extend(many.iter().filter_map(Value::as_str));
        }
        if required.is_empty() {
            continue;
        }
        let actual = findings
            .iter()
            .find(|f| f["rule"] == rule && f["file"] == file)
            .unwrap_or_else(|| panic!("missing finding for ({rule}, {file})"));
        let file_text = fs::read_to_string(oss_base.join(file)).unwrap();
        let source_slices: BTreeSet<&str> = actual["trace"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["kind"] == "source")
            .map(|s| {
                let st = s["start_byte"].as_u64().unwrap() as usize;
                let en = s["end_byte"].as_u64().unwrap() as usize;
                &file_text[st..en]
            })
            .collect();
        for anchor in required {
            assert!(
                source_slices.contains(anchor),
                "missing required source anchor {anchor:?} for ({rule}, {file}); got {source_slices:?}"
            );
        }
    }
}

#[test]
fn handles_comprehensions_dict_comprehensions_and_sanitizer_inside_comp() {
    let dir = TempDir::new("comprehensions");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "comp.py",
        r#"
def comp_sink():
    return [sink(x) for x in src()]

def comp_sanitized():
    res = [exact_sanitize(x) for x in src()]
    sink(res)

def dict_comp_sink():
    return {k: sink(v) for k, v in src()}
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(1));
    let src_text = fs::read_to_string(&target).unwrap();
    let hit_texts: Vec<&str> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = f["start_byte"].as_u64().unwrap() as usize;
            let e = f["end_byte"].as_u64().unwrap() as usize;
            &src_text[s..e]
        })
        .collect();
    assert_eq!(hit_texts, vec!["x", "v"]);
}

#[test]
fn handles_exact_non_call_expressions_and_return_terminator_sinks() {
    let dir = TempDir::new("exact_non_call");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: exact-non-call
    languages: [python]
    mode: taint
    message: Exact non-call source to sink or return
    severity: ERROR
    pattern-sources:
      - pattern: request.GET
        exact: true
      - pattern: request.POST[$KEY]
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: sink($X)
          - focus-metavariable: $X
      - pattern: return $X
"#,
    );
    let target = dir.write(
        "non_call.py",
        r#"
def attr_source(request):
    a = request.GET
    sink(a)

def subscript_source(request):
    b = request.POST["k"]
    return b

def clean_return(request):
    c = "safe"
    return c
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(1));
    let src_text = fs::read_to_string(&target).unwrap();
    let hit_texts: Vec<&str> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = f["start_byte"].as_u64().unwrap() as usize;
            let e = f["end_byte"].as_u64().unwrap() as usize;
            &src_text[s..e]
        })
        .collect();
    assert_eq!(hit_texts, vec!["a", "return b"]);
}

#[test]
fn handles_try_raise_finally_mutating_return_model_and_wrong_context_sanitizer() {
    let dir = TempDir::new("extra_regressions");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: sql-not-html
    languages: [python]
    mode: taint
    message: Untrusted input reaches SQL sink
    severity: ERROR
    pattern-sources:
      - pattern: src()
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: sql_sink($X)
          - focus-metavariable: $X
    pattern-sanitizers:
      - pattern: sql_escape(...)
        exact: true
"#,
    );
    let target = dir.write(
        "regressions.py",
        r#"
def try_raise_finally():
    x = src()
    try:
        raise ValueError("boom")
    finally:
        sql_sink(x)

def mutating_return_is_clean(lst):
    res = lst.append(src())
    sql_sink(res)   # clean: list.append returns None
    sql_sink(lst)   # finding: receiver lst is tainted

def wrong_context_html_escape():
    escaped = html.escape(src())
    sql_sink(escaped)   # finding: html.escape is not a SQL sanitizer
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(1));
    let src_text = fs::read_to_string(&target).unwrap();
    let hit_texts: Vec<&str> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = f["start_byte"].as_u64().unwrap() as usize;
            let e = f["end_byte"].as_u64().unwrap() as usize;
            &src_text[s..e]
        })
        .collect();
    assert_eq!(hit_texts, vec!["x", "lst", "escaped"]);
}

#[test]
fn emits_precision_tier_gap_for_lambda_and_dynamic_call_instead_of_silent_fallback() {
    let dir = TempDir::new("dynamic_gap");
    let rules = dir.write("rules.yaml", BASIC_TAINT_RULES);
    let target = dir.write(
        "dyn.py",
        r#"
def dyn_case(handlers):
    fn = lambda x: x
    handlers[0](src())
    return fn
"#,
    );

    let (code, val) = scan_json(&rules, &target, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(val["completeness"]["has_degradation"], false);
    assert!(
        val["completeness"]["summary"]["precision_gap"]["DYNAMIC_DISPATCH_OR_REFLECTION"]
            .as_u64()
            .unwrap()
            >= 2
    );
}
