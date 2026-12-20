use octo_core::{
    BasicBlockId, CallTarget, FileId, IlInstrKind, IncompleteCode, LanguageId, Terminator,
};
use octo_lang::{LanguageRegistry, lower_file_to_cfgs, parse_and_lower_file};
use octo_match::{MatchLimits, RuleSource, compile_rules, match_file};
use octo_taint::{LibraryModelCatalog, TaintLimits, analyze_local_taint};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("octo-go-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_go_taint_in_mem(
    rules_yaml: &str,
    go_src: &str,
) -> (Vec<(String, String)>, Vec<IncompleteCode>) {
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: rules_yaml,
        }],
        &host,
    )
    .expect("rules must compile");

    let lowered = parse_and_lower_file(FileId(0), LanguageId::Go, Arc::from(go_src));
    let match_out = match_file(&compiled, &lowered.ast, FileId(0), &MatchLimits::default());
    let file_cfgs = lower_file_to_cfgs(&lowered.ast, FileId(0));
    let taint_out = analyze_local_taint(
        &file_cfgs,
        &lowered.ast,
        &match_out.raw_taint_specs,
        &LibraryModelCatalog::empty(),
        &TaintLimits::default(),
    );

    let rule_names: BTreeMap<_, _> = compiled
        .rules()
        .iter()
        .map(|r| (r.id, r.rule_id.clone()))
        .collect();

    let mut findings: Vec<(String, String)> = taint_out
        .findings
        .into_iter()
        .map(|f| {
            let name = rule_names[&f.rule_id].clone();
            let snippet = lowered.ast.slice(f.sink_span).to_string();
            (name, snippet)
        })
        .collect();
    findings.sort();

    let mut codes: Vec<IncompleteCode> = lowered
        .incomplete
        .into_iter()
        .chain(match_out.incomplete)
        .chain(taint_out.incomplete)
        .map(|k| k.code)
        .collect();
    codes.sort();
    codes.dedup();
    (findings, codes)
}

#[test]
fn cli_passes_paired_go_local_fixtures_and_determinism() {
    let root = repo_root();
    let fixtures = root.join("tests/fixtures/go/local");
    let rules = fixtures.join("rules.yaml");

    let validate = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&rules)
        .output()
        .unwrap();
    assert_eq!(
        validate.status.code(),
        Some(0),
        "validate-rules stderr: {}",
        String::from_utf8_lossy(&validate.stderr)
    );

    let json_j1 = Command::new(bin_path())
        .args(["scan", "--jobs", "1", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&fixtures)
        .output()
        .unwrap();
    assert_eq!(
        json_j1.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&json_j1.stderr)
    );

    let json_j4 = Command::new(bin_path())
        .args(["scan", "--jobs", "4", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&fixtures)
        .output()
        .unwrap();
    assert_eq!(json_j4.status.code(), Some(1));
    assert_eq!(
        json_j1.stdout, json_j4.stdout,
        "JSON output must be byte-for-byte identical across worker counts"
    );

    let report: Value = serde_json::from_slice(&json_j1.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();

    let mut by_rule_file: BTreeMap<(String, String), usize> = BTreeMap::new();
    for f in findings {
        let key = (
            f["rule"].as_str().unwrap().to_string(),
            f["file"].as_str().unwrap().to_string(),
        );
        *by_rule_file.entry(key).or_default() += 1;
    }

    // Safe files must produce ZERO findings.
    for safe_file in [
        "cmd_safe.go",
        "sql_safe.go",
        "path_safe.go",
        "structural_safe.go",
    ] {
        assert!(
            !findings.iter().any(|f| f["file"] == safe_file),
            "unexpected finding in safe file {safe_file}: {findings:#?}"
        );
    }

    assert_eq!(
        by_rule_file
            .get(&(
                "go-structural-weak-hash".into(),
                "structural_vuln.go".into()
            ))
            .copied(),
        Some(2)
    );
    assert_eq!(
        by_rule_file
            .get(&(
                "go-structural-insecure-exec-sh".into(),
                "structural_vuln.go".into()
            ))
            .copied(),
        Some(1)
    );
    assert_eq!(
        by_rule_file
            .get(&("go-taint-command-injection".into(), "cmd_vuln.go".into()))
            .copied(),
        Some(3),
        "expected direct, append+variadic, and wrong-context html.EscapeString findings: {by_rule_file:#?}"
    );
    assert_eq!(
        by_rule_file
            .get(&("go-taint-sql-injection".into(), "sql_vuln.go".into()))
            .copied(),
        Some(1)
    );
    assert_eq!(
        by_rule_file
            .get(&("go-taint-path-traversal".into(), "path_vuln.go".into()))
            .copied(),
        Some(1)
    );

    // Check collapsed text output omits raw byte offsets.
    let text_out = Command::new(bin_path())
        .args(["scan", "--format", "text", "--rules"])
        .arg(&rules)
        .arg(&fixtures)
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("go-taint-command-injection"), "text: {text}");
    assert!(text.contains("go-taint-sql-injection"), "text: {text}");
    assert!(text.contains("go-taint-path-traversal"), "text: {text}");
    assert!(
        !text.contains("bytes "),
        "collapsed text must omit raw byte offsets: {text}"
    );

    // Check SARIF determinism across --jobs 1 and --jobs 4.
    let sarif_j1 = Command::new(bin_path())
        .args(["scan", "--jobs", "1", "--format", "sarif", "--rules"])
        .arg(&rules)
        .arg(&fixtures)
        .output()
        .unwrap();
    let sarif_j4 = Command::new(bin_path())
        .args(["scan", "--jobs", "4", "--format", "sarif", "--rules"])
        .arg(&rules)
        .arg(&fixtures)
        .output()
        .unwrap();
    assert_eq!(sarif_j1.status.code(), Some(1));
    assert_eq!(sarif_j1.stdout, sarif_j4.stdout);
    let sarif: Value = serde_json::from_slice(&sarif_j1.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().unwrap().len(),
        findings.len()
    );
}

#[test]
fn models_defer_eager_eval_and_lifo_cleanup_order() {
    // 1. Verify LIFO order directly on the lowered CFG cleanup sequence.
    let src = r#"package main

func f(a string) {
    defer first(a)
    defer second(a)
    defer third(a)
    a = "safe"
    return
}
"#;
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Go, Arc::from(src));
    let file_cfgs = lower_file_to_cfgs(&lowered.ast, FileId(0));
    let cfg = file_cfgs
        .cfgs
        .iter()
        .find(|c| c.name.as_deref() == Some("f"))
        .unwrap();

    // Walk from entry to find call order before Return.
    let mut visited = Vec::new();
    let mut cur = cfg.entry;
    loop {
        let bb = cfg.block(cur);
        for instr in &bb.instrs {
            if let IlInstrKind::Call {
                callee: CallTarget::Direct { name, .. },
                ..
            } = &instr.kind
            {
                visited.push(name.clone());
            }
        }
        match bb.terminator {
            Terminator::Goto(next) if next != BasicBlockId(1) => cur = next,
            _ => break,
        }
    }
    assert_eq!(
        visited,
        vec!["third", "second", "first"],
        "deferred calls must execute in strict LIFO order"
    );

    // 2. Verify eager argument evaluation preserves taint even after reassignment kill.
    let rules = r#"
rules:
  - id: defer-eager
    languages: [go]
    mode: taint
    severity: ERROR
    message: Taint captured by defer
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - patterns:
          - pattern: sink($X)
          - focus-metavariable: $X
"#;
    let eager_src = r#"package main

func f() {
    cmd := src()
    defer sink(cmd)
    cmd = "safe"
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, eager_src);
    assert_eq!(
        findings.len(),
        1,
        "expected defer eager-eval finding: {findings:?}"
    );
    assert_eq!(findings[0].1, "cmd");
}

#[test]
fn models_switch_no_implicit_fallthrough_vs_explicit_fallthrough_and_type_switch() {
    let rules = r#"
rules:
  - id: sw-taint
    languages: [go]
    mode: taint
    severity: ERROR
    message: Taint reached sink
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

    // No implicit fallthrough: case 1 assigns tainted `x`, case 2 reads `x` -> MUST NOT FIRE.
    let no_fall = r#"package main

func f(k int) {
    x := "safe"
    switch k {
    case 1:
        x = src()
    case 2:
        sink(x)
    }
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, no_fall);
    assert!(
        findings.is_empty(),
        "Go switch must NOT implicitly fall through: {findings:?}"
    );

    // Explicit `fallthrough`: case 1 assigns tainted `x` and falls through into case 2 -> MUST FIRE.
    let with_fall = r#"package main

func f(k int) {
    x := "safe"
    switch k {
    case 1:
        x = src()
        fallthrough
    case 2:
        sink(x)
    }
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, with_fall);
    assert_eq!(
        findings.len(),
        1,
        "explicit Go fallthrough must carry taint into next case: {findings:?}"
    );

    // Type switch with no implicit fallthrough.
    let type_sw = r#"package main

func f(v any) {
    x := "safe"
    switch v.(type) {
    case string:
        x = src()
    case int:
        sink(x)
    }
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, type_sw);
    assert!(
        findings.is_empty(),
        "type switch must NOT implicitly fall through: {findings:?}"
    );
}

#[test]
fn models_multireturn_blank_shadowing_if_init_loops_labels_pointers_and_shapes() {
    let rules = r#"
rules:
  - id: go-flow
    languages: [go]
    mode: taint
    severity: ERROR
    message: Taint flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

    // Multi-return, blank identifier, if-init, shadowing, swap, range loop, labeled break/continue, pointer alias, fields/maps, cast/generic call.
    let src = r#"package main

type Req struct {
    Bad  string
    Safe string
}

func multiReturn() {
    a, _ := src()
    sink(a)
}

func blankIgnored() {
    _ = src()
    cleanBlank := "safe"
    sink(cleanBlank)
}

func ifInitAndShadowing(cond bool) {
    if x := src(); cond {
        sink(x)
    }
    outer := src()
    if cond {
        outer := "safe"
        _ = outer
    }
    sink(outer)
}

func parallelSwap() {
    a, b := src(), "safe"
    a, b = b, a
    sink(a) // safe after swap
    sink(b) // tainted after swap
}

func loopsAndLabels(cond bool, xs []string) {
    var out string
outer:
    for i := 0; i < 3; i++ {
        switch i {
        case 0:
            out = src()
            continue outer
        case 1:
            break outer
        }
    }
    sink(out)

    for _, v := range xs {
        _ = v
    }
    tainted := []string{src()}
    for _, v := range tainted {
        sink(v)
    }

    for cond {
        sink("safe")
    }
}

func ptrAndFields(r Req) {
    x := "safe"
    p := &x
    *p = src()
    sink(x)

    r.Bad = src()
    r.Safe = "ok"
    sink(r.Safe) // safe field must stay clean
    sink(r.Bad)  // tainted field must fire

    m := map[string]string{}
    m["k"] = src()
    sink(m["other"]) // container-level tracking flags tainted map
}

func castsAndGenerics() {
    v := src()
    sink(string(v))
    sink(G[string](v))
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, src);
    let sink_texts: Vec<&str> = findings.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(
        sink_texts.iter().filter(|&&s| s == "sink(a)").count(),
        1,
        "multiReturn must fire once (swapped `a` must stay clean): {sink_texts:?}"
    );
    assert!(
        !sink_texts.contains(&"sink(cleanBlank)"),
        "blankIgnored false positive: {sink_texts:?}"
    );
    assert_eq!(
        sink_texts.iter().filter(|&&s| s == "sink(x)").count(),
        2,
        "expected sink(x) from ifInit and ptrAndFields only: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(outer)"),
        "shadowing killed outer: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(b)"),
        "parallelSwap failed on b: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(out)"),
        "labeled loop flow failed: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(v)"),
        "range loop flow failed: {sink_texts:?}"
    );
    assert!(
        !sink_texts.contains(&"sink(\"safe\")"),
        "constant sink false positive: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(r.Bad)"),
        "field Bad failed: {sink_texts:?}"
    );
    assert!(
        !sink_texts.contains(&"sink(r.Safe)"),
        "field Safe false positive: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(m[\"other\"])"),
        "container tracking failed: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(string(v))"),
        "cast propagation failed: {sink_texts:?}"
    );
    assert!(
        sink_texts.contains(&"sink(G[string](v))"),
        "generic call propagation failed: {sink_texts:?}"
    );
    assert_eq!(
        sink_texts.len(),
        11,
        "unexpected extra findings: {sink_texts:?}"
    );
}

#[test]
fn enforces_adr_0001_exact_sanitizer_on_go() {
    let rules = r#"
rules:
  - id: go-exact-san
    languages: [go]
    mode: taint
    severity: ERROR
    message: Sink inside exact sanitizer still fires
    pattern-sources:
      - pattern: src()
    pattern-sanitizers:
      - pattern: sanitize($X)
        exact: true
    pattern-sinks:
      - pattern: sink(...)
"#;
    let src = r#"package main

func f() {
    t := src()
    clean := sanitize(sink(t))
    sink(clean) // clean return must NOT fire
    sink(t)     // original arg must NOT be mutated/cleaned
}
"#;
    let (findings, _) = run_go_taint_in_mem(rules, src);
    let sink_texts: Vec<&str> = findings.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(
        sink_texts.len(),
        2,
        "expected nested sink(t) and later sink(t): {sink_texts:?}"
    );
    assert!(
        sink_texts.iter().all(|&s| s == "sink(t)"),
        "unexpected: {sink_texts:?}"
    );
    assert!(
        !sink_texts.contains(&"sink(clean)"),
        "exact sanitizer should clean return value"
    );
}

#[test]
fn reports_precision_tier_gaps_and_strict_complete_exit_3_and_filters_languages() {
    let dir = unique_tmp_dir("lang-filter");
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: py-only
    languages: [python]
    severity: WARNING
    message: Python eval
    pattern: eval($X)
  - id: go-only
    languages: [go]
    severity: WARNING
    message: Go exec
    pattern: exec.Command($X)
"#,
    )
    .unwrap();

    // Go file with concurrency gap (`go work()`), NO findings.
    fs::write(
        dir.join("gap.go"),
        "package main\nfunc main() { go work() }\n",
    )
    .unwrap();
    // Python file containing `exec.Command("x")` (must NOT match go-only rule!).
    fs::write(dir.join("sample.py"), "exec.Command('x')\n").unwrap();

    let normal = Command::new(bin_path())
        .args(["scan", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        normal.status.code(),
        Some(0),
        "routine PrecisionTierGap with zero findings must exit 0"
    );
    let report: Value = serde_json::from_slice(&normal.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["completeness"]["complete"], false);

    let strict = Command::new(bin_path())
        .args(["scan", "--strict-complete", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        strict.status.code(),
        Some(3),
        "--strict-complete must exit 3 on routine PrecisionTierGap"
    );

    // Go file with `go exec.Command("x")` still finds the nested sink!
    fs::write(
        dir.join("nested.go"),
        "package main\nfunc main() { go exec.Command(\"x\") }\n",
    )
    .unwrap();
    let nested = Command::new(bin_path())
        .args(["scan", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(nested.status.code(), Some(1));
    let nested_report: Value = serde_json::from_slice(&nested.stdout).unwrap();
    assert_eq!(nested_report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(nested_report["findings"][0]["file"], "nested.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_regressions_func_ellipses_generic_calls_type_assert_defer_var_shadow_and_type_switch() {
    // 1. Structural matching for method/anonymous/generic `func` param ellipses and `G[string](...)`.
    let search_rules = r#"
rules:
  - id: match-method
    languages: [go]
    severity: INFO
    message: Method match
    pattern: func ($R *Server) Handle(...) { ... }
  - id: match-anon
    languages: [go]
    severity: INFO
    message: Anon func match
    pattern: func (...) { ... }
  - id: match-generic-fn
    languages: [go]
    severity: INFO
    message: Generic func match
    pattern: func $F[T any](...) { ... }
  - id: match-generic-call
    languages: [go]
    severity: INFO
    message: Generic call match
    pattern: G[string](...)
  - id: match-single-arg-call
    languages: [go]
    severity: INFO
    message: Single-arg call match
    pattern: sink($X)
"#;
    let search_src = r#"package main

func (s *Server) Handle(w ResponseWriter, r *Request) {
    sink(r)
}

func Consume[T any](v T) {
    _ = v
}

func callers() {
    fn := func(a int, b string) { _ = a }
    _ = fn
    G[string]("a", "b")
}
"#;
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "search.yaml",
            content: search_rules,
        }],
        &host,
    )
    .expect("search rules must compile");
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Go, Arc::from(search_src));
    let match_out = match_file(&compiled, &lowered.ast, FileId(0), &MatchLimits::default());
    let rule_names: BTreeMap<_, _> = compiled
        .rules()
        .iter()
        .map(|r| (r.id, r.rule_id.clone()))
        .collect();
    let mut matched: Vec<String> = match_out
        .findings
        .iter()
        .map(|m| rule_names[&m.rule_id].clone())
        .collect();
    matched.sort();
    for expected in [
        "match-method",
        "match-anon",
        "match-generic-fn",
        "match-generic-call",
        "match-single-arg-call",
    ] {
        assert!(
            matched.iter().any(|r| r == expected),
            "expected structural rule `{expected}` to match; got {matched:?}"
        );
    }

    // 2. Taint regressions: type assertion, defer before break/fallthrough, var shadowing, type-switch alias.
    let taint_rules = r#"
rules:
  - id: go-rev
    languages: [go]
    mode: taint
    severity: ERROR
    message: Taint flow
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;
    let taint_src = r#"package main

func typeAssertFlow() {
    var v any = src()
    sink(v.(string))
}

func deferBeforeSwitchBreak(k int) {
    x := src()
    switch k {
    case 1:
        defer sink("sw_break", x)
        break
    }
}

func deferBeforeLoopBreak(cond bool) {
    x := src()
    for {
        if cond {
            defer sink("loop_break", x)
            break
        }
        break
    }
}

func deferBeforeFallthrough(k int) {
    x := src()
    switch k {
    case 1:
        defer sink("sw_fall", x)
        fallthrough
    case 2:
        _ = k
    }
}

func varDeclShadowing(cond bool) {
    outer := src()
    if cond {
        var outer = "safe"
        _ = outer
    }
    sink(outer)
}

func typeSwitchAlias() {
    var v any = src()
    switch x := v.(type) {
    case string:
        sink(x)
    }
}
"#;
    let (findings, _) = run_go_taint_in_mem(taint_rules, taint_src);
    let sink_texts: Vec<&str> = findings.iter().map(|(_, s)| s.as_str()).collect();
    for expected in [
        "sink(v.(string))",
        "sink(\"sw_break\", x)",
        "sink(\"loop_break\", x)",
        "sink(\"sw_fall\", x)",
        "sink(outer)",
        "sink(x)",
    ] {
        assert!(
            sink_texts.contains(&expected),
            "expected taint finding `{expected}`, got {sink_texts:?}"
        );
    }
}
