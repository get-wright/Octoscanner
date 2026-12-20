use crate::compiler::{CompiledRuleSet, RuleSource, compile_rules};
use crate::matcher::{MatchLimits, StructuralMatch, match_file};
use crate::matcher_naive::match_file_naive_with_control;
use octo_core::{FileId, IncompleteCode, IncompleteSiteKey, LanguageId, RawSpecMatch};
use octo_lang::{LanguageRegistry, parse_and_lower_file};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn compile_yaml(name: &str, yaml: &str) -> CompiledRuleSet {
    let host = LanguageRegistry::new();
    compile_rules(
        &[RuleSource {
            file: name,
            content: yaml,
        }],
        &host,
    )
    .unwrap_or_else(|errs| panic!("failed to compile {name}: {errs:?}"))
}

fn sorted_findings(items: &[StructuralMatch]) -> BTreeSet<StructuralMatch> {
    items.iter().copied().collect()
}

fn sorted_specs(items: &[RawSpecMatch]) -> BTreeSet<RawSpecMatch> {
    items.iter().copied().collect()
}

fn sorted_incomplete(items: &[IncompleteSiteKey]) -> BTreeSet<IncompleteSiteKey> {
    items.iter().copied().collect()
}

fn assert_parity(
    label: &str,
    rules: &CompiledRuleSet,
    source: &str,
    file_id: FileId,
    limits: &MatchLimits,
) {
    let lowered = parse_and_lower_file(file_id, LanguageId::Python, Arc::<str>::from(source));
    let opt = match_file(rules, &lowered.ast, file_id, limits);
    let naive = match_file_naive_with_control(rules, &lowered.ast, file_id, limits, None, None);

    assert_eq!(
        sorted_findings(&opt.findings),
        sorted_findings(&naive.findings),
        "structural findings mismatch on {label}"
    );
    assert_eq!(
        sorted_specs(&opt.raw_taint_specs),
        sorted_specs(&naive.raw_taint_specs),
        "raw taint specs mismatch on {label}"
    );
    assert_eq!(
        sorted_incomplete(&opt.incomplete),
        sorted_incomplete(&naive.incomplete),
        "incomplete diagnostics mismatch on {label}"
    );
    assert_eq!(
        opt.cancelled, naive.cancelled,
        "cancelled mismatch on {label}"
    );
    assert_eq!(
        opt.timed_out, naive.timed_out,
        "timed_out mismatch on {label}"
    );
}

#[test]
fn differential_conformance_reference_suite() {
    let root = repo_root();
    let ref_dir = root.join("tests/conformance/reference");
    let rules_yaml = fs::read_to_string(ref_dir.join("rules.yaml")).expect("read reference rules");
    let rules = compile_yaml("reference/rules.yaml", &rules_yaml);
    let limits = MatchLimits::default();

    for (idx, file_name) in ["structural.py", "taint.py"].iter().enumerate() {
        let src = fs::read_to_string(ref_dir.join(file_name)).expect("read reference fixture");
        assert_parity(file_name, &rules, &src, FileId(idx as u32), &limits);
    }
}

#[test]
fn differential_oss_python_corpus() {
    let root = repo_root();
    let oss_dir = root.join("tests/fixtures/python/oss");
    let rules_yaml = fs::read_to_string(oss_dir.join("rules.yaml")).expect("read oss rules");
    let rules = compile_yaml("oss/rules.yaml", &rules_yaml);
    let limits = MatchLimits::default();

    let mut py_files: Vec<PathBuf> = fs::read_dir(&oss_dir)
        .expect("read oss dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("py"))
        .collect();
    py_files.sort();
    assert!(!py_files.is_empty());

    for (idx, path) in py_files.iter().enumerate() {
        let src = fs::read_to_string(path).expect("read oss fixture");
        let label = path.file_name().unwrap().to_string_lossy();
        assert_parity(&label, &rules, &src, FileId(idx as u32), &limits);
    }
}

#[test]
fn cross_rule_clause_deduplication_and_cross_file_taint_prefilter_soundness() {
    let yaml = r#"
rules:
  - id: search-popen-a
    languages: [python]
    message: popen a
    severity: INFO
    pattern: subprocess.Popen($CMD, ..., shell=True, ...)
  - id: search-popen-b
    languages: [python]
    message: popen b
    severity: INFO
    pattern: subprocess.Popen($COMMAND, ..., shell=True, ...)
  - id: taint-cross-file
    languages: [python]
    mode: taint
    message: cross-file taint
    severity: ERROR
    pattern-sources:
      - pattern: request.POST.get(...)
    pattern-sinks:
      - patterns:
          - pattern: subprocess.Popen($COMMAND, ..., shell=True, ...)
          - focus-metavariable: $COMMAND
"#;
    let rules = compile_yaml("dedup.yaml", yaml);
    // All 3 Popen clauses (with renamed $CMD/$COMMAND) collapse to 1 deduplicated pattern,
    // plus 1 source pattern = 2 total patterns instead of 4.
    assert_eq!(rules.plan().patterns.len(), 2);

    let limits = MatchLimits::default();

    // Source-only file MUST still emit source RawSpecMatch (never prefiltered out for lacking sink tokens).
    let source_only = "def get_user(request):\n    return request.POST.get('q')\n";
    let lowered_src = parse_and_lower_file(FileId(1), LanguageId::Python, Arc::from(source_only));
    let out_src = match_file(&rules, &lowered_src.ast, FileId(1), &limits);
    assert_eq!(out_src.raw_taint_specs.len(), 1);
    assert_parity("source_only", &rules, source_only, FileId(1), &limits);

    // Sink-only file MUST still emit sink RawSpecMatch (never prefiltered out for lacking source tokens).
    let sink_only = "import subprocess\ndef run(cmd):\n    subprocess.Popen(cmd, shell=True)\n";
    let lowered_sink = parse_and_lower_file(FileId(2), LanguageId::Python, Arc::from(sink_only));
    let out_sink = match_file(&rules, &lowered_sink.ast, FileId(2), &limits);
    assert_eq!(out_sink.raw_taint_specs.len(), 1);
    assert_eq!(out_sink.findings.len(), 2); // Both renamed search rules match.
    assert_parity("sink_only", &rules, sink_only, FileId(2), &limits);
}

#[test]
fn differential_adversarial_wildcards_ellipses_joins_and_budget() {
    let yaml = r#"
rules:
  - id: repeated-ellipsis-args
    languages: [python]
    message: repeated bindings across arg ellipses
    severity: INFO
    pattern: f(..., $X, ..., $X, ...)
  - id: wildcard-twin
    languages: [python]
    message: arbitrary callee twin args
    severity: INFO
    pattern: $FN($A, $A)
  - id: nested-stmt-ellipsis
    languages: [python]
    message: nested block stmt ellipsis
    severity: INFO
    pattern: |
      $X = seed()
      ...
      sink($X)
  - id: overlapping-inside-not-focus
    languages: [python]
    message: interval join with nested insides and exclusions
    severity: WARNING
    patterns:
      - pattern: target($V, ...)
      - pattern-inside: |
          def $F($V):
              ...
      - pattern-inside: |
          if $COND:
              ...
      - pattern-not: target($V, safe=True)
      - focus-metavariable: $V
  - id: either-branch-isolation
    languages: [python]
    message: isolated alternatives
    severity: INFO
    patterns:
      - pattern-either:
          - pattern: alpha($X)
          - pattern: beta($X)
      - pattern-inside: |
          def $G(...):
              ...
"#;
    let rules = compile_yaml("stress.yaml", yaml);

    let source = r#"
def outer(val):
    f(a, b, a, c, a, b)
    pair(val, val)
    pair(val, other)
    other_fn(1 + 2, 1 + 2)
    x = seed()
    if cond:
        y = 1
        if inner_cond:
            sink(x)
        alpha(val)
        target(val, extra=1)
        target(val, safe=True)
    beta(val)
    sink(x)
    if outer_cond:
        target(val, flag=False)
"#;
    let limits = MatchLimits::default();
    assert_parity("stress", &rules, source, FileId(0), &limits);

    // Forced tiny budget: both naive and optimized matchers MUST emit MatchStateBudgetExceeded.
    let tiny = MatchLimits { max_states: 5 };
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(source));
    let opt = match_file(&rules, &lowered.ast, FileId(0), &tiny);
    let naive = match_file_naive_with_control(&rules, &lowered.ast, FileId(0), &tiny, None, None);
    assert!(
        opt.incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded),
        "expected optimized matcher to report MatchStateBudgetExceeded under tiny budget"
    );
    assert!(
        naive
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded),
        "expected naive matcher to report MatchStateBudgetExceeded under tiny budget"
    );
    assert_eq!(
        sorted_incomplete(&opt.incomplete),
        sorted_incomplete(&naive.incomplete),
        "budget-exceeded diagnostics must match across naive and optimized matchers"
    );
}

#[test]
fn memoized_ellipsis_avoids_exponential_blowup() {
    let yaml = r#"
rules:
  - id: multi-ellipsis-stress
    languages: [python]
    message: multiple consecutive ellipses
    severity: INFO
    pattern: bomb(..., ..., ..., $X, ..., ..., ..., $Y, ..., ...)
"#;
    let rules = compile_yaml("bomb.yaml", yaml);
    // 18 arguments with 7 ellipses would blow up exponentially without memoization.
    let src = "bomb(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r)\n";
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(src));
    let opt = match_file(&rules, &lowered.ast, FileId(0), &MatchLimits::default());
    assert!(
        opt.incomplete.is_empty(),
        "memoized matcher must finish cleanly without hitting MatchStateBudgetExceeded: {:?}",
        opt.incomplete
    );
    assert_eq!(opt.findings.len(), 1);
}

#[test]
fn differential_token_mask_heap_overflow_over_64_tokens() {
    // Build > 64 unique mandatory identifier tokens to exercise the heap TokenMask/TokenBits path.
    let mut yaml = String::from("rules:\n");
    for i in 0..75 {
        yaml.push_str(&format!(
            "  - id: tok-{i}\n    languages: [python]\n    message: hit {i}\n    severity: INFO\n    pattern: fn_tok_{i}($X)\n"
        ));
    }
    let rules = compile_yaml("many_tokens.yaml", &yaml);
    let src = "fn_tok_0(1)\nfn_tok_63(2)\nfn_tok_64(3)\nfn_tok_74(4)\n";
    assert_parity(
        "many_tokens",
        &rules,
        src,
        FileId(0),
        &MatchLimits::default(),
    );
}
