//! Parity between the naive and optimized matchers, and the matching rules themselves.
//!
//! The two matchers share `octo-match/src/semantics.rs`, so their agreement cannot show that a
//! shared rule is wrong. What verifies the shared rules are the hand-listed expectations below:
//! every list of lines or positions is what Semgrep 1.178.0 reports for the same rule and source,
//! including the lines it must not report. Where a list departs from Semgrep, a comment says so.

use octo_core::{
    FileId, IncompleteCode, IncompleteSiteKey, LanguageId, RawSpecMatch, TaintClauseKind,
};
use octo_lang::{LanguageRegistry, parse_and_lower_file};
use octo_match::{
    CompiledRuleSet, MatchLimits, RuleSource, StructuralMatch, compile_rules, match_file,
    match_file_naive,
};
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

fn assert_full_parity(label: &str, rules: &CompiledRuleSet, source: &str, file_id: FileId) {
    let limits = MatchLimits::default();
    let lowered = parse_and_lower_file(file_id, LanguageId::Python, Arc::<str>::from(source));
    let opt = match_file(rules, &lowered.ast, file_id, &limits);
    let naive = match_file_naive(rules, &lowered.ast, file_id, &limits);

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

fn assert_budget_exceeded_parity(
    label: &str,
    rules: &CompiledRuleSet,
    source: &str,
    file_id: FileId,
    max_states: u64,
) {
    let limits = MatchLimits { max_states };
    let lowered = parse_and_lower_file(file_id, LanguageId::Python, Arc::<str>::from(source));
    let opt = match_file(rules, &lowered.ast, file_id, &limits);
    let naive = match_file_naive(rules, &lowered.ast, file_id, &limits);

    let opt_budget = opt
        .incomplete
        .iter()
        .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded);
    let naive_budget = naive
        .incomplete
        .iter()
        .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded);
    assert!(
        opt_budget && naive_budget,
        "expected both matchers to report MatchStateBudgetExceeded on {label} (max_states={max_states}); opt={:?}, naive={:?}",
        opt.incomplete,
        naive.incomplete
    );
}

#[test]
fn differential_conformance_reference_suite_and_budget() {
    let root = repo_root();
    let ref_dir = root.join("tests/conformance/reference");
    let rules_yaml = fs::read_to_string(ref_dir.join("rules.yaml")).expect("read reference rules");
    let rules = compile_yaml("reference/rules.yaml", &rules_yaml);

    for (idx, file_name) in ["structural.py", "taint.py"].iter().enumerate() {
        let src = fs::read_to_string(ref_dir.join(file_name)).expect("read reference fixture");
        assert_full_parity(file_name, &rules, &src, FileId(idx as u32));
        // Under ultra-tight max_states=1, both matchers must report MatchStateBudgetExceeded.
        assert_budget_exceeded_parity(file_name, &rules, &src, FileId(idx as u32), 1);
    }
}

#[test]
fn differential_oss_python_corpus_and_budget() {
    let root = repo_root();
    let oss_dir = root.join("tests/fixtures/python/oss");
    let rules_yaml = fs::read_to_string(oss_dir.join("rules.yaml")).expect("read oss rules");
    let rules = compile_yaml("oss/rules.yaml", &rules_yaml);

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
        assert_full_parity(&label, &rules, &src, FileId(idx as u32));
        // Under ultra-tight max_states=1 on OSS files that contain matching rule tokens,
        // both matchers must report MatchStateBudgetExceeded.
        if src.contains("request.POST.get") || src.contains("subprocess.Popen") {
            assert_budget_exceeded_parity(&label, &rules, &src, FileId(idx as u32), 1);
        }
    }
}

#[test]
fn differential_cross_rule_renamed_metavars_and_cross_file_taint_prefilter() {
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
  - id: search-popen-two-kw
    languages: [python]
    message: popen with two kwargs
    severity: INFO
    pattern: subprocess.Popen($COMMAND, ..., shell=True, ..., close_fds=True, ...)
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
    let limits = MatchLimits::default();

    // Source-only file MUST still emit source RawSpecMatch (never prefiltered out for lacking sink tokens).
    let source_only = "def get_user(request):\n    return request.POST.get('q')\n";
    let lowered_src = parse_and_lower_file(FileId(1), LanguageId::Python, Arc::from(source_only));
    let out_src = match_file(&rules, &lowered_src.ast, FileId(1), &limits);
    assert_eq!(out_src.raw_taint_specs.len(), 1);
    assert_full_parity("source_only", &rules, source_only, FileId(1));

    // Sink-only file MUST still emit sink RawSpecMatch (never prefiltered out for lacking source tokens).
    let sink_only = "import subprocess\ndef run(cmd):\n    subprocess.Popen(cmd, shell=True)\n    subprocess.Popen(cmd, shell=True, close_fds=True)\n";
    let lowered_sink = parse_and_lower_file(FileId(2), LanguageId::Python, Arc::from(sink_only));
    let out_sink = match_file(&rules, &lowered_sink.ast, FileId(2), &limits);
    assert_eq!(out_sink.raw_taint_specs.len(), 2);
    assert_eq!(out_sink.findings.len(), 5); // 2×2 single-kw + 1×1 two-kw
    assert_full_parity("sink_only", &rules, sink_only, FileId(2));
}

#[test]
fn a_sink_that_is_all_a_metavariable_stands_for_is_focused_on_it() {
    let source = "a = src()\nsink(a, a.name)\nsink(1, k=a)\no.sink(wrap(a), a)\nrun(sink(a, 1))\nwith lock():\n    sink(a, a)\n";
    let second = "{pattern-inside: 'sink($X, $Y)'}, {pattern: $Y}";
    for (formula, is_focused) in [
        (second, true),
        ("{pattern-inside: '$O.sink($X, $Y)'}, {pattern: $Y}", true),
        ("{pattern-inside: 'sink(..., k=$K)'}, {pattern: $K}", true),
        ("{pattern: 'sink($X, $Y)'}, {pattern: $Y}", true),
        (
            "{pattern-either: [{pattern: $X}, {pattern: $Y}]}, {pattern-inside: 'sink($X, $Y)'}",
            true,
        ),
        (
            "{pattern: $C}, {pattern-inside: \"with lock():\\n    ...\"}",
            true,
        ),
        ("{pattern: 'sink(...)'}", false),
        (
            "{pattern-inside: 'run(...)'}, {pattern: 'sink(...)'}",
            false,
        ),
        ("{pattern-inside: 'sink(...)'}, {pattern: $X.name}", false),
    ] {
        let yaml = format!(
            "rules:\n- id: r\n  languages: [python]\n  message: m\n  severity: ERROR\n  mode: taint\n  pattern-sources: [{{patterns: [{second}]}}]\n  pattern-sinks: [{{patterns: [{formula}]}}]\n"
        );
        let rules = compile_yaml("value.yaml", &yaml);
        assert_full_parity(formula, &rules, source, FileId(1));
        let lowered = parse_and_lower_file(FileId(1), LanguageId::Python, Arc::from(source));
        let out = match_file(&rules, &lowered.ast, FileId(1), &MatchLimits::default());
        let sinks: Vec<_> = out
            .raw_taint_specs
            .iter()
            .filter(|spec| spec.role == TaintClauseKind::Sink)
            .collect();
        assert!(!sinks.is_empty(), "{formula}: no sink matches");
        for spec in &out.raw_taint_specs {
            let focus = spec.focus.map(|focus| focus.span);
            let wanted =
                (is_focused && spec.role == TaintClauseKind::Sink).then_some(spec.match_span);
            assert_eq!(focus, wanted, "{formula}: {spec:?}");
        }
    }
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
    assert_full_parity("stress", &rules, source, FileId(0));

    // Forced tight budget: both naive and optimized matchers MUST emit identical MatchStateBudgetExceeded diagnostics.
    let tiny = MatchLimits { max_states: 5 };
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(source));
    let opt = match_file(&rules, &lowered.ast, FileId(0), &tiny);
    let naive = match_file_naive(&rules, &lowered.ast, FileId(0), &tiny);
    assert!(
        opt.incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded)
    );
    assert!(
        naive
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MatchStateBudgetExceeded)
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
    let mut yaml = String::from("rules:\n");
    for i in 0..75 {
        yaml.push_str(&format!(
            "  - id: tok-{i}\n    languages: [python]\n    message: hit {i}\n    severity: INFO\n    pattern: fn_tok_{i}($X)\n"
        ));
    }
    let rules = compile_yaml("many_tokens.yaml", &yaml);
    let src = "fn_tok_0(1)\nfn_tok_63(2)\nfn_tok_64(3)\nfn_tok_74(4)\n";
    assert_full_parity("many_tokens", &rules, src, FileId(0));
}

#[test]
fn differential_keyword_trie_overflow_over_64_keywords() {
    let mut yaml = String::from("rules:\n");
    for i in 0..70 {
        yaml.push_str(&format!(
            "  - id: kw-{i}\n    languages: [python]\n    message: kw {i}\n    severity: INFO\n    pattern: big_kw(..., kw_{i}=True, ...)\n"
        ));
    }
    let rules = compile_yaml("many_kws.yaml", &yaml);
    let src = "big_kw(1, kw_0=True, kw_63=True, kw_64=True, kw_69=True)\n";
    assert_full_parity("many_kws", &rules, src, FileId(0));
}

/// Runs one search rule through both matchers and checks the start lines of its findings.
/// Every expected list is what Semgrep 1.178.0 reports for the same rule and source.
fn assert_lines(language: LanguageId, formula: &str, source: &str, expected: &[u32]) {
    let formula: String = formula.lines().map(|l| format!("    {l}\n")).collect();
    let yaml = format!(
        "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [{language}]\n{formula}"
    );
    let rules = compile_yaml("semantics.yaml", &yaml);
    let lowered = parse_and_lower_file(FileId(0), language, Arc::<str>::from(source));
    let limits = MatchLimits::default();
    let lines = |findings: &[StructuralMatch]| -> Vec<u32> {
        let set: BTreeSet<u32> = findings
            .iter()
            .map(|f| source[..f.span.start as usize].matches('\n').count() as u32 + 1)
            .collect();
        set.into_iter().collect()
    };
    let opt = match_file(&rules, &lowered.ast, FileId(0), &limits);
    let naive = match_file_naive(&rules, &lowered.ast, FileId(0), &limits);
    assert_eq!(
        lines(&opt.findings),
        expected,
        "optimized: {yaml}\n{source}"
    );
    assert_eq!(lines(&naive.findings), expected, "naive: {yaml}\n{source}");
}

#[test]
fn python_string_literals_ignore_quote_style_and_prefix() {
    let src = r#"f("a")
f('a')
f(r"a")
f(b"a")
f(f"a")
f("""a""")
f('''a''')
f(x)
f("a" "b")
f(f"a{x}")
f(1)
f("")
f("ab")
f('a\'b')
f("a'b")
"#;
    let py = LanguageId::Python;
    assert_lines(
        py,
        r#"pattern: f("...")"#,
        src,
        &[1, 2, 3, 4, 5, 6, 7, 9, 12, 13, 14, 15],
    );
    assert_lines(
        py,
        r#"pattern: f('...')"#,
        src,
        &[1, 2, 3, 4, 5, 6, 7, 9, 12, 13, 14, 15],
    );
    assert_lines(py, r#"pattern: f("a")"#, src, &[1, 2, 3, 4, 5, 6, 7]);
    assert_lines(py, r#"pattern: f('a')"#, src, &[1, 2, 3, 4, 5, 6, 7]);
    assert_lines(py, r#"pattern: f("""a""")"#, src, &[1, 2, 3, 4, 5, 6, 7]);
    // A prefix written in the rule must be present in the code.
    assert_lines(py, r#"pattern: f(r"a")"#, src, &[3]);
    assert_lines(py, r#"pattern: f(b"a")"#, src, &[4]);
    assert_lines(py, r#"pattern: f(b"...")"#, src, &[4]);
    assert_lines(py, r#"pattern: f(f"...")"#, src, &[5, 10]);
    // Implicit concatenation is one string.
    assert_lines(py, r#"pattern: f("ab")"#, src, &[9, 13]);
    assert_lines(py, r#"pattern: f("a'b")"#, src, &[14, 15]);
}

#[test]
fn python_string_wildcard_works_wherever_a_literal_can_appear() {
    let py = LanguageId::Python;
    assert_lines(
        py,
        "patterns:\n- pattern: raw($Q)\n- pattern-not: raw(\"...\")",
        "raw(\"SELECT 1\")\nraw(q)\nraw('x')\nraw(f\"a{q}\")\n",
        &[2, 4],
    );
    assert_lines(
        py,
        r#"pattern: '"..." % $X'"#,
        "\"a %s\" % b\n'c %s' % (d,)\nx % y\n\"a\" \"b\" % c\n",
        &[1, 2, 4],
    );
    assert_lines(
        py,
        r#"pattern: '"..." + $X'"#,
        "\"a\" + b\nc + d\n'a' + e\n",
        &[1, 3],
    );
    assert_lines(
        py,
        r#"pattern: '"...".format(...)'"#,
        "\"a {}\".format(b)\n'x'.format()\ns.format(b)\n",
        &[1, 2],
    );
    assert_lines(py, r#"pattern: $D["..."]"#, "d[\"a\"]\nd[0]\nd[k]\n", &[1]);
    assert_lines(
        py,
        r#"pattern: app.config["X"] = "...""#,
        "app.config[\"X\"] = \"a\"\napp.config[\"X\"] = b\napp.config['X'] = 'a'\n",
        &[1, 3],
    );
}

#[test]
fn metavariable_equality_ignores_quote_style_but_not_prefix() {
    assert_lines(
        LanguageId::Python,
        "pattern: f($X, $X)",
        "f(\"a\", 'a')\nf(\"a\", \"a\")\nf(\"a\", r\"a\")\nf(\"a\", b\"a\")\nf(\"a\", \"\"\"a\"\"\")\nf(\"a\", \"b\")\n",
        &[1, 2, 5],
    );
    assert_lines(
        LanguageId::Go,
        "pattern: f($X, $X)",
        "package m\n\nfunc h() {\n\tf(\"a\", `a`)\n\tf(\"a\", \"b\")\n}\n",
        &[4],
    );
}

#[test]
fn go_and_c_string_literals() {
    let go = "package m\n\nfunc f() {\n\tf(\"a\")\n\tf(`a`)\n\tf('a')\n\tf(x)\n\tf(\"\")\n}\n";
    assert_lines(LanguageId::Go, r#"pattern: f("...")"#, go, &[4, 5, 8]);
    assert_lines(LanguageId::Go, r#"pattern: f("a")"#, go, &[4, 5]);
    assert_lines(LanguageId::Go, "pattern: f(`a`)", go, &[4, 5]);

    let c = "void g(void) {\n    f(\"a\");\n    f('a');\n    f(L\"a\");\n    f(\"a\" \"b\");\n    f(\"ab\");\n    f(x);\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_lines(lang, r#"pattern: f("...")"#, c, &[2, 4, 5, 6]);
        assert_lines(lang, r#"pattern: f("a")"#, c, &[2, 4]);
        assert_lines(lang, r#"pattern: f(L"a")"#, c, &[2, 4]);
        assert_lines(lang, "pattern: f('a')", c, &[3]);
        assert_lines(lang, r#"pattern: f("ab")"#, c, &[5, 6]);
    }
    assert_lines(
        LanguageId::Cpp,
        r#"pattern: f("...")"#,
        "void g() {\n    f(R\"(a)\");\n    f(x);\n}\n",
        &[2],
    );
}

#[test]
fn metavariable_inside_a_string_binds_its_content() {
    let py = LanguageId::Python;
    let src = r#"f("a")
f('b')
f(x)
f(1)
f(f"a{x}")
f("")
f(f"b")
f(b"c")
"#;
    assert_lines(py, r#"pattern: f("$KEY")"#, src, &[1, 2, 6, 7, 8]);
    assert_lines(py, r#"pattern: f(f"$KEY")"#, src, &[7]);
    assert_lines(py, r#"pattern: f(b"$KEY")"#, src, &[8]);
    // Two strings unify on their content, whatever their quotes and prefixes.
    assert_lines(
        py,
        r#"pattern: f("$K", "$K")"#,
        "f(\"x\", \"x\")\nf(\"x\", b\"x\")\nf(\"x\", 'x')\nf(\"x\", \"y\")\n",
        &[1, 2, 3],
    );
    assert_lines(
        py,
        "patterns:\n- pattern: |\n    $X = \"$K\"\n    ...\n    g(\"$K\", ...)",
        "x = \"x\"\ng('x', 1)\ny = 'y'\ng(\"z\")\n",
        &[1],
    );
    assert_lines(
        py,
        "patterns:\n- pattern: f(\"$KEY\")\n- focus-metavariable: $KEY",
        "f(\n  \"b\"\n)\nf(c)\n",
        &[2],
    );
    assert_lines(
        LanguageId::Go,
        r#"pattern: f("$K")"#,
        "package m\n\nfunc h() {\n\tf('a')\n\tf(`a`)\n\tf(x)\n}\n",
        &[5],
    );
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_lines(
            lang,
            r#"pattern: f("$KEY")"#,
            "void h(void) {\n    f(\"a\");\n    f(x);\n    f('c');\n}\n",
            &[2],
        );
    }
    // Only a whole metavariable name is one; other text stays literal.
    assert_lines(py, r#"pattern: f("$x")"#, "f(\"a\")\nf(\"$x\")\n", &[2]);
}

#[test]
fn a_metavariable_can_be_a_text_of_an_f_string() {
    let py = LanguageId::Python;
    let src = r#"f(f"SELECT {x}")
f(f"SELECT x where {x} and {y}")
f(f"{x}")
f(f"{x} UPDATE")
f(f"plain")
f("SELECT")
f(rf"delete {x}")
f(F"""SELECT
{x}""")
f(f"a {x} b {y} a")
f(f"a\n{x}")
f(f"-{x}-")
"#;
    assert_lines(
        py,
        r#"pattern: f(f"$A{...}...")"#,
        src,
        &[1, 2, 7, 8, 10, 11, 12],
    );
    assert_lines(py, r#"pattern: f(f"$A{$X}")"#, src, &[1, 7, 8, 11]);
    // A text after the last placeholder.
    assert_lines(py, r#"pattern: f(f"...{$X}$A")"#, src, &[4, 10, 12]);
    assert_lines(py, r#"pattern: f(f"$A{...}$B")"#, src, &[12]);
    // The same name twice stands for the same text.
    assert_lines(py, r#"pattern: f(f"$A{...}$A")"#, src, &[12]);
    // `"$A"` stands for each text as well, `b"$A"` and `r"$A"` do not.
    assert_lines(py, r#"pattern: f("$A")"#, src, &[5, 6]);
    assert_lines(
        py,
        r#"pattern: '"$A"'"#,
        src,
        &[1, 2, 4, 5, 6, 7, 8, 10, 11, 12],
    );
    assert_lines(py, r#"pattern: 'r"$A"'"#, src, &[]);
    // A condition reads the text as it is written.
    for (regex, lines) in [
        ("^SELECT", &[1, 2, 8][..]),
        ("(?i)^delete", &[7]),
        (r"a\\n", &[11]),
        ("^[\"']", &[]),
    ] {
        let formula = format!(
            "patterns:\n- pattern: f(f\"$A{{...}}...\")\n- metavariable-regex:\n    metavariable: $A\n    regex: '{}'",
            regex.replace('\'', "''")
        );
        assert_lines(py, &formula, src, lines);
    }
    // Strings written one after another are one string, as in Python: `$A` stands for any of the
    // texts in a row. Semgrep does not join them: it matches the f-string among them on its own.
    let joined =
        "q = (\"SELECT * \"\n     f\"FROM t WHERE a = {x}\")\nr = f\"a {x} b \" f\"c {y}\"\n";
    let regex = |pattern: &str, regex: &str| {
        format!(
            "patterns:\n- pattern: f\"{pattern}\"\n- metavariable-regex:\n    metavariable: $A\n    regex: '{regex}'"
        )
    };
    assert_lines(py, &regex("$A{...}...", "^SELECT"), joined, &[1]);
    assert_lines(py, &regex("$A{...}...", ".*WHERE"), joined, &[1]);
    assert_lines(py, &regex("...{...}$A{...}", "^c"), joined, &[3]);
    assert_lines(py, &regex("...{...}$A{...}", "^ b"), joined, &[3]);
    assert_lines(py, &regex("$A{...}...", "^c"), joined, &[]);
    // A pattern of several strings: each `$A` before another text is one text.
    let pieces = "f(f\"id\" f\" of {x}\")\nf(f\"id{x}\")\nf(f\"id\" f\" by {x}\")\n";
    assert_lines(py, r#"pattern: f(f"$A" f" of {x}")"#, pieces, &[1]);
    assert_lines(py, r#"pattern: f(f"$A" f"$B{x}")"#, pieces, &[1, 3]);
    // A text is equal to another text and to a string with the same content.
    let pairs = "g(\"k\", f\"k{x}\")\ng(\"k\", f\"other{x}\")\ng(f\"id{x}\", f\"id{y}\")\n";
    assert_lines(py, r#"pattern: g("$K", f"$K{...}...")"#, pairs, &[1]);
    assert_lines(py, r#"pattern: g(f"$K{...}", f"$K{...}")"#, pairs, &[3]);
}

#[test]
fn f_string_segments_accept_ellipses() {
    let py = LanguageId::Python;
    let src = "f(f\"a{b}c\")\nf(f\"a\")\nf(f\"{b}\")\nf(\"a\")\nf(f\"x {b} y\")\n";
    assert_lines(py, r#"pattern: f(f"...{$X}...")"#, src, &[1, 3, 5]);
    assert_lines(py, r#"pattern: f(f"...{...}...")"#, src, &[1, 3, 5]);
    assert_lines(py, r#"pattern: f(f"a{...}...")"#, src, &[1]);
    assert_lines(py, r#"pattern: f(f"...{b}c")"#, src, &[1]);
    // `...` inside a longer segment is literal text.
    assert_lines(
        py,
        r#"pattern: f(f"a...")"#,
        "f(f\"a{b}c\")\nf(f\"a...\")\nf(f\"abc\")\n",
        &[2],
    );
}

#[test]
fn python_containers_accept_ellipses() {
    let py = LanguageId::Python;
    let src = r#"a = [1, x, 2]
b = [x]
c = [1, 2]
d = []
e = (x,)
f = {x}
g = [x, *y]
h = {"k": 1}
i = {}
j = {"a": 1, "k": x}
k = [
    1,
    x]
l = {**z}
m = {1, 2}
n = {**z, "k": 1}
"#;
    assert_lines(py, r#"pattern: "[..., x, ...]""#, src, &[1, 2, 7, 11]);
    assert_lines(py, r#"pattern: "[...]""#, src, &[1, 2, 3, 4, 7, 11]);
    assert_lines(py, r#"pattern: "{...}""#, src, &[6, 8, 9, 10, 14, 15, 16]);
    assert_lines(py, r#"pattern: "[x, ...]""#, src, &[2, 7]);
    assert_lines(py, r#"pattern: "[..., 2]""#, src, &[1, 3]);
    assert_lines(py, r#"pattern: "[1, ..., 2]""#, src, &[1, 3]);
    assert_lines(py, r#"pattern: "[$A, ...]""#, src, &[1, 2, 3, 7, 11]);
    assert_lines(py, r#"pattern: "{..., x, ...}""#, src, &[6]);
    assert_lines(
        py,
        r#"pattern: '{..., "k": $V, ...}'"#,
        "h = {\"k\": 1}\ni = {}\nj = {\"a\": 1, \"k\": x}\nm = {1, 2}\n",
        &[1, 3],
    );
}

#[test]
fn python_sets_and_dicts_match_in_any_order() {
    let py = LanguageId::Python;
    let src = r#"x = {"a": 1, "b": 2}
y = {"b": 2, "a": 1}
z = {"a": 1}
w = {"a": 1, "b": 2, "c": 3}
s = {1, 2}
t = {2, 1}
u = {1, 2, 3}
"#;
    assert_lines(py, r#"pattern: '{"a": 1, "b": 2}'"#, src, &[1, 2]);
    assert_lines(py, r#"pattern: '{"b": $V, ...}'"#, src, &[1, 2, 4]);
    assert_lines(py, r#"pattern: '{..., "b": 2}'"#, src, &[1, 2, 4]);
    assert_lines(py, r#"pattern: "{1, 2}""#, src, &[5, 6]);
    assert_lines(py, r#"pattern: "{..., 2, ...}""#, src, &[5, 6, 7]);
    assert_lines(py, r#"pattern: "{2, ...}""#, src, &[5, 6, 7]);
}

#[test]
fn class_patterns_accept_any_bases() {
    let py = LanguageId::Python;
    let src = r#"class A:
    pass
class B():
    pass
class C(X):
    pass
class D(X, Y):
    pass
class E(Y, X, metaclass=M):
    pass
class F(X):
    pass
"#;
    let all = &[1, 3, 5, 7, 9, 11];
    for header in ["class $C(...):", "class $C:", "class $C():"] {
        assert_lines(py, &format!("pattern: |\n  {header}\n    ..."), src, all);
    }
    assert_lines(py, "pattern: |\n  class $C(X):\n    ...", src, &[5, 7, 11]);
    assert_lines(
        py,
        "pattern: |\n  class $C(X, ...):\n    ...",
        src,
        &[5, 7, 11],
    );
    assert_lines(
        py,
        "pattern: |\n  class $C($B):\n    ...",
        src,
        &[5, 7, 9, 11],
    );
    assert_lines(
        py,
        "pattern: |\n  class $C(..., X):\n    ...",
        src,
        &[5, 7, 9, 11],
    );
    assert_lines(
        py,
        "pattern: |\n  class $C(..., X, ...):\n    ...",
        src,
        &[5, 7, 9, 11],
    );
    assert_lines(
        py,
        "pattern: |\n  class $C(..., Y, ...):\n    ...",
        src,
        &[7, 9],
    );
}

#[test]
fn keyword_arguments_match_in_any_order() {
    let py = LanguageId::Python;
    let src = r#"f(a=1, b=2)
f(b=2, a=1)
f(a=1, b=2, c=3)
f(x, a=1, b=2)
f(1, 2)
f(a=1)
f(c=3, b=2, a=1)
f(x, b=2)
f(b=2, x)
f(a=1, *r)
f(**k)
f(2, a=1)
"#;
    assert_lines(py, "pattern: f(a=1, b=2)", src, &[1, 2]);
    assert_lines(py, "pattern: f(b=2, a=1)", src, &[1, 2]);
    assert_lines(py, "pattern: f(..., a=1, b=2, ...)", src, &[1, 2, 3, 4, 7]);
    assert_lines(py, "pattern: f(a=$X, b=$Y)", src, &[1, 2]);
    assert_lines(py, "pattern: f($X, b=2)", src, &[8]);
    assert_lines(py, "pattern: f(b=2, ...)", src, &[1, 2, 3, 4, 7, 8, 9]);
    assert_lines(py, "pattern: f(a=1, 2)", src, &[12]);
    // A positional metavariable never takes a keyword argument.
    assert_lines(py, "pattern: f($X)", src, &[11]);
    assert_lines(py, "pattern: f($A, $B)", src, &[5]);
    assert_lines(py, "pattern: f($X, ...)", src, &[4, 5, 8, 11, 12]);
    assert_lines(py, "pattern: f(..., $X)", src, &[5, 9, 10, 11]);
    assert_lines(
        py,
        "pattern: f(..., $X, ...)",
        src,
        &[4, 5, 8, 9, 10, 11, 12],
    );
}

#[test]
fn go_composite_literals_accept_ellipses() {
    let go = LanguageId::Go;
    let src = r#"package m

func f() {
	a := tls.Config{InsecureSkipVerify: true}
	b := tls.Config{A: 1, InsecureSkipVerify: true}
	c := &tls.Config{InsecureSkipVerify: true, B: 2}
	d := tls.Config{}
	e := &tls.Config{A: 1}
	g := map[string]int{"a": 1, "b": 2}
	h := []int{1, 2, 3}
	i := T{1, true}
	j := []T{{A: 1}}
	k := tls.Config{B: 2, A: 1}
}
"#;
    for (pattern, expected) in [
        (
            "tls.Config{..., InsecureSkipVerify: true, ...}",
            &[4, 5, 6][..],
        ),
        ("tls.Config{...}", &[4, 5, 6, 7, 8, 13]),
        ("&tls.Config{..., InsecureSkipVerify: true, ...}", &[6]),
        ("&tls.Config{...}", &[6, 8]),
        ("tls.Config{A: 1, B: 2}", &[13]),
        ("tls.Config{A: $X, ...}", &[5, 8, 13]),
        ("$T{..., A: 1, ...}", &[5, 8, 13]),
        ("map[string]int{...}", &[9]),
        (r#"map[$K]$V{..., "a": 1, ...}"#, &[9]),
        // Map entries, unlike struct fields, keep their order.
        (r#"map[string]int{"b": 2, "a": 1}"#, &[]),
        ("[]int{...}", &[10]),
        ("[]int{..., 2, ...}", &[10]),
        ("[]$T{..., 3}", &[10]),
        ("T{..., true, ...}", &[11]),
    ] {
        assert_lines(go, &format!("pattern: '{pattern}'"), src, expected);
    }
}

#[test]
fn cpp_catch_ellipsis_matches_any_handler() {
    let cpp = LanguageId::Cpp;
    let src = r#"void m() {
  try {
    g();
  } catch (const std::exception& e) {
    h();
  }
  try {
    g();
  } catch (...) {
    h();
  }
  try {
    g();
  } catch (int e) {
    h();
  } catch (...) {
    k();
  }
  try {
    g();
  } catch (std::runtime_error e) {
  }
}
"#;
    for (pattern, expected) in [
        ("try { ... } catch (...) { ... }", &[2, 7, 12, 19][..]),
        ("try { ... } catch ($T $E) { ... }", &[2, 12, 19]),
        ("try { ... } catch (int $E) { ... }", &[12]),
        ("try { ... } catch (const std::exception& $E) { ... }", &[2]),
        ("try { ... } catch (...) { }", &[19]),
        ("try { ... } catch (...) { k(); }", &[12]),
        (
            "try { ... } catch (int $E) { ... } catch (...) { ... }",
            &[12],
        ),
    ] {
        assert_lines(cpp, &format!("pattern: '{pattern}'"), src, expected);
    }
}

/// Importing `a.b` in any form also imports `a`, so rules match across the forms.
#[test]
fn imports_match_aliased_and_multi_name_statements() {
    let py = LanguageId::Python;
    let src = r#"import a
import a as z
import a.b
import a.b as c
from a import b
from a import b as c
import x, a
from a.b import c
from a import b, d
import a.bb
import aa.b
from a import (d,
    b)
def f():
    import a.b
from . import b
from .a import b
from a import *
"#;
    for (pattern, expected) in [
        ("import a", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 18][..]),
        ("import a.b", &[3, 4, 5, 6, 8, 9, 12, 15]),
        (
            "import $X",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 17, 18],
        ),
        ("import a as z", &[2]),
        ("import $X as $Y", &[2, 4]),
        ("import a.b as c", &[4]),
        ("import x, a", &[7]),
        ("from a import b", &[3, 4, 5, 6, 8, 9, 12, 15]),
        ("from a import b as c", &[6]),
        ("from a import $X", &[3, 4, 5, 6, 8, 9, 10, 12, 15]),
        ("from $M import b", &[3, 4, 5, 6, 8, 9, 11, 12, 15, 16, 17]),
        ("from a import d, b", &[9, 12]),
    ] {
        assert_lines(py, &format!("pattern: {pattern}"), src, expected);
    }
    // `import a, b` and `from a import b` have the same children and must not be conflated.
    assert_lines(
        py,
        "pattern-either:\n- pattern: import a, b\n- pattern: from c import d",
        "from a import b\nimport c, d\nimport a, b\nfrom c import d\n",
        &[3, 4],
    );
    assert_lines(
        py,
        "patterns:\n- pattern-inside: |\n    import $M\n    ...\n- pattern: $M.f()",
        "import a as z\nimport b\nb.f()\n",
        &[3],
    );
}

#[test]
fn names_that_may_be_the_same_have_parity() {
    let source = "from lib import f as a, f as b, clean\nimport lib as m\nif x:\n    a = own\n    m = own\nelif y:\n    from other import f as a\ng(a, b)\ng(b, b)\ng(k(a), k(b))\ng(m.f, b)\nclean(m, 1)\ng(a, c)\n";
    for body in [
        "pattern: g($X, $X)",
        "pattern: $X.clean($X, ...)",
        "patterns:\n- pattern: g($A, $B)\n- pattern-not: g($X, $X)",
        "patterns:\n- pattern: g($X, $Y)\n- pattern: g($Y, $X)\n- pattern-not: g($X, $X)",
        "patterns:\n- pattern: g($X, $X)\n- pattern-not: g(lib.f, lib.f)",
        "patterns:\n- pattern: g(lib.f, $X)\n- pattern-not: g($X, $X)",
        "patterns:\n- pattern: g(lib.f, $X)\n- pattern-not: g(other.f, $X)",
        "patterns:\n- pattern: g($M.f, $X)\n- pattern-not: g($X, other.f)",
        "patterns:\n- pattern: g(k($X), k($X))\n- pattern-not: g($Y, $Y)",
        "mode: taint\npattern-sources: [{pattern: 'g($X, $X)'}]\npattern-sinks: [{pattern: '$X.clean($X, ...)'}]\npattern-sanitizers: [{pattern: 'g($X, $X)'}, {pattern: '$X.clean($X, ...)'}]",
    ] {
        let body: String = body.lines().map(|line| format!("    {line}\n")).collect();
        let yaml = format!(
            "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [python]\n{body}"
        );
        let rules = compile_yaml("same.yaml", &yaml);
        assert_full_parity(&yaml, &rules, source, FileId(0));
    }
}

#[test]
fn go_assignment_patterns_match_var_and_const() {
    let go = LanguageId::Go;
    let src = r#"package m

var top = src()
const fixed = src()

func f() {
	var a, b = other(), src()
	var c int = src()
	d := src()
	var e, g error
	var (
		h = src()
		i error
	)
}
"#;
    let go_struct = "package m\n\nfunc f() {\n\tvar v struct {\n\t\ta int\n\t}\n}\n";
    assert_each(go, go_struct, &[("var $V struct { ... }", &[4])]);
    // Semgrep also reports line 7 for `$X = src()` and `var $X = src()`: one name and value of a
    // line with several is not matched, as a source or a sanitizer would act on the whole line.
    for (pattern, expected) in [
        ("$X = src()", &[3, 4, 8, 9, 12][..]),
        ("$X := src()", &[9]),
        ("var $X = src()", &[3, 4, 8, 12]),
        ("var $X int = src()", &[8]),
        ("const $X = src()", &[4]),
        ("var $X error", &[10, 13]),
        // With `var`, a metavariable for the value takes the whole list of a line.
        ("var $X = $V", &[3, 4, 7, 8, 12]),
    ] {
        assert_lines(go, &format!("pattern: '{pattern}'"), src, expected);
    }
}

/// Each rule of one set finds what it finds alone, whichever was loaded first.
fn assert_together(language: LanguageId, source: &str, rules: &[(&str, &[u32])]) {
    let mut order: Vec<usize> = (0..rules.len()).collect();
    for _ in 0..2 {
        let mut yaml = String::from("rules:\n");
        for &i in &order {
            let pattern = rules[i].0.replace('\n', "\n      ");
            yaml += &format!(
                "  - id: r{i}\n    message: m\n    severity: ERROR\n    languages: [{language}]\n    pattern: |\n      {pattern}\n"
            );
        }
        let set = compile_yaml("together.yaml", &yaml);
        let lowered = parse_and_lower_file(FileId(0), language, Arc::<str>::from(source));
        let limits = MatchLimits::default();
        let opt = match_file(&set, &lowered.ast, FileId(0), &limits);
        let naive = match_file_naive(&set, &lowered.ast, FileId(0), &limits);
        for (i, (pattern, expected)) in rules.iter().enumerate() {
            let meta = set.rules().iter().find(|m| m.rule_id == format!("r{i}"));
            let id = meta.expect("a rule of the set").id;
            for (matcher, findings) in [("optimized", &opt.findings), ("naive", &naive.findings)] {
                let lines: BTreeSet<u32> = findings
                    .iter()
                    .filter(|f| f.rule_id == id)
                    .map(|f| source[..f.span.start as usize].matches('\n').count() as u32 + 1)
                    .collect();
                let lines: Vec<u32> = lines.into_iter().collect();
                assert_eq!(&lines, expected, "{matcher}, {pattern}\n{yaml}");
            }
        }
        order.reverse();
    }
}

#[test]
fn go_rules_that_differ_only_in_text_are_kept_apart() {
    let go = LanguageId::Go;
    let src = "package m\n\nvar a = f()\nconst b = 1\n";
    assert_together(
        go,
        src,
        &[("var $X = $V", &[3, 4]), ("const $X = $V", &[4])],
    );
    let src = "package m\n\ntype a struct{ x int }\n\ntype b = struct{ x int }\n\
        type c = /* c */ struct{ x int }\ntype d = (struct{ x int })\n\
        type e /* a = b */ struct{ x int }\ntype f[T any] struct{ x T }\n";
    let definition = "type $T struct {\n  ...\n}";
    let alias = "type $T = struct {\n  ...\n}";
    assert_together(go, src, &[(definition, &[3, 8, 9]), (alias, &[5, 6, 7])]);
}

#[test]
fn go_struct_fields_of_several_names() {
    let src = r#"package m

type a struct {
	a, b string
}

type b struct {
	b, a string
}

type c struct {
	x, y int
	s    string
}

type d struct {
	*Base
}

type e struct {
	Base
}
"#;
    for (body, expected) in [
        // Semgrep also reports line 7: the names in any order.
        ("a, b string", &[3][..]),
        ("$X, $Y string", &[3, 7]),
        ("$X, $Y int\n    $S string", &[11]),
        // Semgrep reads over the `*` of an embedded type, either way.
        ("Base", &[16, 20]),
        ("*Base", &[16, 20]),
    ] {
        let formula = format!("pattern: |\n  type $T struct {{\n    {body}\n  }}");
        assert_lines(LanguageId::Go, &formula, src, expected);
    }
}

#[test]
fn go_groups_are_statements_line_by_line() {
    let go = LanguageId::Go;
    let src = r#"package m

var (
	a = safe()
	b = 1
)

func f() {
	var (
		c int
	)
	sink(c)
	use(a)
}

func g() {
	type (
		t struct{ x int }
	)
	use(t{})
}
"#;
    for (formula, expected) in [
        (
            "patterns:\n- pattern: sink($X)\n- pattern-inside: |\n    var $X int\n    ...",
            &[12][..],
        ),
        (
            "patterns:\n- pattern: use($X{})\n- pattern-inside: |\n    type $X struct {\n      ...\n    }\n    ...",
            &[20],
        ),
        // A sequence does not start in a package-level group of several lines and run on past it.
        (
            "patterns:\n- pattern: use(a)\n- pattern-not-inside: |\n    $X = safe()\n    ...",
            &[13],
        ),
        // Without the keyword `var`, both are the same text, and one excludes the other.
        (
            "patterns:\n- pattern: $X = safe()\n- pattern-not: var $X = $V",
            &[],
        ),
    ] {
        assert_lines(go, formula, src, expected);
    }
}

#[test]
fn go_declaration_rules_keep_within_the_match_limit() {
    let lines = "\tx = f(a, b, c, d, e, g, h, i)\n".repeat(16_000);
    let src =
        format!("package m\n\nfunc f() {{\n{lines}}}\n\nvar last error\n\ntype t struct{{}}\n");
    let rules = compile_yaml(
        "limit.yaml",
        "rules:\n  - id: v\n    message: m\n    severity: ERROR\n    languages: [go]\n    pattern: var $X error\n  - id: t\n    message: m\n    severity: ERROR\n    languages: [go]\n    pattern: |\n      type $T struct {\n        ...\n      }\n",
    );
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Go, Arc::<str>::from(src));
    let found = match_file(&rules, &lowered.ast, FileId(0), &MatchLimits::default());
    assert!(found.incomplete.is_empty(), "{:?}", found.incomplete);
    assert_eq!(found.findings.len(), 2);
}

#[test]
fn go_import_blocks_read_over_ellipses() {
    let go = LanguageId::Go;
    let src = r#"package m

import (
	"fmt"
	"os"
	"net"
)
"#;
    for (entries, expected) in [
        (&["...", "\"os\"", "..."][..], &[3][..]),
        (&["\"fmt\"", "...", "\"os\""], &[3]),
        (&["\"os\"", "\"net\""], &[3]),
        (&["\"fmt\"", "...", "\"net\""], &[]),
        (&["\"os\"", "\"fmt\""], &[]),
    ] {
        let entries = entries.join("\n    ");
        let formula = format!("pattern: |\n  import (\n    {entries}\n  )");
        assert_lines(go, &formula, src, expected);
    }
}

#[test]
fn go_struct_patterns_name_some_fields_in_any_order() {
    let go = LanguageId::Go;
    let src = r#"package m

type a struct{}

type b struct {
	x, y int
	s    string `json:"s"`
}

type (
	c struct {
		Base
	}
	d[T any] struct {
		v T
	}
)
"#;
    for (body, expected) in [
        ("", &[3, 5, 11, 14][..]),
        ("...", &[3, 5, 11, 14]),
        ("$F $TY", &[5, 14]),
        ("..., s string, ..., x int, ...", &[5]),
        // Semgrep also reports line 5: two names of one line for two fields of the rule.
        ("$F int, $G int", &[]),
        ("$F $TY \"$TAG\"", &[5]),
        ("s string `json:\"s\"`", &[5]),
        ("Base", &[11]),
        ("$X", &[11]),
    ] {
        let fields = body.replace(", ", "\n    ");
        let formula = format!("pattern: |\n  type $T struct {{\n    {fields}\n  }}");
        assert_lines(go, &formula, src, expected);
    }
}

#[test]
fn go_imports_match_inside_grouped_declarations() {
    let go = LanguageId::Go;
    let src = r#"package m

import "os"

import (
	"crypto/md5"
	"fmt"
	x "io"
	_ "net/http/pprof"
)
"#;
    for (pattern, expected) in [
        (r#"import "os""#, &[3][..]),
        (r#"import "crypto/md5""#, &[5]),
        (r#"import "io""#, &[5]),
        (r#"import x "io""#, &[5]),
        (r#"import y "io""#, &[]),
        (r#"import $N "io""#, &[5]),
        (r#"import _ "net/http/pprof""#, &[5]),
        (r#"import "$P""#, &[3, 5]),
    ] {
        assert_lines(go, &format!("pattern: '{pattern}'"), src, expected);
    }
    assert_lines(
        go,
        "patterns:\n- pattern-inside: |\n    import \"crypto/md5\"\n    ...\n- pattern: md5.New()",
        "package m\n\nimport (\n\t\"crypto/md5\"\n\t\"fmt\"\n)\n\nfunc f() {\n\tmd5.New()\n}\n",
        &[9],
    );
}

#[test]
fn function_patterns_match_annotated_python_functions() {
    let py = LanguageId::Python;
    let src = r#"def a():
    pass
def b() -> int:
    pass
async def c():
    pass
async def d() -> str:
    pass
def e(x: int, y=1) -> None:
    pass
class K:
    def m(self) -> None:
        pass
"#;
    for (header, expected) in [
        ("def $F(...):", &[1, 3, 5, 7, 9, 12][..]),
        ("async def $F(...):", &[5, 7]),
        ("def $F(...) -> int:", &[3]),
        ("def $F(...) -> $T:", &[3, 7, 9, 12]),
        ("def $F():", &[1, 3, 5, 7]),
        ("def $F($X, ...):", &[9, 12]),
        ("def $F($X: int, $Y):", &[9]),
        ("def $F(..., $Y=1, ...):", &[9]),
        ("def e(x: int, y=1):", &[9]),
    ] {
        assert_lines(
            py,
            &format!("pattern: |\n  {header}\n    ..."),
            src,
            expected,
        );
    }
    let blocks = "async def f():\n    async with a:\n        g()\n    async for x in y:\n        g()\n    with a:\n        g()\n    for x in y:\n        g()\n";
    for (header, expected) in [
        ("with a:", &[2, 6][..]),
        ("async with a:", &[2]),
        ("for $X in $Y:", &[4, 8]),
        ("async for $X in $Y:", &[4]),
    ] {
        assert_lines(
            py,
            &format!("pattern: |\n  {header}\n    ..."),
            blocks,
            expected,
        );
    }
}

#[test]
fn go_function_patterns_match_methods_and_results() {
    let go = LanguageId::Go;
    let src = r#"package m

func a() {}

func b(x int) {
	sink(x)
}

func c(x int) int {
	sink(x)
	return 1
}

func (r *R) d(x int) {
	sink(x)
}

func (r R) e(x int, y string) (int, error) {
	sink(x)
	return 1, nil
}

func f[T any](x T) T {
	return x
}

var g = func(x int) {
	sink(x)
}

var h = func(x int) int {
	sink(x)
	return 1
}
"#;
    for (header, expected) in [
        ("func $F(...)", &[3, 5, 9, 14, 18, 23][..]),
        ("func $F($X int)", &[5, 9]),
        ("func $F(x int)", &[5, 9]),
        ("func $F(...) int", &[9]),
        ("func $F(...) $R", &[9, 18, 23]),
        ("func ($R $T) $F(...)", &[14, 18]),
        ("func $F(...) (int, error)", &[18]),
        ("func $F(..., $X int, ...)", &[5, 9, 14, 18]),
        ("func(...)", &[27, 31]),
        ("func d(...)", &[14]),
    ] {
        assert_lines(
            go,
            &format!("pattern: |\n  {header} {{\n    ...\n  }}"),
            src,
            expected,
        );
    }
}

#[test]
fn c_function_patterns_ignore_storage_classes_and_qualifiers() {
    let src = r#"int a(int x) {
    sink(x);
    return 0;
}
static int b(int x) {
    sink(x);
    return 0;
}
static inline void c(void) {
}
extern int d(char *s) {
    return 0;
}
char *e(void) {
    return 0;
}
int f(void);
const int g(const char *s) {
    return 0;
}
__attribute__((unused)) static int h(int x) { return x; }
"#;
    for lang in [LanguageId::C, LanguageId::Cpp] {
        for (header, expected) in [
            ("$T $F(...)", &[1, 5, 9, 11, 14, 18, 21][..]),
            ("static $T $F(...)", &[1, 5, 9, 11, 14, 18, 21]),
            ("int $F(...)", &[1, 5, 11, 18, 21]),
            ("static int $F(...)", &[1, 5, 11, 18, 21]),
            ("void $F(...)", &[9]),
            ("$T $F($P $X)", &[1, 5, 11, 18, 21]),
        ] {
            assert_lines(
                lang,
                &format!("pattern: |\n  {header} {{\n    ...\n  }}"),
                src,
                expected,
            );
        }
    }
    let cpp = r#"class A {
public:
  A() : x(1) {}
  ~A() {}
  virtual int f() const override { return 1; }
  static int g() { return 2; }
  int *h() noexcept { return 0; }
  int& i() { return x; }
  int x;
};
template <typename T> T k(T v) { return v; }
int A::l() { return 0; }
[[nodiscard]] int n() { return 0; }
constexpr int o() { return 0; }
"#;
    for (header, expected) in [
        ("$T $F(...)", &[3, 4, 5, 6, 7, 8, 11, 12, 13, 14][..]),
        ("int $F(...)", &[5, 6, 12, 13, 14]),
    ] {
        assert_lines(
            LanguageId::Cpp,
            &format!("pattern: |\n  {header} {{\n    ...\n  }}"),
            cpp,
            expected,
        );
    }
}

#[test]
fn if_patterns_without_else_match_statements_that_have_one() {
    let py = LanguageId::Python;
    let src = "def f(c, d):\n    if c:\n        g()\n    if c:\n        g()\n    else:\n        h()\n    if c:\n        g()\n    elif d:\n        h()\n    if d:\n        h()\n    else:\n        g()\n";
    // Line 10 is an `elif`, matched as a nested `if`.
    assert_lines(py, "pattern: |\n  if $C:\n    ...", src, &[2, 4, 8, 10, 12]);
    assert_lines(py, "pattern: |\n  if c:\n    g()", src, &[2, 4, 8]);
    assert_lines(
        py,
        "pattern: |\n  if c:\n    ...\n  else:\n    ...",
        src,
        &[4, 8],
    );
    assert_lines(
        py,
        "pattern: |\n  if $C:\n    ...\n  elif $D:\n    ...",
        src,
        &[8],
    );
    assert_lines(
        LanguageId::Go,
        "pattern: |\n  if $C {\n    ...\n  }",
        "package m\nfunc f(){\n  if a { g() }\n  if a { g() } else { h() }\n  if x := y; a { g() }\n  if a { g() } else if b { h() }\n}\n",
        &[3, 4, 5, 6],
    );
    assert_lines(
        LanguageId::C,
        "pattern: |\n  if ($C) { ... }",
        "void f(){\n  if (a) { g(); }\n  if (a) { g(); } else { h(); }\n  if (a) g();\n  if (a) { g(); } else if (b) { h(); }\n}\n",
        &[2, 3, 4, 5],
    );
    assert_lines(
        LanguageId::Cpp,
        "pattern: |\n  if ($C) { g(); }",
        "void f(){\n  if (a) g();\n  if (a) { h(); } else { g(); }\n}\n",
        &[2],
    );
}

#[test]
fn raise_patterns_without_from_match_chained_raises() {
    let py = LanguageId::Python;
    let src = "def f():\n    raise E()\n    raise E() from x\n    raise E\n    raise F(1) from None\n    raise\n";
    assert_lines(py, "pattern: raise $E(...)", src, &[2, 3, 5]);
    assert_lines(py, "pattern: raise $E", src, &[2, 3, 4, 5]);
    assert_lines(py, "pattern: raise E() from $X", src, &[3]);
    assert_lines(py, "pattern: raise ...", src, &[2, 3, 4, 5]);
    assert_lines(py, "pattern: raise", src, &[6]);
}

#[test]
fn statement_patterns_match_inside_the_value_of_a_simple_statement() {
    let py = LanguageId::Python;
    let bodies = [
        "sink(1); y = 1",           // line 3
        "x = foo(a, k=sink(1))",    // 6
        "x = [sink(1)]",            // 9
        "x = lambda: sink(1)",      // 12
        "x = [sink(i) for i in y]", // 15
        "x[sink(1)] = 2",           // 18
        "x = 1 if sink(1) else 2",  // 21
        "return foo(sink(1))",      // 24
        "yield sink(1)",            // 27
        "assert sink(1)",           // 30
        "x: int = sink(1)",         // 33
        "x += sink(1)",             // 36
        "x = y = sink(1)",          // 39
        "not sink(1)",              // 42
        "if sink(1): pass",         // 45
    ];
    let src: String = bodies
        .iter()
        .enumerate()
        .map(|(i, body)| format!("def f{i}():\n    a = g()\n    {body}\n"))
        .collect();
    assert_lines(
        py,
        "pattern: |\n  a = g()\n  ...\n  sink($X)",
        &src,
        &[2, 5, 8, 23, 26, 32, 35, 38, 41],
    );
    assert_lines(
        py,
        "pattern: |\n  def $F():\n    ...\n    sink($X)",
        "def a():\n    x = sink(1)\ndef b():\n    return sink(1)\ndef d():\n    if sink(1):\n        pass\ndef e():\n    for i in sink(1):\n        pass\n",
        &[1, 3],
    );
    assert_lines(
        py,
        "pattern: |\n  $X = g()\n  ...\n  return sink($X)",
        "def f():\n    a = g()\n    return sink(a)\n",
        &[2],
    );
    assert_lines(
        py,
        "pattern: |\n  sink($X)\n  ...",
        "def f():\n    r = sink(a)\n",
        &[2],
    );

    let c = "void a(void) {\n    int x = g();\n    sink(x);\n}\nint b(void) {\n    int x = g();\n    return sink(x);\n}\nvoid c(void) {\n    int x = g();\n    int r = sink(x);\n}\nvoid d(void) {\n    int x = g();\n    r = sink(x);\n}\nvoid e(void) {\n    int x = g();\n    if (sink(x)) {}\n}\nvoid f(void) {\n    int x = g();\n    foo(1, sink(x));\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_lines(
            lang,
            "pattern: |\n  $T $X = g();\n  ...\n  sink($X);",
            c,
            &[2, 6, 10, 14, 22],
        );
        assert_lines(
            lang,
            "pattern: |\n  $T $X = g();\n  ...\n  $R = sink($X);",
            c,
            &[10, 14],
        );
        assert_lines(
            lang,
            "pattern: |\n  $R = sink($X);\n  ...\n  use($R);",
            "void h(void) {\n    int r = sink(x);\n    use(r);\n}\n",
            &[2],
        );
    }
    let go = "package m\n\nfunc a() {\n\tx := g()\n\tr := sink(x)\n}\nfunc b() {\n\tx := g()\n\tvar r = sink(x)\n}\nfunc c() {\n\tx := g()\n\tdefer sink(x)\n}\n";
    assert_lines(
        LanguageId::Go,
        "pattern: |\n  $X := g()\n  ...\n  sink($X)",
        go,
        &[4, 8],
    );
}

#[test]
fn cpp_new_expressions_and_calls_are_distinct() {
    let cpp = LanguageId::Cpp;
    let src = r#"void m() {
  new Foo;
  new Foo();
  new Foo(1);
  new Bar(1, 2);
  new int[3];
  Foo(1);
  g(1);
  new (buf) Foo(2);
  auto p = new Foo{3};
}
"#;
    for (pattern, expected) in [
        ("new $T(...)", &[2, 3, 4, 5, 6, 9, 10][..]),
        ("new $T", &[2, 3, 6]),
        ("new Foo(...)", &[2, 3, 4, 9, 10]),
        ("new Foo", &[2, 3]),
        ("new Foo()", &[2, 3]),
        ("new Foo($X)", &[4, 9, 10]),
        ("$F(...)", &[7, 8]),
        ("Foo(...)", &[7]),
        ("new $T[$N]", &[6]),
        ("$X = new $T(...)", &[10]),
    ] {
        assert_lines(cpp, &format!("pattern: '{pattern}'"), src, expected);
    }
    // A `new` rule and a call rule with the same children stay separate.
    assert_lines(
        cpp,
        "pattern-either:\n- pattern: new Bar(...)\n- pattern: Foo(...)",
        src,
        &[5, 7],
    );
}

#[test]
fn go_func_literal_calls_accept_argument_ellipses() {
    let src = "package m\n\nfunc f() {\n\tfunc() {\n\t\tg()\n\t}()\n\tfunc(x int) {\n\t\tg()\n\t}(1)\n}\n";
    for (pattern, expected) in [
        ("func() {\n    ...\n  }(...)", &[4][..]),
        ("func(...) {\n    ...\n  }(...)", &[4, 7]),
    ] {
        assert_lines(
            LanguageId::Go,
            &format!("pattern: |\n  {pattern}"),
            src,
            expected,
        );
    }
}

/// A search rule whose only pattern is `pattern`, written as a block scalar.
fn block(pattern: &str) -> String {
    let body: String = pattern.lines().map(|l| format!("  {l}\n")).collect();
    format!("pattern: |\n{body}")
}

/// Checks the start lines of each `(pattern, expected)` pair against one source.
fn assert_each(language: LanguageId, source: &str, cases: &[(&str, &[u32])]) {
    for (pattern, expected) in cases {
        assert_lines(language, &block(pattern), source, expected);
    }
}

#[test]
fn c_pointer_and_reference_returns_are_distinct() {
    let cpp = "int &r(int a){ return g; }\nchar *p(int a){ return 0; }\nint v(int a){ return 0; }\nchar **pp(int a){ return 0; }\nconst char *cp(int a){ return 0; }\nint *&pr(){ return g; }\nint &&rr(){ return g; }\nchar *A::m() { return 0; }\nint& A::n() const { return 0; }\n";
    assert_each(
        LanguageId::Cpp,
        cpp,
        &[
            ("$T $F(...) { ... }", &[1, 2, 3, 4, 5, 6, 7, 8, 9]),
            ("$T *$F(...) { ... }", &[2, 4, 5, 8]),
            ("$T &$F(...) { ... }", &[1, 6, 9]),
            ("$T &&$F(...) { ... }", &[7]),
            ("$T **$F(...) { ... }", &[4]),
            // Semgrep reports nothing for a reference-to-pointer rule; we match what it says.
            ("$T *&$F(...) { ... }", &[6]),
            ("const $T *$F(...) { ... }", &[5]),
            ("int $F(...) { ... }", &[3]),
            ("int *$F(...) { ... }", &[]),
            ("int &$F(...) { ... }", &[1, 9]),
            ("char *$F(...) { ... }", &[2, 5, 8]),
            ("const char *$F(...) { ... }", &[5]),
            ("const int *$F(...) { ... }", &[]),
        ],
    );
    let c = "char *p(int a){ return 0; }\nint v(int a){ return 0; }\nchar **pp(int a){ return 0; }\nconst char *cp(int a){ return 0; }\nstatic int *s(void){ return 0; }\n";
    assert_each(
        LanguageId::C,
        c,
        &[
            ("$T $F(...) { ... }", &[1, 2, 3, 4, 5]),
            ("$T *$F(...) { ... }", &[1, 3, 4, 5]),
            ("$T **$F(...) { ... }", &[3]),
            ("const $T *$F(...) { ... }", &[4]),
            ("int *$F(...) { ... }", &[5]),
            ("char *$F(...) { ... }", &[1, 4]),
            ("const char *$F(...) { ... }", &[4]),
            ("const int *$F(...) { ... }", &[]),
            ("$T *$F($P $X) { ... }", &[1, 3, 4]),
        ],
    );
    for (lang, src, inside, pattern, expected) in [
        (
            LanguageId::Cpp,
            cpp,
            "$T *$F(...)",
            "return 0;",
            &[2, 4, 5, 8][..],
        ),
        (LanguageId::Cpp, cpp, "$T &$F(...)", "return g;", &[1, 6]),
        (LanguageId::C, c, "$T *$F(...)", "return 0;", &[1, 3, 4, 5]),
    ] {
        assert_lines(
            lang,
            &format!(
                "patterns:\n- pattern-inside: |\n    {inside} {{\n      ...\n    }}\n- pattern: {pattern}"
            ),
            src,
            expected,
        );
    }
}

#[test]
fn c_qualifiers_written_in_a_rule_must_be_in_the_code() {
    let src = "int a(void){}\nconst int b(void){}\nstatic int c(void){}\nstatic const int d(void){}\nint *e(void){}\nconst int *f(void){}\nint * const g(void){}\ninline int h(void){}\nextern int i(void){}\nvolatile int j(void){}\n";
    let params = "int a(const char *s){}\nint b(char *s){}\nint c(int const x){}\nint d(int x){}\nint e(const int x){}\nint f(volatile int x){}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("int $F(...) { ... }", &[1, 2, 3, 4, 8, 9, 10]),
                ("static int $F(...) { ... }", &[1, 2, 3, 4, 8, 9, 10]),
                ("const int $F(...) { ... }", &[2, 4]),
                ("volatile int $F(...) { ... }", &[10]),
                ("const $T $F(...) { ... }", &[2, 4, 7]),
                ("int *$F(...) { ... }", &[5, 6, 7]),
                ("const int *$F(...) { ... }", &[6]),
                ("int * const $F(...) { ... }", &[7]),
            ],
        );
        assert_each(
            lang,
            params,
            &[
                ("$T $F(const char *$X) { ... }", &[1]),
                ("$T $F(char *$X) { ... }", &[1, 2]),
                ("$T $F(const int $X) { ... }", &[3, 5]),
                ("$T $F(int $X) { ... }", &[3, 4, 5, 6]),
                ("$T $F(const $P $X) { ... }", &[3, 5]),
                ("$T $F(volatile int $X) { ... }", &[6]),
            ],
        );
    }
}

#[test]
fn c_parameter_patterns_distinguish_pointers_and_references() {
    let c = "int a(char *s){}\nint b(char s){}\nint c(const char *s){}\nint d(char **s){}\nint e(int s[]){}\n";
    assert_each(
        LanguageId::C,
        c,
        &[
            ("$T $F(char *$X) { ... }", &[1, 3]),
            ("$T $F($P $X) { ... }", &[1, 2, 3, 4, 5]),
            ("$T $F($P *$X) { ... }", &[1, 3, 4]),
        ],
    );
    let cpp = "int a(char &s){}\nint b(char s){}\nint c(const char &s){}\nint d(char *s){}\nint e(int &&s){}\n";
    assert_each(
        LanguageId::Cpp,
        cpp,
        &[
            ("$T $F($P &$X) { ... }", &[1, 3]),
            ("$T $F($P $X) { ... }", &[1, 2, 3, 4, 5]),
        ],
    );
}

#[test]
fn c_declaration_patterns_follow_the_declared_type() {
    let src = "void f() {\n  int a = g();\n  const int b = g();\n  static int c = g();\n  int *d = g();\n  const char *e = g();\n  char *h = g();\n  volatile int i = g();\n  char j[4] = g();\n  int k;\n  k = g();\n  int *m;\n  int n, o = g();\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("$T $X = g();", &[2, 3, 4, 5, 6, 7, 8, 9, 13]),
                ("$T $X = $V;", &[2, 3, 4, 5, 6, 7, 8, 9, 13]),
                ("int $X = g();", &[2, 3, 4, 8, 13]),
                ("const int $X = g();", &[3]),
                ("static int $X = g();", &[4]),
                ("const $T $X = g();", &[3]),
                ("int *$X = g();", &[5]),
                ("$T *$X = g();", &[5, 6, 7]),
                ("char *$X = g();", &[6, 7]),
                ("const char *$X = g();", &[6]),
                ("char $X[$N] = g();", &[9]),
                ("$T $X;", &[10, 12, 13]),
                ("int $X;", &[10, 13]),
                ("$T *$X;", &[12]),
                ("$X = g()", &[2, 3, 4, 5, 6, 7, 8, 9, 11, 13]),
            ],
        );
    }
}

#[test]
fn c_storage_classes_are_found_when_a_type_metavariable_takes_pointer_layers() {
    let src = "static int a;\nstatic char *b;\nstatic int c[3];\nextern int d;\nextern char *e;\nstatic int (*g)(int);\nstatic char **h;\nint *i;\nstatic int j = 1;\nstatic char *k = 0;\nstatic char * const l = 0;\nstatic const char *m = 0;\nextern char *n = 0;\nint *o = 0;\nstatic inline char *p;\n";
    let locals = "void f() {\n  static int a;\n  static char *b;\n  static int c[3];\n  int *d;\n  register char *e;\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("static $T $V;", &[1, 2, 3, 6, 7, 15]),
                ("extern $T $V;", &[4, 5]),
                ("static $T $V = $X;", &[9, 10, 11, 12]),
                ("extern $T $V = $X;", &[13]),
                ("static inline $T $V;", &[15]),
                // A qualifier stays with the layer it is written on.
                ("const $T $V = $X;", &[11]),
                ("static const $T $V = $X;", &[11]),
                ("static $T **$V;", &[7]),
            ],
        );
        assert_each(
            lang,
            locals,
            &[("static $T $V;", &[2, 3, 4]), ("register $T $V;", &[6])],
        );
    }
}

#[test]
fn a_storage_class_written_on_a_prototype_must_be_in_the_code() {
    let src = "static int a();\nint c();\nextern int e();\nstatic char *f(int x);\nchar *g(int x);\ninline int h();\nstatic inline int i();\nextern char *j(int x);\nstatic int k(void) { return 0; }\nint l(void) { return 0; }\nstatic void m(int);\nstatic int n(), o;\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("static $T $F(...);", &[1, 4, 7, 11, 12]),
                ("extern $T $F(...);", &[3, 8]),
                ("static int $F(...);", &[1, 7, 12]),
                ("static $T *$F(...);", &[4]),
                ("extern char *$F(...);", &[8]),
                ("inline $T $F(...);", &[6, 7]),
                ("$T $F(...);", &[1, 2, 3, 4, 5, 6, 7, 8, 11, 12]),
                // A definition's storage class is not looked at.
                ("static $T $F(...) { ... }", &[9, 10]),
                ("extern $T $F(...) { ... }", &[9, 10]),
            ],
        );
    }
    // A storage class stays in front of a trailing return type.
    assert_each(
        LanguageId::Cpp,
        "static auto a() -> int;\nauto b() -> int;\nstatic int c();\nint d();\n",
        &[
            ("static $T $F(...);", &[1, 3]),
            ("static auto $F(...) -> int;", &[1, 3]),
            ("$T $F(...);", &[1, 2, 3, 4]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "struct S {\n  static int a();\n  int b();\n  virtual int c();\n  static char *d();\n};\n",
        &[
            ("static $T $F(...);", &[2, 5]),
            ("$T $F(...);", &[2, 3, 4, 5]),
        ],
    );
}

#[test]
fn placement_arguments_of_new_are_matched_when_the_rule_writes_them() {
    let src = "void f() {\n  new T(1);\n  new (p) T(1);\n  a = new (p) T(1);\n  a = new T(1);\n  new (q) U(2, 3);\n  a = new (p, q) T(1);\n  new (std::nothrow) T(1);\n  a = new T;\n  a = new (p) T;\n  a = new int[3];\n  a = new (p) int[3];\n  a = new T{1};\n  a = new (p) T{1};\n  a = new (p) ns::T(x);\n  a = new (p) T();\n  p = new (buf) int(5);\n}\n";
    assert_each(
        LanguageId::Cpp,
        src,
        &[
            ("new (p) $T(...)", &[3, 4, 10, 12, 14, 15, 16]),
            ("new ($P) $T(...)", &[3, 4, 6, 8, 10, 12, 14, 15, 16, 17]),
            ("new (p, q) $T(...)", &[7]),
            ("new ($P, $Q) $T(...)", &[7]),
            ("new (p, ...) $T(...)", &[3, 4, 7, 10, 12, 14, 15, 16]),
            ("new (..., q) $T(...)", &[6, 7]),
            (
                "new (...) $T(...)",
                &[3, 4, 6, 7, 8, 10, 12, 14, 15, 16, 17],
            ),
            ("new (std::nothrow) $T(...)", &[8]),
            ("new (p) T(...)", &[3, 4, 10, 14, 16]),
            ("new (p) T(1)", &[3, 4, 14]),
            ("new ($P) T($X)", &[3, 4, 8, 14]),
            ("new (p) $T", &[10, 12, 16]),
            ("new (p) $T[$N]", &[12]),
            ("$X = new (p) T(1);", &[4, 14]),
            ("$X = new (p) $T(...)", &[4, 10, 12, 14, 15, 16]),
            // A rule without placement arguments matches with or without them.
            ("new T(1)", &[2, 3, 4, 5, 7, 8, 13, 14]),
            ("new $T", &[9, 10, 11, 12, 16]),
        ],
    );
}

/// Only the pattern parser knows which names stand for metavariables.
#[test]
fn a_name_that_looks_like_a_placeholder_is_an_ordinary_template_argument() {
    let src =
        "void f() {\n  foo<int>(a);\n  foo<__octo_hole_x>(a);\n  foo<char>(__octo_hole_x);\n}\n";
    assert_each(
        LanguageId::Cpp,
        src,
        &[
            ("foo<__octo_hole_x>($X)", &[3]),
            ("foo<$T>(__octo_hole_x)", &[4]),
            ("foo<$T>($X)", &[2, 3, 4]),
        ],
    );
}

#[test]
fn c_assigned_names_are_the_declared_names() {
    let src = "void f() {\n  char *a = malloc(1);\n  free(a);\n}\nvoid g() {\n  int a[2] = {0};\n  free(a);\n}\nvoid h() {\n  int **a = malloc(1);\n  free(a);\n}\nvoid i() {\n  char *a = malloc(1);\n  free(*a);\n}\nvoid j() {\n  char &r = x;\n  free(r);\n}\n";
    assert_each(
        LanguageId::Cpp,
        src,
        &[
            ("$X = $V;\n...\nfree($X);", &[2, 6, 10, 18]),
            ("$X = malloc(...);\n...\nfree($X);", &[2, 10]),
            ("$T $X = malloc(...);\n...\nfree($X);", &[2, 10]),
            ("char *$X = malloc(...);\n...\nfree($X);", &[2]),
            ("char $X = malloc(...);", &[]),
        ],
    );
}

#[test]
fn a_go_receiver_is_not_a_parameter() {
    let src = "package m\n\nfunc (r R) e() {}\nfunc h(a int) {}\nfunc (r *R) f(w http.ResponseWriter, q *http.Request) {}\nfunc g(w http.ResponseWriter, q *http.Request) {}\nfunc i() {}\nfunc (R) j(x int) {}\nfunc k(a, b int) {}\nfunc (r *http.Request) l() {}\nfunc (r R) n(a int) int { return a }\n";
    assert_each(
        LanguageId::Go,
        src,
        &[
            ("func $F($X $T) { ... }", &[4]),
            ("func $F(...) { ... }", &[3, 4, 5, 6, 7, 8, 9, 10, 11]),
            ("func $F() { ... }", &[7]),
            ("func $F(..., $X *http.Request, ...) { ... }", &[5, 6]),
            ("func $F(..., $X $T, ...) { ... }", &[4, 5, 6, 8, 9, 11]),
            ("func $F($X $T, ...) { ... }", &[4, 6, 9]),
            ("func $F(..., $X int, ...) { ... }", &[4, 8, 9, 11]),
            ("func ($R $T) $F(...) { ... }", &[3, 5, 10, 11]),
            ("func $F($A, $B $T) { ... }", &[9]),
        ],
    );
    assert_lines(
        LanguageId::Go,
        "patterns:\n- pattern-inside: |\n    func $F(..., $X *http.Request, ...) {\n      ...\n    }\n- pattern: sink()",
        "package m\n\nfunc (r *http.Request) a() {\n\tsink()\n}\nfunc b(r *http.Request) {\n\tsink()\n}\nfunc (s S) c(r *http.Request) {\n\tsink()\n}\n",
        &[7, 10],
    );
}

#[test]
fn go_grouped_parameters_are_separate_parameters() {
    let src = "package m\n\nfunc a(event string, n int) {\n}\n\nfunc c(x, event string) {\n}\n\nfunc d(string) {\n}\n";
    assert_each(
        LanguageId::Go,
        src,
        &[
            ("func $H($A string, $B string) { ... }", &[6]),
            ("func $H(..., event string, ...) { ... }", &[3, 6]),
            ("func $H(..., $X string) { ... }", &[6]),
            ("func $H($A, $B) { ... }", &[]),
        ],
    );
    assert_lines(
        LanguageId::Go,
        &block("func $F(..., $X $T, ...) {\n  ...\n  sink($X)\n}"),
        "package m\n\nfunc a(x, y string) {\n\tsink(y)\n}\n\nfunc b(x, y string) {\n\tsink(z)\n}\n",
        &[3],
    );
}

#[test]
fn a_statement_in_a_sequence_matches_only_where_semgrep_looks() {
    assert_each(
        LanguageId::Python,
        "async def f0():\n    start()\n    sink(1)\nasync def f1():\n    start()\n    a[sink(1)]\nasync def f2():\n    start()\n    a[sink(1)] = 2\nasync def f3():\n    start()\n    a = sink(1)[0]\nasync def f4():\n    start()\n    a = a[1:sink(1)]\nasync def f5():\n    start()\n    sink(1).b\nasync def f6():\n    start()\n    x = sink(1).b()\nasync def f7():\n    start()\n    x = foo(a, k=sink(1))\nasync def f8():\n    start()\n    x = [sink(1)]\nasync def f9():\n    start()\n    x = {sink(1)}\nasync def f10():\n    start()\n    x = {\"a\": sink(1)}\nasync def f11():\n    start()\n    x = (sink(1), 2)\nasync def f12():\n    start()\n    x = -sink(1)\nasync def f13():\n    start()\n    x = not sink(1)\nasync def f14():\n    start()\n    x = 1 + foo(sink(1))\nasync def f15():\n    start()\n    x = sink(1) < b\nasync def f16():\n    start()\n    x = a < sink(1) < b\nasync def f17():\n    start()\n    x = lambda: sink(1)\nasync def f18():\n    start()\n    return sink(1)\nasync def f19():\n    start()\n    r = sink(1)\nasync def f20():\n    start()\n    raise sink(1)\nasync def f21():\n    start()\n    x = await sink(1)\nasync def f22():\n    start()\n    x = f\"{sink(1)}\"\nasync def f23():\n    start()\n    a += sink(1)\n",
        &[(
            "start()\n...\nsink($X)",
            &[
                2, 17, 20, 23, 26, 29, 32, 35, 38, 41, 44, 47, 56, 59, 65, 68, 71,
            ],
        )],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f0() {\n	start()\n	sink(1)\n}\nfunc f1() {\n	start()\n	x = a[sink(1)]\n}\nfunc f2() {\n	start()\n	_ = T{A: sink(1)}\n}\nfunc f3() {\n	start()\n	_ = []int{sink(1)}\n}\nfunc f4() {\n	start()\n	x = *sink(1)\n}\nfunc f5() {\n	start()\n	x = &T{sink(1)}\n}\nfunc f6() {\n	start()\n	x = sink(1)[0]\n}\nfunc f7() {\n	start()\n	x = sink(1)[1:2]\n}\nfunc f8() {\n	start()\n	x = <-sink(1)\n}\nfunc f9() {\n	start()\n	x = []T{{A: sink(1)}}\n}\nfunc f10() {\n	start()\n	if x := sink(1); x {}\n}\nfunc f11() {\n	start()\n	switch x := sink(1); x {}\n}\nfunc f12() {\n	start()\n	if x == sink(1) {}\n}\nfunc f13() {\n	start()\n	x = -sink(1)\n}\nfunc f14() {\n	start()\n	x := foo(sink(1))\n}\nfunc f15() {\n	start()\n	return sink(1)\n}\nfunc f16() {\n	start()\n	go sink(1)\n}\nfunc f17() {\n	start()\n	defer sink(1)\n}\n",
        &[("start()\n...\nsink($X)", &[4, 44, 48, 56, 60, 64])],
    );
    assert_each(
        LanguageId::C,
        "void f0() {\n  start();\n  sink(1);\n}\nvoid f1() {\n  start();\n  x = a[sink(1)];\n}\nvoid f2() {\n  start();\n  x = *sink(1);\n}\nvoid f3() {\n  start();\n  x = &sink(1);\n}\nvoid f4() {\n  start();\n  x = sink(1)->b;\n}\nvoid f5() {\n  start();\n  x = sink(1)[0];\n}\nvoid f6() {\n  start();\n  x = sink(1), 2;\n}\nvoid f7() {\n  start();\n  x = sink(1).b;\n}\nvoid f8() {\n  start();\n  x = (char *)sink(1);\n}\nvoid f9() {\n  start();\n  label: sink(1);\n}\nvoid f10() {\n  start();\n  case_: sink(1);\n}\nvoid f11() {\n  start();\n  return sink(1);\n}\nvoid f12() {\n  start();\n  r = sink(1);\n}\nvoid f13() {\n  start();\n  int y = foo(sink(1));\n}\nvoid f14() {\n  start();\n  int y[] = {sink(1)};\n}\nvoid f15() {\n  start();\n  x = -sink(1);\n}\n",
        &[(
            "start();\n...\nsink($X);",
            &[2, 30, 34, 38, 42, 46, 50, 54, 58, 62],
        )],
    );
    assert_each(
        LanguageId::Cpp,
        "void f0() {\n  start();\n  sink(1);\n}\nvoid f1() {\n  start();\n  x = a[sink(1)];\n}\nvoid f2() {\n  start();\n  x = *sink(1);\n}\nvoid f3() {\n  start();\n  x = &sink(1);\n}\nvoid f4() {\n  start();\n  x = sink(1)->b;\n}\nvoid f5() {\n  start();\n  x = sink(1)[0];\n}\nvoid f6() {\n  start();\n  x = sink(1), 2;\n}\nvoid f7() {\n  start();\n  x = sink(1).b;\n}\nvoid f8() {\n  start();\n  x = (char *)sink(1);\n}\nvoid f9() {\n  start();\n  label: sink(1);\n}\nvoid f10() {\n  start();\n  case_: sink(1);\n}\nvoid f11() {\n  start();\n  return sink(1);\n}\nvoid f12() {\n  start();\n  r = sink(1);\n}\nvoid f13() {\n  start();\n  int y = foo(sink(1));\n}\nvoid f14() {\n  start();\n  int y[] = {sink(1)};\n}\nvoid f15() {\n  start();\n  x = -sink(1);\n}\nvoid f16() {\n  start();\n  throw sink(1);\n}\nvoid f17() {\n  start();\n  std::string x(sink(1));\n}\nvoid f18() {\n  start();\n  std::string x{sink(1)};\n}\nvoid f19() {\n  start();\n  Foo x(a, sink(1));\n}\nvoid f20() {\n  start();\n  std::vector<int> v{sink(1), 2};\n}\nvoid f21() {\n  start();\n  new Foo(sink(1));\n}\nvoid f22() {\n  start();\n  return new Foo(sink(1));\n}\nvoid f23() {\n  start();\n  auto p = new Foo(sink(1));\n}\nvoid f24() {\n  start();\n  x = sink(1)->y();\n}\n",
        &[(
            "start();\n...\nsink($X);",
            &[
                2, 30, 34, 38, 42, 46, 50, 54, 58, 62, 66, 70, 74, 78, 82, 90, 94,
            ],
        )],
    );
}

#[test]
fn statement_patterns_look_through_labels_and_go_initializers() {
    for (language, source, pattern) in [
        (
            LanguageId::Go,
            "package m\n\nfunc f() {\n\tstart()\n\tif x := sink(1); x {}\n}\n",
            "start()\n...\n$X := sink($Y)",
        ),
        (
            LanguageId::Go,
            "package m\n\nfunc f() {\n\tstart()\n\tswitch x := sink(1); x {}\n}\n",
            "start()\n...\n$X := sink($Y)",
        ),
        (
            LanguageId::Go,
            "package m\n\nfunc f() {\n\tstart()\nL:\n\tx = sink(1)\n}\n",
            "start()\n...\nx = sink($X)",
        ),
        (
            LanguageId::C,
            "void f() {\n  start();\n  label: x = sink(1);\n}\n",
            "start();\n...\nx = sink(1);",
        ),
        (
            LanguageId::C,
            "void f() {\n  start();\n  L: return sink(1);\n}\n",
            "start();\n...\nreturn sink($X);",
        ),
    ] {
        let expected = source[..source.find("start").unwrap()]
            .matches('\n')
            .count() as u32
            + 1;
        assert_lines(language, &block(pattern), source, &[expected]);
    }
}

#[test]
fn returned_and_declared_values_are_searched_throughout() {
    assert_each(
        LanguageId::Python,
        "def f0():\n    start()\n    return x[sink(1)]\ndef f1():\n    start()\n    return sink(1)[0]\ndef f2():\n    start()\n    return lambda: sink(1)\ndef f3():\n    start()\n    return [sink(1) for i in x]\ndef f4():\n    start()\n    return sink(1) if x else 0\ndef f5():\n    start()\n    return a < sink(1) < b\ndef f6():\n    start()\n    return f(a[sink(1)])\ndef f7():\n    start()\n    x: int = a[sink(1)]\ndef f8():\n    start()\n    x = f(a[sink(1)])\ndef f9():\n    start()\n    f(a[sink(1)])\ndef f10():\n    start()\n    x += a[sink(1)]\ndef f11():\n    start()\n    x = y = a[sink(1)]\ndef f12():\n    start()\n    yield a[sink(1)]\n",
        &[("start()\n...\nsink($X)", &[2, 5, 8, 11, 14, 17, 20, 23])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f0() {\n\tstart()\n\treturn *sink(1)\n}\nfunc f1() {\n\tstart()\n\treturn a[sink(1)]\n}\nfunc f2() {\n\tstart()\n\treturn T{A: sink(1)}\n}\nfunc f3() {\n\tstart()\n\treturn sink(1)[0]\n}\nfunc f4() {\n\tstart()\n\treturn <-sink(1)\n}\nfunc f5() {\n\tstart()\n\treturn 1, a[sink(1)]\n}\nfunc f6() {\n\tstart()\n\tvar x = a[sink(1)]\n}\nfunc f7() {\n\tstart()\n\tvar y = T{A: sink(1)}\n}\nfunc f8() {\n\tstart()\n\tx := *sink(1)\n}\nfunc f9() {\n\tstart()\n\tx += a[sink(1)]\n}\nfunc f10() {\n\tstart()\n\tx = f(T{A: sink(1)})\n}\nfunc f11() {\n\tstart()\n\tf(a[sink(1)])\n}\nfunc f12() {\n\tstart()\n\tswitch t := sink(1).(type) {}\n}\n",
        &[("start()\n...\nsink($X)", &[4, 8, 12, 16, 20, 24, 28, 32])],
    );
    assert_each(
        LanguageId::C,
        "void f0() {\n  start();\n  return *sink(1);\n}\nvoid f1() {\n  start();\n  return a[sink(1)];\n}\nvoid f2() {\n  start();\n  return sink(1)->b;\n}\nvoid f3() {\n  start();\n  return (sink(1), 2);\n}\nvoid f4() {\n  start();\n  int y = *sink(1);\n}\nvoid f5() {\n  start();\n  int y = a[sink(1)];\n}\nvoid f6() {\n  start();\n  int y = x ? sink(1) : 0;\n}\nvoid f7() {\n  start();\n  int y[] = {a[sink(1)]};\n}\nvoid f8() {\n  start();\n  int y = f(a[sink(1)]);\n}\nvoid f9() {\n  start();\n  return z = a[sink(1)];\n}\nvoid f10() {\n  start();\n  x = *sink(1);\n}\nvoid f11() {\n  start();\n  x = f(a[sink(1)]);\n}\nvoid f12() {\n  start();\n  f(a[sink(1)]);\n}\nvoid f13() {\n  start();\n  x += *sink(1);\n}\nvoid f14() {\n  start();\n  x = z = a[sink(1)];\n}\nvoid f15() {\n  start();\n  if (sink(1)) {}\n}\n",
        &[(
            "start();\n...\nsink($X);",
            &[2, 6, 10, 14, 18, 22, 26, 30, 34, 38],
        )],
    );
    assert_each(
        LanguageId::Cpp,
        "void f0() {\n  start();\n  return new Foo(a[sink(1)]);\n}\nvoid f1() {\n  start();\n  auto p = new Foo(*sink(1));\n}\nvoid f2() {\n  start();\n  Foo y{*sink(1)};\n}\nvoid f3() {\n  start();\n  return x ? sink(1) : 0;\n}\nvoid f4() {\n  start();\n  Foo y(a[sink(1)]);\n}\nvoid f5() {\n  start();\n  throw a[sink(1)];\n}\nvoid f6() {\n  start();\n  delete *sink(1);\n}\nvoid f7() {\n  start();\n  x = sink(1) ? 1 : 2;\n}\n",
        &[("start();\n...\nsink($X);", &[2, 6, 10, 14])],
    );
}

#[test]
fn a_typed_go_var_is_searched_throughout() {
    assert_lines(
        LanguageId::Go,
        &block("start()\n...\nsink($X)"),
        "package m\n\nfunc f() {\n\tstart()\n\tvar y int = *sink(1)\n}\n",
        &[4],
    );
}

#[test]
fn keyword_arguments_leave_nothing_over_without_a_trailing_ellipsis() {
    let src = "f(x, shell=True, y=1)\nf(x, shell=True)\nf(shell=True)\nf(shell=True, x=1)\nf(y=1, shell=True)\nf(x, y=1, shell=True)\nf(shell=True, a)\nf(x, shell=False)\nf(a, b, shell=True, check=True, y=1)\nf(check=True, shell=True)\nf(shell=True, check=True)\n";
    assert_each(
        LanguageId::Python,
        src,
        &[
            ("f(..., shell=True)", &[2, 3, 5, 6, 10]),
            ("f(..., shell=True, ...)", &[1, 2, 3, 4, 5, 6, 7, 9, 10, 11]),
            ("f(shell=True)", &[3]),
            ("f($X, shell=True)", &[2]),
            ("f($X, shell=True, ...)", &[1, 2, 6, 9]),
            ("f($X, ..., shell=True)", &[2, 6]),
            ("f(..., shell=True, check=True)", &[10, 11]),
            ("f(..., check=True, ..., shell=True)", &[10, 11]),
            ("f(shell=True, check=True)", &[10, 11]),
            ("f(x, ..., y=$Y)", &[1]),
            ("f(..., y=$Y, shell=$S)", &[1, 5, 6]),
            ("f(..., shell=True, $X)", &[2, 7]),
            ("f(..., $X, shell=True)", &[2]),
            ("f(..., $X)", &[7]),
        ],
    );
}

#[test]
fn either_branches_may_use_a_metavariable_as_string_or_code_independently() {
    let src = "foo(\"a\")\nbar(b)\nfoo(c)\nbar(\"d\")\nfoo(\"b\")\nbar(x, \"x\")\nbaz(1)\n";
    for formula in [
        "pattern-either:\n- pattern: foo(\"$X\")\n- pattern: bar($X)",
        "pattern-either:\n- patterns:\n  - pattern: foo(\"$X\")\n- pattern: bar($X)",
        "patterns:\n- pattern-either:\n  - pattern: foo(\"$X\")\n  - pattern: bar($X)\n- focus-metavariable: $X",
    ] {
        assert_lines(LanguageId::Python, formula, src, &[1, 2, 4, 5]);
    }
}

#[test]
fn python_statement_forms_match_as_semgrep_does() {
    assert_each(
        LanguageId::Python,
        "a = lambda x: 1\nb = lambda: 2\nc = lambda x, y: 3\nd = lambda v: v + 1\n",
        &[("lambda $X: ...", &[1, 4]), ("lambda $X: $E", &[1, 4])],
    );
    assert_each(
        LanguageId::Python,
        "a = lambda x, y: 1\nb = lambda x: 2\nc = lambda y, x: 3\n",
        &[("lambda x, y: ...", &[1])],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\nexcept ValueError:\n    h()\n\ntry:\n    g()\nexcept KeyError:\n    h()\nexcept ValueError:\n    i()\n\ntry:\n    g()\nexcept ValueError as e:\n    h()\nfinally:\n    z()\n\ntry:\n    g()\nexcept:\n    h()\n\ntry:\n    g()\nexcept (A, B):\n    h()\nelse:\n    k()\n",
        &[
            ("try:\n    ...\nexcept $E:\n    ...", &[1, 6]),
            ("try:\n    ...\nexcept ValueError:\n    ...", &[1, 6]),
            ("try:\n    ...\nexcept:\n    ...", &[20]),
            ("try:\n    ...\nexcept $E as $N:\n    ...", &[]),
            ("try:\n    ...\nfinally:\n    ...", &[13]),
            ("try:\n    ...\nexcept ...:\n    ...", &[1, 6, 20]),
            (
                "try:\n    ...\nexcept KeyError:\n    ...\nexcept ValueError:\n    ...",
                &[6],
            ),
        ],
    );
    assert_each(
        LanguageId::Python,
        "with open(a) as f:\n    g()\nwith open(a) as f, open(b) as h:\n    g()\nwith lock:\n    g()\nwith x, open(a):\n    g()\nasync def t():\n    async with open(a) as f:\n        g()\n",
        &[
            ("with open($P) as $F:\n    ...", &[1, 3, 10]),
            ("with open($P) as $F, open($Q) as $G:\n    ...", &[3]),
            ("with open($P):\n    ...", &[7]),
            ("with $X:\n    ...", &[1, 3, 5, 7, 10]),
            ("with x, open(a):\n    ...", &[7]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "match v:\n    case 1:\n        g()\nmatch w:\n    case \"a\":\n        h()\n    case _:\n        g()\n",
        &[
            ("match $X:\n    case 1:\n        ...", &[1]),
            ("match v:\n    case $P:\n        ...", &[1]),
            ("match $X:\n    case _:\n        g()", &[4]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "while a:\n    g()\nelse:\n    h()\nwhile a:\n    g()\nfor i in x:\n    g()\nelse:\n    h()\nfor i in x:\n    g()\n",
        &[
            ("while $C:\n    ...\nelse:\n    ...", &[1]),
            ("while $C:\n    ...", &[1, 5]),
            ("for $I in $X:\n    ...", &[7, 11]),
            ("for $I in $X:\n    ...\nelse:\n    ...", &[7]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "x = 1\ny: int = 2\nz: str\nw += 3\n",
        &[
            ("$X = $V", &[1, 2]),
            ("$X = 2", &[2]),
            ("$X: int = $V", &[2]),
            ("$X: $T = $V", &[2]),
            ("$X: $T", &[3]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "def a(x=1):\n    pass\ndef b(x: int = 1):\n    pass\ndef c(y=1):\n    pass\ndef d(x: str):\n    pass\ndef e(x):\n    pass\n",
        &[
            ("def $F($X=$D):\n    ...", &[1, 3, 5]),
            ("def $F(x=1):\n    ...", &[1, 3]),
            ("def $F($X: int = $D):\n    ...", &[3]),
            ("def $F($X: $T):\n    ...", &[3, 7]),
            ("def $F($X):\n    ...", &[1, 3, 5, 7, 9]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "a = [i for i in x]\nb = [1, 2]\nc = {i for i in x}\nd = {i: 1 for i in x}\ne = (i for i in x)\nf = {1, 2}\ng = {1: 2}\nh = []\n",
        &[
            ("[...]", &[1, 2, 8]),
            ("{...}", &[3, 4, 6, 7]),
            ("$X = [...]", &[1, 2, 8]),
            ("[$Y for $Y in $Z]", &[1]),
            ("[... for ... in $Z]", &[1]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "if a:\n    g()\nelif b:\n    h()\nif b:\n    h()\nif a:\n    g()\nelse:\n    if b:\n        h()\n",
        &[
            ("if b:\n    ...", &[3, 5, 10]),
            ("if $C:\n    h()", &[3, 5, 10]),
            ("if b:\n    h()", &[3, 5, 10]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "@x\ndef a():\n    pass\n@x()\ndef b():\n    pass\n@x(1)\ndef c():\n    pass\n@y\ndef d():\n    pass\n@m.x\ndef e():\n    pass\n",
        &[
            ("@x\ndef $F(...):\n    ...", &[1, 4]),
            ("@x(...)\ndef $F(...):\n    ...", &[1, 4, 7]),
            ("@x()\ndef $F(...):\n    ...", &[1, 4]),
            ("@$D\ndef $F(...):\n    ...", &[1, 4, 10, 13]),
            ("@$D(...)\ndef $F(...):\n    ...", &[1, 4, 7, 10, 13]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "def f():\n    return\ndef g():\n    return 1\ndef h():\n    return None\ndef i():\n    return 1, 2\n",
        &[
            ("return ...", &[2, 4, 6, 8]),
            ("return $X", &[4, 6, 8]),
            ("return", &[2]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "x = 1\nfoo(x)\ny = foo(x)\nz += x\nif x == 2: pass\nf(k=x)\n",
        &[
            ("... = x", &[]),
            ("... = foo(...)", &[3]),
            ("$A = ...", &[1, 3]),
            ("... == 2", &[5]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\n    h()\nexcept E:\n    pass\nif c:\n    g()\n    h()\nfor i in x:\n    g()\n    h()\n",
        &[
            ("if c:\n    ...\n    g()", &[6]),
            ("if c:\n    g()\n    ...", &[6]),
            ("if c:\n    g()", &[]),
            ("if c:\n    h()", &[]),
            ("if c:\n    ...\n    h()", &[6]),
            ("for i in x:\n    g()", &[]),
            ("for i in x:\n    ...\n    g()", &[9]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "x = 1\nfoo()\nreturn_ = 2\nif a:\n    b\npass\n",
        &[("if a:\n    $S", &[4]), ("x = 1\n$S", &[1])],
    );
    assert_each(
        LanguageId::Python,
        "def f():\n    a = 1\n    b = 2\ndef f():\n    a = 1\n    g()\ndef f():\n    a = 1\n    if x:\n        pass\ndef f():\n    a = 1\n    return 2\ndef f():\n    a = 1\n    pass\n",
        &[("def f():\n    a = 1\n    $S", &[1, 4, 7, 11, 14])],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\nexcept A:\n    h()\nexcept B:\n    i()\ntry:\n    g()\nexcept A:\n    h()\nfinally:\n    z()\ntry:\n    g()\nexcept A:\n    h()\nelse:\n    z()\ntry:\n    g()\nexcept A as e:\n    h()\ntry:\n    g()\n    k()\nexcept A:\n    h()\n    j()\ntry:\n    g()\nfinally:\n    z()\n",
        &[
            ("try:\n    ...\nexcept A:\n    ...", &[1, 23]),
            ("try:\n    ...\nexcept B:\n    ...", &[1]),
            (
                "try:\n    ...\nexcept B:\n    ...\nexcept A:\n    ...",
                &[1],
            ),
            ("try:\n    ...\nexcept A:\n    ...\nfinally:\n    ...", &[7]),
            ("try:\n    ...\nexcept A:\n    ...\nelse:\n    ...", &[13]),
            ("try:\n    ...\nexcept A as $E:\n    ...", &[19]),
            ("try:\n    ...\nexcept A:\n    h()", &[1]),
            ("try:\n    ...\nexcept A:\n    j()", &[]),
            ("try:\n    g()\nexcept A:\n    ...", &[1]),
            ("try:\n    ...\nfinally:\n    z()", &[7, 29]),
            ("try:\n    ...\nexcept $E:\n    h()", &[1]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\nexcept (A, Exception) as e:\n    pass\ntry:\n    g()\nexcept Exception as e:\n    pass\ntry:\n    g()\nexcept Exception as e:\n    h()\n    pass\n",
        &[("try:\n    ...\nexcept Exception as $E:\n    pass", &[5])],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\nexcept Exception as e:\n    pass\ntry:\n    g()\nexcept (A, Exception):\n    pass\ntry:\n    g()\nexcept Exception:\n    pass\n",
        &[("try:\n    ...\nexcept Exception:\n    ...", &[9])],
    );
    assert_each(
        LanguageId::Python,
        "with a() as x, b() as y:\n    g()\nwith b() as y, a() as x:\n    g()\nwith a() as x, c(), b() as y:\n    g()\nwith a() as x:\n    with b() as y:\n        g()\nasync with a() as x:\n    g()\n",
        &[
            // Semgrep also reports line 7, two `with` statements nested by hand: a known
            // limit.
            ("with a() as $X, b() as $Y:\n    ...", &[1]),
            ("with b() as $Y, a() as $X:\n    ...", &[3]),
            ("with b() as $Y:\n    ...", &[1, 3, 5, 8]),
            ("with $E as $N:\n    ...", &[1, 3, 5, 7, 8, 10]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "match v:\n    case 1:\n        g()\n    case \"a\":\n        h()\nmatch v:\n    case x if x > 0:\n        g()\n    case [a, b]:\n        h()\n    case Foo(x=1):\n        k()\n    case _:\n        g()\n",
        &[
            ("match $V:\n    case 1:\n        ...", &[1]),
            ("match $V:\n    case \"a\":\n        ...", &[1]),
            (
                "match $V:\n    case 1:\n        ...\n    case \"a\":\n        ...",
                &[1],
            ),
            (
                "match $V:\n    case \"a\":\n        ...\n    case 1:\n        ...",
                &[1],
            ),
            ("match $V:\n    case $P:\n        g()", &[1, 6]),
            ("match $V:\n    case $P:\n        ...", &[1, 6]),
            ("match $V:\n    case _:\n        ...", &[6]),
            ("match $V:\n    case [a, b]:\n        ...", &[6]),
            ("match $V:\n    case Foo(x=1):\n        ...", &[6]),
            ("match $V:\n    case 2:\n        ...", &[]),
            ("match v:\n    case 1:\n        h()", &[]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "if a:\n    g()\nelif b:\n    h()\nelse:\n    k()\nif a:\n    g()\nelif b:\n    h()\nelif c:\n    i()\n",
        &[
            ("if b:\n    ...", &[3, 9]),
            ("if b:\n    ...\nelse:\n    ...", &[3, 9]),
            ("if b:\n    h()\nelse:\n    k()", &[3]),
            ("if c:\n    ...", &[11]),
            ("if b:\n    ...\nelif c:\n    ...", &[9]),
            ("if $C:\n    ...\nelse:\n    ...", &[1, 3, 7, 9]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "if c:\n    g()\n    h()\nif c:\n    h()\n    g()\nif c:\n    x()\n    g()\n    y()\n",
        &[
            ("if c:\n    g()\n    ...", &[1]),
            ("if c:\n    ...\n    g()", &[1, 4, 7]),
            ("if c:\n    ...\n    g()\n    ...", &[1, 4, 7]),
            ("if c:\n    g()\n    ...\n    h()", &[1]),
            ("if c:\n    x()\n    ...\n    y()", &[7]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "def f():\n    a()\n    b()\ndef f():\n    b()\n    a()\ndef f():\n    x = 1\n    a()\n    c()\n",
        &[
            ("def f():\n    ...\n    a()", &[1, 4, 7]),
            ("def f():\n    a()\n    ...", &[1]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "f = lambda: 1\ng = lambda x: x\nh = lambda x, y: x\ni = lambda *a: 1\n",
        &[
            ("lambda: ...", &[1]),
            ("lambda $X: ...", &[2]),
            ("lambda $X, $Y: ...", &[3]),
            ("lambda *$A: ...", &[4]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "a = [i for i in x]\nfoo([])\nfoo([i for i in x])\nfoo({k: 1 for k in x})\nfoo((i for i in x))\nfoo(i for i in x)\n",
        &[
            ("foo([...])", &[2, 3, 6]),
            ("foo({...})", &[4]),
            ("[$X for $X in x]", &[1, 3, 6]),
            ("{$X for $X in x}", &[]),
            ("($X for $X in x)", &[5]),
            ("{$K: 1 for $K in x}", &[4]),
            ("foo($X for $X in x)", &[3, 6]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "try:\n    g()\nexcept A as e:\n    h()\ntry:\n    g()\nexcept:\n    h()\ntry:\n    g()\nexcept (A, B) as e:\n    h()\n",
        &[("try:\n    ...\nexcept ...:\n    ...", &[1, 5, 9])],
    );
    assert_each(
        LanguageId::Python,
        "match v:\n    case x if x > 0:\n        g()\nmatch v:\n    case x:\n        g()\nmatch v:\n    case 1 if a:\n        g()\n",
        &[
            ("match $V:\n    case x:\n        ...", &[1, 4]),
            ("match $V:\n    case x if x > 0:\n        ...", &[1, 4]),
            ("match $V:\n    case $P:\n        ...", &[1, 4, 7]),
            ("match $V:\n    case $P if $C:\n        ...", &[1, 4, 7]),
            ("match $V:\n    case 1:\n        ...", &[7]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "a = lambda x=1: 1\nb = lambda x, y=1: 1\n",
        &[("lambda x: ...", &[1])],
    );
    assert_each(
        LanguageId::Python,
        "a = lambda x=1: 1\nb = lambda x, y=1: 1\nc = lambda *, x: 1\n",
        &[("lambda $X: ...", &[1])],
    );
    assert_each(
        LanguageId::Python,
        "def a(x):\n    pass\ndef b(*, x):\n    pass\ndef c(x, /):\n    pass\n",
        &[("def $F($X):\n    ...", &[1])],
    );
    assert_lines(
        LanguageId::Python,
        "patterns:\n- pattern: $S\n- pattern-inside: \"if a:\\n    ...\\n\"",
        "x = 1\nfoo()\nreturn_ = 2\nif a:\n    b\npass\n",
        &[4, 5],
    );
    assert_lines(
        LanguageId::Python,
        "patterns:\n- pattern-inside: \"if b:\\n    ...\\n\"\n- pattern: $F()",
        "if a:\n    g()\nelif b:\n    h()\nelse:\n    k()\nif a:\n    g()\nelif b:\n    h()\nelif c:\n    i()\n",
        &[4, 6, 10, 12],
    );
}

#[test]
fn go_statement_forms_match_as_semgrep_does() {
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc a() error { return nil }\nfunc b() (int, error) { return 0, nil }\nfunc c() (int, string, error) { return 0, \"\", nil }\nfunc d() (error, int) { return nil, 0 }\nfunc e() (n int, err error) { return }\nfunc f() int { return 0 }\nfunc g() {}\nfunc h() (error) { return nil }\n",
        &[
            ("func $F(...) (..., error) { ... }", &[4, 5, 7]),
            ("func $F(...) error { ... }", &[3, 10]),
            ("func $F(...) (error) { ... }", &[3, 10]),
            ("func $F(...) (int, error) { ... }", &[4, 7]),
            ("func $F(...) ($A, error) { ... }", &[4, 7]),
            ("func $F(...) ($A, $B) { ... }", &[4, 6, 7]),
            ("func $F(...) (error, ...) { ... }", &[6]),
            ("func $F(...) (...) { ... }", &[4, 5, 6, 7]),
            ("func $F(...) (..., $E, ...) { ... }", &[4, 5, 6, 7]),
            ("func $F(...) $R { ... }", &[3, 4, 5, 6, 7, 8, 10]),
            ("func $F(...) (n int, err error) { ... }", &[4, 7]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tfor i := 0; i < n; i++ {\n\t\tg()\n\t}\n\tfor j := 1; j < n; j++ {\n\t}\n\tfor i := 0; ; {\n\t}\n\tfor x {\n\t}\n\tfor {\n\t}\n\tfor _, v := range xs {\n\t}\n\tfor k := range xs {\n\t}\n\tfor i = 0; i < 10; i += 2 {\n\t}\n}\n",
        &[
            ("for $I := 0; $I < $N; $I++ { ... }", &[4]),
            ("for $I := 0; ...; ... { ... }", &[4]),
            ("for ... { ... }", &[4, 7, 9, 11, 13, 15, 17, 19]),
            ("for $X { ... }", &[11]),
            ("for $I := $A; $C; $P { ... }", &[4, 7]),
            ("for ...; $I < $N; ... { ... }", &[4, 7, 19]),
            ("for $K := range $X { ... }", &[17]),
            ("for $K, $V := range $X { ... }", &[15]),
            ("for ...; ...; ... { ... }", &[4, 7, 19]),
            ("for $I := range $X { ... }", &[17]),
            ("for _, $V := range $X { ... }", &[15]),
            ("for range $X { ... }", &[]),
            ("for ; ; { ... }", &[13]),
            ("for { ... }", &[13]),
            ("for $I = 0; $I < 10; $I += $S { ... }", &[19]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\t_ = T{InsecureSkipVerify: true}\n\t_ = &tls.Config{MinVersion: 1, InsecureSkipVerify: true}\n\t_ = map[string]int{\"InsecureSkipVerify\": 1}\n\tx.InsecureSkipVerify = true\n\t_ = T{A: 1, B: T{InsecureSkipVerify: true}}\n\t_ = []T{{InsecureSkipVerify: true}}\n\t_ = map[string]bool{\"a\": true}\n}\n",
        &[
            ("InsecureSkipVerify: true", &[4, 5, 8, 9]),
            ("InsecureSkipVerify: $V", &[4, 5, 8, 9]),
            ("$K: true", &[4, 5, 8, 9]),
            ("T{..., InsecureSkipVerify: true, ...}", &[4, 8]),
            ("T{$K: true}", &[4, 8]),
            ("T{InsecureSkipVerify: true}", &[4, 8]),
            ("T{..., $K: $V, ...}", &[4, 8]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tif a {\n\t\tx := 1\n\t}\n\tif b {\n\t\treturn\n\t}\n\tif c {\n\t\tg()\n\t}\n\tif d {\n\t\tfor {}\n\t}\n}\n",
        &[("if $C {\n  $S\n}", &[4, 7, 10, 13])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc a() { return }\nfunc b() int { return 1 }\nfunc c() (int, int) { return 1, 2 }\n",
        &[("return ...", &[3, 4, 5])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\ty = x\n\tz := x\n}\n",
        &[("... = x", &[4, 5])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tif c {\n\t\tg()\n\t\th()\n\t}\n\tif c {\n\t\th()\n\t\tg()\n\t}\n}\n",
        &[
            ("if c {\n  ...\n  g()\n}", &[4, 8]),
            ("if c {\n  h()\n  ...\n}", &[8]),
            ("if c {\n  g()\n}", &[]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tswitch a {\n\tcase 1:\n\t\tg()\n\t}\n\tswitch a {\n\tcase 2:\n\t\th()\n\tcase 1:\n\t\tg()\n\t\tk()\n\tdefault:\n\t}\n\tswitch a := b.(type) {\n\tcase int:\n\t\tg()\n\t}\n\tselect {\n\tcase <-c:\n\t\tg()\n\t}\n}\n",
        &[
            ("switch $X {\ncase $Y:\n  ...\n}", &[4, 8, 16]),
            ("switch $X {\ncase 1:\n  ...\n}", &[4, 8]),
            ("switch $X {\ncase 1:\n  g()\n}", &[4]),
            ("switch $X {\ndefault:\n  ...\n}", &[8]),
            ("select {\ncase <-$C:\n  ...\n}", &[20]),
            ("switch $X := $Y.(type) {\ncase $T:\n  ...\n}", &[16]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\ti = 1\n\tif i = 0; i < n {\n\t}\n\tif i := 0; i < n {\n\t}\n\tif ok {\n\t}\n\tswitch i = 0; i {\n\t}\n}\n",
        &[
            ("if $I; $C {\n  ...\n}", &[5, 7]),
            ("if $I := 0; $C {\n  ...\n}", &[7]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tbreak L\n\tcontinue M\n\tgoto N\n\tbreak\n}\n",
        &[("break $L", &[4]), ("continue $L", &[5]), ("goto $L", &[6])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc a() error {\n\tx := func() (int, error) { return 0, nil }\n\ty := func() error { return nil }\n\tz := func(a int) {}\n}\n",
        &[("func(...) (..., error) { ... }", &[4])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\ta := T{InsecureSkipVerify: true}\n\tb := map[string]bool{InsecureSkipVerify: true}\n\tc := map[string]bool{\"InsecureSkipVerify\": true}\nx:\n\ttrue()\n}\n",
        &[("InsecureSkipVerify: true", &[4, 5]), ("$K: true", &[4, 5])],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tx = 1\n\ty := 1\n\tvar z = 1\n\tvar w int = 1\n\ta, b = 1, 2\n\tfor i = 0; i < 3; i++ {\n\t}\n\tfor j := 0; j < 3; j++ {\n\t}\n\tif v = 1; v {\n\t}\n}\n",
        &[
            ("$X := 1", &[5]),
            ("for $I := 0; $I < 3; $I++ { ... }", &[11]),
            ("for $I = 0; $I < 3; $I++ { ... }", &[9, 11]),
            ("if $X := 1; $X { ... }", &[]),
        ],
    );
    assert_lines(
        LanguageId::Go,
        "patterns:\n- pattern-inside: tls.Config{...}\n- pattern: 'InsecureSkipVerify: true'",
        "package m\n\nfunc f() {\n\t_ = T{InsecureSkipVerify: true}\n\t_ = &tls.Config{MinVersion: 1, InsecureSkipVerify: true}\n\t_ = map[string]int{\"InsecureSkipVerify\": 1}\n\tx.InsecureSkipVerify = true\n\t_ = T{A: 1, B: T{InsecureSkipVerify: true}}\n\t_ = []T{{InsecureSkipVerify: true}}\n\t_ = map[string]bool{\"a\": true}\n}\n",
        &[5],
    );
    assert_lines(
        LanguageId::Go,
        "patterns:\n- pattern-inside: $T{...}\n- pattern: 'InsecureSkipVerify: $V'\n- pattern-not: 'InsecureSkipVerify: false'",
        "package m\n\nfunc f() {\n\t_ = T{InsecureSkipVerify: true}\n\t_ = &tls.Config{MinVersion: 1, InsecureSkipVerify: true}\n\t_ = map[string]int{\"InsecureSkipVerify\": 1}\n\tx.InsecureSkipVerify = true\n\t_ = T{A: 1, B: T{InsecureSkipVerify: true}}\n\t_ = []T{{InsecureSkipVerify: true}}\n\t_ = map[string]bool{\"a\": true}\n}\n",
        &[4, 5, 8, 9],
    );
}

/// OpenGrep reports the same, and `case v = <-b` for `:=` as well. Semgrep also reports a `switch`
/// for a `select`.
#[test]
fn go_select_and_channel_patterns_match() {
    let code = "\
package m

func f() {
	select {
	case <-a:
		g()
	}
	select {
	case v := <-b:
		g(v)
	case <-a:
		g()
		h()
	case c <- 1:
	default:
	}
	select {
	case v, ok := <-a:
	case v = <-b:
	}
	switch {
	case a:
	default:
	}
	v = <-a
	c <- 2
	select {}
}
";
    assert_each(
        LanguageId::Go,
        code,
        &[
            ("select {\ncase <-a:\n  ...\n}", &[4, 8]),
            ("select {\ncase <-$C:\n  g()\n}", &[4]),
            (
                "select {\ncase <-a:\n  ...\ncase $V := <-b:\n  ...\n}",
                &[8],
            ),
            ("select {\ncase $V := <-$C:\n  ...\n}", &[8]),
            ("select {\ncase $V, $OK := <-$C:\n  ...\n}", &[17]),
            ("select {\ncase c <- $X:\n  ...\n}", &[8]),
            ("select {\ncase $X:\n  ...\n}", &[4, 8, 17]),
            ("select {\ndefault:\n  ...\n}", &[8]),
            ("switch {\ncase $X:\n  ...\n}", &[21]),
            ("switch {\ndefault:\n  ...\n}", &[21]),
            ("$X <- $Y", &[14, 26]),
            ("<-$X", &[5, 9, 11, 18, 19, 25]),
            ("$V, $OK = <-$C", &[18]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tselect {\n\tcase <-a:\n\t\tg()\n\t}\n\tselect {\n\tcase <-a:\n\t\tg()\n\tcase <-b:\n\t\th()\n\t}\n}\n",
        &[("select {\ncase <-$C:\n  g()\n}", &[4, 8])],
    );
}

#[test]
fn c_and_cpp_statement_forms_match_as_semgrep_does() {
    assert_each(
        LanguageId::C,
        "int a(void);\nint *b(int x);\nstatic void c(char *s);\nint d(int x) { return x; }\nint e = 1;\nvoid f(void);\nextern int g(int);\n",
        &[
            ("$T $F(...);", &[1, 2, 3, 6, 7]),
            ("int $F(...);", &[1, 7]),
            ("void $F(...);", &[3, 6]),
            ("$T *$F(...);", &[2]),
            ("$T $F($P $X);", &[2, 3]),
            ("int $F(int $X);", &[]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "int a(void);\nint *b(int x);\nstatic void c(char *s);\nint d(int x) { return x; }\nint e = 1;\nvoid f(void);\nextern int g(int);\n",
        &[
            ("$T $F(...);", &[1, 2, 3, 6, 7]),
            ("int $F(...);", &[1, 7]),
            ("void $F(...);", &[3, 6]),
            ("$T *$F(...);", &[2]),
            ("$T $F($P $X);", &[2, 3]),
            ("int $F(int $X);", &[]),
        ],
    );
    assert_each(
        LanguageId::C,
        "void f() {\n  char *a = malloc(1);\n  use(a);\n  free(a);\n}\nvoid g() {\n  char *b;\n  b = malloc(1);\n  free(b);\n}\nvoid h() {\n  char *c = malloc(1);\n  free(d);\n}\n",
        &[
            ("$X = malloc(...);\n...\nfree($X);", &[2, 8]),
            ("$T *$X = malloc(...);\n...\nfree($X);", &[2]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  char *a = malloc(1);\n  use(a);\n  free(a);\n}\nvoid g() {\n  char *b;\n  b = malloc(1);\n  free(b);\n}\nvoid h() {\n  char *c = malloc(1);\n  free(d);\n}\n",
        &[
            ("$X = malloc(...);\n...\nfree($X);", &[2, 8]),
            ("$T *$X = malloc(...);\n...\nfree($X);", &[2]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  a = static_cast<int>(x);\n  b = static_cast<char *>(y);\n  c = reinterpret_cast<int>(x);\n  d = dynamic_cast<D *>(x);\n  e = const_cast<int &>(x);\n  g = static_cast(x);\n  h = foo<int>(x);\n  i = (int)x;\n  j = int(x);\n}\n",
        &[
            ("static_cast<$T>($X)", &[2, 3]),
            ("reinterpret_cast<$T>($X)", &[4]),
            ("dynamic_cast<$T>($X)", &[5]),
            ("const_cast<$T>($X)", &[6]),
            ("static_cast<$T>(x)", &[2]),
            ("foo<$T>($X)", &[8]),
            ("foo<int>(x)", &[8]),
            ("($T)$X", &[9]),
            ("(int)$X", &[9]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  auto a = std::make_unique<Foo>();\n  auto b = std::make_unique<Foo>(1, 2);\n  auto c = std::make_unique<Bar>(x);\n  auto d = std::make_shared<Foo>(x);\n  auto e = make_unique<Foo>(x);\n  std::make_unique<int[]>(n);\n}\n",
        &[
            ("std::make_unique<$T>(...)", &[2, 3, 4, 7]),
            ("std::make_unique<Foo>(...)", &[2, 3]),
            ("std::make_unique<$T>($X)", &[4, 7]),
            ("std::make_shared<$T>(...)", &[5]),
            ("make_unique<$T>(...)", &[6]),
            ("$F<$T>(...)", &[6]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  auto a = [](int x) { return x; };\n  auto b = [&]() { g(); };\n  auto c = [=](int x, int y) { return x; };\n  run([this](auto v) { g(v); });\n  auto d = [x] { return x; };\n  auto e = [](int x) -> int { return x; };\n}\n",
        &[
            ("[...](...) { ... }", &[2, 3, 4, 5, 6]),
            ("[](...) { ... }", &[2, 3, 4, 5, 6]),
            ("[&](...) { ... }", &[2, 3, 4, 5, 6]),
            ("[=](...) { ... }", &[2, 3, 4, 5, 6]),
            ("[...]($P $X) { ... }", &[2, 5]),
            ("[...]() { ... }", &[3, 6]),
            ("[] (int $X) { ... }", &[2]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "class A {\n  int a() {return 1;}\n  int b() const {return 1;}\n  auto c() -> int {return 1;}\n  auto d() const -> int {return 1;}\n  auto e() -> char * {return 0;}\n  auto f() {return 1;}\n  int g() noexcept {return 1;}\n};\n",
        &[
            ("$T $F(...) const { ... }", &[2, 3, 4, 5, 6, 7, 8]),
            ("int $F(...) const { ... }", &[2, 3, 4, 5, 8]),
            ("auto $F(...) -> $T { ... }", &[2, 3, 4, 5, 6, 7, 8]),
            ("auto $F(...) -> int { ... }", &[2, 3, 4, 5, 8]),
            ("$T $F(...) -> $R { ... }", &[2, 3, 4, 5, 6, 7, 8]),
            ("auto $F(...) { ... }", &[7]),
            ("$T $F(...) noexcept { ... }", &[2, 3, 4, 5, 6, 7, 8]),
            ("$T $F(...) { ... }", &[2, 3, 4, 5, 6, 7, 8]),
            ("$T $F(...) const;", &[]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "class A {\n  int a() const;\n  virtual void b() = 0;\n  auto c() -> int;\n};\n",
        &[
            ("$T $F(...);", &[2, 4]),
            ("$T $F(...) const;", &[2, 4]),
            ("int $F(...);", &[2, 4]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  for (int i = 0; i < n; i++) { g(); }\n  for (i = 0; ; i++) { g(); }\n  for (;;) { g(); }\n  for (auto v : xs) { g(); }\n  while (x) { g(); }\n  do { g(); } while (x);\n}\n",
        &[
            ("for (...; ...; ...) { ... }", &[2]),
            ("for ($A; $B; $C) { ... }", &[]),
            ("for (;;) { ... }", &[4]),
            ("for ($T $X : $C) { ... }", &[5]),
            ("for (int $I = 0; ...; ...) { ... }", &[2]),
            ("while ($C) { ... }", &[6]),
            ("do { ... } while ($C);", &[7]),
        ],
    );
    assert_each(
        LanguageId::C,
        "void f() {\n  if (a) { x = 1; }\n  if (b) { return; }\n  if (c) { g(); }\n  if (d) { int y; }\n  if (e) { for(;;){} }\n  if (h) { g(); k(); }\n}\n",
        &[("if ($C) {\n  $S;\n}", &[2, 3, 4, 5, 6])],
    );
    assert_each(
        LanguageId::C,
        "int a() { return; }\nint b() { return 1; }\nvoid c(){ throw 1; }\n",
        &[("return ...;", &[1, 2])],
    );
    assert_each(
        LanguageId::C,
        "void f() {\n  if (c) {\n    g();\n    h();\n  }\n  if (c) {\n    h();\n    g();\n  }\n}\n",
        &[
            ("if (c) {\n  ...\n  g();\n}", &[2, 6]),
            ("if (c) {\n  h();\n  ...\n}", &[6]),
            ("if (c) {\n  g();\n}", &[]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  if (a) { x = 1; }\n  if (b) { return; }\n  if (c) { g(); }\n  if (d) { int y; }\n  if (e) { for(;;){} }\n  if (h) { g(); k(); }\n}\n",
        &[("if ($C) {\n  $S;\n}", &[2, 3, 4, 5, 6])],
    );
    assert_each(
        LanguageId::Cpp,
        "int a() { return; }\nint b() { return 1; }\nvoid c(){ throw 1; }\n",
        &[("return ...;", &[1, 2])],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  if (c) {\n    g();\n    h();\n  }\n  if (c) {\n    h();\n    g();\n  }\n}\n",
        &[
            ("if (c) {\n  ...\n  g();\n}", &[2, 6]),
            ("if (c) {\n  h();\n  ...\n}", &[6]),
            ("if (c) {\n  g();\n}", &[]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  a = static_cast<Foo>(x);\n  b = static_cast<char *>(y);\n  c = static_cast<int>(x);\n  d = static_cast<const char*>(p);\n  e = static_cast<Foo*>(p);\n  g = reinterpret_cast<Foo*>(p);\n  h = static_cast<ns::Bar<int>>(x);\n}\n",
        &[
            ("static_cast<$T>($X)", &[2, 3, 4, 5, 6, 8]),
            ("static_cast<Foo>($X)", &[2]),
            ("static_cast<$T *>($X)", &[3, 5, 6]),
            ("static_cast<Foo *>($X)", &[6]),
            ("static_cast<$T>(p)", &[5, 6]),
            ("$F<$T>($X)", &[2, 3, 4, 5, 6, 7, 8]),
            ("($T)$X", &[]),
            ("static_cast<ns::Bar<$T>>($X)", &[8]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  a = foo<int>(x);\n  b = foo<char, 2>(x);\n  c = foo<Foo>(x);\n  d = foo(x);\n  e = o.foo<int>(x);\n  g = ns::foo<int>(x);\n  h = bar<int>(x);\n  std::vector<int> v;\n}\n",
        &[
            ("foo<int>($X)", &[2]),
            ("foo<$T>($X)", &[2, 4]),
            ("foo($X)", &[2, 3, 4, 5]),
            ("foo(...)", &[2, 3, 4, 5]),
            ("$O.foo<$T>($X)", &[6]),
            ("ns::foo<$T>($X)", &[7]),
            ("$NS::foo<int>($X)", &[7]),
            ("std::vector<$T> $V;", &[9]),
            ("std::vector<int> $V;", &[9]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  auto a = static_cast<char*>(y);\n  free(a);\n}\n",
        &[("$X = static_cast<$T>($Y);\n...\nfree($X);", &[2])],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  auto a = [](int x) -> int { return x; };\n  auto b = [](int x) -> char * { return 0; };\n  auto c = [] { return 1; };\n  auto d = [](int x) mutable { return x; };\n}\n",
        &[
            ("[...](...) -> int { ... }", &[2]),
            ("[...](...) -> $T { ... }", &[2, 3, 4, 5]),
            ("[...](...) { ... }", &[4, 5]),
            ("[...](int $X) -> int { ... }", &[2]),
            ("[...](...) mutable { ... }", &[4, 5]),
        ],
    );
    assert_each(
        LanguageId::C,
        "void f() {\n  for (int i = 0; i < n; i++) { g(); }\n  for (i = 0; i < n; i++) { g(); }\n  for (i = 0; ; i++) { g(); }\n  for (;;) { g(); }\n  for (auto v : xs) { g(); }\n  for (const auto &v : xs) { g(); }\n}\n",
        &[
            ("for (...; ...; ...) { ... }", &[2, 3]),
            ("for ($A; $B; $C) { ... }", &[3]),
            ("for ($I = 0; ...; ...) { ... }", &[3]),
            ("for ($I = 0; $I < $N; $I++) { ... }", &[3]),
            ("for (;;) { ... }", &[5]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  for (int i = 0; i < n; i++) { g(); }\n  for (i = 0; i < n; i++) { g(); }\n  for (i = 0; ; i++) { g(); }\n  for (;;) { g(); }\n  for (auto v : xs) { g(); }\n  for (const auto &v : xs) { g(); }\n}\n",
        &[
            ("for (...; ...; ...) { ... }", &[2, 3]),
            ("for ($A; $B; $C) { ... }", &[3]),
            ("for ($I = 0; ...; ...) { ... }", &[3]),
            ("for ($I = 0; $I < $N; $I++) { ... }", &[3]),
            ("for (;;) { ... }", &[5]),
            ("for ($T $X : $C) { ... }", &[6, 7]),
            ("for (auto $X : xs) { ... }", &[6]),
        ],
    );
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  char *a = malloc(1);\n  free(a);\n}\nvoid g() {\n  int a[2] = {0};\n  free(a);\n}\nvoid h() {\n  int **a = malloc(1);\n  free(a);\n}\nvoid i() {\n  char *a = malloc(1);\n  free(*a);\n}\nvoid j() {\n  char &r = x;\n  free(r);\n}\n",
        &[
            ("$X = $V;\n...\nfree($X);", &[2, 6, 10, 18]),
            ("$X = malloc(...);\n...\nfree($X);", &[2, 10]),
            ("$X = malloc(...);", &[2, 10, 14]),
            ("$X = $V;", &[2, 6, 10, 14, 18]),
            ("$T $X = malloc(...);\n...\nfree($X);", &[2, 10]),
            ("char *$X = malloc(...);\n...\nfree($X);", &[2]),
            ("char $X = malloc(...);", &[]),
        ],
    );
    assert_lines(
        LanguageId::C,
        "patterns:\n- pattern: $X = malloc(...)\n- focus-metavariable: $X",
        "void f() {\n  char *\n    a = malloc(1);\n  int *b;\n  b =\n    malloc(2);\n}\n",
        &[3, 5],
    );
}

/// Checks, for each `(pattern, focus, spans)`, the `(line, column, end column)` of every match
/// narrowed to the focused metavariable.
fn assert_focus(language: LanguageId, source: &str, cases: &[FocusCase]) {
    for (pattern, focus, expected) in cases {
        let body: String = pattern.lines().map(|l| format!("        {l}\n")).collect();
        let yaml = format!(
            "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [{language}]\n    patterns:\n    - pattern: |\n{body}    - focus-metavariable: {focus}\n"
        );
        let rules = compile_yaml("focus.yaml", &yaml);
        let lowered = parse_and_lower_file(FileId(0), language, Arc::<str>::from(source));
        let position = |offset: u32| {
            let before = &source[..offset as usize];
            let line = before.matches('\n').count() as u32 + 1;
            (
                line,
                (before.len() - before.rfind('\n').map_or(0, |i| i + 1)) as u32 + 1,
            )
        };
        let spans = |findings: &[StructuralMatch]| -> Vec<(u32, u32, u32)> {
            let set: BTreeSet<_> = findings
                .iter()
                .map(|f| {
                    let (line, column) = position(f.span.start);
                    (line, column, position(f.span.end).1)
                })
                .collect();
            set.into_iter().collect()
        };
        let limits = MatchLimits::default();
        let opt = match_file(&rules, &lowered.ast, FileId(0), &limits);
        let naive = match_file_naive(&rules, &lowered.ast, FileId(0), &limits);
        assert_eq!(
            spans(&opt.findings),
            *expected,
            "optimized: {yaml}\n{source}"
        );
        assert_eq!(spans(&naive.findings), *expected, "naive: {yaml}\n{source}");
    }
}

/// A pattern, the metavariable it focuses on and the expected spans.
type FocusCase<'a> = (&'a str, &'a str, &'a [(u32, u32, u32)]);

#[test]
fn focused_parameters_bind_the_names_semgrep_binds() {
    assert_focus(
        LanguageId::Python,
        "def a(event, ctx):\n    pass\ndef b(event: str, ctx):\n    pass\ndef c(event=None, ctx=None):\n    pass\ndef d(event: int = 1):\n    pass\ndef e():\n    pass\ndef f(self, event):\n    pass\ndef g(*args):\n    pass\ndef h(**kw):\n    pass\nasync def i(event) -> int:\n    pass\n",
        &[
            (
                "def $H($EVENT, ...):\n    ...",
                "$EVENT",
                &[
                    (1, 7, 12),
                    (3, 7, 12),
                    (5, 7, 12),
                    (7, 7, 12),
                    (11, 7, 11),
                    (17, 13, 18),
                ],
            ),
            (
                "def $H(..., $EVENT, ...):\n    ...",
                "$EVENT",
                &[
                    (1, 7, 12),
                    (1, 14, 17),
                    (3, 7, 12),
                    (3, 19, 22),
                    (5, 7, 12),
                    (5, 19, 22),
                    (7, 7, 12),
                    (11, 7, 11),
                    (11, 13, 18),
                    (17, 13, 18),
                ],
            ),
            (
                "def $H(..., $EVENT):\n    ...",
                "$EVENT",
                &[
                    (1, 14, 17),
                    (3, 19, 22),
                    (5, 19, 22),
                    (7, 7, 12),
                    (11, 13, 18),
                    (17, 13, 18),
                ],
            ),
            (
                "def $H($A, $EVENT):\n    ...",
                "$EVENT",
                &[(1, 14, 17), (3, 19, 22), (5, 19, 22), (11, 13, 18)],
            ),
        ],
    );
    assert_focus(
        LanguageId::Go,
        "package m\n\nfunc a(event string, n int) {\n}\n\nfunc (r R) b(event *Event) {\n}\n\nfunc c(x, event string) {\n}\n",
        &[
            (
                "func $H($EVENT $T, ...) {\n  ...\n}",
                "$EVENT",
                &[(3, 8, 13), (9, 8, 9)],
            ),
            (
                "func $H(..., $EVENT $T, ...) {\n  ...\n}",
                "$EVENT",
                &[(3, 8, 13), (3, 22, 23), (6, 14, 19), (9, 8, 9), (9, 11, 16)],
            ),
        ],
    );
    assert_focus(
        LanguageId::Go,
        "package m\n\nfunc a(w http.ResponseWriter, req *http.Request) {\n}\n",
        &[(
            "func $H(..., $R *http.Request, ...) {\n  ...\n}",
            "$R",
            &[(3, 31, 34)],
        )],
    );
    assert_focus(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\th := func(w http.ResponseWriter, req *http.Request) {\n\t}\n}\n",
        &[(
            "func($W http.ResponseWriter, $R *http.Request) {\n  ...\n}",
            "$R",
            &[(4, 35, 38)],
        )],
    );
    assert_focus(
        LanguageId::C,
        "int main(int argc, char **argv) {\n  return 0;\n}\nint main(int c, char *argv[]) {\n  return 0;\n}\n",
        &[
            (
                "int main(int $C, char **$V) {\n  ...\n}",
                "$V",
                &[(1, 27, 31)],
            ),
            (
                "int main(int $C, char **$V) {\n  ...\n}",
                "$C",
                &[(1, 14, 18)],
            ),
            (
                "int main(int $C, char *$V[]) {\n  ...\n}",
                "$V",
                &[(4, 23, 27)],
            ),
        ],
    );
    assert_focus(
        LanguageId::C,
        "void a(char *s) {\n}\nvoid b(const char *t, int n) {\n}\nvoid c(char **u) {\n}\n",
        &[(
            "$T $F(..., char *$P, ...) {\n  ...\n}",
            "$P",
            &[(1, 14, 15), (3, 20, 21)],
        )],
    );
    assert_focus(
        LanguageId::C,
        "void a(char *s) {\n}\nvoid b(char **t) {\n}\n",
        &[(
            "$T $F($P *$X) {\n  ...\n}",
            "$X",
            &[(1, 14, 15), (3, 15, 16)],
        )],
    );
    assert_focus(
        LanguageId::C,
        "void a(char *s) {\n}\nvoid b(char **t) {\n}\nvoid c(int u[]) {\n}\n",
        &[(
            "$T $F($P $X) {\n  ...\n}",
            "$X",
            &[(1, 14, 15), (3, 15, 16), (5, 12, 13)],
        )],
    );
    assert_focus(
        LanguageId::Cpp,
        "int main(int argc, char **argv) {\n  return 0;\n}\nint main(int c, char *argv[]) {\n  return 0;\n}\n",
        &[
            (
                "int main(int $C, char **$V) {\n  ...\n}",
                "$V",
                &[(1, 27, 31)],
            ),
            (
                "int main(int $C, char **$V) {\n  ...\n}",
                "$C",
                &[(1, 14, 18)],
            ),
            (
                "int main(int $C, char *$V[]) {\n  ...\n}",
                "$V",
                &[(4, 23, 27)],
            ),
        ],
    );
    assert_focus(
        LanguageId::Cpp,
        "void a(char *s) {\n}\nvoid b(const char *t, int n) {\n}\nvoid c(char **u) {\n}\n",
        &[(
            "$T $F(..., char *$P, ...) {\n  ...\n}",
            "$P",
            &[(1, 14, 15), (3, 20, 21)],
        )],
    );
    assert_focus(
        LanguageId::Cpp,
        "void a(char *s) {\n}\nvoid b(char **t) {\n}\n",
        &[(
            "$T $F($P *$X) {\n  ...\n}",
            "$X",
            &[(1, 14, 15), (3, 15, 16)],
        )],
    );
    assert_focus(
        LanguageId::Cpp,
        "void a(char *s) {\n}\nvoid b(char **t) {\n}\nvoid c(int u[]) {\n}\n",
        &[(
            "$T $F($P $X) {\n  ...\n}",
            "$X",
            &[(1, 14, 15), (3, 15, 16), (5, 12, 13)],
        )],
    );
    assert_focus(
        LanguageId::Cpp,
        "void a(std::string &s) {\n}\nvoid b(const Foo &t) {\n}\n",
        &[(
            "$T $F($P &$X) {\n  ...\n}",
            "$X",
            &[(1, 21, 22), (3, 19, 20)],
        )],
    );
    assert_focus(
        LanguageId::Cpp,
        "void A::f(int v) {\n}\n",
        &[("void $C::$F($P $X) {\n  ...\n}", "$X", &[(1, 15, 16)])],
    );
    assert_focus(
        LanguageId::Cpp,
        "class A {\n  void f(const std::string &v) {\n  }\n};\n",
        &[("$T $F($P $X) {\n  ...\n}", "$X", &[(2, 29, 30)])],
    );
    assert_focus(
        LanguageId::Python,
        "def a(event, ctx):\n    pass\ndef b(event: str, ctx):\n    pass\ndef c(event=None, ctx=None):\n    pass\ndef d(event: int = 1):\n    pass\ndef g(*event):\n    pass\ndef h(**event):\n    pass\ndef i(x, *, event):\n    pass\n",
        &[
            ("def $F(..., $X: str, ...):\n    ...", "$X", &[(3, 7, 12)]),
            (
                "def $F(..., $X=None, ...):\n    ...",
                "$X",
                &[(5, 7, 12), (5, 19, 22)],
            ),
            ("def $F(..., *$X, ...):\n    ...", "$X", &[(9, 8, 13)]),
        ],
    );
}

#[test]
fn parameter_patterns_match_as_semgrep_does() {
    assert_each(
        LanguageId::Python,
        "def a(event, ctx):\n    pass\ndef b(event: str, ctx):\n    pass\ndef c(event=None, ctx=None):\n    pass\ndef d(event: int = 1):\n    pass\ndef g(*event):\n    pass\ndef h(**event):\n    pass\ndef i(x, *, event):\n    pass\n",
        &[
            ("def $F(event, ...):\n    ...", &[1, 3, 5, 7]),
            ("def $F(..., event, ...):\n    ...", &[1, 3, 5, 7, 13]),
            ("def $F(event: str, ...):\n    ...", &[3]),
            ("def $F(event=None, ...):\n    ...", &[5]),
            ("def $F(..., $X: str, ...):\n    ...", &[3]),
            ("def $F(..., $X=None, ...):\n    ...", &[5]),
            ("def $F(..., *$A, ...):\n    ...", &[9]),
            ("def $F(..., **$A, ...):\n    ...", &[11]),
            ("def $F(..., $X, ...):\n    ...", &[1, 3, 5, 7, 13]),
            ("def $F($X, $Y):\n    ...", &[1, 3, 5]),
            ("def $F(..., $X: $T, ...):\n    ...", &[3, 7]),
        ],
    );
    assert_each(
        LanguageId::Python,
        "def a(x: str):\n    sink(x)\ndef b(x=1):\n    sink(x)\ndef c(x: int = 1):\n    sink(y)\n",
        &[
            ("def $F(..., $X, ...):\n    ...\n    sink($X)", &[1, 3]),
            ("def $F(..., $X, ...):\n    ...", &[1, 3, 5]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc a(event string, n int) {\n}\n\nfunc c(x, event string) {\n}\n\nfunc d(string) {\n}\n",
        &[
            ("func $H($EVENT, ...) { ... }", &[9]),
            ("func $H(..., $EVENT, ...) { ... }", &[9]),
            ("func $H(..., event string, ...) { ... }", &[3, 6]),
            ("func $H($A, $B string) { ... }", &[6]),
            ("func $H($A string, $B string) { ... }", &[6]),
            ("func $H($A, $B) { ... }", &[]),
            ("func $H(..., $X string) { ... }", &[6]),
            ("func $H($X string) { ... }", &[]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc a(x, y string) {\n\tsink(y)\n}\n\nfunc b(x, y string) {\n\tsink(z)\n}\n",
        &[("func $F(..., $X $T, ...) {\n  ...\n  sink($X)\n}", &[3])],
    );
    assert_each(
        LanguageId::C,
        "void a(char *s) {\n  sink(s);\n}\nvoid b(char **s) {\n  sink(*s);\n}\nvoid c(char s[]) {\n  sink(s);\n}\n",
        &[("$T $F(..., $P $X, ...) {\n  ...\n  sink($X);\n}", &[1, 7])],
    );
}

#[test]
fn a_c_expression_that_reads_as_a_declaration_is_an_expression_without_a_semicolon() {
    let src = "void f() {\n  int *x = 0;\n  c = a * b;\n  T *y;\n  c = a & b;\n  c = a && b;\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("$A * $B", &[3]),
                ("$A & $B", &[5]),
                ("$A && $B", &[6]),
                ("a * b", &[3]),
                ("$T *$X;", &[4]),
            ],
        );
    }
}

#[test]
fn a_cpp_argument_that_reads_as_a_parameter_is_an_expression() {
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  T x(g(a * b));\n  T y(g(a &&b), c[0]);\n  T z(int);\n  \
         T w(g(/* c */ a), g(a * /* c */ b));\n}\n",
        &[
            ("$A * $B", &[2, 5]),
            ("$A && $B", &[3]),
            ("$A & $B", &[]),
            ("g(...)", &[2, 3, 5]),
            ("g(a)", &[5]),
        ],
    );
}

/// `x[2]` and `x(y)` may be a type or a value. The tree is the same in every place.
#[test]
fn an_unnamed_cpp_parameter_matches_in_every_place() {
    for param in [
        "Row[2]",
        "Row[N]",
        "Row(Arg)",
        "Row(Arg *p)",
        "Row()",
        "Row *p",
    ] {
        let declared = format!("Result parse({param}, int);");
        let code = format!(
            "extern {declared}\n{declared}\nvoid f() {{\n  extern {declared}\n  {declared}\n}}\n"
        );
        let patterns = [
            (declared.clone(), &[1, 2, 4, 5][..]),
            (format!("$T parse({param}, int);"), &[1, 2, 4, 5]),
            (format!("extern {declared}"), &[1, 4]),
        ];
        let patterns = patterns
            .each_ref()
            .map(|(pattern, lines)| (pattern.as_str(), *lines));
        assert_each(LanguageId::Cpp, &code, &patterns);
    }
}

#[test]
fn ellipses_stand_for_a_callee_or_receiver() {
    assert_each(
        LanguageId::Python,
        "f()\nx = g(1)\ny.close()\nraise E()\n",
        &[
            ("...(...)", &[1, 2, 3, 4]),
            ("x = ...(1)", &[2]),
            ("....close()", &[3]),
            ("raise ...(...)", &[4]),
        ],
    );
}

/// The naive matcher visits every node, so agreeing with it shows that the optimized matcher's
/// prefilter and call index find a name that is written differently. `import_names.rs` covers
/// the binding rules themselves.
#[test]
fn names_match_through_imports_in_both_matchers() {
    let py = LanguageId::Python;
    assert_each(
        py,
        "from xml.sax.saxutils import escape\nescape(a)\nxml.sax.saxutils.escape(a)\n",
        &[("xml.sax.saxutils.escape(...)", &[2, 3])],
    );
    let source =
        "from a import f as g, b\nimport a as z\ng(1, k=2)\nz.f(1)\nx = b.c\nx = z\nfoo(b)\n";
    assert_each(
        py,
        source,
        &[
            ("a.f(...)", &[3, 4]),
            ("a.f(..., k=2, ...)", &[3]),
            ("$X.f(...)", &[3, 4]),
            ("$X.$Y(...)", &[3, 4]),
            ("a.$Y(...)", &[3, 4]),
            ("a.b", &[5, 7]),
            ("a.b.c", &[5]),
            ("$V = a", &[6]),
            ("foo($M.b)", &[7]),
            ("a.f(...)\n$M.f(...)", &[3]),
            ("$X.f(...)\n...\nfoo($X.b)", &[3, 4]),
        ],
    );
    assert_lines(
        py,
        "patterns:\n- pattern: $F(...)\n- pattern-not: a.f(...)",
        source,
        &[7],
    );
    let go = "package m\nimport h \"net/http\"\nimport o \"os\"\nfunc f(c h.Client, a o.Signal) {\n\
              \th.Get(1)\n\tx := o.Getenv(2)\n\ty := &h.Client{}\n\tz := o.FileInfo{}\n}\n";
    assert_each(
        LanguageId::Go,
        go,
        &[
            ("http.Get(...)", &[5]),
            ("os.Getenv(...)", &[6]),
            ("$X := os.Getenv(...)", &[6]),
            ("http.Client{...}", &[7]),
            ("os.FileInfo{...}", &[8]),
            ("func $F(..., $A os.Signal) { ... }", &[4]),
            ("func $F($C http.Client, ...) { ... }", &[4]),
        ],
    );
    let cpp = "using namespace std;\nusing one::two::f;\nnamespace fs = std::filesystem;\n\
               int g(string s) {\n  f(1);\n  fs::remove(s);\n  getenv(s);\n  vector<int> v;\n  \
               make_unique<fs::path>(s);\n  new fs::path(s);\n}\n";
    assert_each(
        LanguageId::Cpp,
        cpp,
        &[
            ("one::two::f(...)", &[5]),
            ("$X::two::f(...)", &[5]),
            ("std::filesystem::remove(...)", &[6]),
            ("std::filesystem::$F(...)", &[6]),
            ("std::getenv(...)", &[7]),
            ("std::vector<$T> $V;", &[8]),
            ("std::make_unique<$T>(...)", &[9]),
            ("new std::filesystem::path(...)", &[10]),
            ("int $F(std::string $S) { ... }", &[4]),
        ],
    );
}

/// Where the engine knowingly differs from Semgrep. Each list is what this engine reports; the
/// comment above it gives what Semgrep 1.178.0 reports.
#[test]
fn known_differences_from_semgrep() {
    let python = LanguageId::Python;
    // Semgrep propagates the constant and reports line 3 too.
    assert_each(
        python,
        "k = \"secret\"\nuse(\"secret\")\nuse(k)\n",
        &[("use(\"secret\")", &[2])],
    );
    // Semgrep searches the starred call on line 3 and reports the sequence at line 2.
    assert_each(
        python,
        "def f():\n    start()\n    x = [*sink(1)]\n",
        &[("start()\n...\nsink($X)", &[])],
    );
    assert_each(
        python,
        "def f():\n    start()\n    x = *sink(1),\n",
        &[("start()\n...\nsink($X)", &[])],
    );
    // Semgrep reports the content, columns 4 to 5.
    assert_focus(python, "f(\"a\")\n", &[("f(\"$X\")", "$X", &[(1, 3, 6)])]);
    // Semgrep also reports line 5: the tuple return.
    let go = "package m\nfunc f() (int, int) {\n\tx = 1\n\tvar y = 1\n\treturn 1, 2\n}\n";
    assert_each(LanguageId::Go, go, &[("return $X", &[])]);
    // Semgrep reports nothing.
    let types = "package m\nfunc f() {\n\tswitch x.(type) {\n\tcase *T:\n\t}\n\tswitch x.(type) {\n\tcase T:\n\t}\n}\n";
    let pointers = [
        ("switch $X.(type) {\ncase *T:\n  ...\n}", &[3][..]),
        ("switch $X.(type) {\ncase *$T:\n  ...\n}", &[3]),
    ];
    assert_each(LanguageId::Go, types, &pointers);
    // Semgrep reports line 5 only for `=`.
    let received = "package m\nfunc f() {\n\tv := <-c\n\tselect {\n\tcase v := <-c:\n\t}\n}\n";
    let assigned = [("$V := <-$C", &[3, 5][..]), ("$V = <-$C", &[3, 5])];
    assert_each(LanguageId::Go, received, &assigned);
    // Semgrep reports nothing for a cast to a primitive type or a reference to a pointer. It
    // does report a template call such as `foo<int>($X)`.
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  a = static_cast<int>(b);\n}\nint *&g() {}\n",
        &[
            ("static_cast<int>($X)", &[2]),
            ("$T *&$F(...) { ... }", &[4]),
        ],
    );
}

#[test]
fn throw_tuple_and_range_patterns_match_as_semgrep_does() {
    let cpp = "void f() {\n  throw x;\n  throw;\n  throw Err(1);\n  throw new E();\n}\n";
    assert_each(
        LanguageId::Cpp,
        cpp,
        &[
            ("throw;", &[3]),
            ("throw Err(...);", &[4]),
            ("throw new $T(...);", &[5]),
        ],
    );
    // Semgrep also reports the bare `throw;` on line 3.
    assert_each(LanguageId::Cpp, cpp, &[("throw $X;", &[2, 4, 5])]);
    assert_each(
        LanguageId::Python,
        "a = (1, 2)\nb = 1, 2\nfoo((x, y))\nfoo(x, y)\nfor k, v in d:\n    pass\nfor (k, v) in d:\n    pass\n(p, q) = f()\np, q = f()\nc = ()\nd = (1,)\ne = (a, a)\ng = [1, 2]\n",
        &[
            ("(1, 2)", &[1, 2]),
            ("(..., 2)", &[1, 2]),
            ("foo(($A, $B))", &[3]),
            ("($X, $X)", &[13]),
            ("$X = ($A, $B)", &[1, 2, 13]),
            ("($A, $B) = f()", &[9, 10]),
            ("$A, $B = f()", &[9, 10]),
            ("$X = ()", &[11]),
            ("$X = ($A,)", &[12]),
            ("for ($K, $V) in $D:\n    ...", &[5, 7]),
            ("for $K, $V in $D:\n    ...", &[5, 7]),
        ],
    );
    assert_each(
        LanguageId::Go,
        "package m\n\nfunc f() {\n\tfor range xs {\n\t}\n\tfor i := range xs {\n\t}\n\tfor k, v := range m {\n\t}\n\tfor k, v = range m {\n\t}\n\tfor i = range xs {\n\t}\n\tfor x < 1 {\n\t}\n\tfor {\n\t}\n}\n",
        &[
            ("for range $X { ... }", &[4]),
            ("for $K, $V = range $X { ... }", &[8, 10]),
            ("for $K, $V := range $X { ... }", &[8, 10]),
            ("for $I := range $X { ... }", &[6, 12]),
        ],
    );
}

/// The contract's known limits. Each comment gives what Semgrep 1.178.0 reports.
#[test]
fn known_limits_of_the_supported_forms() {
    let python = LanguageId::Python;
    // [1] and [2]: subscripts inside annotations.
    let annotated = "def f(a: List[int]):\n    x: Tuple[int] = y\n";
    assert_each(python, annotated, &[("List[$T]", &[]), ("Tuple[$T]", &[])]);
    // [1], [2], [5] and [6].
    assert_each(
        python,
        "a[:n]\na[n:]\n\ndef f():\n    yield x\n    yield from a\n",
        &[("$X[:$N]", &[1, 2]), ("yield $X", &[5, 6])],
    );
    // [1], [1, 2] and [2].
    assert_each(
        python,
        "a = 1, 2\nb = (3, 4)\n",
        &[("1, 2", &[]), ("$A, $B", &[]), ("3, 4", &[])],
    );
    // [1] both times.
    assert_each(python, "print(x)\n", &[("print $X", &[])]);
    assert_each(python, "print x\n", &[("print($X)", &[])]);
    // [1, 2]: a parameter with a default.
    assert_each(
        LanguageId::Cpp,
        "void f(int a) {}\nvoid g(int b = 1) {}\n",
        &[("void $F($T $P) { ... }", &[1])],
    );
    for lang in [LanguageId::C, LanguageId::Cpp] {
        // [2, 6, 11, 18, 26, 31]: only the braced `if` is entered.
        assert_each(
            lang,
            "void a() {\n  start();\n  if (x) {\n    sink(1);\n  }\n  start();\n  if (x)\n    sink(2);\n  else\n    y();\n  start();\n  if (x) {\n    y();\n  } else\n    sink(3);\n}\nvoid b() {\n  start();\n  {\n    sink(4);\n  }\n}\nvoid c() {\n  switch (x) {\n  case 1:\n    start();\n    sink(5);\n  }\n}\nvoid d() {\n  start();\n  switch (x) {\n  case 1:\n    sink(6);\n  }\n}\n",
            &[("start();\n...\nsink($X);", &[2])],
        );
        // [2, 4]: struct members.
        assert_each(
            lang,
            "struct S {\n  int a;\n};\nint b;\n",
            &[("int $V;", &[4])],
        );
        // Semgrep reports `cb`, columns 15 to 17.
        assert_focus(
            lang,
            "void f(void (*cb)(int)) {}\n",
            &[("void $F($T $P) { ... }", "$P", &[(1, 13, 23)])],
        );
    }
}

#[test]
fn a_switch_with_an_elided_body_matches_though_semgrep_reports_nothing() {
    let src = "void f() {\n  switch (a) {\n  case 1:\n    break;\n  }\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(lang, src, &[("switch ($X) { ... }", &[2])]);
    }
}

// The lines are those Semgrep 1.178.0 and OpenGrep 2.2.0 report.
#[test]
fn the_decorators_of_a_rule_are_among_those_of_the_code() {
    let src = "@a\n@b\ndef f():\n    pass\n\n@b\n@a\ndef g():\n    pass\n\n@a\ndef h():\n    pass\n\n@b\ndef i():\n    pass\n\n@a\n@z(1)\n@b\ndef j():\n    pass\n\n@a\n@a\ndef k():\n    pass\n";
    assert_each(
        LanguageId::Python,
        src,
        &[
            ("@a\ndef $F(...):\n    ...", &[1, 6, 11, 19, 25]),
            ("@a\n@b\ndef $F(...):\n    ...", &[1, 6, 19]),
            ("@b\n@a\ndef $F(...):\n    ...", &[1, 6, 19]),
            ("@a\n@a\ndef $F(...):\n    ...", &[25]),
            ("@$D\ndef $F(...):\n    ...", &[1, 6, 11, 15, 19, 25]),
            ("@$D($N)\ndef $F(...):\n    ...", &[19]),
            ("@z(...)\n@$D\ndef $F(...):\n    ...", &[19]),
        ],
    );
}

#[test]
fn a_def_rule_also_matches_async_def() {
    let src = "def f():\n    pass\nasync def g():\n    pass\n";
    assert_each(
        LanguageId::Python,
        src,
        &[
            ("def $F():\n    ...", &[1, 3]),
            ("async def $F():\n    ...", &[3]),
        ],
    );
}

#[test]
fn c_switch_cases_with_concrete_labels_match() {
    let src = "void f() {\n  switch (a) {\n  case 1:\n    g();\n    break;\n  }\n  switch (a) {\n  case 2:\n    g();\n    break;\n  }\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[("switch ($X) {\ncase 1:\n  g();\n  break;\n}", &[2])],
        );
    }
}

#[test]
fn c_switch_cases_are_among_the_codes_in_any_order() {
    let src = "void f() {\n  switch (a) {\n  case 1:\n    g();\n    break;\n  case 2:\n    h();\n    break;\n  default:\n    i();\n  }\n}\n";
    for lang in [LanguageId::C, LanguageId::Cpp] {
        assert_each(
            lang,
            src,
            &[
                ("switch ($X) {\ncase 2:\n  h();\n  break;\n}", &[2]),
                ("switch ($X) {\ndefault:\n  i();\n}", &[2]),
                (
                    "switch ($X) {\ncase 2:\n  h();\n  break;\ncase 1:\n  g();\n  break;\n}",
                    &[2],
                ),
                ("switch ($X) {\ncase $Y:\n  g();\n  break;\n}", &[2]),
                // A case's own statements are all of them.
                ("switch ($X) {\ncase 2:\n  h();\n}", &[]),
                ("switch ($X) {\ncase 1:\n  h();\n  break;\n}", &[]),
                (
                    "switch ($X) {\ncase 1:\n  g();\n  break;\ncase 1:\n  g();\n  break;\n}",
                    &[],
                ),
            ],
        );
    }
}

#[test]
fn a_go_declaration_pattern_matches_each_line_of_a_grouped_declaration() {
    let src = "package m\n\nvar (\n\ta = 1\n\tb = 2\n)\n\nconst (\n\tc = 3\n)\n\nvar d = 4\n\nfunc f() {\n\te := 5\n\te = 6\n}\n";
    assert_each(
        LanguageId::Go,
        src,
        &[
            ("var $X = $V", &[4, 5, 9, 12]),
            ("var $X = 2", &[5]),
            ("const $X = 3", &[9]),
            ("var (\n  $X = 2\n)", &[5]),
            ("$X := $V", &[15]),
            ("var $X = 6", &[]),
        ],
    );
}

#[test]
fn the_type_of_a_go_declaration_is_compared() {
    assert_each(
        LanguageId::Go,
        "package m\n\nvar a int = 1\nvar b string = 1\nvar c = 1\n",
        &[
            ("var $X int = 1", &[3]),
            ("var $X $T = 1", &[3, 4]),
            ("var $X = 1", &[3, 4, 5]),
            ("string", &[]),
        ],
    );
}

#[test]
fn the_length_in_a_go_array_type_is_searched_like_other_code() {
    assert_each(
        LanguageId::Go,
        "package m\n\nvar a [len(\"x\")]byte = b\nvar c [len(\"x\")]byte\nvar d map[[len(e)]f]g = h\n",
        &[
            ("len(...)", &[3, 4, 5]),
            ("len(\"x\")", &[3, 4]),
            ("\"x\"", &[3, 4]),
            ("e", &[5]),
            ("f", &[]),
            ("g", &[]),
        ],
    );
}

#[test]
fn a_qualified_cpp_name_is_its_last_part_in_the_others() {
    assert_each(
        LanguageId::Cpp,
        "void f() {\n  a::b::c(1);\n  a::b(1);\n  x = a::b;\n}\n",
        &[
            ("$O::c(...)", &[2]),
            ("a::$F(...)", &[3]),
            ("a::b", &[3, 4]),
            ("b::c", &[]),
        ],
    );
}

#[test]
fn a_repeated_metavariable_compares_what_is_written_between_the_parts() {
    let src = "def f(a, n, b, i):\n    g(a[:n], a[n:])\n    g(a[:n], a[ : n])\n    g(f\"{i:02X}\", f\"{i:04X}\")\n    g(f\"{i:02X}\", f\"{i:02X}\")\n    g((yield from b), (yield b))\n    g((yield b), (yield b))\n    g(a[1:2:], a[1:2])\n    g(a[::n], a[:n])\n    g(f\"{i!r}\", f\"{i!s}\")\n    g(f\"{i=}\", f\"{i}\")\n    g(f\"a{i}\", f\"b{i}\")\n    g(f\"{i}\", F'{i}')\n    g([x for x in a], {x for x in a})\n    g((x for x in a), [x for x in a])\n";
    assert_each(LanguageId::Python, src, &[("g($X, $X)", &[3, 5, 7, 8, 13])]);
    let go = "package m\n\nfunc f(a []int, n int) {\n\tg(a[:n], a[n:])\n\tg(a[:n], a[:n])\n}\n";
    assert_each(LanguageId::Go, go, &[("g($X, $X)", &[5])]);
}

#[test]
fn a_statement_sequence_does_not_look_inside_a_loop_else() {
    let src = "def f(l, m):\n    for a in l:\n        for b in m:\n            pass\n        else:\n            l.remove(a)\n    for a in l:\n        while m:\n            pass\n        else:\n            l.remove(a)\n    for a in l:\n        if m:\n            pass\n        else:\n            l.remove(a)\n    for a in l:\n        pass\n    else:\n        l.remove(a)\n";
    assert_each(
        LanguageId::Python,
        src,
        &[
            ("for $E in $L:\n    ...\n    $L.remove(...)", &[12]),
            ("for $E in $L:\n    ...\nelse:\n    $L.remove(...)", &[17]),
        ],
    );
}

/// The text of every finding of one search rule, in both matchers. Every expected list is what
/// Semgrep 1.178.0 and OpenGrep 2.2.0 report. `ranges.txt` in the coverage programs has more
/// examples, by line.
fn assert_texts(language: LanguageId, formula: &str, source: &str, expected: &[&str]) {
    let formula: String = formula.lines().map(|l| format!("    {l}\n")).collect();
    let yaml = format!(
        "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [{language}]\n{formula}"
    );
    let rules = compile_yaml("ranges.yaml", &yaml);
    let lowered = parse_and_lower_file(FileId(0), language, Arc::<str>::from(source));
    let limits = MatchLimits::default();
    let texts = |findings: &[StructuralMatch]| -> Vec<&str> {
        let found = sorted_findings(findings).into_iter();
        found
            .map(|f| &source[f.span.start as usize..f.span.end as usize])
            .collect()
    };
    let opt = match_file(&rules, &lowered.ast, FileId(0), &limits);
    let naive = match_file_naive(&rules, &lowered.ast, FileId(0), &limits);
    assert_eq!(texts(&naive.findings), expected, "naive: {yaml}\n{source}");
    assert_eq!(
        texts(&opt.findings),
        expected,
        "optimized: {yaml}\n{source}"
    );
}

#[test]
fn of_two_patterns_the_smaller_range_is_reported() {
    let py = LanguageId::Python;
    let both = "patterns:\n- pattern: outer(...)\n- pattern: inner(...)";
    for (source, expected) in [
        ("x = outer(1, inner(2))\n", &["inner(2)"][..]),
        ("inner(outer(1))\n", &["outer(1)"]),
        ("outer(inner(1), inner(2))\n", &["inner(1)", "inner(2)"]),
        ("outer(inner(outer(3)))\n", &["inner(outer(3))", "outer(3)"]),
        ("f(outer(1), inner(2))\n", &[]),
    ] {
        assert_texts(py, both, source, expected);
    }
    let source = "def f():\n    if load(1):\n        return g(load(2))\n";
    let block = "- pattern: |\n    if $C:\n        ...\n";
    for (second, expected) in [
        ("- pattern: load(...)", &["load(1)", "load(2)"][..]),
        ("- pattern: return $X", &["return g(load(2))"]),
    ] {
        assert_texts(py, &format!("patterns:\n{block}{second}"), source, expected);
    }
    for (language, assignment, source) in [
        (
            LanguageId::C,
            "$A = $B;",
            "void f() {\n  a = load(1);\n  load(2);\n}\n",
        ),
        (
            LanguageId::Cpp,
            "$T $A = $B;",
            "void f() {\n  int a = load(1);\n  load(2);\n}\n",
        ),
        (
            LanguageId::Go,
            "$A := $B",
            "package m\nfunc f() {\n\ta := load(1)\n\tload(2)\n}\n",
        ),
    ] {
        let formula = format!("patterns:\n- pattern: {assignment}\n- pattern: load(...)");
        assert_texts(language, &formula, source, &["load(1)"]);
    }
}

#[test]
fn a_focus_is_the_smaller_of_the_match_and_what_the_metavariable_stands_for() {
    let py = LanguageId::Python;
    let focus = |around: &str| {
        format!("patterns:\n- pattern: load(...)\n- {around}\n- focus-metavariable: $X")
    };
    for around in ["pattern: outer($X, $Y)", "pattern-inside: outer($X, $Y)"] {
        let formula = focus(around);
        assert_texts(py, &formula, "outer(load(1), 2)\n", &["load(1)"]);
        assert_texts(py, &formula, "outer(g(load(1)), 2)\n", &["load(1)"]);
        assert_texts(py, &formula, "outer(1, load(2))\n", &[]);
    }
    let both =
        "patterns:\n- pattern: outer($X, ...)\n- pattern: load($X)\n- focus-metavariable: $X";
    assert_texts(py, both, "outer(one, load(one))\n", &["one"]);

    // Where both ranges are the same, a metavariable stands for the code that either one found.
    let either =
        "patterns:\n- pattern: load($X, ...)\n- pattern: load(..., $X)\n- focus-metavariable: $X";
    assert_texts(py, either, "load(a, a)\n", &["a", "a"]);
    let block = "- patterns:\n  - pattern: run(...)\n  - pattern-inside: |\n      def $F(..., $X, ...):\n          ...\n";
    let call = "- pattern: run($X)\n";
    for entries in [[block, call], [call, block]] {
        let formula = format!("patterns:\n{}- focus-metavariable: $X", entries.concat());
        let source = "def f(xyz):\n    run( xyz )\n";
        assert_texts(py, &formula, source, &["xyz"]);
        assert_lines(py, &formula, source, &[2]);
    }

    // The outer block sees only the focus of the one inside.
    let nested = |rest: &str| {
        format!(
            "patterns:\n- patterns:\n  - pattern: outer($X, $Y)\n  - focus-metavariable: $X\n- {rest}"
        )
    };
    for (rest, source, expected) in [
        (
            "pattern: load(...)",
            "outer(g(load(1)), load(2))\n",
            &["load(1)"][..],
        ),
        ("pattern: load(...)", "load(outer(1, 2))\n", &["1"]),
        ("pattern-inside: g(...)", "outer(g(1), 2)\n", &["g(1)"]),
        ("pattern-not: g(...)", "outer(g(1), 2)\n", &[]),
        ("pattern-not: outer(...)", "outer(g(1), 2)\n", &["g(1)"]),
        ("focus-metavariable: $Y", "outer(1, 2)\n", &[]),
    ] {
        assert_texts(py, &nested(rest), source, expected);
    }
}

/// Two that overlap do not match together, so it counts which are compared first: the last ones, as in
/// Semgrep and OpenGrep.
#[test]
fn patterns_are_joined_from_last_to_first() {
    let first = r#""start()\nprobe()""#;
    let second = r#""probe()\nend()""#;
    let small = "probe()";
    for (order, expected) in [
        ([first, second, small], &["probe()"][..]),
        ([first, small, second], &["probe()"]),
        ([second, first, small], &["probe()"]),
        ([second, small, first], &["probe()"]),
        ([small, first, second], &[]),
        ([small, second, first], &[]),
    ] {
        let rule: String = order.map(|p| format!("      - pattern: {p}\n")).concat();
        let source = "start()\nprobe()\nend()\n";
        assert_texts(
            LanguageId::Python,
            &format!("patterns:\n{rule}"),
            source,
            expected,
        );
    }
}

/// Numbers that are the same in every run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % limit
    }

    fn one_of<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn expression(&mut self, depth: usize) -> String {
        if depth == 0 || self.below(4) == 0 {
            return self.one_of(&["x", "y", "1"]).to_string();
        }
        if self.below(4) == 0 {
            // Both start at the same place.
            return format!(
                "{} + {}",
                self.expression(depth - 1),
                self.expression(depth - 1)
            );
        }
        let args: Vec<String> = (0..1 + self.below(2))
            .map(|_| self.expression(depth - 1))
            .collect();
        format!("{}({})", self.one_of(&["a", "b", "c"]), args.join(", "))
    }

    fn program(&mut self) -> String {
        let mut out = String::from("def f(x, y):\n");
        for _ in 0..4 {
            let (one, two) = (self.expression(4), self.expression(4));
            out += &match self.below(3) {
                0 => format!("    x = {one}\n"),
                1 => format!("    if {one}:\n        return {two}\n"),
                _ => format!("    {one}\n"),
            };
        }
        out
    }

    /// The entries of a `patterns` that have to match together, at most `depth` blocks deep.
    fn conjunction(&mut self, depth: usize, indent: &str) -> String {
        let patterns = [
            "$X",
            "$F(...)",
            "$F($X)",
            "$F($X, $Y)",
            "a(...)",
            "a($X, ...)",
            "b(..., $X)",
            "c($Y)",
            "$X + $Y",
            "return $X",
            "x = $X",
            // Two statements each, so that ranges can overlap without one lying in the other.
            r#""x = $X\n$F(...)""#,
            r#""$F($X)\nx = $Y""#,
            r#""x = $X\nx = $Y""#,
            r#""a(...)\nx = $X""#,
        ];
        let mut out = String::new();
        let mut bound = Vec::new();
        for _ in 0..self.below(4) {
            let kind = if depth == 0 { 0 } else { self.below(4) };
            if kind < 2 {
                let pattern = self.one_of(&patterns);
                out += &format!("{indent}- pattern: {pattern}\n");
                bound.extend(["$X", "$Y", "$F"].iter().filter(|m| pattern.contains(**m)));
                continue;
            }
            let key = ["pattern-either", "patterns"][kind - 2];
            let deeper = format!("{indent}    ");
            let inner = match key {
                "patterns" => self.conjunction(depth - 1, &deeper),
                _ => (0..2)
                    .map(|_| {
                        let block = self.conjunction(depth - 1, &format!("{deeper}    "));
                        format!("{deeper}- patterns:\n{block}")
                    })
                    .collect(),
            };
            out += &format!("{indent}- {key}:\n{inner}");
        }
        for key in ["pattern-inside", "pattern-not", "pattern-not-inside"] {
            if self.below(4) == 0 || (out.is_empty() && key == "pattern-inside") {
                out += &format!("{indent}- {key}: {}\n", self.one_of(&patterns));
            }
        }
        if !bound.is_empty() && self.below(3) == 0 {
            out += &format!("{indent}- focus-metavariable: {}\n", self.one_of(&bound));
        }
        if !bound.is_empty() && self.below(3) == 0 {
            let name = self.one_of(&bound);
            let regex = self.one_of(&["a", "[abx]$", "(?!b)", "^(?!a|x$).*[(1]", "$"]);
            out += &format!(
                "{indent}- metavariable-regex: {{metavariable: {name}, regex: '{regex}'}}\n"
            );
        }
        out
    }

    /// The entries of a `patterns` over calls in sequence, whose ranges often overlap in part. The
    /// alternatives of an `either` can have ranges of their own or only lie around others.
    fn sequences(&mut self, depth: usize, indent: &str) -> String {
        let deeper = format!("{indent}    ");
        let entry = |numbers: &mut Self, indent: &str| {
            let key = ["pattern", "pattern-inside"][numbers.below(2)];
            let name = |numbers: &mut Self| numbers.one_of(&["a()", "b()", "c()", "d()"]);
            let (first, last) = (name(numbers), name(numbers));
            let gap = numbers.one_of(&["", "...\\n"]);
            let pattern = match numbers.below(3) {
                0 => first.to_string(),
                _ => format!("{first}\\n{gap}{last}"),
            };
            format!("{indent}- {key}: \"{pattern}\"\n")
        };
        let mut out = String::new();
        for _ in 0..2 + self.below(2) {
            out += &match self.below(3) {
                0 if depth > 0 => {
                    let inner = self.sequences(depth - 1, &deeper);
                    format!("{indent}- patterns:\n{inner}")
                }
                1 => {
                    let alternatives = [entry(self, &deeper), entry(self, &deeper)].concat();
                    format!("{indent}- pattern-either:\n{alternatives}")
                }
                _ => entry(self, indent),
            };
        }
        if self.below(3) == 0 {
            let key = self.one_of(&["pattern-not", "pattern-not-inside"]);
            let excluded = entry(self, indent);
            let (_, pattern) = excluded.split_once(": ").unwrap();
            out += &format!("{indent}- {key}: {pattern}");
        }
        out
    }
}

/// Random rules on random programs: the naive matcher compares every range with every other.
#[test]
fn ranges_inside_each_other_have_parity() {
    let mut numbers = Numbers(1);
    let mut yaml = String::from("rules:\n");
    for i in 0..150 {
        let head = "    languages: [python]\n    message: m\n    severity: INFO\n";
        let formula = numbers.conjunction(2, "      ");
        yaml += &format!("  - id: r{i}\n{head}    patterns:\n{formula}");
    }
    let rules = compile_yaml("random.yaml", &yaml);
    let mut rules_that_find = BTreeSet::new();
    for i in 0..15 {
        let source = numbers.program();
        assert_full_parity(&source, &rules, &source, FileId(i));
        let lowered = parse_and_lower_file(FileId(i), LanguageId::Python, Arc::from(&*source));
        let found = match_file(&rules, &lowered.ast, FileId(i), &MatchLimits::default());
        assert!(found.incomplete.is_empty());
        rules_that_find.extend(found.findings.iter().map(|f| f.rule_id));
    }
    assert!(rules_that_find.len() > 40, "{}", rules_that_find.len());
}

/// As above, for ranges that overlap in part, where it matters in which order they are joined.
#[test]
fn overlapping_ranges_have_parity() {
    let mut numbers = Numbers(1);
    let mut yaml = String::from("rules:\n");
    for i in 0..600 {
        let head = "    languages: [python]\n    message: m\n    severity: INFO\n";
        let formula = numbers.sequences(2, "      ");
        yaml += &format!("  - id: r{i}\n{head}    patterns:\n{formula}");
    }
    let rules = compile_yaml("random.yaml", &yaml);
    for i in 0..20 {
        let calls = (0..6).map(|_| numbers.one_of(&["a()\n", "b()\n", "c()\n", "d()\n"]));
        let source: String = calls.collect();
        assert_full_parity(&source, &rules, &source, FileId(i));
    }
}

#[test]
fn a_pattern_of_one_word_matches_where_the_code_stands_for_a_value() {
    use LanguageId::{C, Cpp, Go, Python};
    let python = "f(a)\ndef g(a): pass\nimport a\nx.a\nx = a\nf(a=1)\nfor a in x: pass\n";
    assert_lines(Python, "pattern: a", python, &[1, 5, 7]);
    let metavariable =
        "patterns:\n- pattern: $X\n- metavariable-regex:\n    metavariable: $X\n    regex: ^a$";
    assert_lines(Python, metavariable, python, &[1, 5, 7]);
    // The inner names of a longer pattern are matched wherever they are.
    assert_lines(Python, "pattern: $O.a", python, &[4]);
    assert_lines(Python, "pattern: import a", python, &[3]);

    let go = "package p\n\nimport \"s\"\n\ntype T struct{ a int }\n\nvar v = T{a: 1}\n\n\
        var w = map[string]int{\"s\": a}\n\nfunc f(a int) {\n\tg(a)\n}\n";
    assert_lines(Go, "pattern: a", go, &[9, 12]);
    assert_lines(Go, "pattern: '\"s\"'", go, &[9]);

    let c = "#include \"s\"\nstruct S { int a; };\nstruct S s = { .a = 1 };\nvoid f(char **a) {\n\
        \x20   int b;\n    g(a, s.a, \"s\");\n    b = (a)b;\n}\n";
    for language in [C, Cpp] {
        assert_lines(language, "pattern: a", c, &[6]);
        assert_lines(language, "pattern: '\"s\"'", c, &[6]);
    }
    assert_lines(
        Cpp,
        "pattern: a",
        "namespace a {}\nint b = a::c;\nvoid g() { T t(a); }\n",
        &[3],
    );
}

#[test]
fn a_cut_off_tree_keeps_parity_for_a_pattern_of_one_word() {
    let source = "int a = 1;\nstruct S { int a : 1; };\nenum E { a, b = a };\n\
        void f(int (*a)(void)) { g(sizeof(a *), new (a) int, [a] { return a; }, { .a = a }); }\n";
    let rules = compile_yaml(
        "one-word.yaml",
        "rules:\n  - id: name\n    message: m\n    severity: ERROR\n    languages: [cpp]\n    pattern: a\n\
         \x20 - id: any\n    message: m\n    severity: ERROR\n    languages: [cpp]\n    pattern: $X\n",
    );
    for end in (0..source.len()).filter(|&end| source.is_char_boundary(end)) {
        let lowered = parse_and_lower_file(FileId(0), LanguageId::Cpp, Arc::from(&source[..end]));
        let limits = MatchLimits::default();
        let opt = match_file(&rules, &lowered.ast, FileId(0), &limits);
        let naive = match_file_naive(&rules, &lowered.ast, FileId(0), &limits);
        assert_eq!(
            sorted_findings(&opt.findings),
            sorted_findings(&naive.findings),
            "{}",
            &source[..end]
        );
    }
}
