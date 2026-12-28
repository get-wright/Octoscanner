use octo_core::{FileId, IncompleteCode, LanguageId};
use octo_lang::{LanguageRegistry, parse_and_lower_file};
use octo_match::{MatchLimits, RuleSource, compile_rules, match_file};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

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

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn expected_span(text: &str, anchor: &str, focus: Option<&str>) -> (u32, u32) {
    let start = text
        .find(anchor)
        .unwrap_or_else(|| panic!("anchor not found in source: {anchor:?}"));
    assert!(
        text[start + 1..].find(anchor).is_none(),
        "anchor must be unique: {anchor:?}"
    );
    if let Some(focus_text) = focus {
        let rel = anchor
            .find(focus_text)
            .unwrap_or_else(|| panic!("focus {focus_text:?} not found in anchor {anchor:?}"));
        let fstart = start + rel;
        (fstart as u32, (fstart + focus_text.len()) as u32)
    } else {
        (start as u32, (start + anchor.len()) as u32)
    }
}

fn run_single_rule(rules_yaml: &str, src: &str) -> Vec<String> {
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "r.yaml",
            content: rules_yaml,
        }],
        &host,
    )
    .unwrap();
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(src));
    let out = match_file(&compiled, &lowered.ast, FileId(0), &MatchLimits::default());
    assert!(out.incomplete.is_empty());
    out.findings
        .into_iter()
        .map(|m| src[m.span.start as usize..m.span.end as usize].to_string())
        .collect()
}

#[test]
fn passes_reference_structural_oracle_across_all_inputs() {
    let root = workspace_root();
    let base = root.join("tests/conformance/reference");
    let rules_yaml = fs::read_to_string(base.join("rules.yaml")).unwrap();
    let expected: ExpectedSuite =
        serde_json::from_str(&fs::read_to_string(base.join("expected.json")).unwrap()).unwrap();

    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }],
        &host,
    )
    .unwrap();

    let mut texts = BTreeMap::new();
    let mut actual = BTreeSet::new();
    for (idx, fname) in expected.inputs.iter().enumerate() {
        let src = fs::read_to_string(base.join(fname)).unwrap();
        let fid = FileId(idx as u32);
        let lowered = parse_and_lower_file(fid, LanguageId::Python, Arc::from(src.as_str()));
        assert!(
            lowered.incomplete.is_empty(),
            "expected clean parse of {fname}, got {:?}",
            lowered.incomplete
        );
        let out = match_file(&compiled, &lowered.ast, fid, &MatchLimits::default());
        assert!(out.incomplete.is_empty());
        for m in out.findings {
            let name = compiled.rules()[m.rule_id.0 as usize].rule_id.clone();
            actual.insert((name, fname.clone(), m.span.start, m.span.end));
        }
        texts.insert(fname.clone(), src);
    }

    let structural_rule_ids: BTreeSet<&str> = compiled
        .rules()
        .iter()
        .filter(|r| r.mode == octo_core::RuleMode::Search)
        .map(|r| r.rule_id.as_str())
        .collect();

    let want: BTreeSet<(String, String, u32, u32)> = expected
        .findings
        .into_iter()
        .filter(|f| structural_rule_ids.contains(f.rule.as_str()))
        .map(|f| {
            let (s, e) = expected_span(&texts[&f.file], &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(want.len(), 15);
    assert_eq!(actual, want);
}

#[test]
fn passes_python_oss_structural_oracle_across_all_nine_files() {
    let root = workspace_root();
    let base = root.join("tests/fixtures/python/oss");
    let rules_yaml = fs::read_to_string(base.join("rules.yaml")).unwrap();
    let expected: ExpectedSuite =
        serde_json::from_str(&fs::read_to_string(base.join("expected.json")).unwrap()).unwrap();
    assert_eq!(expected.inputs.len(), 9);

    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }],
        &host,
    )
    .unwrap();

    let mut texts = BTreeMap::new();
    let mut actual = BTreeSet::new();
    for (idx, fname) in expected.inputs.iter().enumerate() {
        let src = fs::read_to_string(base.join(fname)).unwrap();
        let fid = FileId(idx as u32);
        let lowered = parse_and_lower_file(fid, LanguageId::Python, Arc::from(src.as_str()));
        assert!(
            lowered.incomplete.is_empty(),
            "expected clean parse of {fname}, got {:?}",
            lowered.incomplete
        );
        let out = match_file(&compiled, &lowered.ast, fid, &MatchLimits::default());
        assert!(out.incomplete.is_empty());
        for m in out.findings {
            let name = compiled.rules()[m.rule_id.0 as usize].rule_id.clone();
            actual.insert((name, fname.clone(), m.span.start, m.span.end));
        }
        texts.insert(fname.clone(), src);
    }

    let want: BTreeSet<(String, String, u32, u32)> = expected
        .findings
        .into_iter()
        .filter(|f| f.rule == "oss-shell-enabled")
        .map(|f| {
            let (s, e) = expected_span(&texts[&f.file], &f.anchor, f.focus.as_deref());
            (f.rule, f.file, s, e)
        })
        .collect();

    assert_eq!(want.len(), 3);
    assert_eq!(actual, want);
}

#[test]
fn distinguishes_containers_jumps_fstrings_and_chained_comparisons() {
    // 1. Containers: [x] != (x,) != {x}.
    let list_rule = r#"
rules:
  - id: list-only
    languages: [python]
    message: List literal
    severity: INFO
    pattern: "[x]"
"#;
    let hits = run_single_rule(list_rule, "a = [x]\nb = (x,)\nc = {x}\n");
    assert_eq!(hits, vec!["[x]"]);

    // 2. Control jumps: break != pass != continue.
    let break_rule = r#"
rules:
  - id: break-only
    languages: [python]
    message: Break statement
    severity: INFO
    pattern: break
"#;
    let hits = run_single_rule(
        break_rule,
        "for i in range(3):\n    pass\n    continue\n    break\n",
    );
    assert_eq!(hits, vec!["break"]);

    // 3. F-string static segments: f"SELECT {x}" != f"safe {x}".
    let fstr_rule = r#"
rules:
  - id: sql-fstr
    languages: [python]
    message: SQL f-string
    severity: WARNING
    pattern: f"SELECT {$X}"
"#;
    let hits = run_single_rule(fstr_rule, "a = f\"SELECT {user}\"\nb = f\"safe {user}\"\n");
    assert_eq!(hits, vec!["f\"SELECT {user}\""]);

    let twin_fstr_rule = r#"
rules:
  - id: twin-fstr
    languages: [python]
    message: Same f-string
    severity: INFO
    pattern: twin($A, $A)
"#;
    let hits = run_single_rule(
        twin_fstr_rule,
        "twin(f\"SELECT {x}\", f\"safe {x}\")\ntwin(f\"SELECT {x}\", f\"SELECT {x}\")\n",
    );
    assert_eq!(hits, vec!["twin(f\"SELECT {x}\", f\"SELECT {x}\")"]);

    // 4. Chained comparison operators: a < b < c != a < b > c.
    let cmp_rule = r#"
rules:
  - id: chained-lt
    languages: [python]
    message: Chained lt
    severity: INFO
    pattern: $A < $B < $C
"#;
    let hits = run_single_rule(cmp_rule, "x = a < b < c\ny = a < b > c\n");
    assert_eq!(hits, vec!["a < b < c"]);
}

#[test]
fn block_matching_rejects_extra_trailing_statements_without_ellipsis() {
    let exact_if_rule = r#"
rules:
  - id: exact-if
    languages: [python]
    message: Exact single-stmt if
    severity: INFO
    pattern: |
      if $C:
          foo()
"#;
    let src = "if x:\n    foo()\n    bar()\nif y:\n    foo()\n";
    let hits = run_single_rule(exact_if_rule, src);
    assert_eq!(hits, vec!["if y:\n    foo()"]);

    let open_if_rule = r#"
rules:
  - id: open-if
    languages: [python]
    message: Open if body
    severity: INFO
    pattern: |
      if $C:
          foo()
          ...
"#;
    let hits = run_single_rule(open_if_rule, src);
    assert_eq!(
        hits,
        vec!["if x:\n    foo()\n    bar()", "if y:\n    foo()"]
    );
}

#[test]
fn metavariable_structural_equality_ignores_formatting_and_comments() {
    let rules_yaml = r#"
rules:
  - id: twin-expr
    languages: [python]
    message: Duplicate expr
    severity: INFO
    pattern: twin($VAL, $VAL)
"#;
    let src =
        "twin(left + right, left+  right  # inline comment\n)\ntwin(left + right, left - right)\n";
    let hits = run_single_rule(rules_yaml, src);
    assert_eq!(
        hits,
        vec!["twin(left + right, left+  right  # inline comment\n)"]
    );
}

#[test]
fn emits_match_state_budget_exceeded_without_panicking() {
    let rules_yaml = r#"
rules:
  - id: seq-rule
    languages: [python]
    message: Sequence
    severity: INFO
    pattern: |
      $X = seed()
      ...
      sink($X)
"#;
    let src = "a = seed()\nb = 1\nc = 2\nd = 3\ne = 4\nsink(a)\n";
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "r.yaml",
            content: rules_yaml,
        }],
        &host,
    )
    .unwrap();
    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(src));
    let out = match_file(
        &compiled,
        &lowered.ast,
        FileId(7),
        &MatchLimits { max_states: 3 },
    );
    assert_eq!(out.incomplete.len(), 1);
    assert_eq!(out.incomplete[0].file, FileId(7));
    assert_eq!(
        out.incomplete[0].code,
        IncompleteCode::MatchStateBudgetExceeded
    );
    assert_eq!(out.incomplete[0].rule, Some(compiled.rules()[0].id));
}

/// The matcher called itself for each statement or element that `...` skips, and ran out of stack.
/// Matching is given little of it here, as a function or a list can be as long as its file.
#[test]
fn what_an_ellipsis_skips_takes_no_stack() {
    const MANY: usize = 10_000;
    const STACK: usize = 256 << 10;
    let calls = "    y()\n".repeat(MANY);
    let ones = "1, ".repeat(MANY);
    let function = |last: &str| format!("def f():\n    x = src()\n{calls}    {last}\n");
    let go = |last: &str| format!("package p\nfunc f() {{\n\tx := src()\n{calls}\t{last}\n}}\n");
    let c = |last: &str| {
        format!("void f(void) {{\n  int x = src();\n{calls}  {last};\n}}\n")
            .replace("y()\n", "y();\n")
    };
    let cases = [
        (
            LanguageId::Python,
            "$X = src()\n...\nsink($X)\n",
            function("sink(x)"),
            function("sink(z)"),
        ),
        (
            LanguageId::Go,
            "$X := src()\n...\nsink($X)\n",
            go("sink(x)"),
            go("sink(z)"),
        ),
        (
            LanguageId::C,
            "$T $X = src();\n...\nsink($X);\n",
            c("sink(x)"),
            c("sink(z)"),
        ),
        (
            LanguageId::Python,
            "[first, ..., last]",
            format!("x = [first, {ones}last]\n"),
            format!("x = [first, {ones}end]\n"),
        ),
        (
            LanguageId::Python,
            "f(first, ..., last)",
            format!("f(first, {ones}last)\n"),
            format!("f(first, {ones}end)\n"),
        ),
    ];
    let host = LanguageRegistry::new();
    for (language, pattern, found, clean) in cases {
        let id = match language {
            LanguageId::Python => "python",
            LanguageId::Go => "go",
            _ => "c",
        };
        let rules = serde_json::json!({"rules": [{"id": "r", "languages": [id], "severity": "ERROR",
            "message": "m", "pattern": pattern}]});
        let rules = rules.to_string();
        let source = RuleSource {
            file: "r.yaml",
            content: &rules,
        };
        let compiled = compile_rules(&[source], &host).unwrap();
        for (code, matches) in [(found, 1), (clean, 0)] {
            let lowered = parse_and_lower_file(FileId(0), language, Arc::from(code.as_str()));
            let limits = MatchLimits::default();
            let out = std::thread::scope(|scope| {
                let thread = std::thread::Builder::new().stack_size(STACK);
                let walk = thread.spawn_scoped(scope, || {
                    match_file(&compiled, &lowered.ast, FileId(0), &limits)
                });
                walk.unwrap().join().unwrap()
            });
            assert!(out.incomplete.is_empty(), "{pattern}: {:?}", out.incomplete);
            assert_eq!(out.findings.len(), matches, "{pattern}");
        }
    }
}
