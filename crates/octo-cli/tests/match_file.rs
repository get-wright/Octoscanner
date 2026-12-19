use octo_core::{FileId, IncompleteCode, LanguageId};
use octo_lang::{LanguageRegistry, parse_and_lower_file};
use octo_match::{MatchLimits, RuleSource, compile_rules, match_file};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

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

#[test]
fn passes_reference_structural_oracle_15_of_15_exact_byte_spans() {
    let root = workspace_root();
    let rules_yaml =
        fs::read_to_string(root.join("tests/conformance/reference/rules.yaml")).unwrap();
    let src = fs::read_to_string(root.join("tests/conformance/reference/structural.py")).unwrap();
    let expected: ExpectedSuite = serde_json::from_str(
        &fs::read_to_string(root.join("tests/conformance/reference/expected.json")).unwrap(),
    )
    .unwrap();

    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }],
        &host,
    )
    .unwrap();

    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(src.as_str()));
    assert!(
        lowered.incomplete.is_empty(),
        "expected clean parse of structural.py, got {:?}",
        lowered.incomplete
    );

    let out = match_file(&compiled, &lowered.ast, FileId(0), &MatchLimits::default());
    assert!(out.incomplete.is_empty());

    let actual: BTreeSet<(String, u32, u32)> = out
        .findings
        .into_iter()
        .map(|m| {
            let name = compiled.rules()[m.rule_id.0 as usize].rule_id.clone();
            (name, m.span.start, m.span.end)
        })
        .collect();

    let want: BTreeSet<(String, u32, u32)> = expected
        .findings
        .into_iter()
        .filter(|f| f.file == "structural.py")
        .map(|f| {
            let (s, e) = expected_span(&src, &f.anchor, f.focus.as_deref());
            (f.rule, s, e)
        })
        .collect();

    assert_eq!(want.len(), 15);
    assert_eq!(actual, want);
}

#[test]
fn passes_python_oss_structural_oracle_exact_byte_span() {
    let root = workspace_root();
    let rules_yaml = fs::read_to_string(root.join("tests/fixtures/python/oss/rules.yaml")).unwrap();
    let src = fs::read_to_string(root.join("tests/fixtures/python/oss/pygoat_command.py")).unwrap();
    let expected: ExpectedSuite = serde_json::from_str(
        &fs::read_to_string(root.join("tests/fixtures/python/oss/expected.json")).unwrap(),
    )
    .unwrap();

    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &rules_yaml,
        }],
        &host,
    )
    .unwrap();

    let lowered = parse_and_lower_file(FileId(0), LanguageId::Python, Arc::from(src.as_str()));
    assert!(lowered.incomplete.is_empty());

    let out = match_file(&compiled, &lowered.ast, FileId(0), &MatchLimits::default());
    assert!(out.incomplete.is_empty());

    let actual: BTreeSet<(String, u32, u32)> = out
        .findings
        .into_iter()
        .map(|m| {
            let name = compiled.rules()[m.rule_id.0 as usize].rule_id.clone();
            (name, m.span.start, m.span.end)
        })
        .collect();

    let want: BTreeSet<(String, u32, u32)> = expected
        .findings
        .into_iter()
        .filter(|f| f.file == "pygoat_command.py" && f.rule == "oss-shell-enabled")
        .map(|f| {
            let (s, e) = expected_span(&src, &f.anchor, f.focus.as_deref());
            (f.rule, s, e)
        })
        .collect();

    assert_eq!(want.len(), 1);
    assert_eq!(actual, want);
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
    assert_eq!(out.findings.len(), 1);
    assert_eq!(
        &src[out.findings[0].span.start as usize..out.findings[0].span.end as usize],
        "twin(left + right, left+  right  # inline comment\n)"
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
