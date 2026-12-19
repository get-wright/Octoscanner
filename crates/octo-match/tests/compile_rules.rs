use octo_core::{
    ByteSpan, ExactnessDefaults, FileId, LanguageId, NormalizedAst, ParsedPattern,
    PatternFragmentKind, PatternLanguageHost, PatternParseError, RuleConfigErrorCode,
    TaintClauseKind,
};
use octo_match::{RuleSource, compile_rules};
use std::collections::BTreeSet;
use std::sync::Arc;

struct StubHost;

impl PatternLanguageHost for StubHost {
    fn supports_language(&self, language: LanguageId) -> bool {
        matches!(language, LanguageId::Python)
    }

    fn parse_pattern(
        &self,
        language: LanguageId,
        source: &str,
    ) -> Result<ParsedPattern, PatternParseError> {
        if let Some(pos) = source.find("1 +") {
            return Err(PatternParseError::new(
                "syntax error",
                ByteSpan::new(pos as u32, (pos + 3) as u32),
            ));
        }
        let mut bound = BTreeSet::new();
        let bytes = source.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_uppercase()
                        || bytes[i].is_ascii_digit()
                        || bytes[i] == b'_')
                {
                    i += 1;
                }
                if i > start + 1 {
                    bound.insert(source[start..i].to_string());
                }
            } else {
                i += 1;
            }
        }
        Ok(ParsedPattern {
            language,
            fragment: PatternFragmentKind::Expression,
            source: source.to_string(),
            ast: NormalizedAst::empty(FileId(0), language, Arc::from(source)),
            holes: Vec::new(),
            bound_metavars: bound.into_iter().collect(),
        })
    }
}

#[test]
fn normalizes_adr_0001_exactness_defaults_and_overrides() {
    let yaml = r#"
rules:
  - id: exactness-defaults
    languages: [python]
    mode: taint
    message: Verify ADR 0001 defaults
    severity: HIGH
    pattern-sources:
      - pattern: src_default()
      - pattern: src_explicit()
        exact: true
    pattern-sanitizers:
      - pattern: san_default()
      - pattern: san_explicit()
        exact: true
    pattern-sinks:
      - pattern: sink_default()
      - pattern: sink_explicit()
        exact: false
"#;
    let compiled = compile_rules(
        &[RuleSource {
            file: "r.yaml",
            content: yaml,
        }],
        &StubHost,
    )
    .unwrap();
    let rule = &compiled.rules()[0];
    assert_eq!(rule.sources.len(), 2);
    assert_eq!(rule.sources[0].kind, TaintClauseKind::Source);
    assert_eq!(rule.sources[0].exact, ExactnessDefaults::SOURCE);
    assert!(!rule.sources[0].exact);
    assert!(rule.sources[1].exact);

    assert_eq!(rule.sanitizers[0].kind, TaintClauseKind::Sanitizer);
    assert_eq!(rule.sanitizers[0].exact, ExactnessDefaults::SANITIZER);
    assert!(!rule.sanitizers[0].exact);
    assert!(rule.sanitizers[1].exact);

    assert_eq!(rule.sinks[0].kind, TaintClauseKind::Sink);
    assert_eq!(rule.sinks[0].exact, ExactnessDefaults::SINK);
    assert!(rule.sinks[0].exact);
    assert!(!rule.sinks[1].exact);
}

#[test]
fn rejects_duplicate_yaml_keys_strictly() {
    let yaml = r#"
rules:
  - id: dup-key
    languages: [python]
    message: first
    message: second
    severity: INFO
    pattern: foo()
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "dup.yaml",
            content: yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::RuleShape);
    assert!(errs[0].message.to_lowercase().contains("duplicat"));
    assert_eq!(errs[0].location.line, 6);
}

#[test]
fn rejects_non_boolean_exact_field() {
    let yaml = r#"
rules:
  - id: bad-exact
    languages: [python]
    mode: taint
    message: Bad exact value
    severity: WARNING
    pattern-sources:
      - pattern: src()
        exact: "true"
    pattern-sinks:
      - pattern: sink()
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "exact.yaml",
            content: yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].code, RuleConfigErrorCode::RuleShape);
    assert_eq!(errs[0].rule_id.as_deref(), Some("bad-exact"));
}

#[test]
fn rejects_focus_unbound_in_one_branch_of_pattern_either() {
    let yaml = r#"
rules:
  - id: partial-focus
    languages: [python]
    message: Unbound in second branch
    severity: INFO
    patterns:
      - focus-metavariable: $X
      - pattern-either:
          - pattern: foo($X)
          - pattern: bar($Y)
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "focus.yaml",
            content: yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].code, RuleConfigErrorCode::FocusUnbound);
    assert_eq!(errs[0].rule_id.as_deref(), Some("partial-focus"));
}

#[test]
fn accepts_yaml_order_independent_focus_and_not_before_positive() {
    let yaml = r#"
rules:
  - id: order-free
    languages: [python]
    message: Focus and not before positive
    severity: LOW
    patterns:
      - focus-metavariable: $VAL
      - pattern-not: sink(None)
      - pattern: sink($VAL)
"#;
    let compiled = compile_rules(
        &[RuleSource {
            file: "order.yaml",
            content: yaml,
        }],
        &StubHost,
    )
    .unwrap();
    assert_eq!(compiled.rule_count(), 1);
}

#[test]
fn rejects_duplicate_rule_id_across_multiple_files() {
    let a = r#"
rules:
  - id: shared-id
    languages: [python]
    message: File A
    severity: INFO
    pattern: a()
"#;
    let b = r#"
rules:
  - id: shared-id
    languages: [python]
    message: File B
    severity: INFO
    pattern: b()
"#;
    let errs = compile_rules(
        &[
            RuleSource {
                file: "a.yaml",
                content: a,
            },
            RuleSource {
                file: "b.yaml",
                content: b,
            },
        ],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].code, RuleConfigErrorCode::DuplicateRuleId);
    assert_eq!(errs[0].rule_id.as_deref(), Some("shared-id"));
    assert_eq!(errs[0].location.file, "b.yaml");
    assert!(errs[0].message.contains("a.yaml"));
}

#[test]
fn accepts_inert_semgrep_style_metadata_and_rejects_metavariable_comparison() {
    let valid_meta = r#"
rules:
  - id: django-raw-query
    languages: [python]
    message: Raw SQL query
    severity: WARNING
    metadata:
      cwe:
        - "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
      owasp:
        - A03:2021 - Injection
      category: security
      technology:
        - django
      confidence: MEDIUM
      likelihood: MEDIUM
      impact: HIGH
    pattern: $MODEL.objects.raw($QUERY)
"#;
    let compiled = compile_rules(
        &[RuleSource {
            file: "meta.yaml",
            content: valid_meta,
        }],
        &StubHost,
    )
    .unwrap();
    assert_eq!(compiled.rule_count(), 1);
    assert!(compiled.rules()[0].metadata.is_some());

    let bad_cmp = r#"
rules:
  - id: insecure-printf
    languages: [python]
    message: Unsafe printf
    severity: ERROR
    patterns:
      - pattern: printf($FMT, ...)
      - metavariable-comparison:
          metavariable: $FMT
          comparison: $FMT != "%s"
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "cmp.yaml",
            content: bad_cmp,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::UnsupportedOperator);
    assert_eq!(
        errs[0].span_text.as_deref(),
        Some("metavariable-comparison")
    );
}

#[test]
fn rejects_mixed_search_and_taint_keys_and_unsupported_operators() {
    let mixed = r#"
rules:
  - id: mixed-mode
    languages: [python]
    mode: taint
    message: Mixed
    severity: ERROR
    pattern: foo()
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink()
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "m.yaml",
            content: mixed,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::RuleShape);

    let nested_not = r#"
rules:
  - id: nested-not
    languages: [python]
    message: Nested pattern-not
    severity: INFO
    patterns:
      - pattern: foo($X)
      - pattern-not:
          pattern-either:
            - pattern: foo(1)
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "n.yaml",
            content: nested_not,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::UnsupportedOperator);

    let list_focus = r#"
rules:
  - id: list-focus
    languages: [python]
    message: List focus
    severity: INFO
    patterns:
      - pattern: foo($A, $B)
      - focus-metavariable:
          - $A
          - $B
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "lf.yaml",
            content: list_focus,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::UnsupportedOperator);

    let dup_focus = r#"
rules:
  - id: dup-focus
    languages: [python]
    message: Duplicate focus
    severity: INFO
    patterns:
      - pattern: foo($A, $B)
      - focus-metavariable: $A
      - focus-metavariable: $B
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "df.yaml",
            content: dup_focus,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::RuleShape);

    let not_inside = r#"
rules:
  - id: not-inside
    languages: [python]
    message: Unsupported pattern-not-inside
    severity: INFO
    patterns:
      - pattern: foo($A)
      - pattern-not-inside: "def safe(): ..."
"#;
    let errs = compile_rules(
        &[RuleSource {
            file: "ni.yaml",
            content: not_inside,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::UnsupportedOperator);
}

#[test]
fn reports_accurate_locations_for_block_and_quoted_scalars() {
    // Literal block scalar (`|`) with error on the second content line (YAML line 8, col 11).
    let block_yaml = "rules:\n  - id: block-err\n    languages: [python]\n    message: Bad block pattern\n    severity: INFO\n    pattern: |\n      def $FN($ARG):\n          1 +\n";
    let errs = compile_rules(
        &[RuleSource {
            file: "block.yaml",
            content: block_yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::PatternParse);
    assert_eq!(errs[0].location.line, 8);
    assert_eq!(errs[0].location.column, 11);
    let bs = errs[0].location.byte_span;
    assert_eq!(&block_yaml[bs.start as usize..bs.end as usize], "1 +");

    // Simple double-quoted scalar: column points inside quotes, not at opening `"`.
    let quoted_yaml = "rules:\n  - id: quoted-err\n    languages: [python]\n    message: Bad quoted pattern\n    severity: INFO\n    pattern: \"1 +\"\n";
    let errs = compile_rules(
        &[RuleSource {
            file: "quoted.yaml",
            content: quoted_yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::PatternParse);
    assert_eq!(errs[0].location.line, 6);
    assert_eq!(errs[0].location.column, 15);
    let bs = errs[0].location.byte_span;
    assert_eq!(&quoted_yaml[bs.start as usize..bs.end as usize], "1 +");

    // Double-quoted scalar with `\n` escape sequence preceding the offending token.
    let esc_yaml = "rules:\n  - id: esc-err\n    languages: [python]\n    message: Bad escaped quoted pattern\n    severity: INFO\n    pattern: \"a = 1\\n1 +\"\n";
    let errs = compile_rules(
        &[RuleSource {
            file: "esc.yaml",
            content: esc_yaml,
        }],
        &StubHost,
    )
    .unwrap_err();
    assert_eq!(errs[0].code, RuleConfigErrorCode::PatternParse);
    assert_eq!(errs[0].location.line, 6);
    assert_eq!(errs[0].location.column, 22);
    let bs = errs[0].location.byte_span;
    assert_eq!(&esc_yaml[bs.start as usize..bs.end as usize], "1 +");
}

#[test]
fn misplaced_supported_keys_emit_rule_shape_not_unsupported_operator() {
    for key_yaml in [
        "pattern-not: foo()",
        "pattern-inside: foo()",
        "focus-metavariable: $X",
    ] {
        let in_either = format!(
            r#"
rules:
  - id: misplaced-either
    languages: [python]
    message: Misplaced key in pattern-either
    severity: INFO
    pattern-either:
      - pattern: foo($X)
      - {key_yaml}
"#
        );
        let errs = compile_rules(
            &[RuleSource {
                file: "me.yaml",
                content: &in_either,
            }],
            &StubHost,
        )
        .unwrap_err();
        assert_eq!(
            errs[0].code,
            RuleConfigErrorCode::RuleShape,
            "expected E_RULE_SHAPE for `{key_yaml}` inside pattern-either, got {:?}",
            errs[0]
        );

        let in_taint = format!(
            r#"
rules:
  - id: misplaced-taint
    languages: [python]
    mode: taint
    message: Misplaced key in taint clause
    severity: WARNING
    pattern-sources:
      - pattern: src($X)
        {key_yaml}
    pattern-sinks:
      - pattern: sink($X)
"#
        );
        let errs = compile_rules(
            &[RuleSource {
                file: "mt.yaml",
                content: &in_taint,
            }],
            &StubHost,
        )
        .unwrap_err();
        assert_eq!(
            errs[0].code,
            RuleConfigErrorCode::RuleShape,
            "expected E_RULE_SHAPE for `{key_yaml}` in taint clause, got {:?}",
            errs[0]
        );
    }
}
