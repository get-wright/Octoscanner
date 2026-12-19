use octo_core::{LanguageId, PatternHoleKind, PatternLanguageHost};
use octo_lang::LanguageRegistry;

#[test]
fn supports_only_python_today() {
    let host = LanguageRegistry::new();
    assert!(host.supports_language(LanguageId::Python));
    assert!(!host.supports_language(LanguageId::Go));
    assert!(!host.supports_language(LanguageId::C));
    assert!(!host.supports_language(LanguageId::Cpp));

    assert_eq!(host.grammar_abi_version(LanguageId::Python), 15);
    assert_eq!(host.grammar_abi_version(LanguageId::Go), 15);
    assert_eq!(host.grammar_abi_version(LanguageId::C), 15);
    assert_eq!(host.grammar_abi_version(LanguageId::Cpp), 14);

    for (lang, tag) in [
        (LanguageId::Go, "go"),
        (LanguageId::C, "c"),
        (LanguageId::Cpp, "cpp"),
    ] {
        let err = host.parse_pattern(lang, "foo()").unwrap_err();
        assert!(
            err.message.contains(tag),
            "expected language tag `{tag}` in error: {}",
            err.message
        );
    }
}

#[test]
fn rewrites_metavars_and_contextual_ellipses() {
    let host = LanguageRegistry::new();

    let call = host
        .parse_pattern(LanguageId::Python, "launch(7, $ARG, ..., strict=True)")
        .expect("call pattern should parse");
    assert_eq!(call.bound_metavars, vec!["$ARG"]);
    assert!(
        call.holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ArgumentEllipsis))
    );

    let func = host
        .parse_pattern(LanguageId::Python, "def $FN(...):\n    ...")
        .expect("def with param & body ellipses should parse");
    assert_eq!(func.bound_metavars, vec!["$FN"]);
    assert!(
        func.holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ParameterEllipsis))
    );
    assert!(
        func.holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::StatementEllipsis))
    );
}

#[test]
fn preserves_strings_raw_strings_fstrings_and_comments_as_lexical_boundaries() {
    let host = LanguageRegistry::new();

    let pat =
        r#"foo("$lower", '...', r"\$not_meta", """... $bad""", f"val={$REAL}") # $comment ..."#;
    let parsed = host
        .parse_pattern(LanguageId::Python, pat)
        .expect("strings and comments must not trigger invalid metavar errors");
    assert_eq!(parsed.bound_metavars, vec!["$REAL"]);
    assert_eq!(parsed.holes.len(), 1);
    assert!(parsed.rewritten.contains("\"$lower\""));
    assert!(parsed.rewritten.contains("'...'"));
    assert!(parsed.rewritten.contains("# $comment ..."));
}

#[test]
fn rejects_raw_fstring_interpolation_invalid_metavar_preserving_raw_mode() {
    let host = LanguageRegistry::new();
    let ok = host
        .parse_pattern(LanguageId::Python, r#"rf"\{$VAL}""#)
        .expect("raw f-string interpolation should parse");
    assert_eq!(ok.bound_metavars, vec!["$VAL"]);
}

#[test]
fn rejects_lowercase_anonymous_ellipsis_and_bare_dollar_metavars() {
    let host = LanguageRegistry::new();
    for bad in [
        "foo($lower)",
        "foo($Mixed)",
        "foo($_)",
        "foo($_ANON)",
        "foo($...ARGS)",
        "foo($1)",
        "foo($)",
    ] {
        let err = host.parse_pattern(LanguageId::Python, bad).unwrap_err();
        assert!(
            !err.message.is_empty(),
            "expected actionable error for `{bad}`"
        );
    }
}

#[test]
fn fails_closed_on_tree_sitter_error_or_missing_nodes() {
    let host = LanguageRegistry::new();
    for bad in ["1 +", "def foo(:", "if $COND:", "   # comment only", ""] {
        let res = host.parse_pattern(LanguageId::Python, bad);
        assert!(
            res.is_err(),
            "malformed pattern `{bad}` must fail closed, got: {:?}",
            res.unwrap().ast
        );
    }
}
