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

    // Keyword argument value and parenthesized expression ellipses are expression `Ellipsis`.
    let kw_ellipsis = host
        .parse_pattern(LanguageId::Python, "foo(a=...)")
        .expect("kwarg ellipsis should parse");
    assert_eq!(kw_ellipsis.holes[0].kind, PatternHoleKind::Ellipsis);

    let paren_expr = host
        .parse_pattern(LanguageId::Python, "($X + ...)")
        .expect("parenthesized expression ellipsis should parse");
    assert!(
        paren_expr
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::Ellipsis))
    );
    assert!(
        !paren_expr
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ArgumentEllipsis))
    );

    // Call argument binary expression `foo($X + ...)` and `foo(... + $X)`.
    let arg_expr = host
        .parse_pattern(LanguageId::Python, "foo($X + ...)")
        .expect("call arg expression ellipsis should parse");
    assert!(
        !arg_expr
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ArgumentEllipsis))
    );

    let leading_arg_expr = host
        .parse_pattern(LanguageId::Python, "foo(... + $X)")
        .expect("leading call arg expression ellipsis should parse");
    assert!(
        !leading_arg_expr
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ArgumentEllipsis))
    );

    // Semicolon-separated statement ellipsis `a(); ...; b()`.
    let semi_stmt = host
        .parse_pattern(LanguageId::Python, "a(); ...; b()")
        .expect("semicolon statement ellipsis should parse");
    assert_eq!(semi_stmt.holes[0].kind, PatternHoleKind::StatementEllipsis);

    // Default parameter value and typed annotation ellipses are expression `Ellipsis`, not `ParameterEllipsis`.
    let default_param = host
        .parse_pattern(LanguageId::Python, "def f(a=...):\n    pass")
        .expect("default parameter ellipsis should parse");
    assert_eq!(default_param.holes[0].kind, PatternHoleKind::Ellipsis);

    let typed_param = host
        .parse_pattern(LanguageId::Python, "def f(a: ...):\n    pass")
        .expect("typed parameter ellipsis should parse");
    assert_eq!(typed_param.holes[0].kind, PatternHoleKind::Ellipsis);

    let trailing_param_ellipsis = host
        .parse_pattern(LanguageId::Python, "def f(a=..., ...):\n    pass")
        .expect("mixed default and parameter ellipsis should parse");
    assert_eq!(
        trailing_param_ellipsis.holes[0].kind,
        PatternHoleKind::Ellipsis
    );
    assert_eq!(
        trailing_param_ellipsis.holes[1].kind,
        PatternHoleKind::ParameterEllipsis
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
    assert!(parsed.source.contains("\"$lower\""));
    assert!(parsed.source.contains("# $comment ..."));
}

#[test]
fn handles_fstring_backslash_and_double_brace_rules() {
    let host = LanguageRegistry::new();

    // In Python f-strings, `\` does NOT escape `{`; `$VAL` is still an interpolation metavariable.
    let escaped_bs = host
        .parse_pattern(LanguageId::Python, r#"f"\{$VAL}""#)
        .expect("f-string with literal backslash before interpolation should parse");
    assert_eq!(escaped_bs.bound_metavars, vec!["$VAL"]);

    // `{{` and `}}` escape braces so `$LITERAL` stays literal text.
    let double_brace = host
        .parse_pattern(LanguageId::Python, r#"f"{{$LITERAL}}""#)
        .expect("f-string with escaped double braces should parse");
    assert!(double_brace.bound_metavars.is_empty());
    assert!(double_brace.holes.is_empty());
}

#[test]
fn preserves_raw_mode_across_fstring_interpolation() {
    let host = LanguageRegistry::new();
    let ok = host
        .parse_pattern(LanguageId::Python, r#"rf"\{$VAL}""#)
        .expect("raw f-string interpolation should parse");
    assert_eq!(ok.bound_metavars, vec!["$VAL"]);

    // Raw f-string after interpolation: `\"` closes after the escaped backslash rather than consuming closing quote.
    let after_interp = host
        .parse_pattern(LanguageId::Python, r#"rf"{$A}\n{$B}""#)
        .expect("raw f-string with multiple interpolations should parse");
    assert_eq!(after_interp.bound_metavars, vec!["$A", "$B"]);
}

#[test]
fn rejects_lowercase_anonymous_ellipsis_unicode_and_bare_dollar_metavars() {
    let host = LanguageRegistry::new();
    for bad in [
        "foo($lower)",
        "foo($Mixed)",
        "foo($Xé)",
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
            res.unwrap()
        );
    }
}
