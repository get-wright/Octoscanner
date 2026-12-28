use octo_core::{
    AstNodeKind, FileId, IncompleteCode, LanguageId, PatternHoleKind, PatternLanguageHost,
};
use octo_lang::{LanguageRegistry, lower_file_to_cfgs, parse_and_lower_file};
use std::sync::Arc;

/// Code that the grammar reads as types in place of values can be as deep as the file is long.
#[test]
fn deeply_nested_go_is_lowered_down_to_the_depth_limit() {
    let deep = |open: &str, close: &str| open.repeat(50_000) + "a" + &close.repeat(50_000);
    for body in [
        format!("_ = f[{}](x)", deep("a[", "]")),
        format!("_ = f[{}][j]", deep("a[i.x][", "]")),
        format!("_ = new(*{})", deep("a[", "]")),
        format!("_ = new({})", deep("f(", ")")),
        format!("_ = {}", deep("f[T](", ")")),
        format!("_ = {}", deep("[]T{", "}")),
        format!("_ = {}{{}}", "[]".repeat(50_000) + "int"),
    ] {
        let source = format!("package p\nfunc g() {{\n\t{body}\n}}\n");
        let lowered = parse_and_lower_file(FileId(0), LanguageId::Go, source.into());
        let limit = IncompleteCode::SyntaxDepthLimitExceeded;
        let reached = lowered.incomplete.iter().any(|site| site.code == limit);
        assert!(reached || body.ends_with("int{}"), "{}", &body[..20]);
    }
}

#[test]
fn parses_go_patterns_with_metavars_and_ellipses() {
    let host = LanguageRegistry::new();

    // Call expression with metavariable and argument ellipsis
    let pat = host
        .parse_pattern(LanguageId::Go, r#"exec.Command($CMD, ...)"#)
        .unwrap();
    assert_eq!(pat.language, LanguageId::Go);
    assert_eq!(pat.bound_metavars, vec!["$CMD"]);
    assert_eq!(pat.holes.len(), 2);
    assert!(matches!(
        pat.holes[0].kind,
        PatternHoleKind::Metavariable { ref name } if name == "$CMD"
    ));
    assert_eq!(pat.holes[1].kind, PatternHoleKind::ArgumentEllipsis);

    // Function declaration with parameter ellipsis and body statement ellipsis
    let fn_pat = host
        .parse_pattern(LanguageId::Go, "func $F($A, ...) {\n    ...\n}")
        .unwrap();
    assert_eq!(fn_pat.bound_metavars, vec!["$A", "$F"]);
    assert!(
        fn_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ParameterEllipsis)
    );
    assert!(
        fn_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::StatementEllipsis)
    );

    // Multi-statement sequence with statement ellipsis
    let seq_pat = host
        .parse_pattern(LanguageId::Go, "$X := src()\n...\nsink($X)")
        .unwrap();
    assert!(
        seq_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::StatementEllipsis)
    );

    // Method declaration pattern
    let method_pat = host
        .parse_pattern(LanguageId::Go, "func ($R *Server) Handle(...) { ... }")
        .unwrap();
    assert!(method_pat.bound_metavars.contains(&"$R".to_string()));
    assert!(
        method_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ParameterEllipsis),
        "method param ellipsis must be ParameterEllipsis: {:?}",
        method_pat.holes
    );

    // Anonymous func literal pattern
    let anon_pat = host
        .parse_pattern(LanguageId::Go, "func (...) { ... }")
        .unwrap();
    assert!(
        anon_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ParameterEllipsis),
        "anonymous func param ellipsis must be ParameterEllipsis: {:?}",
        anon_pat.holes
    );

    // Generic function declaration pattern
    let generic_fn_pat = host
        .parse_pattern(LanguageId::Go, "func $F[T any](...) { ... }")
        .unwrap();
    assert_eq!(generic_fn_pat.bound_metavars, vec!["$F"]);
    assert!(
        generic_fn_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ParameterEllipsis),
        "generic func param ellipsis must be ParameterEllipsis: {:?}",
        generic_fn_pat.holes
    );

    // Generic call pattern with argument ellipsis
    let generic_call_pat = host
        .parse_pattern(LanguageId::Go, "G[string](...)")
        .unwrap();
    assert!(
        generic_call_pat
            .holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ArgumentEllipsis),
        "generic call ellipsis must be ArgumentEllipsis: {:?}",
        generic_call_pat.holes
    );
    assert!(
        generic_call_pat
            .ast
            .nodes
            .iter()
            .any(|n| n.kind == AstNodeKind::AmbiguousCallOrCast),
        "expected AmbiguousCallOrCast for G[string](...)"
    );
}

#[test]
fn preserves_native_go_variadic_and_array_ellipses_and_literals() {
    let host = LanguageRegistry::new();

    // Native variadic call argument forwarding `args...` must NOT become a hole
    let var_call = host
        .parse_pattern(LanguageId::Go, r#"exec.Command("sh", args...)"#)
        .unwrap();
    assert!(var_call.holes.is_empty(), "holes: {:?}", var_call.holes);

    // Native variadic parameter `args ...string` must NOT become a hole
    let var_param = host
        .parse_pattern(LanguageId::Go, "func run(args ...string) {}")
        .unwrap();
    assert!(var_param.holes.is_empty(), "holes: {:?}", var_param.holes);

    // Implicit-length array `[...]int{1, 2, 3}` must NOT become a hole
    let arr_pat = host
        .parse_pattern(LanguageId::Go, "a := [...]int{1, 2, 3}")
        .unwrap();
    assert!(arr_pat.holes.is_empty(), "holes: {:?}", arr_pat.holes);

    // `$X` and `...` inside strings/raw-strings/runes/comments stay literal
    let lit_pat = host
        .parse_pattern(
            LanguageId::Go,
            "s := \"$NOT_A_VAR ...\"\nr := `$ALSO_NOT ...`\n// $COMMENT ...\n/* $BLOCK ... */",
        )
        .unwrap();
    assert!(lit_pat.holes.is_empty(), "holes: {:?}", lit_pat.holes);

    // Collision-free placeholder prefix avoids user identifiers containing `__octo_hole_`
    let collide = host
        .parse_pattern(LanguageId::Go, "sink(__octo_hole_m0, $X)")
        .unwrap();
    assert_eq!(collide.holes.len(), 1);
    assert_eq!(collide.bound_metavars, vec!["$X"]);
}

#[test]
fn fails_closed_with_mapped_spans_on_invalid_go_patterns() {
    let host = LanguageRegistry::new();

    let invalid_cases = [
        ("", "empty"),
        ("   \n// only comment\n", "no executable"),
        ("sink($)", "invalid metavariable"),
        ("sink($foo)", "lowercase"),
        ("sink($Foo)", "uppercase"),
        ("sink($_)", "underscore"),
        ("sink($...ARGS)", "ellipsis metavariable"),
        ("exec.Command(\"sh\",", "syntax"),
        ("x := 1 }\nfunc escape() { y := 2", "unbalanced"),
        ("if $C {", "syntax"),
        ("import (\n  ...\n)\n", "needs a path"),
        (
            "import (\n  // Add \"fmt\" here\n  ...\n)\n",
            "needs a path",
        ),
    ];

    for (src, expected_substr) in invalid_cases {
        let err = host
            .parse_pattern(LanguageId::Go, src)
            .expect_err(&format!("expected error for pattern `{src}`"));
        assert!(
            err.message.to_lowercase().contains(expected_substr),
            "pattern `{src}`: expected `{expected_substr}` in `{}`",
            err.message
        );
        assert!(
            err.span.end as usize <= src.len(),
            "pattern `{src}`: mapped span {:?} out of bounds (len={})",
            err.span,
            src.len()
        );
    }
}

#[test]
fn lowers_single_arg_calls_and_generic_calls_as_ambiguous_call_or_cast() {
    let src = r#"package main

func demo(x string) {
    _ = string(x)
    _ = MyType(x)
    _ = []byte(x)
    _ = G[string](x)
    _ = twoArgs(x, x)
}
"#;
    let lowered = parse_and_lower_file(octo_core::FileId(0), LanguageId::Go, Arc::from(src));
    let ambig_texts: Vec<&str> = lowered
        .ast
        .nodes
        .iter()
        .filter(|n| n.kind == AstNodeKind::AmbiguousCallOrCast)
        .map(|n| lowered.ast.slice(n.span))
        .collect();
    for expected in ["string(x)", "MyType(x)", "[]byte(x)", "G[string](x)"] {
        assert!(
            ambig_texts.contains(&expected),
            "expected `{expected}` as AmbiguousCallOrCast, got {ambig_texts:?}"
        );
    }
    assert!(
        !ambig_texts.contains(&"twoArgs(x, x)"),
        "multi-arg call must remain Call, not AmbiguousCallOrCast: {ambig_texts:?}"
    );
}

#[test]
fn lowers_ambiguous_call_or_cast_and_reports_precision_tier_gaps() {
    let src = r#"package main

import "C"

func demo(ch chan string, x string) {
    _ = []byte(x)
    _ = string(x)
    _ = G[string](x)
    go work(x)
    ch <- x
    _ = <-ch
    select {
    case v := <-ch:
        _ = v
    }
    fn := func(s string) string { return s }
    _ = fn(x)
}
"#;
    let lowered = parse_and_lower_file(octo_core::FileId(0), LanguageId::Go, Arc::from(src));
    assert!(
        lowered
            .ast
            .nodes
            .iter()
            .any(|n| n.kind == AstNodeKind::AmbiguousCallOrCast),
        "expected AmbiguousCallOrCast nodes for `[]byte(x)` / `G[string](x)`"
    );

    let file_cfgs = lower_file_to_cfgs(&lowered.ast, octo_core::FileId(0));
    let all_gaps: Vec<_> = lowered
        .incomplete
        .iter()
        .chain(file_cfgs.incomplete.iter())
        .collect();
    assert!(
        all_gaps.len() >= 5,
        "expected PrecisionTierGap diagnostics for import \"C\", go, send, recv, select, func literal; got {all_gaps:?}"
    );
    assert!(
        all_gaps
            .iter()
            .all(|g| g.code == IncompleteCode::UnsupportedLanguageConstruct)
    );
}

#[test]
fn reads_comments_of_an_import_block_as_comments() {
    let host = LanguageRegistry::new();
    for src in [
        "import (\n  // 1) Standard library\n  \"fmt\"\n  ...\n)\n",
        "import (\n  /* a ) b */\n  \"os\"\n  ...\n)\n",
        "import /* ( */ (\n  ...\n  `os` // (\n)\n",
    ] {
        host.parse_pattern(LanguageId::Go, src)
            .unwrap_or_else(|err| panic!("`{src}`: {}", err.message));
    }
}
