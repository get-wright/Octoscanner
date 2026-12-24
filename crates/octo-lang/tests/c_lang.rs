use octo_core::{
    FileId, IncompleteClass, IncompleteCode, LanguageId, PatternHoleKind, PatternLanguageHost,
};
use octo_lang::{
    LanguageRegistry, ParseLimits, PreprocConfig, parse_and_lower_file_with_limits,
    preprocess_and_lower_c_file,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn c_pattern_supports_metavars_ellipses_and_disambiguates_gcc_dollar_and_strings() {
    let reg = LanguageRegistry::new();
    assert!(reg.supports_language(LanguageId::C));

    let p = reg
        .parse_pattern(LanguageId::C, "system($CMD)")
        .expect("valid call pattern");
    assert_eq!(p.language, LanguageId::C);
    assert_eq!(p.bound_metavars, vec!["$CMD"]);

    let p_args = reg
        .parse_pattern(LanguageId::C, "fopen($PATH, ...)")
        .expect("valid arg ellipsis pattern");
    assert!(
        p_args
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ArgumentEllipsis))
    );

    let p_fmt = reg
        .parse_pattern(LanguageId::C, "printf($FMT, ...)")
        .expect("valid printf ellipsis pattern");
    assert_eq!(p_fmt.bound_metavars, vec!["$FMT"]);

    let p_stmt = reg
        .parse_pattern(LanguageId::C, "if ($C) { ... system($X); ... }")
        .expect("valid statement ellipsis pattern");
    assert!(
        p_stmt
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::StatementEllipsis))
    );

    let p_var_params = reg
        .parse_pattern(LanguageId::C, "int f(int a, ...) { return a; }")
        .expect("valid variadic/param ellipsis pattern");
    assert!(
        p_var_params
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ParameterEllipsis))
    );

    let p_only_ellipsis_param = reg
        .parse_pattern(LanguageId::C, "void f(...) { system($X); }")
        .expect("valid single ellipsis param pattern");
    assert!(
        p_only_ellipsis_param
            .holes
            .iter()
            .any(|h| matches!(h.kind, PatternHoleKind::ParameterEllipsis))
    );

    // GCC `$` inside an ordinary identifier is preserved verbatim, not treated as a metavariable.
    let p_gcc = reg
        .parse_pattern(LanguageId::C, "foo$bar($X)")
        .expect("GCC identifier with embedded $ should be accepted");
    assert_eq!(p_gcc.bound_metavars, vec!["$X"]);

    // `$METAVAR` inside strings/comments is preserved verbatim and never bound.
    let p_str = reg
        .parse_pattern(LanguageId::C, "puts(\"$NOT_A_VAR\") // $ALSO_NOT_A_VAR")
        .expect("string and comment tokens should not become metavars");
    assert!(p_str.bound_metavars.is_empty());
}

#[test]
fn c_pattern_fails_closed_on_invalid_metavars_and_syntax_errors() {
    let reg = LanguageRegistry::new();
    for bad in [
        "",
        "   // only comment",
        "system(",
        "system($cmd)",
        "system($_)",
        "system($...ARGS)",
        "system($)",
        "if ($X) { system($Y)",
    ] {
        let err = reg.parse_pattern(LanguageId::C, bad);
        assert!(err.is_err(), "expected pattern `{bad}` to fail closed");
    }
}

#[test]
fn c_preprocessor_expands_include_macros_and_preserves_origin_spans() {
    let dir = make_temp_dir("c_preproc_include");
    let inc_dir = dir.join("inc");
    fs::create_dir_all(&inc_dir).unwrap();
    fs::write(inc_dir.join("macros.h"), "#define RUN(x) system(x)\n").unwrap();

    let src = "#include \"macros.h\"\nvoid f(char *cmd) {\n    RUN(cmd);\n}\n";
    let main_path = dir.join("main.c");
    fs::write(&main_path, src).unwrap();

    let cfg = PreprocConfig {
        include_dirs: vec![inc_dir],
        ..PreprocConfig::default()
    };
    let lowered = preprocess_and_lower_c_file(
        FileId(1),
        Some(&main_path),
        Arc::from(src),
        &cfg,
        &ParseLimits::default(),
    );

    assert!(
        lowered.incomplete.is_empty(),
        "unexpected incomplete diagnostics: {:?}",
        lowered.incomplete
    );
    assert!(
        lowered.ast.text.contains("system(cmd)"),
        "expected expanded buffer to contain `system(cmd)`, got:\n{}",
        lowered.ast.text
    );

    let call_off = lowered.ast.text.find("system(cmd)").unwrap();
    let call_span =
        octo_core::ByteSpan::new(call_off as u32, (call_off + "system(cmd)".len()) as u32);
    let orig = lowered.ast.resolve_origin(call_span);
    assert_eq!(orig.file, FileId(1));
    let expected_start = src.find("RUN(cmd)").unwrap() as u32;
    let expected_end = expected_start + "RUN(cmd)".len() as u32;
    assert_eq!(orig.range.start, expected_start);
    assert_eq!(orig.range.end, expected_end);
    assert!(orig.expansion.is_some());

    let exp_entry = lowered
        .ast
        .expansions
        .as_ref()
        .unwrap()
        .get(orig.expansion.unwrap())
        .unwrap();
    assert_eq!(exp_entry.macro_name, "RUN");
    assert_eq!(exp_entry.call_site.file, FileId(1));
    assert_ne!(exp_entry.def_site.file, FileId(1));

    // Verify argument token `cmd` maps precisely back to `cmd` inside `RUN(cmd)`.
    let arg_off = call_off + "system(".len();
    let arg_span = octo_core::ByteSpan::new(arg_off as u32, (arg_off + 3) as u32);
    let arg_orig = lowered.ast.resolve_origin(arg_span);
    assert_eq!(arg_orig.file, FileId(1));
    assert_eq!(
        &src[arg_orig.range.start as usize..arg_orig.range.end as usize],
        "cmd"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_preprocessor_reports_complex_constructs_and_budgets_cleanly() {
    let cfg = PreprocConfig::default();

    // 1. Token pasting `##` -> PrecisionTierGap (`UnsupportedLanguageConstruct`).
    let paste_src = "#define JOIN(a, b) a ## b\nint f(void) { return JOIN(x, y); }\n";
    let paste_res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(paste_src),
        &cfg,
        &ParseLimits::default(),
    );
    assert!(
        paste_res
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::UnsupportedLanguageConstruct
                && k.code.class() == IncompleteClass::PrecisionTierGap),
        "expected UnsupportedLanguageConstruct for `##`, got {:?}",
        paste_res.incomplete
    );

    // 2. Split-brace `#ifdef` -> PrecisionTierGap (`UnsupportedLanguageConstruct`).
    let split_src = "int f(int x, int y) {\n#ifdef A\n    if (x) {\n#else\n    if (y) {\n#endif\n        return 1;\n    }\n    return 0;\n}\n";
    let split_res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(split_src),
        &cfg,
        &ParseLimits::default(),
    );
    assert!(
        split_res
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::UnsupportedLanguageConstruct
                && k.code.class() == IncompleteClass::PrecisionTierGap),
        "expected UnsupportedLanguageConstruct for split-brace #ifdef, got {:?}",
        split_res.incomplete
    );

    // 3. Missing header -> PrecisionTierGap (`MissingHeader`).
    let miss_src = "#include \"does_not_exist_octo.h\"\nint main(void) { return 0; }\n";
    let miss_res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(miss_src),
        &cfg,
        &ParseLimits::default(),
    );
    assert!(
        miss_res
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MissingHeader
                && k.code.class() == IncompleteClass::PrecisionTierGap),
        "expected MissingHeader, got {:?}",
        miss_res.incomplete
    );

    // 4. Recursive macro -> AnalysisDegradation (`PreprocBudgetExceeded`).
    let rec_src = "#define A B\n#define B A\nint f(void) { return A; }\n";
    let rec_res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(rec_src),
        &cfg,
        &ParseLimits::default(),
    );
    assert!(
        rec_res
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::PreprocBudgetExceeded
                && k.code.class() == IncompleteClass::AnalysisDegradation),
        "expected PreprocBudgetExceeded for recursive macro, got {:?}",
        rec_res.incomplete
    );

    // 5. Macro budget exhaustion (token limit) -> AnalysisDegradation (`PreprocBudgetExceeded`).
    let tiny_cfg = PreprocConfig {
        max_expanded_tokens: 4,
        ..PreprocConfig::default()
    };
    let budget_src = "int f(void) { int a = 1; int b = 2; int c = 3; return a + b + c; }\n";
    let budget_res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(budget_src),
        &tiny_cfg,
        &ParseLimits::default(),
    );
    assert!(
        budget_res
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::PreprocBudgetExceeded
                && k.code.class() == IncompleteClass::AnalysisDegradation),
        "expected PreprocBudgetExceeded for token budget, got {:?}",
        budget_res.incomplete
    );
}

#[test]
fn calling_conventions_are_not_reported_in_either_language() {
    for language in [LanguageId::C, LanguageId::Cpp] {
        let lower = |text: &str| {
            let text = Arc::from(text);
            parse_and_lower_file_with_limits(FileId(0), language, text, &ParseLimits::default())
        };
        let lowered = lower("static void __stdcall f(char *p) { sink(p); }\n");
        assert_eq!(lowered.incomplete, [], "{language:?}");
        // The same check does notice a construct that is not supported.
        let lowered = lower("void f(void) { asm(\"nop\"); }\n");
        assert!(!lowered.incomplete.is_empty(), "{language:?}");
    }
}

#[test]
fn c_preprocessor_evaluates_if_elif_defined_and_cli_defines() {
    let src = "\
#if defined(USE_SAFE) && (LEVEL >= 2)
int f(void) { return 1; }
#elif defined(ALT)
int f(void) { return 2; }
#else
int f(void) { return 3; }
#endif
";
    let cfg_safe = PreprocConfig {
        defines: vec![
            ("USE_SAFE".to_string(), None),
            ("LEVEL".to_string(), Some("3".to_string())),
        ],
        ..PreprocConfig::default()
    };
    let out_safe = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(src),
        &cfg_safe,
        &ParseLimits::default(),
    );
    assert!(out_safe.ast.text.contains("return 1"));
    assert!(!out_safe.ast.text.contains("return 2"));
    assert!(!out_safe.ast.text.contains("return 3"));

    let cfg_alt = PreprocConfig {
        defines: vec![("ALT".to_string(), None)],
        undefines: vec!["USE_SAFE".to_string()],
        ..PreprocConfig::default()
    };
    let out_alt = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(src),
        &cfg_alt,
        &ParseLimits::default(),
    );
    assert!(out_alt.ast.text.contains("return 2"));
    assert!(!out_alt.ast.text.contains("return 1"));
    assert!(!out_alt.ast.text.contains("return 3"));
    assert!(
        !out_alt
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::AmbiguousPreprocessorBranch),
        "explicit -U USE_SAFE + -D ALT must not emit ambiguity: {:?}",
        out_alt.incomplete
    );

    // When `USE_SAFE` is unknown (neither -D nor -U) and `ALT` is defined, analyze both
    // the unknown `#if` branch and the definitely-true `#elif` branch conservatively.
    let cfg_unknown = PreprocConfig {
        defines: vec![("ALT".to_string(), None)],
        ..PreprocConfig::default()
    };
    let out_unknown = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(src),
        &cfg_unknown,
        &ParseLimits::default(),
    );
    assert!(out_unknown.ast.text.contains("return 1"));
    assert!(out_unknown.ast.text.contains("return 2"));
    assert!(!out_unknown.ast.text.contains("return 3"));
    assert!(
        out_unknown
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::AmbiguousPreprocessorBranch
                && k.code.class() == IncompleteClass::PrecisionTierGap),
        "expected AmbiguousPreprocessorBranch, got {:?}",
        out_unknown.incomplete
    );
}

#[test]
fn c_preprocessor_skips_benign_mutually_guarded_header_cycles() {
    let dir = make_temp_dir("mutual_guard");
    let a_path = dir.join("a.h");
    let b_path = dir.join("b.h");
    fs::write(
        &a_path,
        "#ifndef _A_H\n#define _A_H\n#include \"b.h\"\nint from_a(void);\n#endif\n",
    )
    .unwrap();
    fs::write(
        &b_path,
        "#ifndef _B_H\n#define _B_H\n#include \"a.h\"\nint from_b(void);\n#endif\n",
    )
    .unwrap();
    let cfg = PreprocConfig {
        include_dirs: vec![dir.clone()],
        ..PreprocConfig::default()
    };
    let main_src = "#include \"a.h\"\nint main(void) { return from_a() + from_b(); }\n";
    let res = preprocess_and_lower_c_file(
        FileId(0),
        Some(&dir.join("main.c")),
        Arc::from(main_src),
        &cfg,
        &ParseLimits::default(),
    );
    assert!(
        !res.incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::PreprocBudgetExceeded),
        "benign mutually-guarded headers must not emit PreprocBudgetExceeded: {:?}",
        res.incomplete
    );
    assert!(res.ast.text.contains("from_a"));
    assert!(res.ast.text.contains("from_b"));
    let _ = fs::remove_dir_all(&dir);
}

fn make_temp_dir(label: &str) -> PathBuf {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("octoscanner_{label}_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
