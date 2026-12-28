use octo_lang::LanguageRegistry;
use octo_match::{RuleSource, compile_rules};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

#[test]
fn validates_reference_and_oss_rule_packs_with_exit_0() {
    let root = repo_root();
    let ref_rules = root.join("tests/conformance/reference/rules.yaml");
    let oss_rules = root.join("tests/fixtures/python/oss/rules.yaml");

    let output = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&ref_rules)
        .arg("--rules")
        .arg(&oss_rules)
        .output()
        .expect("failed to execute octoscanner");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "operational validation summary must go to stderr, got stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Validated 20 rule(s)"), "stderr: {stderr}");

    // Also verify normalized exactness defaults on the real reference rules.
    let ref_content = fs::read_to_string(&ref_rules).unwrap();
    let host = LanguageRegistry::new();
    let compiled = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &ref_content,
        }],
        &host,
    )
    .unwrap();
    assert_eq!(compiled.rule_count(), 16);
    let local_flow = compiled
        .rules()
        .iter()
        .find(|r| r.rule_id == "local-flow")
        .unwrap();
    assert!(!local_flow.sources[0].exact);
    assert!(!local_flow.sanitizers[0].exact);
    assert!(local_flow.sinks[0].exact);
}

#[test]
fn rejects_all_six_invalid_conformance_fixtures_with_exact_codes() {
    let root = repo_root();
    let invalid_dir = root.join("tests/conformance/invalid");
    let expected_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(invalid_dir.join("expected.json")).unwrap())
            .unwrap();

    let cases = expected_json["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);

    for case in cases {
        let file = case["file"].as_str().unwrap();
        let expected_code = case["code"].as_str().unwrap();
        let path = invalid_dir.join(file);

        let output = Command::new(bin_path())
            .args(["validate-rules", "--rules"])
            .arg(&path)
            .output()
            .expect("failed to execute octoscanner");

        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit 2 for {file}, stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "stdout must be empty on error for {file}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_code),
            "expected {expected_code} for {file}, got:\n{stderr}"
        );
        assert!(
            stderr.contains(file),
            "expected YAML filename {file} in diagnostic:\n{stderr}"
        );
        assert!(
            stderr.contains("(rule `"),
            "expected rule ID in diagnostic for {file}:\n{stderr}"
        );
    }
}

#[test]
fn rejects_lowercase_metavariable_and_supports_directory_discovery() {
    let root = repo_root();
    let tmp_dir = std::env::temp_dir().join(format!("octoscanner-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(tmp_dir.join("nested")).unwrap();

    // Valid directory scan.
    let valid_yaml = r#"
rules:
  - id: dir-rule-a
    languages: [python]
    message: Valid rule in dir
    severity: INFO
    pattern: foo("$lower", ...) # $bad ...
"#;
    fs::write(tmp_dir.join("nested/a.yml"), valid_yaml).unwrap();

    let ok_out = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&tmp_dir)
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Add a rule with lowercase metavariable -> entire directory must fail atomically with exit 2.
    let bad_yaml = r#"
rules:
  - id: bad-lower
    languages: [python]
    message: Lowercase metavariable
    severity: INFO
    pattern: sink($lower)
"#;
    fs::write(tmp_dir.join("b.yaml"), bad_yaml).unwrap();

    let bad_out = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&tmp_dir)
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    assert!(bad_out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("E_PATTERN_PARSE"), "stderr: {stderr}");
    assert!(stderr.contains("$lower"), "stderr: {stderr}");

    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = root;
}

#[test]
fn rejects_unimplemented_language_tags_explicitly() {
    let tmp_file =
        std::env::temp_dir().join(format!("octoscanner-rust-{}.yaml", std::process::id()));
    fs::write(
        &tmp_file,
        r#"
rules:
  - id: rust-rule
    languages: [rust]
    message: Rust rule not supported in v1
    severity: WARNING
    pattern: foo($X)
"#,
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&tmp_file)
        .output()
        .unwrap();
    let _ = fs::remove_file(&tmp_file);

    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E_RULE_SHAPE"), "stderr: {stderr}");
    assert!(stderr.contains("rust"), "stderr: {stderr}");
}

#[test]
fn deduplicates_relative_and_absolute_rules_paths() {
    let root = repo_root();
    let abs_rules = root.join("tests/conformance/reference/rules.yaml");
    let rel_rules = "tests/conformance/reference/rules.yaml";

    let output = Command::new(bin_path())
        .current_dir(&root)
        .args(["validate-rules", "--rules", rel_rules, "--rules"])
        .arg(&abs_rules)
        .output()
        .expect("failed to execute octoscanner");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Validated 16 rule(s) across 1 file(s)"),
        "stderr: {stderr}"
    );
}

fn compile_pattern(language: &str, pattern: &str) -> Result<(), Box<octo_core::RuleConfigError>> {
    let yaml = format!(
        "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [{language}]\n    pattern: |-\n      {pattern}\n"
    );
    compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: &yaml,
        }],
        &LanguageRegistry::new(),
    )
    .map(|_| ())
    .map_err(|mut errors| Box::new(errors.remove(0)))
}

#[test]
fn rejects_regex_string_patterns_in_every_language() {
    for language in ["python", "go", "c", "cpp"] {
        for pattern in [r#"f("=~/^ab.*/")"#, r#"f("=~/AB/i")"#] {
            let error = compile_pattern(language, pattern).expect_err(pattern);
            assert_eq!(
                error.code,
                octo_core::RuleConfigErrorCode::UnsupportedOperator
            );
            assert_eq!(error.rule_id.as_deref(), Some("r"));
            assert_eq!(
                error.span_text.as_deref(),
                Some(&pattern[2..pattern.len() - 1])
            );
            assert_eq!((error.location.line, error.location.column), (7, 9));
        }
        // Without the closing slash it is an ordinary string.
        compile_pattern(language, r#"f("=~abc")"#).unwrap();
    }
}

#[test]
fn rejects_a_metavariable_used_both_inside_a_string_and_as_code() {
    for pattern in [r#"f("$K", $K)"#, r#"g($K, "$K")"#, r#"g(f"$K{$K}")"#] {
        let error = compile_pattern("python", pattern).expect_err(pattern);
        assert_eq!(
            error.code,
            octo_core::RuleConfigErrorCode::UnsupportedOperator
        );
        assert_eq!(error.span_text.as_deref(), Some("$K"));
        // The text of an f-string is written without quotes.
        assert!(error.message.contains("f-string"), "{}", error.message);
    }
    compile_pattern("python", r#"f("$K", $V)"#).unwrap();
}

#[test]
fn rejects_string_and_code_uses_that_can_bind_together() {
    let either =
        "      - pattern-either:\n          - pattern: foo(\"$X\")\n          - pattern: bar($X)\n";
    for rest in [
        "      - pattern: baz($X)\n",
        "      - pattern-not: baz($X)\n",
        "      - pattern-inside: |\n          def $X(...):\n            ...\n",
    ] {
        let yaml = format!(
            "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [python]\n    patterns:\n{either}{rest}"
        );
        let errors = compile_rules(
            &[RuleSource {
                file: "rules.yaml",
                content: &yaml,
            }],
            &LanguageRegistry::new(),
        )
        .map(|_| ())
        .expect_err(rest);
        assert_eq!(
            errors[0].code,
            octo_core::RuleConfigErrorCode::UnsupportedOperator
        );
        assert_eq!(errors[0].span_text.as_deref(), Some("$X"));
    }
}

/// Checks that each pattern is rejected at compile time with the given code, naming the rule.
fn assert_rejected(language: &str, code: octo_core::RuleConfigErrorCode, patterns: &[&str]) {
    for pattern in patterns {
        let indented = pattern.replace('\n', "\n      ");
        let error = compile_pattern(language, &indented).expect_err(pattern);
        assert_eq!(error.code, code, "{language}: {pattern}");
        assert_eq!(error.rule_id.as_deref(), Some("r"), "{language}: {pattern}");
        assert!(error.location.line >= 7, "{language}: {pattern}");
        assert!(
            !error.location.byte_span.is_empty(),
            "{language}: {pattern}"
        );
    }
}

#[test]
fn rejects_python_forms_that_have_no_meaning() {
    // Semgrep cannot parse these either.
    assert_rejected(
        "python",
        octo_core::RuleConfigErrorCode::PatternParse,
        &["lambda ...: ...", "match $X:\n    case ...:\n        ..."],
    );
}

#[test]
fn rejects_anonymous_and_ellipsis_metavariables_as_strings() {
    let code = octo_core::RuleConfigErrorCode::PatternParse;
    // What Semgrep reads as a metavariable: `$_NAME` in any string, `$...NAME` in an f-string.
    let python = [
        r#"f("$_")"#,
        r#"f("$_A")"#,
        r#"f"$_{...}...""#,
        r#"f"$...A{...}...""#,
        r#"f"...{$X}$..._A""#,
        r#"f(f"$...A")"#,
    ];
    assert_rejected("python", code, &python);
    for language in ["go", "c", "cpp"] {
        assert_rejected(language, code, &[r#"f("$_")"#]);
        compile_pattern(language, r#"f("$...A")"#).expect(language);
    }
    // Plain text for Semgrep as well.
    for pattern in [
        r#"f("$...A")"#,
        r#"f("$..._A")"#,
        r#"f("$...")"#,
        r#"f("$_a")"#,
        r#"f("a $_")"#,
        r#"f"$... {$X}""#,
    ] {
        compile_pattern("python", pattern).expect(pattern);
    }
    // The error is at the string that is just the name.
    let place = |pattern| {
        let error = compile_pattern("python", pattern).expect_err(pattern);
        error.location.byte_span.start
    };
    assert_eq!(place(r#"f("a $_", "$_")"#), place(r#"f("$_", "a $_")"#) + 8);
}

#[test]
fn rejects_forms_this_profile_cannot_match() {
    let code = octo_core::RuleConfigErrorCode::UnsupportedOperator;
    for language in ["python", "go", "c", "cpp"] {
        assert_rejected(language, code, &["..."]);
    }
    assert_rejected("go", code, &["...;", "{ ... }", "{K: 1}"]);
    assert_rejected("c", code, &["...;", "{ ... }", ";"]);
    assert_rejected("cpp", code, &["{ ... }", ";"]);
}

#[test]
fn rejects_template_argument_lists_that_cannot_be_matched() {
    assert_rejected(
        "cpp",
        octo_core::RuleConfigErrorCode::UnsupportedOperator,
        &[
            "static_cast<...>($X)",
            // Text that looks like a placeholder makes the pattern parser pick other ones.
            "foo<...>(__octo_hole_x)",
            "foo<$T, $N>(__octo_hole_x)",
            "foo<$T, $N>($X)",
            "foo<char, $N>($X)",
            // A template argument binds nothing, so `$T` could not be unified.
            "$T $X = foo<$T>();",
        ],
    );
}

#[test]
fn rejects_an_ellipsis_where_a_member_or_a_name_is_expected() {
    // Semgrep cannot parse these either.
    let code = octo_core::RuleConfigErrorCode::PatternParse;
    assert_rejected(
        "c",
        code,
        &[
            "struct $S { ... };",
            "union $U { ... };",
            "typedef struct { ... } $N;",
        ],
    );
    assert_rejected(
        "cpp",
        code,
        &[
            "struct $S { ... };",
            "class $C : public $B { ... };",
            "template <...> class $C { ... };",
        ],
    );
    assert_rejected("go", code, &["func ...(...) { ... }"]);
}

#[test]
fn rejects_forms_the_pattern_parsers_do_not_accept() {
    let code = octo_core::RuleConfigErrorCode::PatternParse;
    assert_rejected("python", code, &["foo(<... $X ...>)"]);
    assert_rejected(
        "go",
        code,
        &[
            "type $T struct { ... }",
            "type $T interface { ... }",
            "switch $X { ... }",
            "select { ... }",
            "func($X $T) $R { ... }",
        ],
    );
    for language in ["c", "cpp"] {
        assert_rejected(
            language,
            code,
            &[
                "switch ($X) {\ncase $Y:\n  ...\n}",
                "int $X[] = {...};",
                "enum $E { ... };",
                "{.a = $V}",
                "(struct s){...}",
            ],
        );
    }
}

#[test]
fn a_template_argument_metavariable_cannot_be_focused() {
    let yaml = "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [cpp]\n    patterns:\n      - pattern: static_cast<$T>($X)\n      - focus-metavariable: $T\n";
    let errors = compile_rules(
        &[RuleSource {
            file: "rules.yaml",
            content: yaml,
        }],
        &LanguageRegistry::new(),
    )
    .map(|_| ())
    .expect_err(yaml);
    assert_eq!(errors[0].code, octo_core::RuleConfigErrorCode::FocusUnbound);
}

#[test]
fn a_malformed_fix_is_an_error() {
    let compile = |fix: &str| {
        let yaml = format!(
            "rules:\n  - id: r\n    message: m\n    severity: ERROR\n    languages: [python]\n    pattern: load($X)\n    {fix}\n"
        );
        compile_rules(
            &[RuleSource {
                file: "rules.yaml",
                content: &yaml,
            }],
            &LanguageRegistry::new(),
        )
        .map(|_| ())
    };
    for fix in [
        "fix: safe_load($X)",
        "fix: \"\"",
        "fix-regex: {regex: load, replacement: safe_load}",
        "fix-regex: {regex: load, replacement: \"\", count: 1}",
        "fix: a\n    fix-regex: {regex: load, replacement: b}",
    ] {
        compile(fix).expect(fix);
    }
    for (fix, about) in [
        ("fix:", "`fix` must be a string"),
        ("fix: 1", "`fix` must be a string"),
        ("fix: [a]", "`fix` must be a string"),
        ("fix: {regex: a, replacement: b}", "`fix` must be a string"),
        ("fix-regex: load", "`fix-regex` must be a mapping"),
        (
            "fix-regex: [{regex: a, replacement: b}]",
            "`fix-regex` must be a mapping",
        ),
        (
            "fix-regex: {replacement: b}",
            "`fix-regex` is missing `regex`",
        ),
        (
            "fix-regex: {regex: a}",
            "`fix-regex` is missing `replacement`",
        ),
        (
            "fix-regex: {regex: 1, replacement: b}",
            "`regex` in `fix-regex` must be a string",
        ),
        (
            "fix-regex: {regex: a, replacement: }",
            "`replacement` in `fix-regex` must be a string",
        ),
        (
            "fix-regex: {regex: a, replacement: b, count: many}",
            "`count` in `fix-regex` must be an integer",
        ),
        (
            "fix-regex: {regex: a, replacement: b, flags: i}",
            "unexpected key `flags` in `fix-regex`",
        ),
    ] {
        let errors = compile(fix).expect_err(fix);
        assert_eq!(errors.len(), 1, "{fix}: {errors:?}");
        let error = &errors[0];
        assert_eq!(error.code, octo_core::RuleConfigErrorCode::RuleShape);
        assert_eq!(error.rule_id.as_deref(), Some("r"));
        assert_eq!(error.location.line, 7, "{fix}");
        assert!(error.message.contains(about), "{fix}: {}", error.message);
    }
}
