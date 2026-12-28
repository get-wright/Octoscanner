use octo_core::SARIF_SCHEMA_URI;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_sarif_limits_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sarif_reference_suite_determinism_and_output_file() {
    let root = workspace_root();
    let ref_base = root.join("tests/conformance/reference");
    let ref_rules = ref_base.join("rules.yaml");
    let dir = TempDir::new("ref_sarif");
    let out_path = dir.path().join("report.sarif");

    let j1 = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "sarif", "--jobs", "1"])
        .arg(&ref_base)
        .output()
        .unwrap();
    let j4 = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "sarif", "--jobs", "4"])
        .arg(&ref_base)
        .output()
        .unwrap();

    assert_eq!(j1.status.code(), Some(1));
    assert_eq!(j4.status.code(), Some(1));
    assert!(j1.stderr.is_empty());
    assert!(j4.stderr.is_empty());
    assert_eq!(j1.stdout, j4.stdout);

    let sarif: Value = serde_json::from_slice(&j1.stdout).unwrap();
    assert_sarif_2_1_0_valid(&sarif);
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "octoscanner");
    let driver_rule_ids: BTreeSet<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    // Reference rules.yaml has 9 structural rules + 7 taint rules; all 16 execute now.
    assert_eq!(driver_rule_ids.len(), 16);
    assert!(driver_rule_ids.contains("exact-sanitizer"));
    assert_eq!(run["results"].as_array().unwrap().len(), 24);
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);

    let taint_rules: BTreeSet<&str> = [
        "local-flow",
        "focused-sql",
        "independent-taint-bindings",
        "nonexact-source-default",
        "exact-source",
        "nonexact-sanitizer-default",
        "exact-sanitizer",
    ]
    .into_iter()
    .collect();

    for result in run["results"].as_array().unwrap() {
        let rule_id = result["ruleId"].as_str().unwrap();
        assert!(driver_rule_ids.contains(rule_id));
        if taint_rules.contains(rule_id) {
            let tf_locs = result["codeFlows"][0]["threadFlows"][0]["locations"]
                .as_array()
                .expect("taint finding must include SARIF codeFlows threadFlow locations");
            assert!(tf_locs.len() >= 2);
            assert_eq!(tf_locs[0]["kinds"][0], "source");
            assert_eq!(tf_locs.last().unwrap()["kinds"][0], "sink");
        } else {
            assert!(result.get("codeFlows").is_none());
        }
    }

    // Verify --output writes atomically to file and keeps stdout empty.
    let to_file = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&ref_rules)
        .args(["--format", "sarif", "--output"])
        .arg(&out_path)
        .arg(&ref_base)
        .output()
        .unwrap();
    assert_eq!(to_file.status.code(), Some(1));
    assert!(to_file.stdout.is_empty());
    assert!(to_file.stderr.is_empty());
    let written = fs::read(&out_path).unwrap();
    assert_eq!(written, j1.stdout);
}

/// A syntax tree that ends at a limit has nodes without the children they usually have.
#[test]
fn lowers_go_code_that_is_cut_off_anywhere() {
    let dir = TempDir::new("cut_off_go");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [go]
    message: Hit
    severity: WARNING
    mode: taint
    pattern-sources: [{pattern: src()}]
    pattern-sinks: [{pattern: sink(...)}]
  - id: declared
    languages: [go]
    message: Declared
    severity: WARNING
    pattern-either:
      - pattern: $X = $V
      - pattern: var $X = $V
      - pattern: var $X $T = $V
      - pattern: var $X $T
      - pattern: import ("$I")
      - pattern: |
          type $T struct {
            $F, $G int
            ...
          }
"#,
    );
    let code = dir.write(
        "a.go",
        r#"package m

import ("io"; n "net")

var v = 1
var a, b = 1, "k"
var c, d int = src(), 2
type T struct { a, b int `json:"a"`; T2 }

func f(xs []string, ps []*string) {
	x, y := "ok", "ok"
	var p = &x
	for _, p = range ps {
		for p, q := &y, &p; p != nil; *q = &x {
			*p, x = src(), *p
			func(p *string) { p = &y; copy(*p, x) }(p)
		}
	}
	sink(x)
}
"#,
    );
    let limits = (1..30).map(|depth| ("--max-syntax-depth", depth));
    let limits = limits.chain((1..180).map(|count| ("--max-syntax-nodes", count)));
    for (option, limit) in limits {
        let out = Command::new(bin())
            .args(["scan", option, &limit.to_string(), "--rules"])
            .arg(&rules)
            .arg(&code)
            .output()
            .unwrap();
        let code = out.status.code();
        assert!(
            matches!(code, Some(0 | 1 | 3)),
            "{option} {limit}: {code:?}"
        );
    }
}

/// Package-level variables in front of the functions do not use up the limit for matching.
#[test]
fn go_package_variables_leave_the_match_limit_to_the_functions() {
    let dir = TempDir::new("go_package_variables");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [go]
    message: Hit
    severity: WARNING
    pattern: |
      $X = $F(...)
      ...
      sink($X)
"#,
    );
    let mut source = String::from("package m\n\n");
    for i in 0..30 {
        source.push_str(&format!("var Err{i} = errors.New(\"{i}\")\n"));
    }
    for i in 0..300 {
        source.push_str(&format!(
            "func f{i}() {{\n\tx := open()\n\tlog(x)\n\tif x.bad {{\n\t\treturn\n\t}}\n\tsink(x)\n}}\n"
        ));
    }
    let code = dir.write("a.go", &source);
    let out = Command::new(bin())
        .args(["scan", "--format", "json", "--rules"])
        .arg(&rules)
        .arg(&code)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 300);
    assert_eq!(report["completeness"]["has_degradation"], false);
}

#[test]
fn enforces_file_size_depth_node_and_match_state_limits() {
    let dir = TempDir::new("resource_limits");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [python]
    message: Hit
    severity: WARNING
    pattern: boom()
"#,
    );

    // 1. --max-file-bytes skips oversized file with exit 3 when zero findings exist.
    let big = dir.write("big.py", "x = 12345678901234567890\n");
    let out_big = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif", "--max-file-bytes", "10"])
        .arg(&big)
        .output()
        .unwrap();
    assert_eq!(out_big.status.code(), Some(3));
    let val_big: Value = serde_json::from_slice(&out_big.stdout).unwrap();
    assert_eq!(
        val_big["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(
        val_big["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["descriptor"]["id"],
        "FILE_SIZE_LIMIT_EXCEEDED"
    );

    // 2. --max-syntax-depth emits SYNTAX_DEPTH_LIMIT_EXCEEDED and retains shallow findings.
    let nested_only = dir.write("nested_clean.py", "x = (((((((1)))))))\n");
    let out_depth_clean = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-syntax-depth", "3"])
        .arg(&nested_only)
        .output()
        .unwrap();
    assert_eq!(out_depth_clean.status.code(), Some(3));
    let val_depth_clean: Value = serde_json::from_slice(&out_depth_clean.stdout).unwrap();
    assert!(
        val_depth_clean["completeness"]["summary"]["degradation"]["SYNTAX_DEPTH_LIMIT_EXCEEDED"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let nested_with_hit = dir.write("nested_hit.py", "boom()\nx = (((((((1)))))))\n");
    let out_depth_hit = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-syntax-depth", "3"])
        .arg(&nested_with_hit)
        .output()
        .unwrap();
    assert_eq!(out_depth_hit.status.code(), Some(1));
    let val_depth_hit: Value = serde_json::from_slice(&out_depth_hit.stdout).unwrap();
    assert_eq!(val_depth_hit["findings"].as_array().unwrap().len(), 1);
    assert!(
        val_depth_hit["completeness"]["summary"]["degradation"]["SYNTAX_DEPTH_LIMIT_EXCEEDED"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // 3. --max-syntax-nodes emits SYNTAX_NODE_BUDGET_EXCEEDED and retains already-lowered findings.
    let many_nodes = dir.write(
        "nodes.py",
        "boom()\na = 1\nb = 2\nc = 3\nd = 4\ne = 5\nf = 6\n",
    );
    let out_nodes = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-syntax-nodes", "6"])
        .arg(&many_nodes)
        .output()
        .unwrap();
    assert_eq!(out_nodes.status.code(), Some(1));
    let val_nodes: Value = serde_json::from_slice(&out_nodes.stdout).unwrap();
    assert_eq!(val_nodes["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        val_nodes["completeness"]["summary"]["degradation"]["SYNTAX_NODE_BUDGET_EXCEEDED"],
        1
    );

    let many_nodes_clean = dir.write("nodes_clean.py", "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n");
    let out_nodes_clean = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-syntax-nodes", "5"])
        .arg(&many_nodes_clean)
        .output()
        .unwrap();
    assert_eq!(out_nodes_clean.status.code(), Some(3));
    let val_nodes_clean: Value = serde_json::from_slice(&out_nodes_clean.stdout).unwrap();
    assert_eq!(
        val_nodes_clean["completeness"]["summary"]["degradation"]["SYNTAX_NODE_BUDGET_EXCEEDED"],
        1
    );

    // 4. --max-match-states emits MATCH_STATE_BUDGET_EXCEEDED and exits 3 when zero findings.
    // Include candidate `boom(...)` calls that pass the mandatory-token prefilter and dispatch key
    // so the test exercises real matcher state exhaustion rather than naive full-AST scanning.
    let match_budget_input = dir.write(
        "match_budget.py",
        "boom(1)\nboom(2)\nboom(3)\nboom(4)\nboom(5)\n",
    );
    let out_states = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--max-match-states", "3"])
        .arg(&match_budget_input)
        .output()
        .unwrap();
    assert_eq!(out_states.status.code(), Some(3));
    let val_states: Value = serde_json::from_slice(&out_states.stdout).unwrap();
    assert_eq!(
        val_states["completeness"]["summary"]["degradation"]["MATCH_STATE_BUDGET_EXCEEDED"],
        1
    );
}

/// What a `patterns` reports lies in a match of each of its patterns. So broad patterns cost little next
/// to one that matches in few places or in none, wherever they are written.
#[test]
fn broad_patterns_do_not_use_up_the_steps_of_a_rule() {
    let dir = TempDir::new("broad_patterns");
    let nested: String = (0..2000)
        .map(|i| format!("x{i} = f(f(f(f({i}))))\n"))
        .collect();
    let items = "item(0)\n".repeat(1000);
    let source = format!("{items}{nested}start()\nend()\nsink(f(1))\n");
    let input = dir.write("a.py", &source);
    let items = r#""item(...)\n...\nitem(...)""#;
    for (patterns, found) in [
        (vec!["start()", "end()", items, "absent()"], 0),
        (vec![items, "absent()"], 0),
        (vec!["start()", "end()", items], 0),
        (vec![items, "end()", "start()"], 0),
        (vec!["sink(...)", "$X", "$Y"], 5),
        (vec!["$X", "sink(...)", "$Y"], 5),
        (vec!["$X", "$Y", "sink(...)"], 5),
    ] {
        let list: String = patterns
            .iter()
            .map(|p| format!("      - pattern: {p}\n"))
            .collect();
        let head =
            "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: INFO\n";
        let rules = dir.write("rules.yaml", &format!("{head}    patterns:\n{list}"));
        let out = Command::new(bin())
            .args(["scan", "--format", "json", "--rules"])
            .args([&rules, &input])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let findings = report["findings"].as_array().unwrap().len();
        let reached = &report["completeness"]["has_degradation"];
        assert_eq!(
            (findings, reached),
            (found, &Value::Bool(false)),
            "{patterns:?}"
        );
    }
}

/// One `pattern-not-inside` around a match settles it, however many others there are.
#[test]
fn a_match_is_excluded_only_once() {
    let dir = TempDir::new("excluded_once");
    let checked: String = (0..1000)
        .map(|i| format!("    check({i})\n    load({i})\n"))
        .collect();
    let source = format!("def f():\n{checked}def g():\n    load(1)\n");
    let input = dir.write("a.py", &source);
    let rules = dir.write(
        "rules.yaml",
        "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: INFO\n    patterns:\n      \
         - pattern: load(...)\n      - pattern-not-inside: \"check(...)\\n...\"\n",
    );
    let out = Command::new(bin())
        .args(["scan", "--format", "json", "--rules"])
        .args([&rules, &input])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["completeness"]["has_degradation"], false);
    let findings = report["findings"].as_array().unwrap();
    let lines: Vec<_> = findings.iter().map(|f| &f["start_line"]).collect();
    assert_eq!(lines, [2003]);
}

/// Once nothing is left, the exclusions after that are not looked for.
#[test]
fn exclusions_stop_when_nothing_is_left() {
    let dir = TempDir::new("nothing_left");
    let source = format!("def f():\n    load(1)\n{}", "item(0)\n".repeat(1000));
    let input = dir.write("a.py", &source);
    for (first, second) in [
        ("pattern-not: load(1)", "pattern-not"),
        ("pattern-not: load(1)", "pattern-not-inside"),
        ("pattern-not-inside: \"def f(): ...\"", "pattern-not-inside"),
    ] {
        let rules = dir.write(
                "rules.yaml",
                &format!(
                    "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: INFO\n    \
                     patterns:\n      - pattern: load(...)\n      - {first}\n      \
                     - {second}: \"item(...)\\n...\\nitem(...)\"\n"
                ),
            );
        let out = Command::new(bin())
            .args(["scan", "--format", "json", "--rules"])
            .args([&rules, &input])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);
        assert_eq!(report["completeness"]["complete"], true, "{first} {second}");
    }
}

/// Scans `f('...')` with each of `texts`, one a line, for `f("$X")` with `regex`. Returns the report
/// or the error.
fn scan_with_regex(dir: &TempDir, regex: &str, texts: &[&str]) -> Result<Value, String> {
    let calls: String = texts.iter().map(|text| format!("f('{text}')\n")).collect();
    let input = dir.write("a.py", &calls);
    let rules = dir.write(
        "rules.yaml",
        &format!(
            "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: INFO\n    patterns:\n      \
             - pattern: f(\"$X\")\n      - metavariable-regex:\n          metavariable: $X\n          regex: '{regex}'\n"
        ),
    );
    let out = Command::new(bin())
        .args(["scan", "--format", "json", "--rules"])
        .args([&rules, &input])
        .output()
        .unwrap();
    if out.status.code() == Some(2) {
        return Err(String::from_utf8(out.stderr).unwrap());
    }
    Ok(serde_json::from_slice(&out.stdout).unwrap())
}

/// What the engine reads differently from PCRE2, or cannot run, is an error of the rule.
#[test]
fn a_regex_that_would_mean_something_else_refuses_the_rule() {
    let dir = TempDir::new("refused_regex");
    let long = "a".repeat(5000);
    for (regex, reason) in [
        (
            "a(?!b)",
            "`(?!` at character 2 is not supported except once at the start",
        ),
        ("(?!a)(?!b)", "`(?!` at character 6"),
        ("(?!(?!a)b)", "`(?!` at character 4"),
        (
            "(?!a)b|c",
            "`|` at character 7 is not supported after `(?!...)`, except in a group",
        ),
        ("(?i)(?!a)", "`(?!` at character 5"),
        ("(?i)^(?!a)b", "`(?!` at character 6"),
        ("(?<=a)b", "`(?<` at character 1"),
        (r"(a)\1", r"`\1` at character 4"),
        (r"ä\pL", r"`\p` at character 2"),
        (r"\<a", r"`\<` at character 1"),
        (r"\B", r"`\B` at character 1"),
        (
            r"(?i)a[b\w]",
            r"`\w` at character 8 is not supported in a class together with `(?i)`",
        ),
        (r"(?si:a[b\W])", r"`\W` at character 9"),
        (
            r"[+-\d]",
            r"`\d` at character 4 is not supported as the end of a range",
        ),
        (r"[^^-\s]", r"`\s` at character 5"),
        (r"[\x{41}-\D]", r"`\D` at character 9"),
        (r"\x{}", "hexadecimal literal empty"),
        (
            r"[\x30-\d]",
            r"`\d` at character 7 is not supported as the end of a range",
        ),
        (r"[a-\x7]", "invalid character class range"),
        (r"\x{4", "`{` at character 3"),
        ("a++", "`++` at character 2"),
        ("a{2}{3}", "`{2}{3}` at character 2"),
        ("a{,2}", "`{,2}` at character 2"),
        ("a{b}", "`{b}` at character 2"),
        ("[a&&b]", "`&&` at character 3"),
        ("[[a]]", "`[` at character 2"),
        (
            r"a$\n",
            "`$` at character 2 is not supported before anything else",
        ),
        (r"(a$|b)\n", "`$` at character 3"),
        ("(?x)a", "`(?x)` at character 1"),
        ("(?ix)a", "`(?ix)` at character 1"),
        ("(?-i)a", "`(?-` at character 1"),
        ("a)(b", "`)` at character 2"),
        ("(a", "unclosed group"),
        ("(?!a", "unclosed group"),
        ("[a", "unclosed character class"),
        ("[b-a]", "invalid character class range"),
        ("(a{1000}){1000}", "exceeds size limit of 262144 bytes"),
        (&long, "longer than 4096 bytes"),
    ] {
        let error = scan_with_regex(&dir, regex, &["a"]).unwrap_err();
        for part in ["E_UNSUPPORTED_OPERATOR", "rules.yaml:10:18", reason] {
            assert!(error.contains(part), "{regex}: {error}");
        }
    }
}

/// Close to what is refused, or read differently by the engine if it were passed on as it is.
#[test]
fn a_regex_that_only_looks_unusual_is_accepted() {
    let dir = TempDir::new("accepted_regex");
    for regex in [
        "(?!b|c)",
        "^(?!b)(a|b)",
        "(?!(?:b+$)|c)",
        "[&-]?a",
        r"[^\]\[bc]$",
        "[^]bc]",
        "[^^bc]$",
        "[^-bc]$",
        r"[+-\]\w]?a",
        "((a$)|d$)",
        "a{1,2}?",
        "(?is)A",
        "(?si:A)",
        r"\x61",
        r"\x{61}",
        r"\x{000061}{1}$",
        r"[\x{5a}-\x{61}]$",
        r"[_-\x61-\d]$",
        r"\x61{1}$",
        r"[^\x7\x62-\x7A]$",
        r"(?!\x)a",
    ] {
        let report = scan_with_regex(&dir, regex, &["a", "c", "bb"]).unwrap();
        let findings = report["findings"].as_array().unwrap();
        let lines: Vec<_> = findings.iter().map(|f| &f["start_line"]).collect();
        assert_eq!(lines, [1], "{regex}");
    }
}

/// These need exponential time in an engine that goes back, or more memory than the cache has.
#[test]
fn a_slow_regex_does_not_stop_a_scan() {
    let dir = TempDir::new("slow_regex");
    let text = "ab".repeat(5000);
    let other = format!("{text}!");
    for (regex, expected) in [
        ("((a|b)+)+$", vec![2]),
        ("((a|ab)(b|ba)?)*$", vec![2]),
        ("(a|b)*a(a|b){13}$", vec![2]),
        ("(a|b)*a(a|b){12}$", vec![]),
    ] {
        let report = scan_with_regex(&dir, regex, &[&other, &text]).unwrap();
        assert_eq!(report["completeness"]["has_degradation"], false);
        let findings = report["findings"].as_array().unwrap();
        let lines: Vec<_> = findings.iter().map(|f| &f["start_line"]).collect();
        assert_eq!(lines, expected, "{regex}");
    }
}

/// One long text costs little, but in nested code the same text is compared again and again.
#[test]
fn a_regex_on_many_long_texts_is_not_run_forever() {
    let dir = TempDir::new("long_texts");
    let rules = dir.write(
        "rules.yaml",
        "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: INFO\n    patterns:\n      \
         - pattern: f($X)\n      - metavariable-regex: {metavariable: $X, regex: '.*b'}\n",
    );
    for (depth, degraded) in [(1, false), (60, true)] {
        let text = "a".repeat(100_000);
        let source = format!("{}'{text}'{}\n", "f(".repeat(depth), ")".repeat(depth));
        let input = dir.write("a.py", &source);
        let out = Command::new(bin())
            .args([
                "scan",
                "--format",
                "json",
                "--max-match-states",
                "3000",
                "--rules",
            ])
            .args([&rules, &input])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            report["completeness"]["has_degradation"], degraded,
            "{depth}"
        );
    }
}

#[test]
fn enforces_file_and_scan_timeouts_and_rejects_invalid_limit_flags() {
    let dir = TempDir::new("timeouts");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [python]
    message: Hit
    severity: WARNING
    pattern: boom()
"#,
    );

    // Generate a moderately large file so per-file timeout fires reliably under a tiny budget.
    let mut big_src = String::new();
    for i in 0..4000 {
        big_src.push_str(&format!("x_{i} = {i}\n"));
    }
    let slow_file = dir.write("slow.py", &big_src);

    let out_file_to = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--file-timeout", "0.000001"])
        .arg(&slow_file)
        .output()
        .unwrap();
    assert_eq!(out_file_to.status.code(), Some(3));
    let val_file_to: Value = serde_json::from_slice(&out_file_to.stdout).unwrap();
    assert_eq!(
        val_file_to["completeness"]["summary"]["degradation"]["FILE_TIMEOUT_EXCEEDED"],
        1
    );

    // Overall --timeout emits SCAN_TIMEOUT_EXCEEDED across many files.
    let multi_dir = dir.path().join("many");
    fs::create_dir_all(&multi_dir).unwrap();
    for i in 0..50 {
        dir.write(&format!("many/f_{i:02}.py"), &big_src);
    }
    let out_scan_to = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--jobs", "1", "--timeout", "0.000001"])
        .arg(&multi_dir)
        .output()
        .unwrap();
    assert_eq!(out_scan_to.status.code(), Some(3));
    let val_scan_to: Value = serde_json::from_slice(&out_scan_to.stdout).unwrap();
    assert!(
        val_scan_to["completeness"]["summary"]["degradation"]["SCAN_TIMEOUT_EXCEEDED"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // Invalid flag values (including clock-overflowing timeouts) fail closed with exit 2.
    for args in [
        vec!["--file-timeout", "0"],
        vec!["--file-timeout", "nan"],
        vec!["--file-timeout", "1e19"],
        vec!["--timeout", "-1"],
        vec!["--timeout", "1e19"],
        vec!["--max-syntax-nodes", "0"],
    ] {
        let mut cmd = Command::new(bin());
        cmd.args(["scan", "--rules"]).arg(&rules);
        cmd.args(args);
        cmd.arg(&slow_file);
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
}

fn assert_rfc3986_relative_uri(uri: &str) {
    let bytes = uri.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            assert!(
                i + 2 < bytes.len()
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit(),
                "invalid percent-encoding in URI {uri:?}"
            );
            i += 3;
        } else {
            assert!(
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/'),
                "unescaped character {:?} in URI {uri:?}",
                b as char
            );
            i += 1;
        }
    }
}

fn assert_sarif_2_1_0_valid(sarif: &Value) {
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(sarif["version"], "2.1.0");
    let runs = sarif["runs"].as_array().expect("runs must be an array");
    assert!(!runs.is_empty());

    for run in runs {
        let driver = &run["tool"]["driver"];
        assert!(driver["name"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(driver["version"].is_string());

        let mut rule_ids = BTreeSet::new();
        for rule in driver["rules"].as_array().expect("driver.rules array") {
            let id = rule["id"].as_str().expect("rule.id string");
            assert!(!id.is_empty());
            assert!(rule_ids.insert(id));
            assert!(rule["shortDescription"]["text"].is_string());
            assert!(matches!(
                rule["defaultConfiguration"]["level"].as_str(),
                Some("error" | "warning" | "note" | "none")
            ));
        }

        for result in run["results"].as_array().expect("results array") {
            let rid = result["ruleId"].as_str().expect("result.ruleId string");
            assert!(rule_ids.contains(rid), "unknown ruleId {rid:?}");
            assert!(matches!(
                result["level"].as_str(),
                Some("error" | "warning" | "note" | "none")
            ));
            assert!(result["message"]["text"].is_string());
            let locs = result["locations"].as_array().expect("result.locations");
            assert!(!locs.is_empty());
            for loc in locs {
                let phys = &loc["physicalLocation"];
                let uri = phys["artifactLocation"]["uri"]
                    .as_str()
                    .expect("artifactLocation.uri string");
                assert_rfc3986_relative_uri(uri);
                let reg = &phys["region"];
                let sl = reg["startLine"].as_u64().unwrap();
                let sc = reg["startColumn"].as_u64().unwrap();
                let el = reg["endLine"].as_u64().unwrap();
                let ec = reg["endColumn"].as_u64().unwrap();
                assert!(sl >= 1 && sc >= 1 && el >= sl);
                assert!(el > sl || ec >= sc);
                assert!(reg["byteOffset"].is_u64());
                assert!(reg["byteLength"].is_u64());
            }
        }

        for inv in run["invocations"].as_array().expect("invocations array") {
            assert!(inv["executionSuccessful"].is_boolean());
            for notif in inv["toolExecutionNotifications"]
                .as_array()
                .expect("toolExecutionNotifications array")
            {
                assert!(notif["message"]["text"].is_string());
                assert!(matches!(
                    notif["level"].as_str(),
                    Some("error" | "warning" | "note" | "none")
                ));
                if let Some(locs) = notif.get("locations") {
                    for loc in locs.as_array().expect("notification.locations array") {
                        let phys = &loc["physicalLocation"];
                        let uri = phys["artifactLocation"]["uri"]
                            .as_str()
                            .expect("notification uri string");
                        assert_rfc3986_relative_uri(uri);
                        assert!(phys["region"]["byteOffset"].is_u64());
                        assert!(phys["region"]["byteLength"].is_u64());
                    }
                }
            }
        }
    }
}

#[test]
fn sarif_uri_encoding_and_output_path_edge_cases() {
    let dir = TempDir::new("uri_and_output");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: hit
    languages: [python]
    message: Hit
    severity: WARNING
    pattern: boom()
"#,
    );

    // Filename with space, '#', and '%' must be RFC 3986 percent-encoded in SARIF URIs.
    let weird = dir.write("sub dir/a #1 %2.py", "boom()\n");
    let out_weird = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif"])
        .arg(dir.path().join("sub dir"))
        .output()
        .unwrap();
    assert_eq!(out_weird.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&out_weird.stdout).unwrap();
    assert_sarif_2_1_0_valid(&sarif);
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a%20%231%20%252.py"
    );

    // --output /dev/null writes directly without creating temp files in /dev/.
    #[cfg(unix)]
    {
        let out_null = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", "sarif", "--output", "/dev/null"])
            .arg(&weird)
            .output()
            .unwrap();
        assert_eq!(out_null.status.code(), Some(1));
        assert!(out_null.stdout.is_empty());
        assert!(out_null.stderr.is_empty());
    }

    // --output pointing to a nonexistent parent directory fails closed with exit 2.
    let bad_parent = dir.path().join("no_such_dir").join("report.sarif");
    let out_bad_parent = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif", "--output"])
        .arg(&bad_parent)
        .arg(&weird)
        .output()
        .unwrap();
    assert_eq!(out_bad_parent.status.code(), Some(2));
    assert!(out_bad_parent.stdout.is_empty());

    // --output pointing to an existing directory fails closed with exit 2.
    let out_is_dir = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif", "--output"])
        .arg(dir.path())
        .arg(&weird)
        .output()
        .unwrap();
    assert_eq!(out_is_dir.status.code(), Some(2));
    assert!(out_is_dir.stdout.is_empty());
}

/// On a busy machine it can take a while until a new process has its signal handler.
#[cfg(unix)]
fn wait_until_it_handles_sigterm(pid: &str) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(50));
        // Without `/proc` (macOS), the pause has to be enough.
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return;
        };
        let caught = status.lines().find_map(|l| l.strip_prefix("SigCgt:"));
        let caught = caught.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
        if caught.is_some_and(|mask| mask & (1 << 14) != 0) {
            return;
        }
    }
}

#[cfg(unix)]
#[test]
fn sigterm_cancels_cleanly_without_partial_stdout_or_output_file() {
    let dir = TempDir::new("sigterm");
    let rules = dir.write(
        "rules.yaml",
        r#"
rules:
  - id: slow-seq
    languages: [python]
    message: Slow sequence
    severity: WARNING
    patterns:
      - pattern: |
          a()
          ...
          b()
          ...
          c()
"#,
    );

    // Build a workload that keeps the scanner busy long enough (>1s) to receive SIGTERM mid-scan.
    let mut workload = String::new();
    for _ in 0..120 {
        workload.push_str("a()\nb()\nc()\n");
    }
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    for i in 0..120 {
        dir.write(&format!("src/mod_{i:03}.py"), &workload);
    }

    let out_file = dir.path().join("out.sarif");
    let child = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args([
            "--format",
            "sarif",
            "--jobs",
            "2",
            "--max-match-states",
            "50000000",
            "--output",
        ])
        .arg(&out_file)
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pid = child.id().to_string();
    wait_until_it_handles_sigterm(&pid);
    let kill_status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(kill_status.success());

    let start = Instant::now();
    let output = child.wait_with_output().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "process did not exit promptly after SIGTERM"
    );
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected cancellation exit code 130 after SIGTERM, got {:?}, stderr={:?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "expected empty stdout on SIGTERM cancellation, got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !out_file.exists(),
        "cancelled scan must not create --output file"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cancelled"),
        "expected cancellation message on stderr, got: {stderr:?}"
    );

    // Confirm no leftover temp files exist next to out_file.
    let leftover: BTreeSet<String> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

const EXPERT_LIMITS: [&str; 8] = [
    "--max-syntax-depth",
    "--max-syntax-nodes",
    "--max-match-states",
    "--max-cfg-iters",
    "--max-scc-rounds",
    "--max-shape-depth",
    "--max-polymorphic-targets",
    "--max-trace-hops",
];

#[test]
fn short_help_leaves_out_the_expert_limits() {
    let help = |args: &[&str]| {
        let output = Command::new(bin()).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for command in ["scan", "watch"] {
        let short = help(&[command, "-h"]);
        let long = help(&[command, "--help"]);
        let (everyday, expert) = long
            .split_once("Advanced limits:")
            .expect("the full help has a group for the limits");
        for flag in EXPERT_LIMITS {
            assert!(!short.contains(flag), "{command} -h lists {flag}");
            assert!(!everyday.contains(flag), "{command}: {flag} is not grouped");
            assert!(expert.contains(flag), "{command} --help lacks {flag}");
        }
        for flag in ["--max-file-bytes", "--file-timeout", "--timeout", "--jobs"] {
            assert!(short.contains(flag), "{command} -h lacks {flag}");
            assert!(everyday.contains(flag), "{command}: {flag} is grouped");
        }
    }
}

#[test]
fn watch_accepts_strict_complete_without_listing_it() {
    let dir = TempDir::new("watch_strict");
    let rule = dir.write(
        "rule.yaml",
        "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: ERROR\n    pattern: sink(...)\n",
    );
    let target = dir.write("a.py", "sink(1)\n");
    let run = |args: &[&str]| {
        let mut command = Command::new(bin());
        command.arg("watch").args(args);
        command.arg("--rules").arg(&rule).arg(&target);
        command.output().unwrap()
    };
    let help = String::from_utf8(run(&["--help"]).stdout).unwrap();
    assert!(!help.contains("--strict-complete"), "{help}");
    assert!(help.contains("--report-lost-taint"), "{help}");
    let strict = run(&["--timeout", "0.2", "--format", "json", "--strict-complete"]);
    let report = run(&[
        "--timeout",
        "0.2",
        "--format",
        "json",
        "--report-lost-taint",
    ]);
    assert_eq!(strict.status.code(), Some(0));
    assert!(!strict.stdout.is_empty());
    assert_eq!(strict.stdout, report.stdout);
}

#[test]
fn every_limit_rejects_zero() {
    let dir = TempDir::new("zero_limits");
    let rule = dir.write(
        "rule.yaml",
        "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: ERROR\n    pattern: sink(...)\n",
    );
    let target = dir.write("a.py", "sink(1)\n");
    for command in ["scan", "watch"] {
        for flag in EXPERT_LIMITS.iter().chain(&["--max-file-bytes", "--jobs"]) {
            let mut child = Command::new(bin())
                .args([command, "--rules"])
                .arg(&rule)
                .args([flag, "0"])
                .arg(&target)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A watch that accepts the value would run until it is stopped.
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{command} {flag} 0");
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).trim(),
                format!("error: {flag} must be at least 1"),
            );
        }
    }
}

#[test]
fn version_names_the_commit_of_the_build() {
    for flag in ["--version", "-V"] {
        let output = Command::new(bin()).arg(flag).output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        let text = String::from_utf8(output.stdout).unwrap();
        let version = text.trim().strip_prefix("octoscanner ").expect(&text);
        let (number, commit) = version.split_once(' ').unwrap_or((version, ""));
        assert_eq!(number, env!("CARGO_PKG_VERSION"));
        // Empty when the source did not come from git.
        assert!(
            commit.is_empty()
                || commit
                    .strip_prefix('(')
                    .and_then(|c| c.strip_suffix(')'))
                    .is_some_and(|c| c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit())),
            "{text}"
        );
    }
}

#[test]
fn strict_complete_lets_findings_decide_the_exit_code() {
    let dir = TempDir::new("strict_with_findings");
    let rule = dir.write(
        "rule.yaml",
        "rules:\n  - id: r\n    languages: [python]\n    message: m\n    severity: ERROR\n    pattern: sink(...)\n",
    );
    let gap = "match x:\n    case [a, *b]:\n        pass\n";
    let target = dir.path().join("a.py");
    for (source, code) in [(gap.to_string(), 3), (format!("sink(1)\n{gap}"), 1)] {
        fs::write(&target, source).unwrap();
        let output = Command::new(bin())
            .args(["scan", "--strict-complete", "--format", "json", "--rules"])
            .arg(&rule)
            .arg(&target)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["completeness"]["complete"], false);
    }
}

const CALL_RULE: &str = "rules:\n  - id: r\n    languages: [python, c, cpp]\n    message: m\n    severity: ERROR\n    pattern: sink(...)\n";

/// Runs `command` in `dir` with `CALL_RULE`; returns the exit code, stdout and stderr.
fn run_in(dir: &TempDir, command: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let rule = dir.write("rule.yaml", CALL_RULE);
    let output = Command::new(bin())
        .current_dir(dir.path())
        .args([command, "--format", "json", "--rules"])
        .arg(&rule)
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn inputs_that_cannot_have_an_effect_are_errors() {
    let dir = TempDir::new("wrong_inputs");
    dir.write("p/a.c", "void f(void) { sink(1); }\n");
    dir.write("p/notes.txt", "sink(1)\n");
    dir.write("p/script", "sink(1)\n");
    for (args, named) in [
        (&["p/notes.txt"][..], "p/notes.txt"),
        (&["p/script"], "p/script"),
        (&["p", "p/notes.txt"], "p/notes.txt"),
        (&["p", "-I", "no/such"], "no/such"),
        (&["p", "-I", "p/notes.txt"], "p/notes.txt"),
        (&["p", "--python-root", "no/such"], "no/such"),
        (&["p", "--python-root", "a.c"], "a.c"),
    ] {
        for command in ["scan", "watch"] {
            // A watch that wrongly starts ends by itself.
            let args = [args, &["--timeout", "2"]].concat();
            let (code, stdout, stderr) = run_in(&dir, command, &args);
            assert_eq!(code, Some(2), "{command} {args:?}: {stderr}");
            assert!(stdout.is_empty(), "{command} {args:?}: {stdout}");
            assert!(
                stderr.starts_with("error: ") && stderr.contains(named),
                "{command} {args:?}: {stderr}"
            );
        }
    }
}

#[test]
fn inputs_that_exist_are_accepted() {
    let dir = TempDir::new("right_inputs");
    dir.write("p/a.c", "void f(void) { sink(1); }\n");
    // Found in a folder, not named: skipped as before.
    dir.write("p/notes.txt", "sink(1)\n");
    dir.write("p/src/m.py", "x = 1\n");
    dir.write("inc/h.h", "\n");
    let root = dir.path().join("p/src");
    for args in [
        &["p"][..],
        // Relative to the current folder, or to the scanned one.
        &["p", "-I", "inc"],
        &["p", "-I", "src"],
        &["p", "--python-root", "src"],
        &["p", "--python-root", root.to_str().unwrap()],
    ] {
        let (code, _, stderr) = run_in(&dir, "scan", args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stderr, "", "{args:?}");
    }
}

#[test]
fn a_scan_without_files_says_so() {
    let dir = TempDir::new("no_files");
    dir.write("p/a.c", "void f(void) { sink(1); }\n");
    dir.write("p/b.go", "package p\n");
    fs::create_dir_all(dir.path().join("empty")).unwrap();
    for args in [
        &["empty"][..],
        &["p", "--include", "*.xyz"],
        &["p/a.c", "--exclude", "*.c"],
        // A known language that no rule is for.
        &["p/b.go"],
    ] {
        let (code, _, stderr) = run_in(&dir, "scan", args);
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        assert!(stderr.contains("no file was scanned"), "{args:?}: {stderr}");
    }
}

#[test]
fn every_cpp_file_ending_of_gcc_is_scanned() {
    for ending in [
        "C", "cc", "cp", "cpp", "CPP", "cxx", "c++", "H", "hh", "hp", "hpp", "HPP", "hxx", "h++",
        "tcc",
    ] {
        let dir = TempDir::new("cpp_endings");
        let file = format!("a.{ending}");
        // `namespace` makes sure that the file is read as C++.
        dir.write(&file, "namespace n { void f() { sink(1); } }\n");
        let (code, stdout, stderr) = run_in(&dir, "scan", &[&file]);
        assert_eq!(code, Some(1), "{file}: {stdout} {stderr}");
    }
}

/// Whether an input is wrong must not depend on how long the search for files takes.
#[test]
fn a_wrong_input_is_an_error_even_if_the_time_is_up() {
    let dir = TempDir::new("wrong_input_no_time");
    for i in 0..300 {
        dir.write(&format!("p/d{i}/a.py"), "x = 1\n");
    }
    dir.write("notes.txt", "x\n");
    let short = ["--timeout", "0.000001"];
    // A named file that a filter leaves out does not hide that the time is up.
    let left_out = ["p/d0/a.py", "--exclude", "*.py"];
    for right in [&["p"][..], &left_out] {
        let (code, stdout, stderr) = run_in(&dir, "scan", &[right, &short].concat());
        assert_eq!(code, Some(3), "{right:?}: {stderr}");
        assert!(stdout.contains("SCAN_TIMEOUT"), "{right:?}: {stdout}");
        assert!(
            !stderr.contains("no file was scanned"),
            "{right:?}: {stderr}"
        );
    }
    for wrong in [
        &["p", "--python-root", "no/such"][..],
        &["p", "-I", "no/such"],
        &["p", "notes.txt"],
        &["p", "no/such"],
    ] {
        let (code, _, stderr) = run_in(&dir, "scan", &[wrong, &short].concat());
        assert_eq!(code, Some(2), "{wrong:?}: {stderr}");
    }
}

#[test]
fn a_file_does_not_hide_an_include_folder() {
    let dir = TempDir::new("file_named_inc");
    dir.write("inc", "a file\n");
    dir.write("p/inc/h.h", "#define RUN(x) sink(x)\n");
    dir.write("p/a.c", "#include <h.h>\nvoid f(void) { RUN(src()); }\n");
    let rule = "rules:\n  - id: r\n    languages: [c]\n    message: m\n    severity: ERROR\n    mode: taint\n    pattern-sources: [{pattern: src()}]\n    pattern-sinks: [{pattern: sink(...)}]\n";
    let rule = dir.write("taint.yaml", rule);
    let output = Command::new(bin())
        .current_dir(dir.path())
        .args(["scan", "-I", "inc", "--rules"])
        .arg(&rule)
        .arg("p")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
}
