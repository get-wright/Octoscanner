//! A very long function is analysed in full, in memory that does not grow with the variables of
//! the function times its blocks.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::process::Command;

/// The address space of a scan. Before the states of the blocks shared what they have in common,
/// none of the functions here could be analysed in it.
const MEBIBYTES: usize = 300;

/// `line` for every `i` below `n`, with `#` replaced by the number.
fn lines(n: usize, line: &str) -> String {
    (0..n).map(|i| line.replace('#', &i.to_string())).collect()
}

struct LongFunction {
    name: &'static str,
    code: String,
    /// Also runs the search for lost taint, which has states of its own.
    finds_lost_taint: bool,
}

impl LongFunction {
    fn new(name: &'static str, code: String) -> Self {
        Self {
            name,
            code,
            finds_lost_taint: true,
        }
    }

    /// For many cases in a loop. The search takes minutes there, because it does not visit the
    /// blocks in their order.
    fn without_lost_taint(self) -> Self {
        Self {
            finds_lost_taint: false,
            ..self
        }
    }
}

/// Scans each function in a file of its own and expects one finding.
fn expect_findings(extension: &str, functions: &[LongFunction]) {
    let dir = std::env::temp_dir().join(format!(
        "octoscanner_long_functions_{}_{extension}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        "rules: [{id: r, languages: [python, go, c], severity: ERROR, message: m, mode: taint, \
         pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}]",
    )
    .unwrap();
    for LongFunction {
        name,
        code,
        finds_lost_taint,
    } in functions
    {
        let file = dir.join(format!("{name}.{extension}"));
        fs::write(&file, code).unwrap();
        let limit = format!("ulimit -v {}; exec \"$0\" \"$@\"", MEBIBYTES * 1024);
        let output = Command::new("sh")
            .args(["-c", &limit, env!("CARGO_BIN_EXE_octoscanner"), "scan"])
            .args(["--jobs", "1", "--format", "json"])
            .args(finds_lost_taint.then_some("--report-lost-taint"))
            .arg("--rules")
            .args([&rules, &file])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            let error = String::from_utf8_lossy(&output.stderr);
            panic!("no report for {name}.{extension}: {error}")
        });
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{name}.{extension}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn long_python_functions_are_analysed() {
    let clean = lines(1500, "    p# = 1\n    if x:\n        p# = 2\n");
    let tainted = lines(1500, "    p# = x\n    if x:\n        p# = src()\n");
    let looped = lines(
        1000,
        "        p# = x\n        if x:\n            p# = src()\n",
    );
    let cases = lines(1000, "        elif x == #:\n            p# = src()\n");
    expect_findings(
        "py",
        &[
            LongFunction::new("clean", format!("def f(x):\n{clean}    sink(src())\n")),
            LongFunction::new("tainted", format!("def f(x):\n{tainted}    sink(p0)\n")),
            LongFunction::new(
                "looped",
                format!("def f(x):\n    while x:\n{looped}    sink(p0)\n"),
            ),
            LongFunction::new(
                "cases",
                format!(
                    "def f(x):\n    while x:\n        if x == -1:\n            pass\n{cases}    sink(p0)\n"
                ),
            ).without_lost_taint(),
        ],
    );
}

#[test]
fn long_go_functions_are_analysed() {
    let clean = lines(1500, "p# := 1\nif x != \"\" { p# = 2 }\n_ = p#\n");
    let tainted = lines(1500, "p# := x\nif x != \"\" { p# = src() }\n_ = p#\n");
    let variables = lines(1000, "var p# string\n");
    let looped = lines(1000, "p# = x\nif x != \"a\" { p# = src() }\n");
    let cases = lines(1000, "case \"#\":\np# = src()\n");
    let function = |body: String| format!("package m\nfunc f(x string) {{\n{body}}}\n");
    expect_findings(
        "go",
        &[
            LongFunction::new("clean", function(format!("{clean}sink(src())\n"))),
            LongFunction::new("tainted", function(format!("{tainted}sink(p0)\n"))),
            LongFunction::new(
                "looped",
                function(format!(
                    "{variables}for x != \"\" {{\n{looped}}}\nsink(p0)\n"
                )),
            ),
            LongFunction::new(
                "cases",
                function(format!(
                    "{variables}for x != \"\" {{\nswitch x {{\n{cases}}}\n}}\nsink(p0)\n"
                )),
            )
            .without_lost_taint(),
        ],
    );
}

#[test]
fn long_c_functions_are_analysed() {
    let clean = lines(1500, "int p# = 1; if (x) p# = 2;\n");
    let tainted = lines(1500, "char *p# = x; if (x) p# = src();\n");
    let variables = lines(1000, "char *p# = 0;\n");
    let looped = lines(1000, "p# = x; if (*x) p# = src();\n");
    let cases = lines(1000, "case #: p# = src(); break;\n");
    let function = |body: String| format!("void f(char *x) {{\n{body}}}\n");
    expect_findings(
        "c",
        &[
            LongFunction::new("clean", function(format!("{clean}sink(src());\n"))),
            LongFunction::new("tainted", function(format!("{tainted}sink(p0);\n"))),
            LongFunction::new(
                "looped",
                function(format!("{variables}while (x) {{\n{looped}}}\nsink(p0);\n")),
            ),
            LongFunction::new(
                "cases",
                function(format!(
                    "{variables}while (x) {{ switch (*x) {{\n{cases}}} }}\nsink(p0);\n"
                )),
            )
            .without_lost_taint(),
        ],
    );
}

/// A pattern with `...` used to end the whole scan at a function with very many statements. From
/// about 25,000 of these the match budget runs out, and the file is noted.
#[test]
fn a_pattern_with_an_ellipsis_reads_a_long_function() {
    let dir = std::env::temp_dir().join(format!(
        "octoscanner_long_functions_{}_ellipsis",
        std::process::id()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        "rules: [{id: r, languages: [python], severity: ERROR, message: m, \
         pattern: \"$X = src()\\n...\\nsink($X)\\n\"}]",
    )
    .unwrap();
    let calls = "    y()\n".repeat(20_000);
    for (name, first, last) in [("long", "x", "x"), ("short", "x", "x"), ("clean", "x", "z")] {
        let between = if name == "short" { "" } else { &calls };
        let code = format!("def f():\n    {first} = src()\n{between}    sink({last})\n");
        fs::write(dir.join(format!("src/{name}.py")), code).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args([
            "scan",
            "--jobs",
            "2",
            "--file-timeout",
            "600",
            "--format",
            "json",
            "--rules",
        ])
        .args([&rules, &dir.join("src")])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&output.stderr)));
    let files: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["file"].as_str().unwrap())
        .collect();
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(
        files[0].ends_with("long.py") && files[1].ends_with("short.py"),
        "{files:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}
