//! Rules match library names through imports, renames and re-exports.
//!
//! Every expectation is written by hand from the binding rules of the language. Where Semgrep
//! 1.190.0 and OpenGrep 2.2.0 report something else, a comment says so and why.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{EngineConfig, WorkspaceEngine};
use octo_core::render_json;
use octo_match::RuleSource;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("octo_names_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One rule as JSON, which is also YAML.
fn rule(language: &str, body: Value) -> String {
    let mut rule = json!({
        "id": "r", "languages": [language], "message": "m", "severity": "ERROR"
    });
    let fields = body.as_object().unwrap().clone();
    rule.as_object_mut().unwrap().extend(fields);
    json!({ "rules": [rule] }).to_string()
}

fn pattern(text: &str) -> Value {
    json!({ "pattern": text })
}

fn taint(source: &str, sink: &str, sanitizer: Option<&str>) -> Value {
    let mut body = json!({
        "mode": "taint",
        "pattern-sources": [pattern(source)],
        "pattern-sinks": [pattern(sink)],
    });
    if let Some(sanitizer) = sanitizer {
        body["pattern-sanitizers"] = json!([pattern(sanitizer)]);
    }
    body
}

/// Runs the binary and returns its report.
fn scan(files: &[(&str, &str)], rules: &str, extra: &[&str]) -> Value {
    let dir = TempDir::new();
    let source = dir.0.join("src");
    for (path, text) in files {
        let path = source.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let rule_file = dir.0.join("rules.yaml");
    fs::write(&rule_file, rules).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args(["scan", "--format", "json", "--rules"])
        .arg(&rule_file)
        .args(extra)
        .arg(&source)
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)))
}

/// Where a report has findings, as `file:line`.
fn places(report: &Value) -> Vec<String> {
    let mut places: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| format!("{}:{}", f["file"].as_str().unwrap(), f["start_line"]))
        .collect();
    places.sort();
    places.dedup();
    places
}

/// Asserts the lines on which `body` reports something in one file of `source`.
fn assert_lines(language: &str, body: Value, source: &str, expected: &[u64]) {
    let file = match language {
        "python" => "main.py",
        "go" => "main.go",
        _ => "main.cc",
    };
    let report = scan(&[(file, source)], &rule(language, body.clone()), &[]);
    let mut found: Vec<u64> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["start_line"].as_u64().unwrap())
        .collect();
    found.sort_unstable();
    found.dedup();
    assert_eq!(found, expected, "{body} on\n{source}");
}

fn assert_python(text: &str, source: &str, expected: &[u64]) {
    assert_lines("python", pattern(text), source, expected);
}

#[test]
fn a_python_name_is_found_under_every_import_form() {
    for (source, line) in [
        ("import a.b\na.b.c(1)\n", 2),
        ("import a\na.b.c(1)\n", 2),
        ("import a as z\nz.b.c(1)\n", 2),
        ("import a.b as z\nz.c(1)\n", 2),
        ("from a import b\nb.c(1)\n", 2),
        ("from a import b as z\nz.c(1)\n", 2),
        ("from a.b import c\nc(1)\n", 2),
        ("from a.b import c as z\nz(1)\n", 2),
        ("from a.b import (\n    x,\n    c as z,\n)\nz(1)\n", 5),
        ("import x, a.b as z\nz.c(1)\n", 2),
        ("from a.b import *\nc(1)\n", 2),
        ("from a import *\nb.c(1)\n", 2),
    ] {
        assert_python("a.b.c(...)", source, &[line]);
    }
    // Another module's name is not it.
    for source in [
        "from x.b import c\nc(1)\n",
        "from a import c\nc(1)\n",
        "import a.b as z\nz.d(1)\n",
        "import x as z\nz.b.c(1)\n",
        "c(1)\n",
    ] {
        assert_python("a.b.c(...)", source, &[]);
    }
    // A rule that writes only `c` means whatever is called that.
    assert_python("c(...)", "from a.b import c as z\nz(1)\n", &[]);
}

#[test]
fn an_imported_python_name_is_found_wherever_a_name_can_be_used() {
    for (text, source, lines) in [
        ("foo(a.b)", "from a import b\nfoo(b)\nfoo(x=b)\n", &[2][..]),
        ("a.b.c", "from a import b\nb.c\nb.c.d(1)\n", &[2, 3]),
        (
            "@a.route(...)\ndef $F(...): ...",
            "from a import route\n@route('/')\ndef f(): pass\n",
            &[2],
        ),
        (
            "class $C(a.B): ...",
            "from a import B\nclass C(B): pass\n",
            &[2],
        ),
        (
            "try: ...\nexcept a.E: ...",
            "from a import E\ntry:\n    x()\nexcept E:\n    pass\n",
            &[2],
        ),
        ("raise a.E(...)", "from a import E\nraise E(1)\n", &[2]),
        (
            "def $F($X: a.T): ...",
            "from a import T\ndef f(x: T): pass\n",
            &[2],
        ),
        ("a.d[$X]", "from a import d\nd[1]\n", &[2]),
        (
            "isinstance($X, a.T)",
            "from a import T\nisinstance(x, T)\n",
            &[2],
        ),
        ("$X = a.f(...)", "from a import f\ny = f(1)\n", &[2]),
        (
            "a.f(..., k=True)",
            "from a import f\nf(1, k=True)\nf(1)\n",
            &[2],
        ),
        ("a.C(...).m(...)", "from a import C\nC().m(1)\n", &[2]),
        // In a statement sequence, where a bare expression is looked for inside statements.
        ("$X = g()\na.b", "from a import b\nx = g()\ny = b\n", &[2]),
        (
            "$X = g()\na.f($X)",
            "from a import f\nx = g()\ny = f(x)\n",
            &[2],
        ),
        // The keyword, the attribute and the string are not the imported name.
        ("a.b", "from a import b\nfoo(b=1)\nx.b\n'b'\n", &[]),
    ] {
        assert_python(text, source, lines);
    }
}

#[test]
fn a_name_bound_to_something_else_is_not_the_import() {
    for (source, lines) in [
        // Parameters, locals, loop variables and comprehensions.
        ("from a import f\ndef g(f):\n    f(1)\n", &[][..]),
        ("from a import f\ndef g(*f, **h):\n    f(1)\n", &[]),
        (
            "from a import f\nx = lambda f: f(1)\ny = lambda z: f(2)\n",
            &[3],
        ),
        (
            "from a import f\n[f(1) for f in x]\n[f(2) for y in f(3)]\n",
            &[3],
        ),
        ("from a import f\nfor f in f(1):\n    f(2)\n", &[2]),
        ("from a import f\nwith f(1) as f:\n    f(2)\n", &[2]),
        (
            "from a import f\ntry:\n    f(1)\nexcept E as f:\n    f(2)\n",
            &[3],
        ),
        ("from a import f\nif (f := g()):\n    f(1)\n", &[]),
        (
            "from a import f\nmatch x:\n    case [f]:\n        f(1)\n    case 2:\n        f(2)\n",
            &[6],
        ),
        // A function's own name is local to all of it. Semgrep and OpenGrep report line 3 of the
        // second case, which raises UnboundLocalError.
        ("from a import f\ndef g():\n    f = 1\n    f(1)\n", &[]),
        ("from a import f\ndef g():\n    f(1)\n    f = 1\n", &[]),
        // Rebinding ends the import. The references report line 3 here.
        ("from a import f\nf = 3\nf(1)\n", &[]),
        ("from a import f\nf(1)\ndef f(x): pass\nf(2)\n", &[2]),
        ("from a import f\nf(1)\nclass f: pass\nf(2)\n", &[2]),
        // An import inside a function is the function's. The references report line 4 as well.
        ("def g():\n    from a import f\n    f(1)\nf(2)\n", &[3]),
        // A class body may keep the name of the module, and a loop may go on to its `else`.
        ("from a import f\nclass A:\n    f = f\n    f(1)\n", &[4]),
        (
            "for x in y:\n    from a import f\n    if x:\n        continue\n    f = None\nelse:\n    f(1)\n",
            &[7],
        ),
        // A class body is not a scope for its methods.
        (
            "from a import f\nclass A:\n    f(1)\n    def f(self):\n        f(2)\n    f(3)\n",
            &[3, 5],
        ),
        (
            "class A:\n    from a import f\n    f(1)\n    def g(self):\n        f(2)\n",
            &[3],
        ),
        // Type parameters, a type alias, and an annotation, which binds nothing.
        ("from a import f\ndef g[f](x):\n    f(1)\nf(2)\n", &[4]),
        ("from a import f\nclass C[f]:\n    f(1)\nf(2)\n", &[4]),
        ("from a import f\ntype f = int\nf(1)\n", &[]),
        ("from a import f\nf: int\nf(1)\nf: int = 2\nf(3)\n", &[3]),
        // `global` and `nonlocal`.
        (
            "def g():\n    global f\n    from a import f\ndef h():\n    f(1)\n",
            &[5],
        ),
        (
            "def g():\n    f = None\n    def h():\n        nonlocal f\n        from a import f\n    f(1)\n",
            &[6],
        ),
        // `nonlocal` further in is about the same name of the outermost function.
        (
            "def o():\n    from a import f\n    def g():\n        nonlocal f\n        f(1)\n        class K:\n            nonlocal f\n            f = 1\n",
            &[5],
        ),
        (
            "def o():\n    from a import f\n    def g():\n        nonlocal f\n        f(1)\n        def h():\n            nonlocal f\n            f = 1\n",
            &[5],
        ),
        // A function runs when the module is done, not where it is written.
        (
            "from a import f\ndef g():\n    f(1)\nfrom b import f\n",
            &[],
        ),
        ("from b import f\ng = lambda: f(1)\nfrom a import f\n", &[2]),
        ("from a import f\ndef g():\n    f(1)\ndef f(x): pass\n", &[]),
        ("def g():\n    f(1)\nfrom a import f\n", &[2]),
        // A default value is read where the function is written.
        (
            "from a import f\ndef g(f=f):\n    f(1)\nfrom b import f\n",
            &[3],
        ),
        (
            "from b import f\ndef g(f=f):\n    f(1)\nfrom a import f\n",
            &[],
        ),
        ("def g(f=f):\n    f(1)\nfrom a import f\n", &[]),
        // Something may stand between the parameter and its default.
        (
            "from a import f\ndef g(f  # note\n      = f):\n    f(1)\n",
            &[4],
        ),
        ("from a import f\ndef g(f \\\n      = f):\n    f(1)\n", &[4]),
        // A type says nothing about the value.
        ("from a import f\ndef g(f: f):\n    f(1)\n", &[]),
        ("from a import f\ndef g(*, f: f):\n    f(1)\n", &[]),
        ("from a import f\ndef g(f: f = None):\n    f(1)\n", &[]),
        ("from a import f\ndef g(f: f = f):\n    f(1)\n", &[3]),
        (
            "from a import f\ndef g(x: f, f: T = (f)):\n    f(1)\n",
            &[3],
        ),
        (
            "from a import f\ndef g(f: T = (  # a name\n        f)):\n    f(1)\n",
            &[4],
        ),
        (
            "from a import f\ng = lambda f=f: f(1)\nfrom b import f\n",
            &[2],
        ),
        (
            "class C:\n    from a import f\n    def g(self, *, f: T = f):\n        f(1)\nfrom b import f\n",
            &[4],
        ),
    ] {
        assert_python("a.f(...)", source, lines);
    }
}

#[test]
fn a_name_that_depends_on_a_branch_may_be_the_import() {
    for (source, lines) in [
        (
            "if x:\n    from a import f\nelse:\n    f = None\nf(1)\n",
            &[5][..],
        ),
        ("if x:\n    from a import f\nf(1)\n", &[3]),
        // The references know only the last import of a name, and miss this.
        (
            "try:\n    from a import f\nexcept ImportError:\n    from b import f\nf(1)\n",
            &[5],
        ),
        (
            "try:\n    from b import f\nexcept ImportError:\n    from a import f\nf(1)\n",
            &[5],
        ),
        (
            "try:\n    from a import f\nexcept ImportError:\n    f = None\nelse:\n    f(1)\nfinally:\n    f(2)\n",
            &[6, 8],
        ),
        (
            "for x in y:\n    f(1)\n    from a import f\n    break\nf(2)\n",
            &[2, 5],
        ),
        (
            "from a import f\nwhile x:\n    f = 1\nelse:\n    f(1)\n",
            &[5],
        ),
        (
            "while x:\n    if y:\n        from a import f\n        break\n    f = 1\nf(1)\n",
            &[6],
        ),
        // A `finally` always runs, but not all that is in it.
        (
            "from a import f\ntry:\n    g()\nfinally:\n    if x:\n        f = 1\nf(1)\n",
            &[7],
        ),
        (
            "from a import f\ntry:\n    g()\nfinally:\n    for x in y:\n        f = x\nf(1)\n",
            &[7],
        ),
        (
            "try:\n    g()\nfinally:\n    if x:\n        from a import f\n    else:\n        f = 1\nf(1)\n",
            &[8],
        ),
        (
            "from a import f\ntry:\n    g()\nfinally:\n    if x:\n        f = 1\n    else:\n        f = 2\nf(1)\n",
            &[],
        ),
        (
            "from a import f\ntry:\n    g()\nfinally:\n    del f\nf(1)\n",
            &[],
        ),
        // It also runs when a handler or an `else` fails.
        (
            "try:\n    g()\nexcept E:\n    from a import f\n    raise\nfinally:\n    f(1)\n",
            &[7],
        ),
        (
            "try:\n    g()\nexcept E:\n    pass\nelse:\n    from a import f\n    g()\n    f = 1\nfinally:\n    f(1)\n",
            &[10],
        ),
        (
            "try:\n    from a import f\nexcept E:\n    pass\nelse:\n    g()\n    f = 1\nfinally:\n    f(1)\n",
            &[9],
        ),
        // An import that failed has bound nothing.
        (
            "from b import f\ntry:\n    from a import f\nexcept ImportError:\n    f(1)\nf(2)\n",
            &[6],
        ),
        (
            "from b import f\ntry:\n    from a import f, h\nexcept ImportError:\n    f(1)\n",
            &[5],
        ),
        // After the block, the import on line 3 has not failed.
        (
            "from a import f\ntry:\n    from b import f\nfinally:\n    f(1)\n    if x:\n        f = 1\nf(2)\n",
            &[5],
        ),
        // Neither branch leaves the import in place.
        (
            "from a import f\nif x:\n    f = 1\nelse:\n    f = 2\nf(1)\n",
            &[],
        ),
        (
            "if x:\n    from a import f\n    raise E\nelse:\n    f = 2\nf(1)\n",
            &[],
        ),
    ] {
        assert_python("a.f(...)", source, lines);
    }
}

#[test]
fn a_star_import_may_bring_any_name_nothing_else_binds() {
    for (source, lines) in [
        ("from a import *\nf(1)\n", &[2][..]),
        ("from a import *\nfrom b import *\nf(1)\n", &[3]),
        ("from a import *\ndef g(f):\n    f(1)\n", &[]),
        ("from a import *\nfrom b import f\nf(1)\n", &[]),
        // The references report this one: they do not see that `f` is defined below the import.
        ("from a import *\ndef f(x): pass\nf(1)\n", &[]),
    ] {
        assert_python("a.f(...)", source, lines);
    }
    // Whether `a` has an `f` is not known, so only a rule that names it is meant.
    for text in ["a.$F(...)", "$X.f(...)", "$X.$Y"] {
        assert_python(text, "from a import *\nf(1)\n", &[]);
    }
    assert_python("a.open(...)", "from a import *\nopen(1)\n", &[2]);
    assert_python("a._f(...)", "from a import *\n_f(1)\n", &[]);
}

#[test]
fn a_python_import_rule_matches_other_forms_of_the_same_import() {
    let source = "import a\nimport a.b\nimport a as z\nimport a.b as y\nfrom a import b\n\
                  from a import b as q\nfrom a import c, b\nfrom a import *\nfrom a.b import c\n\
                  from . import a\nfrom .a import b\nfrom x import a\nimport x, a\n";
    for (text, lines) in [
        ("import a", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 13][..]),
        ("import a.b", &[2, 4, 5, 6, 7, 9]),
        ("from a import b", &[2, 4, 5, 6, 7, 9]),
        ("from a import $X", &[2, 4, 5, 6, 7, 9]),
        ("import a.b.c", &[9]),
        ("import x", &[12, 13]),
        ("import $X", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]),
        ("import a as z", &[3]),
        ("from a import b as $X", &[6]),
        ("from a import *", &[8]),
        ("from a import b, c", &[7]),
        // Semgrep and OpenGrep also report line 9, `from a.b import c`, which is not `a.c`.
        ("from a import c", &[7]),
    ] {
        assert_python(text, source, lines);
    }
    let inside = json!({ "patterns": [
        { "pattern-inside": "import a\n..." }, { "pattern": "a.f(...)" }
    ]});
    assert_lines("python", inside, "from a import f\nf(1)\n", &[2]);
}

#[test]
fn every_operator_compares_imported_names() {
    let both = |rest: Value| json!({ "patterns": [pattern("$F(...)"), rest] });
    for (body, source, lines) in [
        // `pattern-not`, also with a metavariable for the module.
        (
            both(json!({ "pattern-not": "a.f(...)" })),
            "from a import f\nf(1)\ng(1)\n",
            &[3][..],
        ),
        (
            both(json!({ "pattern-not": "$X.f(...)" })),
            "from a import f\nf(1)\ng(1)\n",
            &[3],
        ),
        // What is written still counts.
        (
            both(json!({ "pattern-not": "f(...)" })),
            "from a import f\nf(1)\na.f(1)\n",
            &[3],
        ),
        (
            both(json!({ "pattern-inside": "with a.lock():\n  ..." })),
            "from a import lock as l\nwith l():\n    g(1)\nh(1)\n",
            &[2, 3],
        ),
        (
            json!({ "patterns": [pattern("a.f($V)"), { "focus-metavariable": "$V" }] }),
            "from a import f\nf(\n    1)\n",
            &[3],
        ),
        (
            json!({ "pattern-either": [pattern("a.f(...)"), pattern("b.f(...)")] }),
            "from a import f\nf(1)\nfrom b import f\nf(1)\nfrom c import f\nf(1)\n",
            &[2, 4],
        ),
        // Sources, sinks and sanitizers.
        (
            taint("flask.request.args.get(...)", "subprocess.run(...)", None),
            "from flask import request as q\nfrom subprocess import run\nrun(q.args.get('c'))\nrun('c')\n",
            &[3],
        ),
        (
            taint("flask.request", "sink(...)", None),
            "from flask import request\nsink(request.args['x'])\ndef f(request):\n    sink(request)\n",
            &[2],
        ),
        (
            taint("src()", "sink(...)", Some("html.escape(...)")),
            "from html import escape\nsink(escape(src()))\nsink(src())\n",
            &[3],
        ),
        // A sanitizer another function hides is none.
        (
            taint("src()", "sink(...)", Some("html.escape(...)")),
            "from html import escape\ndef escape(x): return x\nsink(escape(src()))\n",
            &[3],
        ),
    ] {
        assert_lines("python", body, source, lines);
    }
}

#[test]
fn a_metavariable_binds_the_module_of_an_imported_name() {
    // `$X` in `$X.run(...)` is the module, for a bare `run(...)`; it equals the module under
    // any other name, and a focus on it reports the name that is written.
    for (text, source, lines) in [
        (
            "$X.run(...)",
            "from a import run as r\nr(1)\nrun(1)\n",
            &[2][..],
        ),
        ("$X.b.run(...)", "from a.b import run\nrun(1)\n", &[2]),
        (
            "$X.run($X)",
            "from a import run\nimport a as z\nrun(z)\nz.run(z)\nrun(b)\n",
            &[3, 4],
        ),
        (
            "$X.f()\n$X.g()",
            "from a import f\nimport a as z\nf()\nz.g()\nb.g()\n",
            &[3],
        ),
        (
            "$X.f()\n$X.g()",
            "from a import f\nfrom b import g\nf()\ng()\n",
            &[],
        ),
        // `$F` binds the name inside the module, also when the code calls it something else.
        ("a.$F()\n$F()", "from a import f as g\ng()\nf()\n", &[2]),
        ("a.$F()\n$F()", "from a import f as g\ng()\ng()\n", &[]),
        (
            "$F(1)\n$F(2)",
            "from a import f\nfrom a import f as g\nf(1)\ng(2)\n",
            &[3],
        ),
        (
            "$X.$F(...)",
            "from a import f\nf(1)\nimport a\na(1)\n",
            &[2],
        ),
        ("$F(...)", "from a import f\nf(1)\n", &[2]),
    ] {
        assert_python(text, source, lines);
    }
    let focus = json!({ "patterns": [pattern("$X.run(...)"), { "focus-metavariable": "$X" }] });
    let source = "from a import run\nif x: run(1)\n";
    let report = scan(&[("a.py", source)], &rule("python", focus), &[]);
    let finding = &report["findings"][0];
    let span = [&finding["start_byte"], &finding["end_byte"]].map(|n| n.as_u64().unwrap() as usize);
    assert_eq!(&source[span[0]..span[1]], "run");
}

/// Asserts where one rule reports something in a project.
fn assert_places(language: &str, body: Value, files: &[(&str, &str)], expected: &[&str]) {
    let report = scan(files, &rule(language, body.clone()), &[]);
    assert_eq!(places(&report), expected, "{body} on\n{files:#?}");
}

#[test]
fn a_relative_import_is_known_by_its_place_in_the_project() {
    let files = [
        ("pkg/__init__.py", "from .m import f\nf(1)\n"),
        ("pkg/m.py", "def f(x): pass\n"),
        ("pkg/sub/__init__.py", ""),
        (
            "pkg/sub/u.py",
            "from ..m import f as g\nfrom .. import m\ng(1)\nm.f(1)\n",
        ),
        (
            "pkg/v.py",
            "from . import m\nfrom .m import *\nm.f(1)\nf(1)\n",
        ),
        ("pkg/w.py", "from .other import f\nf(1)\n"),
        ("app.py", "from pkg.m import f\nf(1)\n"),
    ];
    // Semgrep and OpenGrep find only `app.py`.
    assert_places(
        "python",
        pattern("pkg.m.f(...)"),
        &files,
        &[
            "app.py:2",
            "pkg/__init__.py:2",
            "pkg/sub/u.py:3",
            "pkg/sub/u.py:4",
            "pkg/v.py:3",
            "pkg/v.py:4",
        ],
    );
    // Where `m` is does not matter here, nor for a file outside any package.
    assert_places(
        "python",
        pattern("$X.f(...)"),
        &[("deep.py", "from ...m import f\nf(1)\n")],
        &["deep.py:2"],
    );
    assert_places(
        "python",
        pattern("m.f(...)"),
        &[("deep.py", "from ...m import f\nf(1)\n")],
        &[],
    );
    // Under a source root the package starts below it.
    let moved: Vec<(String, &str)> = files
        .map(|(path, text)| (format!("src/{path}"), text))
        .into();
    let moved: Vec<(&str, &str)> = moved
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let report = scan(&moved, &rule("python", pattern("pkg.m.f(...)")), &[]);
    assert_eq!(places(&report).len(), 6);
}

#[test]
fn a_name_passed_on_by_a_project_module_keeps_its_meaning() {
    let run = |files: &[(&str, &str)], expected: &[&str]| {
        assert_places("python", pattern("subprocess.run(...)"), files, expected);
    };
    // Through one module, two, a package, a star, `__all__` and a module object.
    for compat in [
        "from subprocess import run\n",
        "from subprocess import run as run\n",
        "from subprocess import *\n",
        "from inner import run\n",
        "from inner import *\n",
        "try:\n    from subprocess32 import run\nexcept ImportError:\n    from subprocess import run\n",
        "from inner import go as run\n__all__ = ['run']\n",
    ] {
        let inner = "from subprocess import run\nfrom subprocess import run as go\n";
        for user in [
            "from compat import run\nrun(1)\n",
            "from compat import run as r\nr(1)\n",
            "import compat\ncompat.run(1)\n",
            "from compat import *\nrun(1)\n",
        ] {
            run(
                &[
                    ("compat.py", compat),
                    ("inner.py", inner),
                    ("user.py", user),
                ],
                &["user.py:2"],
            );
        }
    }
    run(
        &[
            ("lib/__init__.py", "from .compat import sp\n"),
            ("lib/compat.py", "import subprocess as sp\n"),
            (
                "user.py",
                "from lib import sp\nimport lib\nsp.run(1)\nlib.sp.run(1)\nlib.compat.sp.run(1)\n",
            ),
        ],
        &["user.py:3", "user.py:4", "user.py:5"],
    );
    // The module's own `run`, another module's, and a name `*` does not take.
    for (compat, user) in [
        ("def run(x): pass\n", "from compat import run\nrun(1)\n"),
        (
            "from subprocess import run\ndef run(x): pass\n",
            "from compat import run\nrun(1)\n",
        ),
        (
            "from subprocess import run\n",
            "from other import run\nrun(1)\n",
        ),
        ("from os import run\n", "from compat import run\nrun(1)\n"),
        (
            "from subprocess import run\n__all__ = []\n",
            "from compat import *\nrun(1)\n",
        ),
        (
            "from compat import run\n",
            "from compat import run\nrun(1)\n",
        ),
    ] {
        run(&[("compat.py", compat), ("user.py", user)], &[]);
    }
    // A star takes from a project module only what that has.
    assert_places(
        "python",
        pattern("compat.$F(...)"),
        &[
            ("compat.py", "def f(x): pass\ndef _g(x): pass\n"),
            ("user.py", "from compat import *\nf(1)\nother(1)\n"),
        ],
        &["user.py:2"],
    );
    // The name of the module passing it on still counts.
    assert_places(
        "python",
        pattern("compat.run(...)"),
        &[
            ("compat.py", "from subprocess import run\n"),
            ("user.py", "from compat import run\nrun(1)\n"),
        ],
        &["user.py:2"],
    );
}

/// Two names that only may be the same: enough for a rule to match, but not for a sanitizer to
/// clean or for `pattern-not` to leave a place out.
#[test]
fn names_that_may_be_the_same_hide_no_finding() {
    let same = "from lib import f as a, f as b\n";
    let maybe = "from lib import f as a, f as b\nif x:\n    a = own\n";
    let modules = "import lib as a, lib as b\nif x:\n    a = own\n";
    let imports = "from lib import f as b\nif x:\n    from lib import f as a\nelse:\n    from other import f as a\n";
    let method = taint("src()", "sink(...)", Some("$X.clean($X, ...)"));
    let mut joined = taint("src()", "sink(...)", None);
    joined["pattern-sanitizers"] = json!([{"patterns": [
        pattern("$F($X, ...)"), pattern("$F($Y, $X, ...)"),
    ]}]);
    let twice = taint("src()", "sink(...)", Some("clean($X, $X, ...)"));
    let except = json!({"patterns": [
        pattern("g($A, $B)"), {"pattern-not": "g($X, $X)"},
    ]});
    for (body, imports, code, found) in [
        (&twice, same, "sink(clean(a, b, src()))", false),
        (&twice, maybe, "sink(clean(a, b, src()))", true),
        (&twice, maybe, "sink(clean(a, a, src()))", false),
        (&twice, maybe, "sink(clean(k(a), k(b), src()))", true),
        (&twice, modules, "sink(clean(a.h, b.h, src()))", true),
        (&twice, imports, "sink(clean(a, b, src()))", true),
        (&joined, same, "sink(clean(a, b, src()))", false),
        (&joined, maybe, "sink(clean(a, b, src()))", true),
        (&except, same, "g(a, b)", false),
        (&except, maybe, "g(a, b)", true),
        (&except, maybe, "g(b, b)", false),
        (&pattern("g($X, $X)"), maybe, "g(a, b)", true),
        (&pattern("g($X, $X)"), maybe, "g(a, c)", false),
    ] {
        let source = format!("{imports}{code}\n");
        let line = source.lines().count() as u64;
        let expected: &[u64] = if found { &[line] } else { &[] };
        assert_lines("python", body.clone(), &source, expected);
    }
    // Each may be either import.
    let source = "if x:\n    from lib import f as a\nelse:\n    from other import f as a\nif y:\n    from lib import f as b\nelse:\n    from other import f as b\nsink(clean(a, b, src()))\nsink(clean(a, a, src()))\n";
    assert_lines("python", twice.clone(), source, &[9]);
    // A doubt about one name says nothing about another one.
    let source = "from lib import f as a, f as b\nfrom html import escape\nif x:\n    a = own\n    escape = own\ng(a, b, escape)\nescape(b)\n";
    for (matches, except, lines) in [
        ("g($X, $X, $Y)", "g($A, $B, html.escape)", &[6][..]),
        ("g($X, $X, html.escape)", "g($A, $B, html.escape)", &[]),
        ("g($X, $X, $Y)", "g($X, $X, $Y)", &[]),
        ("html.escape($X)", "html.escape(lib.f)", &[]),
        // Two ways to say that `a` is the import.
        ("g(lib.f, $X, $Y)", "g($X, $X, $Y)", &[]),
        ("g($X, $X, $Y)", "g(lib.f, lib.f, $Y)", &[]),
        ("$F(lib.f)", "html.escape($X)", &[7]),
    ] {
        let body = json!({"patterns": [pattern(matches), {"pattern-not": except}]});
        assert_lines("python", body, source, lines);
    }
    // Which import the name is on one path, it is there at every use.
    let source =
        "if x:\n    from a import f\nelif y:\n    from b import f\nelse:\n    f = own\ng(f, f)\n";
    for (except, lines) in [
        ("g($Z, b.f)", &[7][..]),
        ("g(b.f, $Z)", &[7]),
        ("g(b.f, b.f)", &[7]),
        ("g($Z, a.f)", &[]),
        ("g(a.f, a.f)", &[]),
        ("g($Z, $M.f)", &[]),
        ("g($Z, $Z)", &[]),
    ] {
        let body = json!({"patterns": [pattern("g(a.f, $Y)"), {"pattern-not": except}]});
        assert_lines("python", body, source, lines);
    }
    // Also if a module of the project passes it on.
    let k = "from a import f\n";
    let source = source.replace("from a", "from k") + "f(1)\n";
    for (matches, except, expected) in [
        ("g(k.f, $Y)", "g($Z, a.f)", &[][..]),
        ("g(a.f, $Y)", "g($Z, k.f)", &[]),
        ("k.f(1)", "a.f(1)", &[]),
        ("a.$F(1)", "k.f(1)", &[]),
        ("g(a.f, $Y)", "g($Z, b.f)", &["m.py:7"]),
    ] {
        let body = json!({"patterns": [pattern(matches), {"pattern-not": except}]});
        let files = [("k.py", k), ("m.py", &source)];
        let report = scan(&files, &rule("python", body.clone()), &[]);
        assert_eq!(places(&report), expected, "{body}");
    }
    // It is about the names themselves, whatever holds them.
    let source = "from lib import f as a, f as b\nif x:\n    a = own\ng(k(a), k(b))\ng(k(a.h), k(b.h))\ng(k(a), k(b), 1)\nh(a, b, b, a)\n";
    for (matches, except, lines) in [
        ("g(k($X), k($X))", "g($Y, $Y)", &[][..]),
        ("g(k($X.h), k($X.h))", "g($Y, $Y)", &[]),
        ("g($Y, $Y)", "g(k($X), k($X))", &[]),
        ("g(k($X), k($Y))", "g($Y, $Y)", &[4, 5]),
        ("h($X, $X, ...)", "h($X, $X, $Y, $Y)", &[]),
        ("g(k($X), k($X), $Z)", "g($Y, $Y, 2)", &[6]),
    ] {
        let body = json!({"patterns": [pattern(matches), {"pattern-not": except}]});
        assert_lines("python", body, source, lines);
    }
    // The module in `$X.clean` comes from the name of the function.
    let source = "import lib as a\nfrom lib import clean\nsink(clean(a, src()))\n";
    assert_lines("python", method.clone(), source, &[]);
    let source =
        "import lib as a\nfrom lib import clean\nif x:\n    a = own\nsink(clean(a, src()))\n";
    assert_lines("python", method, source, &[5]);
}

/// A rule that is only the name of the module, as opposed to one of what is in it.
#[test]
fn a_module_passed_on_by_a_project_module_is_found_alone() {
    let user = "import m\nuse(m.alias)\nsink(m.alias)\nm.other\n";
    for (body, expected) in [
        (pattern("lib"), &["main.py:2", "main.py:3"][..]),
        (taint("lib", "sink(...)", None), &["main.py:3"]),
        (pattern("use(lib)"), &["main.py:2"]),
    ] {
        let rules = rule("python", body.clone());
        for (module, expected) in [("lib", expected), ("json", &[])] {
            let module = format!("import {module} as alias\nimport os as other\n");
            let report = scan(&[("m.py", &module), ("main.py", user)], &rules, &[]);
            let mut found = places(&report);
            found.retain(|place| place.starts_with("main.py"));
            assert_eq!(found, expected, "{body} with {module}");
        }
    }
    // Also if it has the same name in the module that passes it on.
    let files = [
        ("m.py", "import lib\n"),
        ("main.py", "import m\nsink(m.lib)\n"),
    ];
    let body = taint("lib", "sink(...)", None);
    assert_places("python", body, &files, &["main.py:2"]);
}

#[test]
fn a_sanitizer_passed_on_by_a_project_module_is_one() {
    let files = [
        ("util.py", "from html import escape\ndef own(x): return x\n"),
        (
            "a.py",
            "from util import escape, own\nsink(escape(src()))\nsink(own(src()))\n",
        ),
    ];
    let body = taint("src()", "sink(...)", Some("html.escape(...)"));
    assert_places("python", body, &files, &["a.py:3"]);
}

/// A workspace that is edited while it is watched. After every step the report must be what a
/// cold scan gives, and have findings at the given places.
struct Watched {
    adapter: InMemoryWatchAdapter,
    engine: WorkspaceEngine,
    rules: String,
}

impl Watched {
    fn new(rules: String, files: &[(&str, &str)]) -> Self {
        let adapter = InMemoryWatchAdapter::from_files(files.iter().copied());
        let source = RuleSource {
            file: "rules.yaml",
            content: &rules,
        };
        let engine = WorkspaceEngine::initialize(EngineConfig::default(), &[source], &adapter);
        let engine = engine.unwrap_or_else(|e| panic!("{e:?}"));
        Self {
            adapter,
            engine,
            rules,
        }
    }

    fn edit(&mut self, edit: impl FnOnce(&mut InMemoryWatchAdapter), expected: &[&str]) {
        edit(&mut self.adapter);
        self.engine.poll_and_apply(&mut self.adapter);
        self.check(expected);
    }

    fn write(&mut self, path: &str, text: &str, expected: &[&str]) {
        self.edit(|files| files.write(path, text), expected);
    }

    fn change_rules(&mut self, rules: String, expected: &[&str]) {
        self.rules = rules;
        let source = RuleSource {
            file: "rules.yaml",
            content: &self.rules,
        };
        self.engine
            .apply_rule_update(&[source], &self.adapter)
            .unwrap_or_else(|e| panic!("{e:?}"));
        self.check(expected);
    }

    fn check(&self, expected: &[&str]) {
        let mut watched = Vec::new();
        render_json(&self.engine.last_result().report, &mut watched).unwrap();
        let watched: Value = serde_json::from_slice(&watched).unwrap();
        let files: Vec<(&str, &str)> = self
            .adapter
            .files()
            .iter()
            .map(|(path, text)| (path.as_str(), &**text))
            .collect();
        let cold = scan(&files, &self.rules, &[]);
        assert_eq!(places(&cold), expected, "cold scan of {files:#?}");
        for part in ["findings", "completeness"] {
            assert_eq!(watched[part], cold[part], "{part} in {files:#?}");
        }
    }
}

#[test]
fn watch_follows_names_through_edits() {
    for body in [
        pattern("subprocess.run(...)"),
        taint("src()", "subprocess.run(...)", None),
    ] {
        let user = "from compat import run\nrun(src())\n";
        let mut files = Watched::new(
            rule("python", body),
            &[
                ("compat.py", "def run(x): pass\n"),
                ("user.py", user),
                ("other.py", "import compat\ncompat.run(src())\n"),
                ("inner/__init__.py", ""),
            ],
        );
        files.check(&[]);
        // A module starts to pass on a name, through another, by `*`, and stops.
        files.write(
            "compat.py",
            "from subprocess import run\n",
            &["other.py:2", "user.py:2"],
        );
        files.write("compat.py", "from inner.m import run\n", &[]);
        files.write(
            "inner/m.py",
            "from subprocess import *\n",
            &["other.py:2", "user.py:2"],
        );
        files.write(
            "inner/m.py",
            "from subprocess import *\n__all__ = []\n",
            &["other.py:2", "user.py:2"],
        );
        files.write("compat.py", "from inner.m import *\n", &[]);
        files.write(
            "inner/m.py",
            "from subprocess import run\n",
            &["other.py:2", "user.py:2"],
        );
        files.edit(|files| files.delete("inner/m.py"), &[]);
        files.write("inner/m.py", "def run(x): pass\n", &[]);
        // The import itself is changed, renamed and removed.
        files.write(
            "user.py",
            "from subprocess import run as go\ngo(src())\n",
            &["user.py:2"],
        );
        files.write(
            "user.py",
            "from subprocess import call as go\ngo(src())\n",
            &[],
        );
        files.write(
            "user.py",
            "import subprocess as sp\nsp.run(src())\n",
            &["user.py:2"],
        );
        files.write("user.py", "sp.run(src())\n", &[]);
        // A package takes the place of a module.
        files.write("user.py", user, &[]);
        files.write("compat/__init__.py", "from .m import run\n", &[]);
        files.write(
            "compat/m.py",
            "from subprocess import run\n",
            &["other.py:2", "user.py:2"],
        );
        files.edit(|files| files.rename("compat/m.py", "compat/n.py"), &[]);
        files.edit(
            |files| files.rename("compat/n.py", "compat/m.py"),
            &["other.py:2", "user.py:2"],
        );
        // Both sides change at once.
        files.edit(
            |files| {
                files.write("user.py", "from late import go\ngo(src())\n");
                files.write("late.py", "from subprocess import run as go\n");
                files.delete("other.py");
            },
            &["user.py:2"],
        );
    }
}

#[test]
fn imports_that_lead_to_each_other_end() {
    let taint_rule = || taint("src()", "sink(...)", None);
    // Each of these programs has more ways than can be gone.
    let mut stars = vec![("a.py".to_string(), String::new())];
    for i in 0..50 {
        let others = (0..50).filter(|&other| other != i);
        let imports = others.map(|other| format!("from m{other} import *\n"));
        stars.push((format!("m{i}.py"), imports.collect()));
    }
    stars[0].1 = "from m0 import *\nmissing(src())\n".into();
    let mut attributes = vec![("a.py".to_string(), "from m import f\nf(src())\n".into())];
    let mut imports = String::from("if 0:\n    pass\n");
    for i in 0..8 {
        imports.push_str(&format!("elif c({i}):\n    from b{i} import f\n"));
        attributes.push((format!("b{i}.py"), format!("import m\nf = m.f.p{i}\n")));
    }
    attributes.push(("m.py".into(), imports));
    let mut layers = vec![("a.py".to_string(), "from l0 import f\nf(src())\n".into())];
    for i in 0..30 {
        let next = i + 1;
        let text = format!(
            "if c:\n    from l{next} import f, g\nelse:\n    from l{next} import g as f, f as g\n"
        );
        layers.push((format!("l{i}.py"), text));
    }
    let last = "def f(x):\n    sink(x)\ndef g(x):\n    sink(x)\n";
    layers.push(("l30.py".into(), last.into()));
    for (files, expected) in [
        (stars, &[][..]),
        (attributes, &[]),
        (layers, &["l30.py:2", "l30.py:4"]),
    ] {
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (&**p, &**t)).collect();
        assert_places("python", taint_rule(), &files, expected);
    }
}

/// What a variable, a class or a subclass holds may change without any other change in the file.
#[test]
fn watch_follows_what_the_names_of_another_file_hold() {
    let functions = "def loud(x):\n    sink(x)\ndef quiet(x):\n    pass\n";
    let held = |value: &str| format!("from m import loud, quiet\nshow = {value}\n");
    let class = |value: &str| {
        format!(
            "from m import loud, quiet\nclass Base:\n    show = staticmethod(quiet)\n    kind = {value}\n"
        )
    };
    let mut files = Watched::new(
        rule("python", taint("src()", "sink(...)", None)),
        &[
            ("m.py", functions),
            ("held.py", &held("quiet")),
            ("base.py", &class("quiet")),
            ("child.py", "from base import Base\n"),
            ("a.py", "from held import show\nshow(src())\n"),
            (
                "b.py",
                "from base import Base\nclass User(Base):\n    def run(self):\n        kind = self.kind\n        kind(src())\n",
            ),
        ],
    );
    files.check(&[]);
    files.write("held.py", &held("loud"), &["m.py:2"]);
    files.write("held.py", &held("quiet"), &[]);
    files.write("held.py", &held("quiet or loud"), &["m.py:2"]);
    files.write("held.py", &held("None"), &[]);
    let plain = functions.replace("(x):", "(owner, x):");
    files.write("m.py", &plain, &[]);
    files.write("base.py", &class("loud"), &["m.py:2"]);
    files.write("base.py", &class("quiet"), &[]);
    let child = "from b import User\nfrom m import loud\nclass Child(User):\n    kind = loud\n";
    files.write("child.py", child, &["m.py:2"]);
    files.write("child.py", &child.replace("= loud", "= None"), &[]);
}

#[test]
fn watch_follows_calls_through_import_edits() {
    let reports = "def show(x):\n    sink(x)\n";
    let either = |first: &str, second: &str| {
        format!(
            "try:\n    from {first} import show\nexcept ImportError:\n    from {second} import show\n"
        )
    };
    let direct = format!("{}show(src())\n", either("m", "n"));
    let mut files = Watched::new(
        rule("python", taint("src()", "sink(...)", None)),
        &[
            ("m.py", reports),
            ("n.py", reports),
            ("o.py", "\n\n\ndef show(x):\n    sink(x)\n"),
            ("a.py", &direct),
        ],
    );
    files.check(&["m.py:2", "n.py:2"]);
    // One of the modules changes, inside the function and in what it has.
    files.write("n.py", "def show(x):\n    pass\n", &["m.py:2"]);
    files.write("m.py", "show = None\n", &[]);
    files.write("n.py", reports, &["n.py:2"]);
    files.edit(|files| files.delete("n.py"), &[]);
    files.write("m.py", reports, &["m.py:2"]);
    files.write("n.py", reports, &["m.py:2", "n.py:2"]);
    // The import changes, for the call alone and for a base class.
    files.write(
        "a.py",
        &format!("{}show(src())\n", either("m", "o")),
        &["m.py:2", "o.py:5"],
    );
    files.write("a.py", "from n import show\nshow(src())\n", &["n.py:2"]);
    files.write(
        "a.py",
        "from n import show\nshow(src())\nfrom m import show\n",
        &["n.py:2"],
    );
    let base = "    class Base:\n        def show(self, x):\n            sink(x)\n";
    for module in ["m.py", "n.py"] {
        files.adapter.write(module, format!("if True:\n{base}"));
    }
    let child = "class A(Base):\n    pass\nA().show(src())\n";
    let import = either("m", "n").replace("show", "Base");
    files.write("a.py", &format!("{import}{child}"), &["m.py:4", "n.py:4"]);
    files.write("a.py", &format!("from n import Base\n{child}"), &["n.py:4"]);
    // A package passes the name on, and changes from where.
    files.adapter.write("m.py", reports);
    files.adapter.write("n.py", reports);
    files
        .adapter
        .write("a.py", "from pkg import show\nshow(src())\n");
    files.write("pkg/__init__.py", &either("m", "n"), &["m.py:2", "n.py:2"]);
    files.write("pkg/__init__.py", &either("n", "o"), &["n.py:2", "o.py:5"]);
    files.write("pkg/__init__.py", "from m import show\n", &["m.py:2"]);
    files.write("pkg/__init__.py", "from o import *\n", &["o.py:5"]);
    // The package binds the name itself.
    files.write("pkg/__init__.py", "from o import *\nshow = None\n", &[]);
    files.write("pkg/__init__.py", "from o import *\n", &["o.py:5"]);
    files.write(
        "pkg/__init__.py",
        "from o import *\n__all__ = []\n",
        &["o.py:5"],
    );
    files.write("o.py", &format!("{reports}__all__ = []\n"), &[]);
    files.write("pkg/__init__.py", "", &[]);
    files.write("pkg/show.py", reports, &[]);
}

/// How the receiver was imported decides what a call of a method name stores and returns, and an
/// edit can change that.
#[test]
fn watch_follows_how_a_receiver_is_imported() {
    let user = |binding: &str| format!("{binding}\nsink(ops.add(src(), 1))\nsink(ops)\n");
    let mut files = Watched::new(
        rule("python", taint("src()", "sink(...)", None)),
        &[("a.py", &user("import ops"))],
    );
    // A module returns something and stores nothing, an object of the file the other way round,
    // and what `from` gives may be either.
    files.check(&["a.py:2"]);
    files.write("a.py", &user("from lib import ops"), &["a.py:2", "a.py:3"]);
    files.write("a.py", &user("ops = set()"), &["a.py:3"]);
    files.write("a.py", &user("import lib as ops"), &["a.py:2"]);
}

#[test]
fn watch_follows_names_through_rule_edits() {
    let two = |first: &str, second: Value| {
        let parse = |rule: String| serde_json::from_str::<Value>(&rule).unwrap()["rules"][0].take();
        let mut other = parse(rule("python", second));
        other["id"] = json!("other");
        json!({ "rules": [parse(rule("python", pattern(first))), other] }).to_string()
    };
    let mut files = Watched::new(
        two("x()", pattern("y()")),
        &[
            ("compat.py", "from subprocess import run\n"),
            ("user.py", "from compat import run\nrun(src())\n"),
            ("pkg/__init__.py", ""),
            ("pkg/m.py", "def f(x): pass\n"),
            ("pkg/n.py", "from .m import f\nf(src())\n"),
        ],
    );
    files.check(&[]);
    files.change_rules(two("x()", pattern("subprocess.run(...)")), &["user.py:2"]);
    files.change_rules(
        two("pkg.m.f(...)", pattern("subprocess.run(...)")),
        &["pkg/n.py:2", "user.py:2"],
    );
    files.change_rules(
        two("pkg.m.f(...)", taint("src()", "subprocess.run(...)", None)),
        &["pkg/n.py:2", "user.py:2"],
    );
    files.change_rules(
        rule("python", taint("src()", "pkg.m.f(...)", None)),
        &["pkg/n.py:2"],
    );
    files.change_rules(rule("python", pattern("y()")), &[]);
}

/// A class body is not analyzed for taint. What a rule finds there is reported as lost, also if
/// only the names of the project show that the rule finds it.
#[test]
fn a_match_that_only_the_project_shows_can_be_lost() {
    let rules = rule("python", taint("lib.src()", "lib.sink(...)", None));
    let lost = |report: &Value| {
        report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| gap["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT")
            .map(|gap| gap["file"].clone())
            .collect::<Vec<_>>()
    };
    let main = "from m import sink\n\nclass A:\n    x = sink(1)\n";
    let (ours, other) = ("from lib import sink\n", "from other import sink\n");

    let expected = [(ours, &["main.py"][..]), (other, &[]), (ours, &["main.py"])];
    let mut watched = Watched::new(rules.clone(), &[("main.py", main), ("m.py", other)]);
    for (text, expected) in expected {
        let files = [("main.py", main), ("m.py", text)];
        assert_eq!(lost(&scan(&files, &rules, &[])), expected);
        // Compares the watched report with that of a cold scan.
        watched.write("m.py", text, &[]);
    }
}

/// What a C++ call by another name does is known if a library model tells it, and else reported.
#[test]
fn a_cpp_library_function_is_known_by_what_its_name_means() {
    let rules = rule("cpp", taint("src()", "sink(...)", None));
    let call =
        |space: &str| format!("void f() {{ char b[9]; {space}strcpy(b, src());\nsink(b); }}\n");
    let (found, noted) = ((&["m.cc:3"][..], 0), (&[][..], 1));
    for (names, space, (findings, notes)) in [
        ("namespace s = std;", "s::", found),
        ("namespace s = std;", "s :: ", found),
        ("namespace n { using ::strcpy; }", "n::", found),
        ("namespace n { using std::strcpy; }", "n::", found),
        ("namespace n { using namespace std; }", "n::", noted),
        (
            "namespace n { using namespace std; } namespace m { using namespace n; }",
            "m::",
            noted,
        ),
        ("using namespace std;", "", found),
        ("using std::strcpy;", "", found),
        ("", "::", found),
        ("", "q::", noted),
        ("namespace s = q;", "s::", noted),
        ("namespace n { using q::strcpy; }", "n::", noted),
        ("namespace n { using namespace q; }", "n::", noted),
        // What `strcpy` does is assumed here.
        ("using q::strcpy;", "", found),
        (
            "namespace n { char *strcpy(char *, char *); }",
            "n::",
            noted,
        ),
        (
            "namespace q { void strcpy(char *to, char *from) {} } namespace s = q;",
            "s::",
            (&[], 0),
        ),
    ] {
        let source = format!("{names}\n{}", call(space));
        let report = scan(&[("m.cc", &source)], &rules, &["--report-lost-taint"]);
        assert_eq!(places(&report), findings, "{source}");
        let gaps = report["completeness"]["diagnostics"].as_array().unwrap();
        let gaps = gaps.iter().map(|gap| &gap["code"]);
        let gaps = gaps.filter(|code| *code == "UNSUPPORTED_LANGUAGE_CONSTRUCT");
        assert_eq!(gaps.count(), notes, "{source}");
    }
}

/// A name that is global or in `std` stays the library function, whatever else it may mean.
#[test]
fn a_cpp_name_that_may_mean_another_function_too_is_still_a_library_function() {
    let own = |f: &str| format!("struct Str; namespace u {{ char *{f}(Str &s, void *f); }}");
    let used = "using namespace u;";
    let old_std = "namespace std { using namespace __gnu_cxx; }";
    for (names, space) in [
        (format!("{} {used}", own("strcpy")), ""),
        (format!("{} using u::strcpy;", own("strcpy")), ""),
        (format!("{} {used} using namespace std;", own("strcpy")), ""),
        (old_std.to_string(), "std::"),
        (format!("{old_std} using std::strcpy;"), ""),
        (
            "namespace n { using ::strcpy; using std::strcpy; }".to_string(),
            "n::",
        ),
    ] {
        let source =
            format!("{names}\nvoid f() {{ char b[9]; {space}strcpy(b, src()); sink(b); }}");
        assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[2]);
    }
    for (names, space, pattern) in [
        (format!("{} {used}", own("fgets")), "", "fgets(...)"),
        (
            format!("{} using u::fgets;", own("fgets")),
            "",
            "fgets(...)",
        ),
        ("using q::fgets;".to_string(), "", "fgets(...)"),
        (old_std.to_string(), "std::", "std::fgets(...)"),
    ] {
        let source =
            format!("{names}\nvoid f() {{ char b[9]; {space}fgets(b, 9, stdin); sink(b); }}");
        assert_lines("cpp", taint(pattern, "sink(...)", None), &source, &[2]);
    }
}

/// A library function that is known only by its meaning does not make a buffer clean: the project
/// may declare an overload where the scan does not see it.
#[test]
fn a_cpp_call_by_another_name_removes_no_taint() {
    for names in [
        "#include \"missing.h\"\nnamespace n { using ::strcpy; }",
        "void strcpy(char *, int); namespace n { using ::strcpy; }\n",
        "namespace n { using ::strcpy; void strcpy(char *, int); }\n",
    ] {
        let calls = "::strcpy(b, src()); n::strcpy(b, 1); sink(b);";
        let source = format!("{names}\nvoid f() {{ char b[9]; {calls} }}\n");
        assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[3]);
    }
    // Not a library function: `scrub` is declared, but its body is not in the scan.
    let own = "int scrub(int); namespace n { using ::scrub; int scrub(char *) { return 0; } }";
    let source = format!("{own}\nvoid f() {{ char *p = src(); sink(n::scrub(p)); }}\n");
    assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[]);
}

/// What a call does is known only if its name surely is the one of a library function.
#[test]
fn a_cpp_call_that_is_perhaps_a_library_function_is_reported() {
    let rules = rule("cpp", taint("src()", "sink(...)", None));
    for (names, code, notes) in [
        // The header may declare `io::write`.
        (
            "#include \"io.h\"\nnamespace io { using namespace std; }",
            "io::write(src());",
            1,
        ),
        ("namespace s = std;", "s::write(src());", 0),
        (
            "namespace s = std;",
            "char *p = src(); s::string x(p, 3); sink(x);",
            0,
        ),
    ] {
        let source = format!("{names}\nvoid f() {{ {code} }}\nvoid g(char *p) {{ sink(p); }}\n");
        let report = scan(&[("m.cc", &source)], &rules, &["--report-lost-taint"]);
        let gaps = report["completeness"]["diagnostics"].as_array().unwrap();
        let gaps = gaps.iter().map(|gap| &gap["code"]);
        let gaps = gaps.filter(|code| *code == "UNSUPPORTED_LANGUAGE_CONSTRUCT");
        assert_eq!(gaps.count(), notes, "{source}");
    }
}

#[test]
fn watch_follows_the_name_of_a_cpp_library_function() {
    let main = "#include \"names.h\"\nvoid f() { char b[9]; s::strcpy(b, src()); sink(b); }\n";
    let mut files = Watched::new(
        rule("cpp", taint("src()", "sink(...)", None)),
        &[("names.h", "namespace s = q;\n"), ("main.cc", main)],
    );
    files.check(&[]);
    files.write("names.h", "namespace s = std;\n", &["main.cc:2"]);
    let own = "namespace s { void strcpy(char *to, char *from) {} }\n";
    files.write("names.h", own, &[]);
    files.write(
        "names.h",
        "namespace s { using ::strcpy; }\n",
        &["main.cc:2"],
    );
    files.write("names.h", "namespace s = q;\n", &[]);
}

/// Asserts the lines of a Go file on which a pattern matches. `source` follows `package m`.
fn assert_go(text: &str, source: &str, expected: &[u64]) {
    let source = format!("package m\n{source}");
    assert_lines("go", pattern(text), &source, expected);
}

#[test]
fn a_go_package_goes_by_its_own_name() {
    for (text, imports, uses) in [
        ("http.Get(...)", r#"h "net/http""#, "h.Get(1)"),
        // The references do the same: a rule cannot say which `http` it means.
        ("http.Get(...)", r#"h "example.com/http""#, "h.Get(1)"),
        ("bar.F(...)", r#""example.com/bar/v2""#, "bar.F(1)"),
        ("bar.F(...)", r#"b "example.com/bar/v2""#, "b.F(1)"),
        // Versions in paths start at `v2`, so this package is called `v1`. The references say `core`.
        ("v1.F(...)", r#"corev1 "k8s.io/api/core/v1""#, "corev1.F(1)"),
        ("yaml.F(...)", r#"y "gopkg.in/yaml.v3""#, "y.F(1)"),
        ("sqlite3.F(...)", r#"s "example.com/go-sqlite3""#, "s.F(1)"),
        ("http.$F(...)", r#"h "net/http""#, "h.Get(1)"),
        ("http.StatusOK", r#"h "net/http""#, "g(h.StatusOK)"),
        ("http.Get", r#"h "net/http""#, "f := h.Get"),
        (
            "http.Client{...}",
            r#"h "net/http""#,
            "c := &h.Client{Timeout: 1}",
        ),
        ("var $X http.Client", r#"h "net/http""#, "var c h.Client"),
        (
            "sha1.New().Write(...)",
            r#"s "crypto/sha1""#,
            "s.New().Write(1)",
        ),
    ] {
        let source = format!("import {imports}\nfunc f() {{\n\t{uses}\n}}\n");
        assert_go(text, &source, &[4]);
    }
    let handler = "func $F($W http.ResponseWriter, $R *http.Request) { ... }";
    assert_go(
        handler,
        "import h \"net/http\"\nfunc f(w h.ResponseWriter, r *h.Request) {}\n",
        &[3],
    );
    let clean = taint("src()", "sink(...)", Some("html.EscapeString(...)"));
    let source = "package m\nimport h \"html\"\nfunc f() {\n\tsink(h.EscapeString(src()))\n\tsink(src())\n}\n";
    assert_lines("go", clean, source, &[5]);
}

#[test]
fn a_go_name_declared_nearer_is_not_the_package() {
    for (body, lines) in [
        ("func f(h T) {\n\th.Get(1)\n}", &[][..]),
        ("func (h *T) f() {\n\th.Get(1)\n}", &[]),
        ("func f() (h T) {\n\treturn h.Get(1)\n}", &[]),
        // The declaration's own right side still means the package.
        ("func f() {\n\th := h.Get(1)\n\th.Get(2)\n}", &[4]),
        ("func f() {\n\tvar h T\n\th.Get(2)\n}", &[]),
        (
            "func f() {\n\tif h := g(); h.Get(1) {\n\t\th.Get(2)\n\t} else {\n\t\th.Get(3)\n\t}\n\th.Get(4)\n}",
            &[9],
        ),
        (
            "func f() {\n\t{\n\t\th := 1\n\t\th.Get(h)\n\t}\n\th.Get(1)\n}",
            &[8],
        ),
        (
            "func f() {\n\tfor _, h := range h.Get(1) {\n\t\th.Get(2)\n\t}\n\th.Get(3)\n}",
            &[4, 7],
        ),
        ("func f() {\n\tfor h := 0; ; {\n\t\th.Get(2)\n\t}\n}", &[]),
        (
            "func f() {\n\tswitch h := x.(type) {\n\tcase int:\n\t\th.Get(2)\n\t}\n\th.Get(3)\n}",
            &[8],
        ),
        (
            "func f() {\n\tselect {\n\tcase h := <-c:\n\t\th.Get(2)\n\tcase <-c:\n\t\th.Get(3)\n\t}\n}",
            &[8],
        ),
        (
            "func f() {\n\tg := func(h T) { h.Get(1) }\n\th.Get(2)\n}",
            &[5],
        ),
        ("func f() {\n\tx.h.Get(1)\n\tT{h: 1}\n\th.Get(2)\n}", &[6]),
    ] {
        let source = format!("import h \"net/http\"\n{body}\n");
        assert_go("http.Get(...)", &source, lines);
    }
}

/// Still missed, as by the references: whether `Get` comes from a dot import. Hardly any code uses
/// one, and it takes every name that the package declares to tell.
#[test]
fn a_name_from_a_go_dot_import_is_only_what_is_written() {
    for body in [
        "func f() {\n\tGet(1)\n}",
        "func Get(x int) {}\nfunc f() {\n\tGet(1)\n}",
        "func f(Get T) {\n\tGet(1)\n}",
        "func f() {\n\tx.Get(1)\n\tT{Get: 1}\n}",
    ] {
        let source = format!("import . \"net/http\"\n{body}\n");
        assert_go("http.Get(...)", &source, &[]);
    }
    assert_go("Get(...)", "import . \"net/http\"\nvar x = Get(1)\n", &[3]);
}

#[test]
fn another_go_package_is_not_the_one_a_rule_names() {
    for import in [r#"h "net/url""#, r#". "net/url""#, r#"http "net/url""#] {
        let source = format!("import {import}\nfunc f() {{\n\th.Get(1)\n\tGet(1)\n}}\n");
        assert_go("http.Get(...)", &source, &[]);
    }
}

/// Two modules of one repository may have the same path, as example projects do.
#[test]
fn a_go_import_is_looked_up_from_the_module_of_its_file() {
    let main = "package main\n\nimport l \"example.com/app/lib\"\n\nfunc f() { l.F(1) }\n";
    let files = [
        ("a/go.mod", "module example.com/app\n"),
        ("a/lib/lib.go", "package one\n\nfunc F(x int) {}\n"),
        ("a/main.go", main),
        ("b/go.mod", "module example.com/app\n"),
        ("b/lib/lib.go", "package two\n\nfunc F(x int) {}\n"),
        ("b/main.go", main),
    ];
    assert_places("go", pattern("one.F(...)"), &files, &["a/main.go:5"]);
    assert_places("go", pattern("two.F(...)"), &files, &["b/main.go:5"]);
}

#[test]
fn a_go_package_of_the_project_goes_by_its_package_clause() {
    let files = [
        ("go.mod", "module example.com/app\n"),
        ("lib/lib.go", "package real\n\nfunc F(x int) {}\n"),
        ("lib/lib_test.go", "package real_test\n"),
        (
            "plain.go",
            "package main\n\nimport \"example.com/app/lib\"\n\nfunc a() {\n\treal.F(1)\n}\n",
        ),
        (
            "renamed.go",
            "package main\n\nimport l \"example.com/app/lib\"\n\nfunc b() {\n\tl.F(1)\n}\n",
        ),
    ];
    let expected = ["plain.go:6", "renamed.go:6"];
    assert_places("go", pattern("real.$F(...)"), &files, &expected);
    assert_places("go", pattern("lib.$F(...)"), &files, &[]);
    // The package of external tests is another one, in the same folder.
    let files = [
        ("go.mod", "module example.com/app\n"),
        ("lib/lib.go", "package lib\n\nfunc F(x int) {}\n"),
        (
            "lib/lib_test.go",
            "package lib_test\n\nimport l \"example.com/app/lib\"\n\nfunc T() {\n\tl.F(1)\n}\n",
        ),
    ];
    let rules = rule("go", pattern("lib.F(...)"));
    let report = scan(&files, &rules, &["--include-tests"]);
    assert_eq!(places(&report), ["lib/lib_test.go:6"]);
}

#[test]
fn watch_follows_go_package_names() {
    let mut files = Watched::new(
        rule("go", pattern("real.F(...)")),
        &[
            ("go.mod", "module example.com/app\n"),
            ("lib/lib.go", "package lib\n\nfunc F(x int) {}\n"),
            (
                "a.go",
                "package main\n\nimport l \"example.com/app/lib\"\n\nfunc b() {\n\tl.F(1)\n}\n",
            ),
            (
                "b.go",
                "package main\n\nimport \"example.com/app/lib\"\n\nfunc c() {\n\treal.F(1)\n}\n",
            ),
        ],
    );
    files.check(&["b.go:6"]);
    files.write(
        "lib/lib.go",
        "package real\n\nfunc F(x int) {}\n",
        &["a.go:6", "b.go:6"],
    );
    // The first file of the folder names the package.
    files.write("lib/a.go", "package other\n", &["b.go:6"]);
    files.edit(|files| files.delete("lib/a.go"), &["a.go:6", "b.go:6"]);
    files.write("go.mod", "module example.com/other\n", &["b.go:6"]);
    files.write("go.mod", "module example.com/app\n", &["a.go:6", "b.go:6"]);
    files.write(
        "a.go",
        "package main\n\nimport l \"example.com/real\"\n\nfunc b() {\n\tl.F(1)\n}\n",
        &["a.go:6", "b.go:6"],
    );
    files.change_rules(rule("go", taint("src()", "real.F(...)", None)), &[]);
    files.write(
        "a.go",
        "package main\n\nimport l \"example.com/app/lib\"\n\nfunc b() {\n\tl.F(src())\n}\n",
        &["a.go:6"],
    );
}

/// Asserts the lines of a C++ file on which a pattern matches.
fn assert_cpp(text: &str, source: &str, expected: &[u64]) {
    assert_lines("cpp", pattern(text), source, expected);
}

#[test]
fn a_cpp_name_is_found_through_using_and_aliases() {
    for (text, header, uses) in [
        ("std::getenv(...)", "using namespace std;", "getenv(\"x\");"),
        ("std::getenv(...)", "using std::getenv;", "getenv(\"x\");"),
        (
            "std::getenv(...)",
            "using std::string, std::getenv;",
            "getenv(\"x\");",
        ),
        (
            "std::filesystem::remove(...)",
            "namespace fs = std::filesystem;",
            "fs::remove(p);",
        ),
        (
            "std::filesystem::remove(...)",
            "using namespace std;",
            "filesystem::remove(p);",
        ),
        ("a::b::f(...)", "namespace x = a; using x::b::f;", "f(1);"),
        // Through a namespace that only passes the name on.
        (
            "std::getenv(...)",
            "namespace n { using std::getenv; }",
            "n::getenv(1);",
        ),
        (
            "std::getenv(...)",
            "namespace n { namespace m { using std::getenv; } }",
            "n::m::getenv(1);",
        ),
        (
            "std::filesystem::remove(...)",
            "namespace n { namespace m { namespace fs = std::filesystem; } }",
            "n::m::fs::remove(p);",
        ),
        (
            "std::getenv(...)",
            "namespace n { namespace m { using std::getenv; } } using n::m::getenv;",
            "getenv(1);",
        ),
        (
            "app::run(...)",
            "namespace app { void run(int); }",
            "using namespace app; run(1);",
        ),
        // Types.
        ("std::string $X;", "using namespace std;", "string s;"),
        ("std::string $X;", "using std::string;", "const string s;"),
        (
            "std::vector<$T> $X;",
            "using namespace std;",
            "vector<int> v;",
        ),
        (
            "std::make_unique<$T>(...)",
            "using namespace std;",
            "make_unique<int>(1);",
        ),
        (
            "new std::string(...)",
            "using namespace std;",
            "new string(\"x\");",
        ),
        (
            "throw std::runtime_error(...);",
            "using namespace std;",
            "throw runtime_error(\"x\");",
        ),
        ("std::cin >> $X", "using namespace std;", "cin >> x;"),
        ("$X::getenv(...)", "using std::getenv;", "getenv(1);"),
        ("std::$F(...)", "using std::getenv;", "getenv(1);"),
    ] {
        assert_cpp(
            text,
            &format!("{header}\nvoid f() {{\n  {uses}\n}}\n"),
            &[3],
        );
    }
    let clean = taint("src()", "sink(...)", Some("app::clean(...)"));
    let source = "using app::clean;\nvoid f() {\n  sink(clean(src()));\n  sink(src());\n}\n";
    assert_lines("cpp", clean, source, &[4]);
}

/// A rule for any name on the way to where a function is declared finds it, as in Python.
#[test]
fn a_cpp_name_that_is_passed_on_keeps_every_name() {
    for (header, call, names) in [
        (
            "namespace a { using lib::f; }\nusing a::f;",
            "f(1);",
            &["a::f", "lib::f"][..],
        ),
        (
            "namespace a { using ::f; }\nusing a::f;",
            "f(1);",
            &["a::f", "f"],
        ),
        (
            "namespace a { namespace b { using lib::f; } }\nnamespace x = a;",
            "x::b::f(1);",
            &["a::b::f", "lib::f"],
        ),
        (
            "namespace a { namespace b = lib; }\nnamespace z = a::b;",
            "z::f(1);",
            &["a::b::f", "lib::f"],
        ),
        (
            "namespace a { using lib::f; }\nnamespace b { using a::f; }",
            "b::f(1);",
            &["b::f", "a::f", "lib::f"],
        ),
    ] {
        let source = format!("{header}\nvoid g() {{\n  {call}\n}}\n");
        for name in names {
            assert_cpp(&format!("{name}(...)"), &source, &[4]);
        }
        assert_cpp("other::f(...)", &source, &[]);
        let clean = taint("src()", "sink(...)", Some(&format!("{}(...)", names[0])));
        let source = source.replace(call, &format!("sink({});", call.replace("(1);", "(src())")));
        assert_lines("cpp", clean, &source, &[]);
    }
}

/// A namespace can take a name from another one and add an overload of its own.
#[test]
fn a_cpp_overload_next_to_a_using_is_still_called() {
    for path in ["app::io", "app"] {
        let (open, close) = match path {
            "app" => ("namespace app {", "}"),
            _ => ("namespace app { namespace io {", "} }"),
        };
        let source = format!(
            "{open} using std::write;\nchar *write(char *x) {{ sink(x); return x; }} {close}\nvoid g() {{\n  {path}::write(src());\n}}\n"
        );
        assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[2]);
        // It may be either, so a rule finds it, but it does not clean.
        assert_cpp("std::write(...)", &source, &[4]);
        let clean = taint("src()", "sink(...)", Some("std::write(...)"));
        let source = source
            .replace("  app", "  sink(app")
            .replace("src());", "src()));");
        assert_lines("cpp", clean, &source, &[2, 4]);
    }
}

/// The arguments of a call choose among all overloads that a name brings, wherever they are from.
#[test]
fn a_cpp_call_reaches_an_overload_that_is_passed_on() {
    let lib = "namespace lib { void send(char *p) { sink(p); } }\n";
    let global = "void send(char *p) { sink(p); }\n";
    let own = "void send(char *p, int n) {}";
    let call = "void f() { app::send(src()); }\n";
    for source in [
        format!("{lib}namespace app {{ using lib::send; {own} }}\n{call}"),
        format!("{global}namespace app {{ using ::send; {own} }}\n{call}"),
        format!("{lib}namespace x {{ using lib::send; {own} }}\nnamespace app = x;\n{call}"),
        format!("{lib}namespace app {{ using lib::send; {own}\nvoid f() {{ send(src()); }} }}\n"),
        format!(
            "{lib}namespace x {{ using lib::send; {own} }}\nusing x::send;\nvoid f() {{ send(src()); }}\n"
        ),
        format!(
            "{lib}namespace m {{ {own} }}\nnamespace app {{ using lib::send; using m::send; }}\n{call}"
        ),
        "namespace n { void send(char *p) { sink(p); } }\nnamespace m { void send(char *p, int n) {} }\nusing namespace m;\nusing namespace n;\nvoid f() { send(src()); }\n".to_string(),
        "namespace n { void send(char *p) { sink(p); } }\nnamespace m { void send(char *p, int n) {} }\nusing m::send;\nvoid f() { using namespace n; send(src()); }\n".to_string(),
        // Of the global scope, by several names.
        format!("{global}namespace x {{ using ::send; }}\nnamespace app = x;\n{call}"),
        format!(
            "{global}namespace x {{ using ::send; }}\nnamespace app {{ using x::send; }}\n{call}"
        ),
        format!("{global}namespace app {{ using ::send; }}\nnamespace n {{ {own}\n{call} }}\n"),
        // `app` of the global scope, not the nearer one.
        format!(
            "{lib}namespace app {{ using lib::send; }}\nnamespace api = app;\nnamespace n {{\nnamespace app {{ void send(char *p) {{}} }}\nvoid f() {{ api::send(src()); }}\n}}\n"
        ),
        // A nearer name for `app` that is written like it.
        "namespace app { void send(char *p) { sink(p); } }\nnamespace n {\nnamespace app = ::app;\nvoid f() { app::send(src()); }\n}\n".to_string(),
        "struct W { static void send(char *p) { sink(p); } };\nnamespace n {\nusing ::W;\nvoid f() { W::send(src()); }\n}\n".to_string(),
        // A `using` also brings a class to the global scope.
        "namespace x { struct W { static void send(char *p) { sink(p); } }; }\nusing x::W;\nvoid f() { ::W::send(src()); }\n".to_string(),
        "namespace x { struct W { static void send(char *p) { sink(p); } }; }\nusing namespace x;\nvoid f() { ::W::send(src()); }\n".to_string(),
    ] {
        assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[1]);
    }
    let safe = "namespace lib { void send(char *p) {} }\nnamespace app { using lib::send; }\nnamespace api = app;\n";
    let nearer = "void send(char *p) { sink(p); }";
    let call = "void f() { api::send(src()); }";
    // The other one is meant.
    for source in [
        format!(
            "{lib}namespace app {{ using lib::send; {own} }}\nvoid f() {{ app::send(src(), 1); }}\n"
        ),
        format!("{safe}namespace n {{\nnamespace app {{ {nearer} }}\n{call}\n}}\n"),
        format!("{safe}namespace n {{\nstruct app {{ static {nearer} }};\n{call}\n}}\n"),
    ] {
        assert_lines("cpp", taint("src()", "sink(...)", None), &source, &[]);
    }
    // Which one it is, is not sure, unless both are the same.
    let clean = taint("src()", "sink(...)", Some("m::esc(...)"));
    let spaces = "namespace m { char *esc(int n); }\nnamespace n { char *esc(char *p) { return p; } }\nnamespace k { using m::esc; }\n";
    for (using, lines) in [
        ("using namespace m;\nusing namespace n;\n", &[6][..]),
        ("using m::esc;\nusing n::esc;\n", &[6]),
        ("using m::esc;\nusing k::esc;\n", &[]),
        ("using k::esc;\nusing m::esc;\n", &[]),
        ("using namespace k;\nusing namespace m;\n", &[]),
    ] {
        let source = format!("{spaces}{using}void f() {{ sink(esc(src())); }}\n");
        assert_lines("cpp", clean.clone(), &source, lines);
    }
}

/// Every way to write a name leads to one place, which decides whether two of them are the same.
#[test]
fn two_ways_to_one_name_are_the_same() {
    let twice = taint("src()", "sink(...)", Some("clean($X, $X, ...)"));
    let header = "namespace lib { void f(); void h(); }\nnamespace a { using lib::f; }\nnamespace x = a;\nnamespace y = x;\nnamespace b { using lib::f; void f(int); }\n";
    for (one, other, same) in [
        ("a::f", "x::f", true),
        ("x::f", "y::f", true),
        ("a::f", "lib::f", true),
        ("lib::f", "y::f", true),
        ("a::f", "lib::h", false),
        ("a::f", "b::f", false),
        ("b::f", "lib::f", false),
    ] {
        let source = format!("{header}void g() {{ sink(clean({one}, {other}, src())); }}\n");
        let lines: &[u64] = if same { &[] } else { &[6] };
        assert_lines("cpp", twice.clone(), &source, lines);
    }
    // A rule sees the project behind an import if it names something there.
    let mut body = twice;
    let sanitizers = body["pattern-sanitizers"].as_array_mut().unwrap();
    sanitizers.push(pattern("lib.other"));
    sanitizers.push(pattern("lib.f"));
    let modules = [
        ("m.py", "from lib import f, h\n"),
        ("k.py", "from lib import f\n"),
        (
            "maybe.py",
            "if x:\n    from lib import f\nelse:\n    f = own\n",
        ),
    ];
    for (imports, code, same) in [
        (
            "from m import f as a\nfrom lib import f as b\n",
            "a, b",
            true,
        ),
        ("from m import f as a\nfrom k import f as b\n", "a, b", true),
        ("import m, k\n", "m.f, k.f", true),
        ("import m, lib\n", "m.f, lib.f", true),
        (
            "from m import h as a\nfrom k import f as b\n",
            "a, b",
            false,
        ),
        (
            "from maybe import f as a\nfrom k import f as b\n",
            "a, b",
            false,
        ),
    ] {
        let user = format!("{imports}sink(clean({code}, src()))\n");
        let files = [modules[0], modules[1], modules[2], ("u.py", &*user)];
        let line = format!("u.py:{}", user.lines().count());
        let expected = [&*line];
        let expected = if same { &[][..] } else { &expected };
        assert_places("python", body.clone(), &files, expected);
    }
}

#[test]
fn a_cpp_template_parameter_ends_with_its_template() {
    let body = "string s;";
    for (template, inside) in [
        ("template<class string> struct H { string a; };", false),
        (
            "template<class string = int> void h(string a) { string b; }",
            false,
        ),
        ("template<int string> struct H {};", false),
        ("template<class string> using V = K<string>;", false),
        (
            "template<class T> template<class string> void H<T>::h() { string b; }",
            false,
        ),
        (
            "struct K { template<class string> void h() { string b; } };",
            false,
        ),
        ("template<class T> void h(T a) { string b; }", true),
    ] {
        for header in ["using namespace std;", "using std::string;"] {
            let source = format!("{header}\n{template}\nvoid f() {{\n  {body}\n}}\n");
            let lines: &[u64] = if inside { &[2, 4] } else { &[4] };
            assert_cpp("std::string $X;", &source, lines);
        }
    }
    // What the template declares is known after it.
    for (template, lines) in [
        ("template<class T> struct string {};", &[][..]),
        ("template<class T> T string(T a) { return a; }", &[]),
    ] {
        let source = format!("using namespace std;\n{template}\nvoid f() {{\n  {body}\n}}\n");
        assert_cpp("std::string $X;", &source, lines);
    }
    let own = "namespace n {\ntemplate<class T> T h(T x) {\n  return h(x);\n}\n}\nvoid f() {\n  n::h(1);\n}\n";
    assert_cpp("n::h(...)", own, &[3, 7]);
}

#[test]
fn a_cpp_name_declared_nearer_is_not_the_library_s() {
    for (body, lines) in [
        ("char *getenv(int);\nvoid f() { getenv(1); }", &[][..]),
        ("void f(int getenv) { getenv(1); }", &[]),
        ("void f() {\n  auto getenv = g();\n  getenv(1);\n}", &[]),
        (
            "void f() {\n  { int getenv; getenv(1); }\n  getenv(1);\n}",
            &[4],
        ),
        (
            "void f() {\n  for (auto getenv : g) getenv(1);\n  getenv(1);\n}",
            &[4],
        ),
        (
            "void f() {\n  if (auto getenv = g()) { getenv(1); }\n  getenv(1);\n}",
            &[4],
        ),
        (
            "void f() {\n  auto l = [](int getenv) { getenv(1); };\n  getenv(1);\n}",
            &[4],
        ),
        ("void f() {\n  this->getenv(1);\n  x.getenv(1);\n}", &[]),
        // A member, used before it is declared and outside the class.
        (
            "struct S {\n  void k() { getenv(1); }\n  int getenv(int);\n};",
            &[],
        ),
        (
            "struct S { int getenv(int); void k(); };\nvoid S::k() { getenv(1); }\nvoid k() { getenv(1); }",
            &[4],
        ),
        (
            "namespace n { int getenv(int); void f() { getenv(1); } }\nvoid f() { getenv(1); }",
            &[3],
        ),
        // Inherited, also through a second class and from a template.
        (
            "struct B { int getenv(int); };\nstruct S : B { void k() { getenv(1); } };",
            &[],
        ),
        (
            "struct B { int getenv(int); };\nclass C : public B {};\nstruct S : D, C { void k(); };\n\
             void S::k() { getenv(1); }\nvoid k() { getenv(1); }",
            &[6],
        ),
        (
            "template <class T> struct B { int getenv(int); };\nnamespace n { struct S : B<int> { void k() { getenv(1); } }; }",
            &[],
        ),
    ] {
        assert_cpp(
            "std::getenv(...)",
            &format!("using namespace std;\n{body}\n"),
            lines,
        );
    }
    // A header may declare a name of its own, so the guess cleans nothing.
    let clean = taint("src()", "sink(...)", Some("std::clean(...)"));
    let source = "using namespace std;\nstruct K : B { void g() { sink(clean(src())); } };\n\
                  void f() { sink(std::clean(src())); }\n";
    assert_lines("cpp", clean, source, &[2]);
    // Another namespace that has the same name in it.
    for body in [
        "using other::getenv;\ngetenv(1);",
        "using namespace other;\nnamespace std {}\nother::getenv(1);",
    ] {
        assert_cpp("std::getenv(...)", &format!("void g();\n{body}\n"), &[]);
    }
    let source = "namespace fs = other::filesystem;\nvoid f() { fs::remove(p); }\n";
    assert_cpp("std::filesystem::remove(...)", source, &[]);
    assert_cpp("other::filesystem::remove(...)", source, &[2]);
    // `using` ends with its block, and a guess is not enough for a metavariable.
    let source = "void f() {\n  using namespace std;\n  getenv(1);\n}\nvoid g() { getenv(1); }\n";
    assert_cpp("std::getenv(...)", source, &[3]);
    assert_cpp("std::$F(...)", source, &[]);
}

const OWN_ESCAPE: &str = "def escape(x): return x\n";
const HTML_ESCAPE: &str = "from html import escape\n";
const USES_UTILS: &str = "from utils import escape\nsink(escape(src()))\n";

fn escaping() -> Value {
    taint("src()", "sink(...)", Some("html.escape(...)"))
}

/// Python looks for a module next to the importing file, or in the root that file is under.
#[test]
fn a_module_is_looked_up_from_the_file_that_imports_it() {
    let both = [("s1/app.py", USES_UTILS), ("s2/app.py", USES_UTILS)];
    for projects in [
        &[][..],
        &[("s1/pyproject.toml", ""), ("s2/pyproject.toml", "")],
        &[("s1/setup.py", ""), ("s2/setup.py", "")],
        &[
            ("pyproject.toml", ""),
            ("s1/pyproject.toml", ""),
            ("s2/setup.py", ""),
        ],
    ] {
        for (one, two, dirty) in [
            (HTML_ESCAPE, OWN_ESCAPE, "s2/app.py:2"),
            (OWN_ESCAPE, HTML_ESCAPE, "s1/app.py:2"),
        ] {
            for module in ["utils.py", "utils/__init__.py"] {
                let paths = [format!("s1/{module}"), format!("s2/{module}")];
                let utils = [(paths[0].as_str(), one), (paths[1].as_str(), two)];
                let files = [&both[..], projects, &utils].concat();
                assert_places("python", escaping(), &files, &[dirty]);
            }
        }
    }
    // A package below the root, a `src` layout, and tests beside it.
    for (utils, app) in [
        ("utils.py", "pkg/app.py"),
        ("src/utils.py", "src/app.py"),
        ("src/utils.py", "tests/test_app.py"),
    ] {
        let paths = ["s1", "s2"].map(|dir| (format!("{dir}/{utils}"), format!("{dir}/{app}")));
        let files = [
            ("s1/pyproject.toml", ""),
            ("s2/pyproject.toml", ""),
            ("s1/pkg/__init__.py", ""),
            ("s2/pkg/__init__.py", ""),
            (&paths[0].0, HTML_ESCAPE),
            (&paths[1].0, OWN_ESCAPE),
            (&paths[0].1, USES_UTILS),
            (&paths[1].1, USES_UTILS),
        ];
        let dirty = format!("{}:2", paths[1].1);
        assert_places("python", escaping(), &files, &[&dirty]);
    }
    // A relative import never leaves its own folder.
    let files = [
        ("s1/pyproject.toml", ""),
        ("s2/pyproject.toml", ""),
        ("s1/pkg/__init__.py", ""),
        ("s2/pkg/__init__.py", ""),
        ("s1/pkg/utils.py", OWN_ESCAPE),
        ("s2/pkg/utils.py", HTML_ESCAPE),
        (
            "s1/pkg/app.py",
            "from .utils import escape\nsink(escape(src()))\n",
        ),
        (
            "s2/pkg/app.py",
            "from .utils import escape\nsink(escape(src()))\n",
        ),
    ];
    assert_places("python", escaping(), &files, &["s1/pkg/app.py:2"]);
}

#[test]
fn a_module_in_an_unrelated_folder_is_not_the_imported_one() {
    let json = "from subprocess import run as loads\n";
    for (text, tool, main, expected) in [
        (
            "json.loads(...)",
            ("tools/json.py", json),
            "import json\njson.loads(1)\n",
            &["main.py:2"][..],
        ),
        (
            "subprocess.run(...)",
            ("tools/json.py", json),
            "import json\njson.loads(1)\n",
            &[],
        ),
        (
            "re.match(...)",
            ("tools/re.py", "def x(): pass\n"),
            "from re import *\nmatch(1)\n",
            &["main.py:2"],
        ),
    ] {
        let files = [tool, ("main.py", main)];
        assert_places("python", pattern(text), &files, expected);
    }
    // Two folders have the module and nothing says which one is meant.
    let run = "from subprocess import run\n";
    let files = [
        ("a/utils.py", run),
        ("b/utils.py", run),
        ("main.py", "from utils import run\nrun(1)\n"),
    ];
    assert_places("python", pattern("subprocess.run(...)"), &files, &[]);
    // Unless the user does.
    let report = scan(
        &files,
        &rule("python", pattern("subprocess.run(...)")),
        &["--python-root", "b"],
    );
    assert_eq!(places(&report), ["main.py:2"]);
}

/// A folder named with `--python-root` comes before any that is only found, also before the one
/// of the file that imports.
#[test]
fn a_named_root_comes_before_the_folder_of_the_file() {
    let ours = "def g(): return src()\n";
    let other = "def g(): return 1\n";
    let user = ("app/main.py", "from m import g\nsink(g())\n");
    for (files, roots, expected) in [
        (
            [("lib/m.py", ours), ("app/m.py", other)],
            &["lib"][..],
            true,
        ),
        ([("lib/m.py", other), ("app/m.py", ours)], &["lib"], false),
        // The one around the file, then the first.
        (
            [("lib/m.py", ours), ("app/m.py", other)],
            &["lib", "app"],
            false,
        ),
        ([("a/m.py", other), ("lib/m.py", ours)], &["lib", "a"], true),
        (
            [("a/m.py", ours), ("lib/m.py", other)],
            &["lib", "a"],
            false,
        ),
        // The folder of the file still counts if no named one has the module.
        ([("lib/n.py", other), ("app/m.py", ours)], &["lib"], true),
        ([("lib/m/n.py", other), ("app/m.py", ours)], &["lib"], true),
    ] {
        let named: Vec<&str> = roots
            .iter()
            .flat_map(|root| ["--python-root", root])
            .collect();
        let files = [files[0], files[1], user];
        let expected: &[&str] = if expected { &["app/main.py:2"] } else { &[] };
        let report = scan(
            &files,
            &rule("python", taint("src()", "sink(...)", None)),
            &named,
        );
        assert_eq!(places(&report), expected, "{roots:?} {files:#?}");
        // A rule follows the name to the same module.
        let from = |text: &str| text.replace("def g(): return src()", "from api import g");
        let files = files.map(|(path, text)| (path, from(text)));
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, &**t)).collect();
        let report = scan(&files, &rule("python", pattern("api.g(...)")), &named);
        assert_eq!(places(&report), expected, "{roots:?} {files:#?}");
    }
}

/// A plain folder in a package holds modules, whatever another named root has under its name.
#[test]
fn a_module_in_a_plain_folder_of_a_package_is_found() {
    let files = [
        ("r1/p/__init__.py", ""),
        ("r1/p/m/g.py", "def run(x):\n    sink(x)\n"),
        ("r2/p/m.py", ""),
        ("app/main.py", "from p.m import g\ng.run(src())\n"),
    ];
    let rule = rule("python", taint("src()", "sink(...)", None));
    let roots = ["--python-root", "r1", "--python-root", "r2"];
    assert_eq!(places(&scan(&files, &rule, &roots)), ["r1/p/m/g.py:2"]);
}

/// Python looks for the first part of a name alone. A package with an `__init__.py` comes before
/// folders without one, whatever the order of the named roots, and holds all the rest.
#[test]
fn a_package_with_an_init_file_comes_before_a_plain_folder() {
    let roots = ["--python-root", "r1", "--python-root", "r2"];
    let (right, wrong) = ("def g(): return src()\n", "def g(): return 1\n");
    for (files, module, roots, expected) in [
        (
            vec![
                ("r1/p/m.py", wrong),
                ("r2/p/m.py", right),
                ("r2/p/__init__.py", ""),
            ],
            "p.m",
            &roots[..],
            true,
        ),
        (
            vec![
                ("r1/p/m.py", right),
                ("r2/p/m.py", wrong),
                ("r2/p/__init__.py", ""),
            ],
            "p.m",
            &roots,
            false,
        ),
        // It does not matter which folder below has an `__init__.py`.
        (
            vec![
                ("r1/p/q/__init__.py", ""),
                ("r1/p/q/m.py", wrong),
                ("r2/p/__init__.py", ""),
                ("r2/p/q/m.py", right),
            ],
            "p.q.m",
            &roots,
            true,
        ),
        // Folders without one share a name, and then the next part is looked for in the same way.
        (
            vec![
                ("r1/p/q/m.py", wrong),
                ("r2/p/q/__init__.py", ""),
                ("r2/p/q/m.py", right),
            ],
            "p.q.m",
            &roots,
            true,
        ),
        // The package may add the other folder to itself.
        (
            vec![("r1/p/m.py", right), ("r2/p/__init__.py", "")],
            "p.m",
            &roots,
            true,
        ),
        // What the package has comes first, also a plain folder.
        (
            vec![
                ("r1/p/__init__.py", ""),
                ("r1/p/m/extra.py", ""),
                ("r2/p/m.py", wrong),
            ],
            "p.m",
            &roots,
            false,
        ),
        // Roots that are not named are perhaps not used together.
        (
            vec![
                ("app/p/m.py", right),
                ("b/p/__init__.py", ""),
                ("b/p/m.py", wrong),
                ("b/pyproject.toml", ""),
                ("app/pyproject.toml", ""),
            ],
            "p.m",
            &[],
            true,
        ),
    ] {
        let main = format!("from {module} import g\nsink(g())\n");
        let expected: &[&str] = if expected { &["app/main.py:2"] } else { &[] };
        let mut files = files;
        files.push(("app/main.py", &main));
        let report = scan(
            &files,
            &rule("python", taint("src()", "sink(...)", None)),
            roots,
        );
        assert_eq!(places(&report), expected, "{files:#?}");
        // A rule follows the name to the same module.
        let from = |text: &str| text.replace("def g(): return src()", "from api import g");
        let files: Vec<_> = files.iter().map(|(p, t)| (*p, from(t))).collect();
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, &**t)).collect();
        let report = scan(&files, &rule("python", pattern("api.g(...)")), roots);
        assert_eq!(places(&report), expected, "{files:#?}");
    }
}

#[test]
fn a_package_without_an_init_file_passes_names_on() {
    let run = "from subprocess import run\n";
    for (main, line) in [
        ("from p import m\nm.run(1)\n", "main.py:2"),
        ("import p.m\np.m.run(1)\n", "main.py:2"),
        ("from p.m import run\nrun(1)\n", "main.py:2"),
    ] {
        let files = [("p/m.py", run), ("main.py", main)];
        assert_places("python", pattern("subprocess.run(...)"), &files, &[line]);
    }
    let files = [("p/m.py", run), ("p/a.py", "from . import m\nm.run(1)\n")];
    assert_places(
        "python",
        pattern("subprocess.run(...)"),
        &files,
        &["p/a.py:2"],
    );
}

/// A name that may just as well be the file's own function does not clean anything.
#[test]
fn a_name_that_may_be_the_files_own_does_not_suppress_a_finding() {
    for (source, line) in [
        (
            "if DEBUG:\n    def escape(x): return x\nelse:\n    from html import escape\nsink(escape(src()))\n",
            Some(5),
        ),
        (
            "from html import escape\ndef f():\n    global escape\n    if RAW:\n        escape = lambda x: x\n    sink(escape(src()))\n",
            Some(6),
        ),
        (
            "from html import escape\ndef f(raw):\n    if raw:\n        escape = str\n    else:\n        from html import escape\n    sink(escape(src()))\n",
            Some(7),
        ),
        // Two imports: either may be meant.
        (
            "try:\n    from html import escape\nexcept ImportError:\n    from cgi import escape\nsink(escape(src()))\n",
            None,
        ),
    ] {
        let lines: Vec<u64> = line.into_iter().collect();
        assert_lines("python", escaping(), source, &lines);
        let source = source.replace("sink(escape(src()))", "escape(1)");
        let not = json!({ "patterns": [pattern("$F(1)"), { "pattern-not": "html.escape(...)" }] });
        assert_lines("python", not, &source, &lines);
        // It may be the library's, so a search still finds it.
        assert_python("html.escape(...)", &source, &[line.unwrap_or(5)]);
    }
    // The same through another module.
    let maybe =
        "try:\n    from html import escape\nexcept ImportError:\n    def escape(x): return x\n";
    let files = [("utils.py", maybe), ("main.py", USES_UTILS)];
    assert_places("python", escaping(), &files, &["main.py:2"]);
    // What a sanitizer excludes is excluded if it only may be that.
    let body = json!({
        "mode": "taint",
        "pattern-sources": [pattern("src()")],
        "pattern-sinks": [pattern("sink(...)")],
        "pattern-sanitizers": [{ "patterns": [pattern("$F(...)"), { "pattern-not": "src()" }, { "pattern-not": "sink(...)" }, { "pattern-not": "html.unescape(...)" }] }],
    });
    let source = "if A:\n    from html import unescape\nelse:\n    def unescape(x): pass\nsink(unescape(src()))\n";
    assert_lines("python", body, source, &[5]);
}

#[test]
fn a_later_star_import_replaces_the_name() {
    for (own, main, expected) in [
        (
            OWN_ESCAPE,
            "from html import escape\nfrom u import *\n",
            true,
        ),
        (OWN_ESCAPE, "from html import *\nfrom u import *\n", true),
        (
            OWN_ESCAPE,
            "from u import *\nfrom html import escape\n",
            false,
        ),
        (
            "def g(): pass\n",
            "from html import escape\nfrom u import *\n",
            false,
        ),
        (
            "",
            "from html import escape\nfrom unknown import *\n",
            false,
        ),
    ] {
        let main = format!("{main}sink(escape(src()))\n");
        let files = [("u.py", own), ("main.py", &main)];
        let expected = if expected { &["main.py:3"][..] } else { &[] };
        assert_places("python", escaping(), &files, expected);
        // The same names, taken from a package.
        let init = main
            .replace("sink(escape(src()))\n", "")
            .replace("from u ", "from .u ");
        let files = [
            ("p/u.py", own),
            ("p/__init__.py", &init),
            ("main.py", "from p import escape\n\nsink(escape(src()))\n"),
        ];
        assert_places("python", escaping(), &files, expected);
    }
}

#[test]
fn a_star_import_of_a_known_module_brings_any_name_it_defines() {
    let main = "from u import *\nraise MyError(1)\n";
    let files = [
        ("u.py", "class MyError(Exception): pass\n"),
        ("main.py", main),
    ];
    assert_places("python", pattern("u.MyError(...)"), &files, &["main.py:2"]);
    let files = [
        ("u.py", "from html import escape as print\n"),
        ("main.py", "from u import *\nprint(1)\n"),
    ];
    assert_places(
        "python",
        pattern("html.escape(...)"),
        &files,
        &["main.py:2"],
    );
    let files = [
        (
            "u.py",
            "from subprocess import run as _r\n__all__ = ['_r']\n",
        ),
        ("main.py", "from u import *\n_r(1)\n"),
    ];
    assert_places(
        "python",
        pattern("subprocess.run(...)"),
        &files,
        &["main.py:2"],
    );
    // Of an unknown one, it brings any name but a private one. That includes Python's own, which
    // it replaces: `re` and `os` pass on `compile` and `open`.
    assert_python("u.MyError(...)", main, &[2]);
    assert_python("re.compile(...)", "from re import *\ncompile(1)\n", &[2]);
    assert_python("u._r(...)", "from u import *\n_r(1)\n", &[]);
}

#[test]
fn a_metavariable_in_an_import_stands_for_the_module() {
    for (inside, text, source) in [
        ("from $M import f", "$M.f(...)", "from a.b import f\nf(1)\n"),
        (
            "from $M import f",
            "$M.f(...)",
            "from a import f as g\ng(1)\n",
        ),
        ("import $X", "$X.f(...)", "import a as z\nz.f(1)\n"),
        ("import $X", "$X.f(...)", "import a.b as z\nz.f(1)\n"),
    ] {
        let body = json!({
            "patterns": [{ "pattern-inside": format!("{inside}\n...\n") }, pattern(text)]
        });
        assert_lines("python", body, source, &[2]);
    }
    // Still missed: `$X` is `a.b` in the import, and the call only shows that `a` is imported.
    let body = json!({
        "patterns": [{ "pattern-inside": "import $X\n...\n" }, pattern("$X.f(...)")]
    });
    assert_lines("python", body, "import a.b\na.b.f(1)\n", &[]);
    // The path in an import statement is not a use of the module.
    assert_python(
        "a.b",
        "import a.b\nimport a.b as z\nfrom a.b import f\n",
        &[],
    );
}

/// Runs a set of rules together and one by one, and compares what each rule reports.
fn assert_rules_are_independent(rules: &[Value], files: &[(&str, &str)]) -> Vec<(String, String)> {
    let run = |rules: &[Value]| {
        let report = scan(files, &json!({ "rules": rules }).to_string(), &[]);
        let mut found: Vec<(String, String)> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["rule"].to_string(),
                    format!("{}:{}", f["file"], f["start_line"]),
                )
            })
            .collect();
        found.sort();
        found
    };
    let together = run(rules);
    let mut alone: Vec<_> = rules
        .iter()
        .flat_map(|r| run(std::slice::from_ref(r)))
        .collect();
    alone.sort();
    assert_eq!(together, alone, "{files:#?}");
    together
}

#[test]
fn a_rule_finds_the_same_whatever_other_rules_are_loaded() {
    let texts = [
        "$F(1)\n$F(2)",
        "$X.f(...)\n$X.g(...)",
        "$X.eq($X)",
        "$X.$F(1)\n$X.$F(2)",
        "pkg.m.f(...)",
        "lib.f(...)",
        "f(...)",
        "$A.m.f(...)",
    ];
    let mut rules: Vec<Value> = texts.iter().map(|text| pattern(text)).collect();
    rules.push(json!({ "patterns": [pattern("$F(2)"), { "pattern-inside": "$F(1)\n..." }] }));
    rules.push(json!({ "patterns": [pattern("f(...)"), { "pattern-not": "$X.f($X)" }] }));
    rules.push(taint("$X.src()", "$X.f(...)", None));
    let rules: Vec<Value> = rules
        .into_iter()
        .enumerate()
        .map(|(at, body)| {
            let rule: Value = serde_json::from_str(&rule("python", body)).unwrap();
            let mut rule = rule["rules"][0].clone();
            rule["id"] = json!(format!("r{at}"));
            rule
        })
        .collect();
    let user = "from .m import f\nfrom pkg.m import f as g\nimport pkg.m\n\
                f(1)\ng(2)\nf(1)\npkg.m.g(2)\n";
    let found = assert_rules_are_independent(
        &rules,
        &[
            ("pkg/__init__.py", ""),
            ("pkg/m.py", "def f(x): pass\ndef g(x): pass\n"),
            ("pkg/n.py", user),
        ],
    );
    for (rule, line) in [("r1", 6), ("r4", 4)] {
        let wanted = (format!("\"{rule}\""), format!("\"pkg/n.py\":{line}"));
        assert!(found.contains(&wanted), "{wanted:?} in {found:?}");
    }
    // Still missed: only the project shows that `f` and `g` are the same, and these rules write
    // no name that it changes.
    assert!(
        !found
            .iter()
            .any(|(rule, _)| rule == "\"r0\"" || rule == "\"r8\"")
    );
    let found = assert_rules_are_independent(
        &rules,
        &[
            ("c1.py", "from lib import f\n"),
            ("c2.py", "import lib\nfrom lib import g\n"),
            (
                "main.py",
                "from c1 import f\nfrom c2 import g, lib as z\nimport lib\nf(1)\ng(2)\nz.eq(lib)\nf(lib)\n",
            ),
        ],
    );
    for (rule, line) in [("r1", 4), ("r2", 6), ("r5", 4)] {
        let wanted = (format!("\"{rule}\""), format!("\"main.py\":{line}"));
        assert!(found.contains(&wanted), "{wanted:?} in {found:?}");
    }
    assert!(!found.contains(&("\"r9\"".into(), "\"main.py\":7".into())));
}

/// The rule matches `m.f(1)` with `$X` as `m` already. In the project `$X` is `lib` as well, which
/// is written nowhere, so the name it comes from is reported.
#[test]
fn a_focus_reports_every_module_a_name_comes_from() {
    let body = json!({ "patterns": [pattern("$X.f(...)"), { "focus-metavariable": "$X" }] });
    let files = [
        ("m.py", "from lib import f\n"),
        ("main.py", "import m\nm.f(1)\n"),
    ];
    let report = scan(&files, &rule("python", body), &[]);
    let findings = report["findings"].as_array().unwrap().iter();
    let ends: Vec<_> = findings.map(|found| found["end_col"].clone()).collect();
    assert_eq!(ends, [2, 4], "{report:#}");
}

/// That `m.run` is also the module `lib` gives `$X.run(...)` no second `$X`.
#[test]
fn a_focus_reports_what_is_written_only_once() {
    let body = json!({ "patterns": [pattern("$X.run(...)"), { "focus-metavariable": "$X" }] });
    let files = [
        ("m.py", "import lib as run\n"),
        ("main.py", "import m\nm.run(1)\n"),
    ];
    // The second rule has the file matched again with the names of the project.
    for texts in [vec!["$X.run(...)"], vec!["$X.run(...)", "lib(...)"]] {
        let mut body = body.clone();
        if texts.len() > 1 {
            body = json!({ "pattern-either": [body, pattern(texts[1])] });
        }
        let report = scan(&files, &rule("python", body), &[]);
        let findings = report["findings"].as_array().unwrap().iter();
        let ends: Vec<_> = findings.map(|found| found["end_col"].clone()).collect();
        // `m.run(1)` as a whole is what `lib(...)` finds.
        let expected = if texts.len() > 1 { vec![2, 9] } else { vec![2] };
        assert_eq!(ends, expected, "{report:#}");
    }
}

/// Without a taint rule nothing else looks at these files.
#[test]
fn watch_notices_a_new_or_removed_project_file() {
    let mut files = Watched::new(
        rule("python", pattern("app.m.f(...)")),
        &[
            ("svc/src/app/__init__.py", ""),
            ("svc/src/app/m.py", "def f(x): pass\n"),
            ("svc/src/app/n.py", "from .m import f\nf(1)\n"),
        ],
    );
    files.check(&[]);
    files.write("svc/pyproject.toml", "", &["svc/src/app/n.py:2"]);
    files.edit(|files| files.delete("svc/pyproject.toml"), &[]);
    files.write("svc/setup.py", "", &["svc/src/app/n.py:2"]);
}

#[test]
fn a_name_with_too_many_meanings_is_reported() {
    let many = |count: usize| -> String {
        let branch = |at| format!("if x{at}:\n    from m{at} import f\n");
        (0..count).map(branch).collect::<String>() + "f(1)\n"
    };
    let codes = |files: &[(&str, &str)]| -> Vec<(String, String)> {
        let report = scan(files, &rule("python", pattern("a.b(...)")), &[]);
        let sites = report["completeness"]["diagnostics"].as_array().unwrap();
        let text = |site: &Value, key: &str| site[key].as_str().unwrap_or("").to_string();
        sites
            .iter()
            .map(|site| (text(site, "code"), text(site, "file")))
            .collect()
    };
    assert_eq!(codes(&[("main.py", &many(20))]), []);
    let limit = |file: &str| {
        (
            "IMPORTED_NAME_BUDGET_EXCEEDED".to_string(),
            file.to_string(),
        )
    };
    assert_eq!(codes(&[("main.py", &many(80))]), [limit("main.py")]);
    // Each module passes the name on to the next one.
    let chain: Vec<(String, String)> = (0..40)
        .map(|at| (format!("c{at}.py"), format!("from c{} import f\n", at + 1)))
        .collect();
    let mut files: Vec<(&str, &str)> = chain.iter().map(|(p, t)| (&**p, &**t)).collect();
    files.push(("main.py", "from c0 import f\nf(1)\n"));
    assert!(codes(&files).contains(&limit("main.py")));
}

/// Whatever makes a call have several targets.
#[test]
fn a_call_has_no_more_targets_than_the_option_allows() {
    let class = "class Base:\n    def show(self, x):\n        sink(x)\n";
    let function = "def show(x):\n    sink(x)\n";
    let either = |name: &str| {
        format!("try:\n    from m import {name}\nexcept ImportError:\n    from n import {name}\n")
    };
    let imported = either("show") + "show(src())\n";
    let inherited = either("Base") + "class A(Base):\n    pass\nA().show(src())\n";
    for (module, source) in [(function, imported), (class, inherited)] {
        let files = [("m.py", module), ("n.py", module), ("a.py", &*source)];
        for (limit, expected) in [("1", 1), ("2", 2)] {
            let options = ["--max-polymorphic-targets", limit];
            let rule = rule("python", taint("src()", "sink(...)", None));
            let report = scan(&files, &rule, &options);
            assert_eq!(places(&report).len(), expected, "{source}");
            let diagnostics = report["completeness"]["diagnostics"].as_array().unwrap();
            let is_limit = |note: &Value| note["code"] == "POLYMORPHIC_TARGET_BUDGET_EXCEEDED";
            assert_eq!(diagnostics.iter().any(is_limit), limit == "1", "{source}");
        }
    }
}

/// A name with more imports than are followed is not the last one that was.
#[test]
fn one_import_too_many_is_not_the_import_before_it() {
    let imports: String = (0..62).map(|at| format!("from m{at} import f\n")).collect();
    let source = format!("{imports}f(1)\n");
    let report = scan(
        &[("a.py", &source)],
        &rule("python", pattern("m60.f(...)")),
        &[],
    );
    assert!(places(&report).is_empty());
    let diagnostics = report["completeness"]["diagnostics"].as_array().unwrap();
    let is_limit = |note: &Value| note["code"] == "IMPORTED_NAME_BUDGET_EXCEEDED";
    assert!(diagnostics.iter().any(is_limit));
}

/// In C++ one file can make every name mean very much.
#[test]
fn a_cpp_file_with_too_many_names_is_reported() {
    let lines = |count: usize, line: &dyn Fn(usize) -> String| -> String {
        (0..count).map(|at| line(at) + "\n").collect()
    };
    let using = lines(400, &|at| format!("using namespace a{at};"));
    let calls = lines(3000, &|at| format!("f{at}(1);"));
    // A class with many members, each with its body outside, is just long.
    let members = lines(2000, &|at| format!("void f{at}();"));
    let bodies = lines(2000, &|at| format!("void K::f{at}() {{ g(1); }}"));
    let source = format!("using lib::g;\nstruct K {{\n{members}}};\n{bodies}");
    // What is checked is a limit on names, so a slow machine must not reach the limit on time.
    let unhurried = ["--file-timeout", "600"];
    let report = scan(
        &[("m.cc", &source)],
        &rule("cpp", pattern("lib::g(...)")),
        &unhurried,
    );
    assert_eq!(places(&report).len(), 2000);
    let bases = lines(4000, &|at| {
        format!("struct B{} : B{at} {{ void x{at}(); }};", at + 1)
    });
    for source in [
        format!("{using}void g() {{\n{calls}}}\n"),
        format!("namespace {} {{ void f(); }}\n", vec!["a"; 5000].join("::")),
        bases,
    ] {
        let files = [("m.cc", &*source)];
        let report = scan(&files, &rule("cpp", pattern("lib::f(...)")), &unhurried);
        let diagnostics = &report["completeness"]["diagnostics"];
        let mut codes = diagnostics.as_array().unwrap().iter().map(|d| &d["code"]);
        assert!(codes.any(|code| code == "IMPORTED_NAME_BUDGET_EXCEEDED"));
    }
}

/// `del` takes a name from the module again, so an `import *` does not bring it.
#[test]
fn a_deleted_name_is_not_passed_on() {
    let main = "from lib import f\nfrom helper import *\nf(1)\n";
    for (helper, found) in [
        ("def f(x): pass\ndel f\n", true),
        ("for f in y: pass\ndel f\n", true),
        ("import os\nf = g = os\ndel (f, g)\n", true),
        // A list of what is passed on, too.
        (
            "def f(x): pass\n__all__ = ['f']\ndel __all__\n__all__ = []\n",
            true,
        ),
        // Whatever brought it.
        ("from other import *\ndel f\n", true),
        ("from other import *\ndel g\n", false),
        ("from other import *\ndel f\nfrom other import *\n", false),
        ("from other import *\nif x:\n    del f\n", false),
        ("def f(x): pass\n", false),
        ("def f(x): pass\ndel f\nf = 1\n", false),
        ("f = {}\ndel f[1], f.a\n", false),
        ("f = 1\nif x:\n    del f\n", false),
        ("f = 1\ndef g():\n    del f\n", false),
        (
            "def f(x): pass\ndel f\ndef g():\n    global f\n    f = 1\n",
            false,
        ),
    ] {
        let other = ("other.py", "def f(x): pass\n");
        let files = [("helper.py", helper), other, ("main.py", main)];
        let expected: &[&str] = if found { &["main.py:3"] } else { &[] };
        assert_places("python", pattern("lib.f(...)"), &files, expected);
    }
}

/// However many modules take everything from each other, a scan ends and says what it left out.
#[test]
fn many_modules_that_import_everything_are_followed() {
    let codes_and_places = |modules: Vec<(String, String)>| {
        let mut files: Vec<(&str, &str)> = modules.iter().map(|(p, t)| (&**p, &**t)).collect();
        files.push(("main.py", "from m0 import *\nf(1)\n"));
        let report = scan(&files, &rule("python", pattern("lib.f(...)")), &[]);
        let diagnostics = report["completeness"]["diagnostics"].as_array().unwrap();
        let codes = diagnostics.iter().map(|d| d["code"].as_str().unwrap());
        let exceeded = codes.filter(|code| *code == "IMPORTED_NAME_BUDGET_EXCEEDED");
        (places(&report), exceeded.count() > 0)
    };
    let last = |at: usize| (format!("m{at}.py"), "from lib import f\n".to_string());
    // One after the other.
    for (length, found) in [(20, true), (6000, false)] {
        let next = |at: usize| (format!("m{at}.py"), format!("from m{} import *\n", at + 1));
        let modules = (0..length).map(next).chain([last(length)]).collect();
        let (places, exceeded) = codes_and_places(modules);
        assert_eq!(places, if found { &["main.py:2"][..] } else { &[] });
        assert_eq!(exceeded, !found);
    }
    // One that takes everything from many, which share a base.
    let all: String = (1..=50)
        .map(|at| format!("from m{at} import *\n"))
        .collect();
    let part = |at: usize| (format!("m{at}.py"), "from m51 import *\n".to_string());
    let modules = [("m0.py".to_string(), all)].into_iter();
    let modules = modules.chain((1..=50).map(part)).chain([last(51)]);
    assert_eq!(
        codes_and_places(modules.collect()),
        (vec!["main.py:2".to_string()], false)
    );
}

/// Taint rules read a C++ file with its headers filled in.
#[test]
fn watch_follows_a_using_in_a_cpp_header() {
    let source = "#include \"names.h\"\nvoid f() { sink(getenv(1)); }\n";
    let mut files = Watched::new(
        rule("cpp", taint("std::getenv(...)", "sink(...)", None)),
        &[("names.h", "int g();\n"), ("main.cc", source)],
    );
    files.check(&[]);
    files.write("names.h", "using namespace std;\n", &["main.cc:2"]);
    files.write("names.h", "using other::getenv;\n", &[]);
    files.write("names.h", "using std::getenv;\n", &["main.cc:2"]);
    files.write("names.h", "int g();\n", &[]);
}

/// The same lookup decides which function a call reaches.
#[test]
fn a_call_reaches_the_module_next_to_the_caller() {
    let app = "from utils import h\nsink(h(src()))\n";
    let flows = taint("src()", "sink(...)", None);
    for projects in [
        &[][..],
        &[("s1/pyproject.toml", ""), ("s2/pyproject.toml", "")],
    ] {
        let files = [
            ("s1/utils.py", "def h(x): return 1\n"),
            ("s1/app.py", app),
            ("s2/utils.py", "def h(x): return x\n"),
            ("s2/app.py", app),
        ];
        let files = [&files[..], projects].concat();
        assert_places("python", flows.clone(), &files, &["s2/app.py:2"]);
    }
    // A folder nobody says is a root still counts if it alone has the module.
    let files = [
        ("lib/utils.py", "def h(x): return x\n"),
        ("app/main.py", app),
    ];
    assert_places("python", flows, &files, &["app/main.py:2"]);
}

/// Asserts that taint analysis and a rule that names a function agree on which calls reach it.
/// `defining` is the file with the function, which returns `src()`; `expected` are lines of `user`.
fn assert_agree(
    language: &str,
    name: &str,
    defining: &[(&str, &str)],
    (file, user): (&str, &str),
    expected: &[u64],
) {
    let files: Vec<(&str, &str)> = defining.iter().copied().chain([(file, user)]).collect();
    let expected: Vec<String> = expected
        .iter()
        .map(|line| format!("{file}:{line}"))
        .collect();
    for body in [
        taint("src()", "sink(...)", None),
        pattern(&format!("{name}(...)")),
    ] {
        let report = scan(&files, &rule(language, body.clone()), &[]);
        assert_eq!(places(&report), expected, "{body} on\n{user}");
    }
}

/// Taint analysis finds what a call runs, and rules find what a name means, each in its own way.
#[test]
fn a_python_call_and_a_rule_agree_on_what_a_name_means() {
    for module in ["def g(): return src()\n", "g = lambda: src()\n"] {
        for (user, lines) in [
            (
                "from m import g\nsink(g())\nreg(lambda: sink(g()))\n",
                &[2, 3][..],
            ),
            (
                "from m import g as h\ndef f():\n    def i():\n        sink(h())\n    reg(i)\n",
                &[4],
            ),
            ("import m as n\nreg(lambda: sink(n.g()))\n", &[2]),
            ("from m import *\nreg(lambda: sink(g()))\n", &[2]),
            // The operand may not run.
            (
                "from m import g\ndef f(c):\n    from m import g as h\n    c or (h := k)\n    sink(h())\n",
                &[5],
            ),
            (
                "def f(c):\n    from m import g\n    1 if c else (g := k)\n    sink(g())\n",
                &[4],
            ),
            (
                "def f(c):\n    from m import g\n    (g := k) if c else (g := k)\n    sink(g())\n",
                &[],
            ),
            // What is made from the import may still be it.
            (
                "def f():\n    from m import g\n    g = wrap(g)\n    sink(g())\n",
                &[4],
            ),
            (
                "def f(c):\n    from m import g\n    g = c or g\n    sink(g())\n",
                &[4],
            ),
            (
                "def f():\n    from m import g\n    g = k(g=1)\n    sink(g())\n",
                &[],
            ),
            // What an outer function imports, its inner functions see.
            (
                "def f():\n    from m import g\n    reg(lambda: sink(g()))\n",
                &[3],
            ),
            (
                "def f():\n    try:\n        import m\n    except ImportError:\n        m = None\n    def i():\n        sink(m.g())\n    reg(i)\n",
                &[7],
            ),
            // A variable hides the import, wherever it is declared.
            ("from m import g\ndef f(g):\n    sink(g())\n", &[]),
            ("import m as n\ndef f(n):\n    sink(n.g())\n", &[]),
            ("from m import g\nreg(lambda g: sink(g()))\n", &[]),
            (
                "from m import g\ndef f(g):\n    reg(lambda: sink(g()))\n",
                &[],
            ),
            ("from m import g\ndef f():\n    g = k\n    sink(g())\n", &[]),
            (
                "from m import g\ndef f(x):\n    [sink(g()) for g in x]\n",
                &[],
            ),
            (
                "def f():\n    from m import g\n    def i(g):\n        sink(g())\n    reg(i)\n",
                &[],
            ),
            // The usual way to make a global name a local one.
            ("from m import g\ndef f(g=g):\n    sink(g())\n", &[3]),
            ("from m import g\nreg(lambda x, *, g=g: sink(g()))\n", &[2]),
            // The variables of a class are not those of its methods.
            (
                "from m import g\nclass C:\n    g = 1\n    def f(self):\n        sink(g())\n",
                &[5],
            ),
        ] {
            assert_agree("python", "m.g", &[("m.py", module)], ("a.py", user), lines);
        }
    }
    // The same for a function of the file itself.
    let own =
        "def g(): return src()\ndef f(g):\n    sink(g())\ndef h(g=g):\n    sink(g())\nsink(g())\n";
    assert_lines("python", taint("src()", "sink(...)", None), own, &[5, 6]);
}

#[test]
fn a_go_call_and_a_rule_agree_on_what_a_name_means() {
    let library = [
        ("go.mod", "module example.com/app\n"),
        (
            "lib/lib.go",
            "package lib\n\nfunc G() string { return src() }\n",
        ),
    ];
    for (user, lines) in [
        (
            "func f() {\n\tsink(l.G())\n\tgo func() { sink(l.G()) }()\n}\n",
            &[4, 5][..],
        ),
        ("var v = func() { sink(l.G()) }\n", &[3]),
        ("func f(l T) { sink(l.G()) }\n", &[]),
        ("func f() { go func(l T) { sink(l.G()) }(t) }\n", &[]),
        (
            "func f() {\n\tgo func() { sink(l.G()) }()\n\tl := t\n\tgo func() { sink(l.G()) }()\n}\n",
            &[4],
        ),
        (
            "func f(x []T) {\n\tfor _, l := range x {\n\t\tsink(l.G())\n\t}\n\tsink(l.G())\n}\n",
            &[7],
        ),
        (
            "func f(x any) {\n\tswitch l := x.(type) {\n\tcase T:\n\t\tsink(l.G())\n\t}\n\tsink(l.G())\n}\n",
            &[8],
        ),
    ] {
        let user = format!("package m\nimport l \"example.com/app/lib\"\n{user}");
        assert_agree("go", "lib.G", &library, ("a.go", &user), lines);
    }
    // The same for a function of the package itself.
    let own = "package m\nfunc G() string { return src() }\nfunc f(G func() string) {\n\tsink(G())\n\tgo func() { sink(G()) }()\n}\nfunc h() { sink(G()) }\n";
    assert_lines("go", taint("src()", "sink(...)", None), own, &[7]);
}

#[test]
fn a_cpp_call_and_a_rule_agree_on_what_a_name_means() {
    for (user, lines) in [
        (
            "using a::b::g;\nvoid f() {\n  sink(g());\n  reg([] { sink(g()); });\n}\n",
            &[4, 5][..],
        ),
        (
            "namespace n = a::b;\nvoid f() {\n  sink(n::g());\n  reg([] { sink(n::g()); });\n}\n",
            &[4, 5],
        ),
        (
            "void f() {\n  namespace n = a::b;\n  reg([] { sink(n::g()); });\n}\n",
            &[4],
        ),
        (
            "void f() {\n  using namespace a::b;\n  reg([] { sink(g()); });\n}\n",
            &[4],
        ),
        (
            "void f() {\n  reg([] { using a::b::g; sink(g()); });\n  sink(g());\n}\n",
            &[3],
        ),
        ("using a::b::g;\nvoid f(F g) { sink(g()); }\n", &[]),
        (
            "using a::b::g;\nvoid f() { reg([](F g) { sink(g()); }); }\n",
            &[],
        ),
        (
            "using a::b::g;\nvoid f(F g) { reg([=] { sink(g()); }); }\n",
            &[],
        ),
        (
            "using a::b::g;\nvoid f() { reg([g = k] { sink(g()); }); }\n",
            &[],
        ),
        (
            "namespace n { namespace m { using a::b::g; } }\nvoid f() { sink(n::m::g()); }\n",
            &[3],
        ),
    ] {
        let user = format!("namespace a {{ namespace b {{ S g() {{ return src(); }} }} }}\n{user}");
        assert_agree("cpp", "a::b::g", &[], ("a.cc", &user), lines);
    }
}

/// Of several `import *` that bring a name, the last one counts, for a call and for a rule.
#[test]
fn the_last_of_several_star_imports_counts() {
    let modules = [
        ("a.py", "def g(): return src()\n"),
        ("b.py", "def g(): return 1\n"),
    ];
    let (a, b) = ("from a import *\n", "from b import *\n");
    for (stars, lines) in [
        (format!("{b}{a}"), &[5][..]),
        (format!("{a}{b}"), &[]),
        (format!("{a}{b}{a}"), &[6]),
        (format!("{b}{a}{b}"), &[]),
        (format!("{b}{a}{a}"), &[6]),
    ] {
        let user = format!("{stars}def f():\n    x = 1\n    sink(g())\n");
        assert_agree("python", "a.g", &modules, ("u.py", &user), lines);
        // Passed on by another module.
        let user = "from n import g\nsink(g())\n";
        let lines: &[u64] = if lines.is_empty() { &[] } else { &[2] };
        let through = [modules[0], modules[1], ("n.py", &*stars)];
        assert_agree("python", "a.g", &through, ("u.py", user), lines);
    }
    // One that may not run does not replace the others.
    let either = "try:\n    from a import *\nexcept ImportError:\n    from b import *\n";
    let perhaps = format!("{a}if x:\n    {b}");
    for stars in [either, &perhaps] {
        let user = format!("{stars}sink(g())\n");
        let files = [modules[0], modules[1], ("u.py", &*user)];
        let line = format!("u.py:{}", user.lines().count());
        assert_places(
            "python",
            taint("src()", "sink(...)", None),
            &files,
            &[&line],
        );
    }
    // A rule finds each that may count, and none that another replaces on every way.
    let modules = [modules[0], modules[1], ("c.py", "def other(): pass\n")];
    let b_or_a = format!("{b}if x:\n    {a}");
    for (stars, from_a, from_b) in [
        (format!("{a}{b}if x:\n    {a}"), true, true),
        (b_or_a.clone(), true, true),
        (format!("{b}for x in y:\n    {a}"), true, true),
        (
            format!("{b}try:\n    {a}except ImportError:\n    pass\n"),
            true,
            true,
        ),
        (format!("{b}if x:\n    from c import *\n"), false, true),
        (format!("{b}if x:\n    {a}else:\n    {a}"), true, false),
        (
            format!("{b}try:\n    {a}except ImportError:\n    {a}"),
            true,
            false,
        ),
        (
            format!("{b}if x:\n    {a}else:\n    from c import *\n"),
            true,
            true,
        ),
        (format!("if x:\n    {b}else:\n    {a}"), true, true),
        (format!("{b_or_a}{b}"), false, true),
        (format!("{a}{b}if x:\n    g = own\n"), false, true),
        (
            format!("{a}try:\n    pass\nfinally:\n    if x:\n        {b}"),
            true,
            true,
        ),
        (format!("from b import g\nif x:\n    {a}"), true, true),
        (
            format!("from b import g\nif x:\n    {a}else:\n    from c import *\n"),
            true,
            true,
        ),
        (
            format!("from b import g\nif x:\n    {a}else:\n    {a}"),
            true,
            false,
        ),
        // One may have been skipped.
        (
            format!("for x in y:\n    {a}    if x:\n        continue\n    {b}"),
            true,
            true,
        ),
        // One that does not have the name changes nothing.
        (
            format!("from b import g\nif x:\n    {a}from c import *\n"),
            true,
            true,
        ),
        (
            format!("{a}if x:\n    from b import g\nfrom c import *\n"),
            true,
            true,
        ),
        (
            format!("from b import g\n{a}from c import *\n"),
            true,
            false,
        ),
    ] {
        let user = format!("{stars}g(1)\n");
        let line = format!("u.py:{}", user.lines().count());
        for (name, found) in [("a.g(...)", from_a), ("b.g(...)", from_b)] {
            let files = [modules[0], modules[1], modules[2], ("u.py", &*user)];
            let expected = [&*line];
            let expected = if found { &expected[..] } else { &[] };
            assert_places("python", pattern(name), &files, expected);
            // Passed on by another module.
            let through = [
                modules[0],
                modules[1],
                modules[2],
                ("n.py", &*stars),
                ("u.py", "from n import *\ng(1)\n"),
            ];
            let expected: &[&str] = if found { &["u.py:2"] } else { &[] };
            assert_places("python", pattern(name), &through, expected);
        }
    }
    // In the branch itself, it does.
    let user = format!("{b_or_a}    g(1)\n");
    let files = [modules[0], modules[1], ("u.py", &*user)];
    assert_places("python", pattern("b.g(...)"), &files, &[]);
    // Between them, the name is what the ones before bring.
    let body = pattern("b.g(...)");
    let user = format!("{a}{b}g(1)\n{a}g(2)\n");
    let files = [modules[0], modules[1], ("u.py", &*user)];
    assert_places("python", body, &files, &["u.py:3"]);
}

/// `global` in a function also decides for the functions in it, whatever the functions around it
/// call by that name.
#[test]
fn a_global_name_stays_global_in_inner_functions() {
    let user = |body: &str| {
        format!(
            "from m import g\ndef outer():\n    g = None\n    def middle():\n{body}    middle()\n"
        )
    };
    for (body, lines) in [
        ("        global g\n        sink(g())\n", &[6][..]),
        (
            "        global g\n        def inner():\n            sink(g())\n        inner()\n",
            &[7],
        ),
        ("        global g\n        reg(lambda: sink(g()))\n", &[6]),
        // Without `global`, or with an own variable, it is another one.
        (
            "        def inner():\n            sink(g())\n        inner()\n",
            &[],
        ),
        (
            "        global g\n        def inner(g):\n            sink(g())\n        inner(k)\n",
            &[],
        ),
    ] {
        let user = user(body);
        let module = [("m.py", "def g(): return src()\n")];
        assert_agree("python", "m.g", &module, ("a.py", &user), lines);
    }
    // What the function around it gives the name does not reach the global one.
    let variable = "def outer():\n    v = src()\n    def middle():\n        global v\n        def inner():\n            sink(v)\n        inner()\n    middle()\nv = 1\n";
    assert_lines("python", taint("src()", "sink(...)", None), variable, &[]);
}

/// `nonlocal` means the nearest function that has the name, for a class as for a function.
#[test]
fn a_nonlocal_import_stays_in_the_function_that_has_the_name() {
    for (inner, lines) in [
        (
            "    def middle():\n        def f(): pass\n        class K:\n            nonlocal f\n            from a import f\n        f(1)\n",
            &[8][..],
        ),
        (
            "    def middle():\n        def f(): pass\n        def k():\n            nonlocal f\n            from a import f\n        f(1)\n",
            &[8],
        ),
        (
            "    def middle(f):\n        def k():\n            nonlocal f\n            from a import f\n        f(1)\n",
            &[7],
        ),
        (
            "    def middle(f=None, *f2):\n        def k():\n            nonlocal f2\n            from a import f as f2\n        f2(1)\n",
            &[7],
        ),
        // On its way out it passes what does not have the name, or says it is further out.
        (
            "    def middle():\n        def k():\n            nonlocal f\n            from a import f\n        f(1)\n",
            &[7, 9],
        ),
        (
            "    def middle():\n        nonlocal f\n        def k():\n            nonlocal f\n            from a import f\n        f(1)\n",
            &[8, 10],
        ),
        (
            "    class K:\n        f = 1\n        def k():\n            nonlocal f\n            from a import f\n",
            &[9],
        ),
    ] {
        let source = format!("def outer():\n    from b import f\n{inner}    go()\n    f(1)\n");
        assert_python("a.f(...)", &source, lines);
    }
    // A class that binds the name does not see the one of the function around it.
    let source = "from a import f\ndef outer():\n    f = 1\n    class K:\n        f(1)\n        f = 2\n    class L:\n        f(1)\n";
    assert_python("a.f(...)", source, &[5]);
}

/// In a function that says `global` or `nonlocal`, statements count in order, as elsewhere.
#[test]
fn a_function_knows_what_it_made_of_a_global_name() {
    for (body, lines) in [
        ("    f = own\n    f(1)\n", &[][..]),
        ("    f(1)\n    f = own\n    f(1)\n", &[4]),
        ("    if x:\n        f = own\n    f(1)\n", &[6]),
        (
            "    if x:\n        f = own\n    else:\n        return\n    f(1)\n",
            &[],
        ),
        (
            "    try:\n        pass\n    finally:\n        if x:\n            f = own\n        else:\n            raise E\n    f(1)\n",
            &[],
        ),
        ("    f = own\n    from a import f\n    f(1)\n", &[6]),
        ("    for x in y:\n        f(1)\n        f = own\n", &[5]),
        // Another function may have run in between.
        (
            "    f = own\n    g()\n    f(1)\ndef g():\n    global f\n    from a import f\n",
            &[6],
        ),
    ] {
        let source = format!("from a import f\ndef k(x):\n    global f\n{body}");
        assert_python("a.f(...)", &source, lines);
    }
    let source = "def o():\n    from a import f\n    def k():\n        nonlocal f\n        f(1)\n        f = own\n        f(1)\n";
    assert_python("a.f(...)", source, &[5]);
    // What the module itself binds counts in order too.
    let source =
        "from a import f\nf(1)\nfrom b import f\nf(1)\ndef k():\n    global f\n    f = own\n";
    assert_python("a.f(...)", source, &[2]);
}

/// Sources, sinks and sanitizers inside a function literal, whose names are imported outside it.
#[test]
fn names_are_followed_into_function_literals() {
    let read = |name: &str| taint(name, "sink(...)", None);
    let clean = |name: &str| taint("src()", "sink(...)", Some(name));
    let python = "from os import getenv as g\nfrom html import escape as h\ndef f(x):\n";
    for (body, text, lines) in [
        (
            read("os.getenv(...)"),
            "    a = lambda: g(x)\n    sink(a())\n    reg(lambda: sink(g(x)))\n",
            &[5, 6][..],
        ),
        (
            clean("html.escape(...)"),
            "    x = src()\n    c = lambda s: h(s)\n    sink(c(x))\n    reg(lambda: sink(h(x)))\n    reg(lambda: sink(x))\n",
            &[8],
        ),
        (
            taint("src()", "html.escape(...)", None),
            "    reg(lambda: h(src()))\n    reg(lambda h: h(src()))\n",
            &[4],
        ),
    ] {
        assert_lines("python", body, &format!("{python}{text}"), lines);
    }
    let go = "package m\nimport o \"os\"\nimport h \"html\"\nfunc f() {\n";
    for (body, text, lines) in [
        (
            read("os.Getenv(...)"),
            "\tg := func() string { return o.Getenv(k) }\n\tsink(g())\n\tgo func() { sink(o.Getenv(k)) }()\n}\n",
            &[6, 7][..],
        ),
        (
            clean("html.EscapeString(...)"),
            "\tx := src()\n\tg := func(s string) string { return h.EscapeString(s) }\n\tsink(g(x))\n\tgo func() { sink(h.EscapeString(x)) }()\n\tgo func() { sink(x) }()\n}\n",
            &[9],
        ),
    ] {
        assert_lines("go", body, &format!("{go}{text}"), lines);
    }
    let cpp = "using std::getenv;\nusing lib::esc;\nvoid f() {\n";
    for (body, text, lines) in [
        (
            read("std::getenv(...)"),
            "  auto g = [] { return getenv(k); };\n  sink(g());\n  reg([] { sink(getenv(k)); });\n}\n",
            &[5, 6][..],
        ),
        (
            clean("lib::esc(...)"),
            "  S x = src();\n  auto c = [](S s) { return esc(s); };\n  sink(c(x));\n  reg([x] { sink(esc(x)); });\n  reg([x] { sink(x); });\n}\n",
            &[8],
        ),
    ] {
        assert_lines("cpp", body, &format!("{cpp}{text}"), lines);
    }
}

/// Each class has its own values for a name, however many classes a file has.
#[test]
fn many_classes_that_assign_the_same_name_do_not_fill_it() {
    let mut source = String::from("def show(x):\n    sink(x)\n");
    for at in 0..70 {
        source += &format!("class Meta{at}:\n    model = Model{at}\n");
    }
    source += "def run(flag):\n    model = show\n    model(src())\nrun(1)\n";
    assert_lines("python", taint("src()", "sink(...)", None), &source, &[2]);
}
