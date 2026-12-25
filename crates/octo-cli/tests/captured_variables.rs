//! Taint through the variables that an inner function captures, driven through the `octoscanner`
//! binary. In the code of a case, a line with `reached` has a sink that a tainted value reaches;
//! every other sink must not be reported.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_captured_{}_{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scan(language: &str, code: &str) -> Value {
    let extension = match language {
        "python" => "py",
        "go" => "go",
        _ => "cc",
    };
    scan_files(language, &[(&format!("a.{extension}"), code)])
}

fn scan_files(language: &str, files: &[(&str, &str)]) -> Value {
    let dir = TempDir::new();
    let rules = format!(
        "rules:\n  - id: flow\n    languages: [{language}]\n    severity: ERROR\n    message: flow\n    \
         mode: taint\n    pattern-sources:\n      - pattern: src()\n    pattern-sanitizers:\n      \
         - pattern: clean(...)\n    pattern-sinks:\n      - pattern: sink(...)\n"
    );
    fs::write(dir.0.join("rules.yaml"), rules).unwrap();
    let target = dir.0.join("code");
    fs::create_dir(&target).unwrap();
    for (name, code) in files {
        fs::write(target.join(name), code).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args(["scan", "--format", "json", "--report-lost-taint", "--rules"])
        .arg(dir.0.join("rules.yaml"))
        .arg(&target)
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!("invalid JSON ({error}); stderr: {stderr}")
    })
}

fn lines_with(code: &str, text: &str) -> BTreeSet<u64> {
    let lines = (1..).zip(code.lines());
    lines
        .filter(|(_, line)| line.contains(text))
        .map(|(number, _)| number)
        .collect()
}

/// The report of `code`, whose findings must be on the lines with `reached`.
fn check(language: &str, code: &str) -> Value {
    let report = scan(language, code);
    let found: BTreeSet<u64> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["start_line"].as_u64().unwrap())
        .collect();
    assert_eq!(found, lines_with(code, "reached"), "{language}:\n{code}");
    report
}

/// [`check`] for the body of a Go function.
fn check_go(body: &str) -> Value {
    check("go", &format!("package m\nfunc f() {{\n{body}\n}}\n"))
}

#[test]
fn a_go_literal_sees_a_captured_variable_wherever_it_goes() {
    for body in [
        "d := src()\nrun(func() { sink(d) }) // reached",
        "d := src()\nfunc() { sink(d) }() // reached",
        "d := src()\ng := func() { sink(d) } // reached\ng()",
        "d := src()\ngo func() { sink(d) }() // reached",
        "d := src()\ndefer func() { sink(d) }() // reached",
        "d := src()\ns.field = func() { sink(d) } // reached",
        "d := src()\nm[1] = func() { sink(d) } // reached",
        "d := src()\nch <- func() { sink(d) } // reached",
        "d := src()\nreturn func() { sink(d) } // reached",
        "d := src()\n_ = func() { sink(d) } // reached",
    ] {
        check_go(body);
        check_go(
            &body
                .replace("src()", "clean(src())")
                .replace("// reached", ""),
        );
    }
}

#[test]
fn what_a_go_literal_writes_is_seen_outside() {
    for body in [
        // The callee may run the literal before the next line.
        "x := \"\"\nrun(func() { x = src() })\nsink(x) // reached",
        "x := \"\"\nfunc() { x = src() }()\nsink(x) // reached",
        "x := \"\"\nset := func() { x = src() }\nsink(x)\nset()\nsink(x) // reached",
        "x := \"\"\ngo func() { for { x = src() } }()\nsink(x) // reached",
        "x := \"\"\ngo func() { for { x = clean(src()) } }()\nsink(x)",
        "x := \"\"\ngo func() { for { y := src(); use(y) } }()\nsink(x)",
        // Taint that goes in through one variable and comes out through another.
        "d := src()\nx := \"\"\nrun(func() { x = d })\nsink(x) // reached",
        "d := clean(src())\nx := \"\"\nrun(func() { x = d })\nsink(x)",
        // A field and an element.
        "r := R{}\nrun(func() { r.a = src() })\nsink(r.a) // reached\nsink(r.b)",
        "m := map[int]string{}\nrun(func() { m[1] = src() })\nsink(m[1]) // reached",
        // What the literal is given, and what it gives back.
        "x := \"\"\nset := func(v string) { x = v }\nset(src())\nsink(x) // reached",
        "x := \"\"\nset := func(v string) { x = v }\nset(\"a\")\nsink(x)",
        "d := src()\nget := func() string { return d }\nsink(get()) // reached",
        "d := src()\nget := func() string { return \"a\" + e }\nsink(get())",
    ] {
        check_go(body);
    }
}

#[test]
fn a_go_literal_sees_the_value_at_the_time_it_may_run() {
    for body in [
        // It may run after the change.
        "d := \"\"\nrun(func() { sink(d) }) // reached\nd = src()",
        "d := \"\"\ndefer func() { sink(d) }() // reached\nd = src()",
        "d := \"\"\ns.f = func() { sink(d) } // reached\nd = src()",
        // It may have run before.
        "d := src()\nrun(func() { sink(d) }) // reached\nd = \"\"",
        // It runs where it is called, and only there.
        "d := \"\"\ng := func() { sink(d) }\ng()\nd = src()",
        "d := \"\"\ng := func() { sink(d) } // reached\nd = src()\ng()",
        "d := src()\ng := func() { sink(d) }\nd = \"\"\ng()",
        "d := \"\"\nfunc() { sink(d) }()\nd = src()",
        "d := \"\"\nfor {\nfunc() { sink(d) }() // reached\nd = src()\n}",
        // Unless something else gets hold of it.
        "d := \"\"\ng := func() { sink(d) } // reached\ng()\nrun(g)\nd = src()",
        // It is created on one path only.
        "d := \"\"\nif c {\nrun(func() { sink(d) })\n} else {\nd = src()\n}",
        "d := src()\nd = clean(d)\nrun(func() { sink(d) })",
        "d := src()\nd = clean(d)\nrun(func() { sink(d) }) // reached\nd = d + src()",
    ] {
        check_go(body);
    }
}

#[test]
fn go_literals_share_variables_and_call_each_other() {
    for body in [
        "x := \"\"\nrun(func() { x = src() })\nrun(func() { sink(x) }) // reached",
        "x := \"\"\nrun(func() { sink(x) }) // reached\nrun(func() { x = src() })",
        "x, y := \"\", \"\"\nrun(func() { sink(y) }) // reached\nrun(func() { y = x })\nrun(func() { x = src() })",
        "x, y := \"\", \"\"\nrun(func() { sink(y) })\nrun(func() { x = y })\nrun(func() { x = src() })",
        // Several levels.
        "d := src()\nrun(func() { run(func() { sink(d) }) }) // reached",
        "x := \"\"\nrun(func() { run(func() { x = src() }) })\nsink(x) // reached",
        // One calls another, or itself.
        "d := src()\nh := func() { sink(d) } // reached\ng := func() { h() }\ng()",
        "d := src()\nvar walk func(int)\nwalk = func(n int) {\nsink(d) // reached\nwalk(n - 1)\n}\nwalk(3)",
        "var walk func(string)\nwalk = func(s string) {\nsink(s) // reached\nwalk(s)\n}\nwalk(src())",
        "d := \"\"\nvar walk func(int)\nwalk = func(n int) {\nsink(d)\nwalk(n - 1)\n}\nwalk(3)",
    ] {
        check_go(body);
    }
}

#[test]
fn a_go_variable_of_the_same_name_is_another_variable() {
    for body in [
        "d := src()\nrun(func() {\nd := \"\"\nsink(d)\n})",
        "d := src()\nrun(func(d string) { sink(d) })",
        "d := \"\"\nrun(func() {\nd := src()\nuse(d)\n})\nsink(d)",
        "d := \"\"\n{\nrun(func() { sink(d) })\nd := src()\nuse(d)\n}",
        "d := src()\nrun(func() {\nsink(d) // reached\nd := \"\"\nsink(d)\n})",
    ] {
        check_go(body);
    }
}

#[test]
fn go_parameters_receivers_and_results_are_captured() {
    check(
        "go",
        "package m\nfunc show(s string) { run(func() { sink(s) }) } // reached\n\
         func f() { show(src()) }\nfunc quiet(s string) { run(func() { sink(s) }) }\n\
         func g() { quiet(\"a\") }\n",
    );
    check(
        "go",
        "package m\ntype T struct { a, b string }\n\
         func (t *T) show() { run(func() { sink(t.a) }) } // reached\n\
         func (t *T) quiet() { run(func() { sink(t.b) }) }\n\
         func f() { t := &T{}; t.a = src(); t.show(); t.quiet() }\n",
    );
    // A call on a captured object.
    check(
        "go",
        "package m\ntype T struct { a string }\n\
         func (t *T) put(s string) { t.a = s }\nfunc (t *T) show() { sink(t.a) } // reached\n\
         func (t *T) all() { run(func() { t.show() }) }\n\
         func f() { t := &T{}; run(func() { t.put(src()) }); run(func() { t.show() }) }\n",
    );
    for result in ["src()", "\"a\""] {
        let reached = if result == "src()" { "// reached" } else { "" };
        for code in [
            format!(
                "func g() (err string) {{\ndefer func() {{ err = {result} }}()\nreturn \"\"\n}}\nfunc f() {{ sink(g()) }} {reached}"
            ),
            format!(
                "func g() (err string) {{\ndefer func() {{ sink(err) }}() {reached}\nreturn {result}\n}}"
            ),
            format!(
                "func g() (n int, err string) {{\ndefer func() {{ sink(err) }}() {reached}\nreturn 1, {result}\n}}"
            ),
        ] {
            check("go", &format!("package m\n{code}\n"));
        }
    }
}

#[test]
fn a_go_literal_that_is_returned_keeps_what_it_captured() {
    check(
        "go",
        "package m\nfunc mk(s string) func() string { return func() string { return s } }\n\
         func f() {\nsink(mk(src())()) // reached\nsink(mk(\"a\")())\n\
         g := mk(src())\nsink(g()) // reached\nh := mk(\"a\")\nsink(h())\n}\n",
    );
}

#[test]
fn go_literals_of_package_variables_are_analyzed() {
    check(
        "go",
        "package m\nvar cmd = &C{Run: func(s string) {\nd := src()\nrun(func() { sink(d) }) // reached\nrun(func() { sink(s) })\n}}\n",
    );
}

/// [`check`] for the body of a Python function.
fn check_python(body: &str) -> Value {
    check(
        "python",
        &format!("def f():\n    {}\n", body.replace('\n', "\n    ")),
    )
}

#[test]
fn a_python_inner_function_sees_a_captured_variable_wherever_it_goes() {
    for body in [
        "d = src()\nrun(lambda: sink(d))  # reached",
        "d = src()\ndef g():\n    sink(d)  # reached\nrun(g)",
        "d = src()\ndef g():\n    sink(d)  # reached\ng()",
        "d = src()\ndef g():\n    sink(d)  # reached",
        "d = src()\ndef g():\n    sink(d)  # reached\nreturn g",
        "d = src()\ndef g():\n    sink(d)  # reached\nself.g = g",
        "d = src()\nhandlers['a'] = lambda: sink(d)  # reached",
        "d = src()\nasync def g():\n    sink(d)  # reached\nstart(g())",
        "d = src()\n@route('/')\ndef g():\n    sink(d)  # reached",
        "d = src()\n@route(lambda: sink(d))  # reached\ndef g():\n    pass",
        "d = src()\nreturn [lambda: sink(d) for _ in range(3)]  # reached",
        "return [lambda: sink(d) for d in src()]  # reached",
        "d = src()\nif (g := lambda: sink(d)):  # reached\n    g()",
        // A method of a local class.
        "d = src()\nclass A:\n    def m(self):\n        sink(d)  # reached\nrun(A())",
        "d = src()\nclass A(B):\n    m = lambda self: sink(d)  # reached\nrun(A())",
    ] {
        check_python(body);
        check_python(
            &body
                .replace("src()", "clean(src())")
                .replace("# reached", ""),
        );
    }
}

#[test]
fn what_a_python_inner_function_writes_is_seen_outside() {
    for body in [
        "x = ''\ndef g():\n    nonlocal x\n    x = src()\nrun(g)\nsink(x)  # reached",
        "x = ''\ndef g():\n    nonlocal x\n    x = src()\nsink(x)\ng()\nsink(x)  # reached",
        // Without `nonlocal` it writes to a variable of its own.
        "x = ''\ndef g():\n    x = src()\n    use(x)\nrun(g)\nsink(x)",
        // `global` is a third variable.
        "x = ''\ndef g():\n    global x\n    x = src()\nrun(g)\nsink(x)",
        "x = []\ndef g():\n    x.append(src())\nrun(g)\nsink(x)  # reached",
        "x = {}\nrun(lambda: x.update(a=src()))\nsink(x)  # reached",
        "x = {}\ndef g():\n    x['a'] = src()\nrun(g)\nsink(x['a'])  # reached",
        "x = A()\ndef g():\n    x.a = src()\nrun(g)\nsink(x.a)  # reached\nsink(x.b)",
        "x = ''\ndef g(v):\n    nonlocal x\n    x = v\ng(src())\nsink(x)  # reached",
        "x = ''\ndef g(v):\n    nonlocal x\n    x = v\ng('a')\nsink(x)",
        "d = src()\nget = lambda: d\nsink(get())  # reached",
        "d = src()\nget = lambda: 'a'\nsink(get())",
        "x = ''\nwhile more():\n    def g():\n        nonlocal x\n        x = src()\n    g()\nsink(x)  # reached",
        // A generator runs when something takes values from it.
        "d = ''\ndef g():\n    yield sink(d)  # reached\nit = g()\nd = src()\nnext(it)",
        "d = ''\ndef g():\n    return sink(d)\nit = g()\nd = src()\nnext(it)",
    ] {
        check_python(body);
    }
}

#[test]
fn a_python_default_argument_keeps_the_value_of_the_definition() {
    for body in [
        "d = src()\nrun(lambda d=d: sink(d))  # reached\nd = ''",
        "d = ''\nrun(lambda d=d: sink(d))\nd = src()",
        "d = ''\nrun(lambda: sink(d))  # reached\nd = src()",
        "d = src()\ndef g(a, b=d, *, c=d.x):\n    sink(a)\n    sink(b)  # reached\n    sink(c)  # reached\nrun(g)",
        "d = src()\ndef g(a: str, b: str = d):\n    sink(a)\n    sink(b)  # reached\nrun(g)",
        "def g(d=src()):\n    sink(d)  # reached\nrun(g)",
        "d = src()\ndef g(e=''):\n    sink(e)\nrun(g)",
    ] {
        check_python(body);
    }
}

#[test]
fn python_scopes_decide_which_variable_is_captured() {
    for body in [
        "d = src()\ndef g(d):\n    sink(d)\nrun(g)",
        "d = src()\ndef g():\n    d = ''\n    sink(d)\nrun(g)",
        "d = src()\ndef g():\n    return [sink(d) for d in ['a']]\nrun(g)",
        // The body of a class is not a scope that its functions see.
        "d = src()\nclass A:\n    d = ''\n    def m(self):\n        sink(d)  # reached\nrun(A())",
        "d = ''\nclass A:\n    d = src()\n    def m(self):\n        sink(d)\nrun(A())",
        // Several levels.
        "d = src()\ndef g():\n    def h():\n        sink(d)  # reached\n    run(h)\nrun(g)",
        "d = src()\ndef g():\n    d = ''\n    def h():\n        sink(d)\n    run(h)\nrun(g)",
        "x = ''\ndef g():\n    def h():\n        nonlocal x\n        x = src()\n    run(h)\nrun(g)\nsink(x)  # reached",
        "d = src()\ndef h():\n    sink(d)  # reached\ndef g():\n    h()\ng()",
        "d = src()\ndef g(n):\n    sink(d)  # reached\n    g(n - 1)\ng(3)",
        "d = ''\ndef g(n):\n    sink(d)\n    g(n - 1)\ng(3)",
    ] {
        check_python(body);
    }
}

#[test]
fn python_decorators_and_objects_are_followed_through_captured_variables() {
    // The wrapper that a decorator returns captures what the decorator was given.
    check(
        "python",
        "def label(name):\n    def wrap(fn):\n        def call(*args):\n            sink(name)  # reached\n            \
         sink(fn)\n            return fn(*args)\n        return call\n    return wrap\n\
         def f():\n    label(src())(work)\n",
    );
    // Calls on captured objects.
    check(
        "python",
        "class Box:\n    def put(self, v):\n        self.v = v\n    def show(self):\n        sink(self.v)  # reached\n    \
         def quiet(self):\n        sink(self.w)\n\
         def f():\n    box = Box()\n    run(lambda: box.put(src()))\n    run(lambda: box.show())\n    run(lambda: box.quiet())\n",
    );
    check(
        "python",
        "class A:\n    def show(self, v):\n        sink(v)  # reached\n    def f(self):\n        run(lambda: self.show(src()))\n",
    );
}

/// The source text of every place the report says was not followed.
fn gaps(code: &str, report: &Value) -> Vec<String> {
    let diagnostics = report["completeness"]["diagnostics"].as_array().unwrap();
    let text = |gap: &Value| {
        let [start, end] = ["start_byte", "end_byte"].map(|at| gap[at].as_u64().unwrap() as usize);
        code[start..end].to_string()
    };
    let in_code = |gap: &&Value| gap["code"] != "MISSING_BUILD_METADATA";
    diagnostics.iter().filter(in_code).map(text).collect()
}

#[test]
fn only_what_is_not_followed_is_reported_as_incomplete() {
    for (language, code) in [
        (
            "python",
            "def f(p):\n    x = src()\n    def g():\n        nonlocal x\n        x = x + p\n    g()\n    \
             h = lambda y: y\n    return h(x)\n\ndef k():\n    sink(1)\n",
        ),
        (
            "go",
            "package m\nfunc f() {\n\tx := src()\n\tg := func() { x = x + \"a\" }\n\tg()\n}\nfunc h() { sink(1) }\n",
        ),
        (
            "cpp",
            "void f() {\n  auto x = src();\n  auto g = [&] { x = x + 1; };\n  g();\n}\nvoid h() { sink(1); }\n",
        ),
    ] {
        let report = check(language, code);
        assert_eq!(gaps(code, &report), Vec::<String>::new(), "{code}");
    }
    // An unknown function in the inner one may hide a sink.
    for (language, code) in [
        (
            "python",
            "def f():\n    x = src()\n    run(lambda: unknown(x))\n    sink(1)\n",
        ),
        (
            "go",
            "package m\nfunc f() {\n\tx := src()\n\tgo func() { unknown(x) }()\n\tsink(1)\n}\n",
        ),
        (
            "cpp",
            "void f() {\n  auto x = src();\n  run([=] { unknown(x); });\n  sink(1);\n}\n",
        ),
    ] {
        let report = check(language, code);
        let found = gaps(code, &report);
        assert!(
            found.contains(&"unknown(x)".to_string()),
            "{found:?}\n{code}"
        );
    }
    // What an unknown caller passes, and gets back, is not seen.
    let code = "def f():\n    x = src()\n    def g(t):\n        t.v = x\n    run(g)\n    sink(1)\n";
    let report = check("python", code);
    assert_eq!(gaps(code, &report), ["def g(t):\n        t.v = x"]);
    // In a literal, a pointer from outside and the variable it points to are two names.
    let code = "package m\nfunc f() {\n\tx := \"\"\n\tp := &x\n\tg := func() { *p = src() }\n\tg()\n\tsink(x) // reached\n}\n";
    let report = check("go", code);
    assert_eq!(gaps(code, &report), ["func() { *p = src() }"]);
    // A module variable is not a captured one.
    let code = "x = src()\ndef f():\n    run(lambda: sink(x))\n";
    let report = check("python", code);
    assert_eq!(gaps(code, &report), ["x"]);
}

#[test]
fn a_trace_shows_where_the_variable_is_captured() {
    for (language, code, expected) in [
        (
            "go",
            "package m\nfunc f() {\n\td := src()\n\trun(func() {\n\t\tuse(d)\n\t\tsink(d)\n\t})\n}\n",
            [
                ("source", 3),
                ("propagation", 3),
                ("call", 4),
                ("parameter", 5),
                ("sink", 6),
            ]
            .as_slice(),
        ),
        (
            "python",
            "def f():\n    x = ''\n    def g():\n        nonlocal x\n        x = src()\n    run(g)\n    sink(x)\n",
            &[("source", 5), ("propagation", 5), ("call", 3), ("sink", 7)],
        ),
        (
            "cpp",
            "void f() {\n  auto d = src();\n  run([&] {\n    use(d);\n    sink(d);\n  });\n}\n",
            &[
                ("source", 2),
                ("propagation", 2),
                ("call", 3),
                ("parameter", 4),
                ("sink", 5),
            ],
        ),
    ] {
        let report = scan(language, code);
        let trace = report["findings"][0]["trace"].as_array().unwrap();
        let steps: Vec<(&str, u64)> = trace
            .iter()
            .map(|step| {
                (
                    step["kind"].as_str().unwrap(),
                    step["start_line"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(steps, expected, "{code}{trace:?}");
        if language != "python" {
            assert_eq!(trace[3]["message"], "captured variable d");
        }
    }
}

/// [`check`] for the body of a C++ function.
fn check_cpp(body: &str) -> Value {
    check("cpp", &format!("void f() {{\n{body}\n}}\n"))
}

#[test]
fn a_cpp_lambda_sees_a_captured_variable_however_it_is_captured() {
    for body in [
        "auto d = src();\nrun([&]{ sink(d); }); // reached",
        "auto d = src();\nrun([&d]{ sink(d); }); // reached",
        "auto d = src();\nrun([=]{ sink(d); }); // reached",
        "auto d = src();\nrun([d]{ sink(d); }); // reached",
        "auto d = src();\nrun([e = d]{ sink(e); }); // reached",
        "auto d = src();\nrun([e = std::move(d)]() mutable { sink(e); }); // reached",
        "auto d = src();\nrun([&e = d]{ sink(e); }); // reached",
        "auto d = src();\nauto g = [&](auto x) -> int { sink(d); return 1; }; // reached\ng(1);",
        "auto d = src();\n[&]{ sink(d); }(); // reached",
        "auto d = src();\nstd::thread t([&]{ sink(d); }); // reached",
        "auto d = src();\nstd::function<void()> g = [&]{ sink(d); }; // reached",
        "auto d = src();\nreturn [=]{ sink(d); }; // reached",
        "auto d = src();\nhandlers.push_back([=]{ sink(d); }); // reached",
        "auto d = src();\nrun([&]{ run([&]{ sink(d); }); }); // reached",
        "auto d = src();\nrun([=]{ run([=]{ sink(d); }); }); // reached",
    ] {
        check_cpp(body);
        check_cpp(
            &body
                .replace("src()", "clean(src())")
                .replace("// reached", ""),
        );
    }
}

#[test]
fn a_cpp_capture_by_value_is_a_copy() {
    for body in [
        "const char *d = \"\";\nrun([&]{ sink(d); }); // reached\nd = src();",
        "const char *d = \"\";\nrun([=]{ sink(d); });\nd = src();",
        "const char *d = \"\";\nrun([d]{ sink(d); });\nd = src();",
        "const char *d = \"\", *e = \"\";\nrun([=, &e]{ sink(d); sink(e); }); // reached\ne = src();",
        "const char *d = \"\", *e = \"\";\nrun([&, e]{ sink(e); });\ne = src();",
        "const char *x = \"\";\nrun([&]{ x = src(); });\nsink(x); // reached",
        "const char *x = \"\";\nrun([=]() mutable { x = src(); });\nsink(x);",
        "const char *x = \"\";\nauto g = [x]() mutable {\nsink(x); // reached\nx = src();\n};\ng();\ng();\nsink(x);",
        "char b[9];\nrun([&]{ strcpy(b, src()); });\nsink(b); // reached",
        "S s;\nrun([&]{ s.a = src(); });\nsink(s.a); // reached\nsink(s.b);",
        "auto get = [d = src()]{ return d; };\nsink(get()); // reached",
        "auto set = [&](auto v) { sink(v); }; // reached\nset(src());",
        "auto set = [&](auto v) { sink(v); };\nset(1);\nuse(src());",
        "auto d = src();\nrun([&](const char *d) { sink(d); });",
        "auto d = src();\nrun([&]{ const char *d = \"\"; sink(d); });",
        "const char *d = \"\";\nauto g = [&]{ sink(d); };\ng();\nd = src();",
        "const char *d = \"\";\n{\nrun([&]{ sink(d); });\nauto d = src();\nuse(d);\n}",
    ] {
        check_cpp(body);
    }
}

/// `[=]` copies `x` at a place without a node. That place is one in the file, and must not be
/// compared with places in the preprocessed text, where the same offset may lie in the sink.
#[test]
fn a_cpp_copy_is_not_mistaken_for_the_sink_after_it() {
    for indent in 0..24 {
        let indent = " ".repeat(indent);
        let body = "auto x = src();\n  reg([=] { sink(clean(x)); });";
        check("cpp", &format!("{indent}\nvoid f() {{\n  {body}\n}}\n"));
    }
}

#[test]
fn a_cpp_lambda_captures_this() {
    for list in ["this", "&", "=", "*this"] {
        for value in ["src()", "\"\""] {
            let reached = if value == "src()" { "// reached" } else { "" };
            check(
                "cpp",
                &format!(
                    "struct S {{\nconst char *a, *b;\nvoid show() {{ sink(a); }} {reached}\nvoid f() {{\na = {value};\n\
                     run([{list}]{{ sink(this->a); }}); {reached}\nrun([{list}]{{ sink(a); }}); {reached}\n\
                     run([{list}]{{ sink(b); }});\nrun([{list}]{{ show(); }});\n}}\n}};\n"
                ),
            );
        }
    }
    check(
        "cpp",
        "struct S {\nconst char *a, *b;\nvoid f() {\nrun([this]{ a = src(); });\nsink(a); // reached\nsink(b);\n}\n};\n",
    );
}

#[test]
fn an_inner_function_is_analyzed_wherever_it_is_written() {
    for (language, code) in [
        (
            "go",
            "package m\nvar h = func() { sink(src()) } // reached\n\
             var c = &C{Run: func(a []string) { sink(src()) }} // reached\n\
             var w = wrap(func() { d := src(); sink(d) }) // reached\n\
             var q = wrap(func() { d := src(); use(d); sink(1) })\n\
             var n = wrap(func() { d := src(); run(func() { sink(d) }) }) // reached\n",
        ),
        (
            "python",
            "h = lambda: sink(src())  # reached\nq = lambda: [src(), sink(1)]\nrun(lambda d=src(): sink(d))  # reached\n\
             class A(make(lambda: sink(src()))):  # reached\n    k = lambda self: sink(src())  # reached\n    \
             def m(self, f=lambda: sink(src())):  # reached\n        pass\n\
             @on(lambda: sink(src()))  # reached\ndef g(k=lambda: sink(src())):  # reached\n    pass\n\
             match v:\n    case 1:\n        z = lambda: sink(src())  # reached\n",
        ),
        (
            "cpp",
            "auto h = []{ sink(src()); }; // reached\nauto q = []{ src(); sink(1); };\n\
             namespace n { static auto c = wrap([](int a){ auto d = src(); run([&]{ sink(d); }); }); } // reached\n\
             struct S {\nstd::function<void()> f = []{ sink(src()); }; // reached\n\
             S() : g([]{ sink(src()); }) {} // reached\nstd::function<void()> g;\n\
             void m(F f = []{ sink(src()); }) {} // reached\nvoid p(F f = []{ sink(src()); }); // reached\n};\n\
             template <class T> auto t = []{ sink(src()); }; // reached\n\
             void k() {\nstruct L {\nvoid m() { sink(src()); } // reached\nvoid n() { src(); sink(1); }\n\
             void o(const char *d) { sink(d); } // reached\n};\nL l;\nl.o(src());\n\
             run([]{ struct M { void m() { sink(src()); } }; }); // reached\n\
             struct N { void m() { sink(src()); } } one; // reached\n}\n",
        ),
    ] {
        check(language, code);
    }
}

#[test]
fn a_go_literal_knows_the_types_of_its_variables() {
    check(
        "go",
        "package m\ntype R struct{}\nfunc (r *R) Do(v string) { sink(v) } // reached\n\
         type Q struct{}\nfunc (q *Q) Do(v string) { use(v) }\n\
         func f() {\n\treg(func(r *R) { r.Do(src()) })\n\treg(func(q *Q) { q.Do(src()); sink(1) })\n}\n",
    );
    check(
        "go",
        "package m\ntype R struct{}\nfunc (r *R) Do(v string) { sink(v) } // reached\n\
         type Q struct{}\nfunc (q *Q) Do(v string) { sink(v) }\n\
         func f(r *R, q *Q) {\n\treg(func() { r.Do(src()); q.Do(\"\") })\n}\n",
    );
}

#[test]
fn a_cpp_lambda_without_a_capture_is_analyzed() {
    check_cpp("auto g = []{ sink(src()); }; // reached\ng();");
    check_cpp("auto g = []{ sink(clean(src())); };\ng();");
    check_cpp("auto g = []{ src(); sink(\"\"); };\ng();");
}

#[test]
fn an_inner_function_that_outlives_the_one_around_it_sees_later_values() {
    for body in [
        "d := \"\"\nsetup := func() { reg(func() { sink(d) }) } // reached\nsetup()\nd = src()",
        "d := \"\"\nfunc() { reg(func() { sink(d) }) }() // reached\nd = src()",
        "d := \"\"\nfunc() { func() { reg(func() { sink(d) }) }() }() // reached\nd = src()",
        // The second run of what is around it clears the variable, but not for the first one.
        "d := \"\"\nreg(func() { d = \"\"; reg(func() { sink(d) }) }) // reached\nd = src()",
        "d := \"\"\nsetup := func() { e := d; reg(func() { sink(e) }) }\nsetup()\nd = src()",
        "d := \"\"\nsetup := func() { reg(func() { sink(d) }) }\nsetup()\nd = clean(src())",
        "d := src()\nsetup := func() { d = \"\"; reg(func() { sink(d) }) }\nsetup()",
        "d := \"\"\nsetup := func() { g := func() { sink(d) }; g() }\nsetup()\nd = src()",
        // What it writes is seen outside as well.
        "d, e := \"\", \"\"\nsetup := func() { reg(func() { e = d }) }\nsetup()\nsink(e)\nd = src()\nsink(e) // reached",
    ] {
        check_go(body);
    }
}

#[test]
fn a_captured_parameter_that_is_replaced_does_not_change_the_argument() {
    for (language, code) in [
        (
            "python",
            "def g(c):\n    def h():\n        nonlocal c\n        c = src()\n    h()\n    sink(c)  # reached\n\
             def m(c):\n    def h():\n        c.append(src())\n    h()\n\
             def f():\n    x = ''\n    g(x)\n    sink(x)\n    y = []\n    m(y)\n    sink(y)  # reached\n",
        ),
        (
            "go",
            "package m\nfunc g(c string) {\n\tfunc() { func() { c = src() }() }()\n\tsink(c) // reached\n}\n\
             func m(c *T) { func() { c.v = src() }() }\n\
             func f(y *T) {\n\tx := \"\"\n\tg(x)\n\tsink(x)\n\tm(y)\n\tsink(y.v) // reached\n}\n",
        ),
        (
            "cpp",
            "void g(std::string c) { [&]{ c = src(); }(); }\nvoid r(std::string &c) { [&]{ c = src(); }(); }\n\
             void b(char *c) { [&]{ [&]{ strcpy(c, src()); }(); }(); }\nvoid d(char *c) { [&]{ c = src(); }(); }\n\
             void f(char *p, char *q) {\nstd::string x, y;\ng(x);\nsink(x);\nr(y);\nsink(y); // reached\n\
             b(p);\nsink(p); // reached\nd(q);\nsink(q);\n}\n",
        ),
    ] {
        check(language, code);
    }
}

#[test]
fn a_function_is_not_tainted_by_what_it_returns() {
    for body in [
        "s := &S{a: \"k\", get: func() string { return src() }}\nsink(s.a)",
        "s := &S{a: \"k\", get: func() string { return src() }}\nsink(upper(s.a))",
        "s := &S{a: \"k\", get: func() string { return src() }}\ns.a = append(s.a, 1)\nsink(s.a)",
        "s := &S{a: \"k\", get: func() string { return src() }}\ng := s.get\nsink(g()) // reached",
        "s := []S{{get: func() string { return src() }}}\nfor _, t := range s { sink(t.get()) } // reached",
        "s.get = func() string { return src() }\nsink(s.a)",
        "sink(\"q\", func() string { return src() })",
        "m := map[string]any{\"a\": func() string { return src() }}\nsink(m[\"a\"])",
        // Whoever calls it gets the result, however the function got there.
        "g := func() string { return src() }\nh := g\nsink(g) \nsink(h()) // reached",
        "s := &S{a: \"k\", get: func() string { return src() }}\nsink(s.get()) // reached",
        "s.get = func() string { return src() }\nsink(s.get()) // reached",
        "s.get = func() string { return src() }\ng := s.get\nsink(g()) // reached",
        "m := map[string]func() string{}\nm[\"a\"] = func() string { return src() }\nsink(m[\"a\"]()) // reached",
        "make := func() func() string { return func() string { return src() } }\ng := make()\nsink(g) \nsink(g()) // reached\nsink(make()()) // reached",
        "l := []t{{\"a\", func() string { return src() }}}\nfor _, e := range l {\nsink(e.name)\nsink(e.get()) // reached\n}",
        // An unknown function may call it and return the result.
        "sink(expand(\"k\", func(s string) string { return src() })) // reached",
        "p := &pool{new: func() any { return src() }}\nsink(p.next()) // reached",
        "sink(expand(\"k\", func(s string) string { return clean(src()) }))",
    ] {
        check_go(body);
    }
    // A function of the project calls it, stores it, or passes it on.
    check(
        "go",
        "package m\nfunc run(g func() string) string { return g() }\n\
         func keep(s *S, g func() string) { s.get = g }\n\
         func use(g func() string) { sink(g) }\n\
         func call(g func() string) { sink(g()) } // reached\n\
         func f(s *S) {\n\tg := func() string { return src() }\n\tsink(run(g)) // reached\n\
         \tkeep(s, g)\n\tsink(s.a)\n\tsink(s.get()) // reached\n\
         \tuse(g)\n\tcall(g)\n}\n",
    );
    check_python("o = {'a': 'k', 'get': lambda: src()}\nsink(o['a'])\nsink('q', lambda: src())");
    check_python("g = lambda: src()\nsink(g)\nsink(g())  # reached\nsink(apply(g))  # reached");
    check_cpp("auto g = []{ return src(); };\nsink(g);\nsink(g()); // reached");
}

#[test]
fn a_function_stored_by_another_inner_function_keeps_its_variables() {
    for body in [
        "var cb func()\nset := func(y string) { cb = func() { sink(y) } } // reached\nset(src())\ncb()",
        "var cb func()\nset := func(y string) { cb = func() { sink(y) } }\nset(clean(src()))\ncb()",
        "var cb func()\nset := func() { y := src(); cb = func() { sink(y) } } // reached\nset()\ncb()",
        "var get func() string\nset := func(y string) { get = func() string { return y } }\nset(src())\nsink(get()) // reached",
        "var get func() string\nset := func(y string) { get = func() string { return y } }\nset(\"\")\nsink(get())",
    ] {
        check_go(body);
    }
    check_python(
        "cb = None\ndef set(y):\n    nonlocal cb\n    cb = lambda: sink(y)  # reached\nset(src())\ncb()",
    );
    check_python(
        "cb = None\ndef set(y):\n    nonlocal cb\n    cb = lambda: y\nset(src())\nsink(cb())  # reached",
    );
    check_cpp(
        "std::function<void()> cb;\nauto set = [&](std::string y) { cb = [y]{ sink(y); }; }; // reached\nset(src());\ncb();",
    );
}

#[test]
fn a_function_stored_through_a_pointer_or_reference_may_run_later() {
    check(
        "go",
        "package m\nfunc f(t *func()) {\n\td := \"\"\n\tg := func() { sink(d) } // reached\n\t*t = g\n\tg()\n\td = src()\n}\n\
         func h(t *func()) {\n\td := \"\"\n\tg := func() { sink(d) }\n\tt = &g\n\tk := g\n\tk()\n\td = clean(src())\n}\n",
    );
    check(
        "cpp",
        "void f(std::function<void()> &o) {\n\tstd::string d;\n\tauto g = [&]{ sink(d); }; // reached\n\to = g;\n\tg();\n\td = src();\n}\n\
         void h() {\n\tstd::string d;\n\tauto g = [&]{ sink(d); };\n\tauto o = g;\n\to();\n\td = src();\n}\n",
    );
}

#[test]
fn a_go_variable_is_not_visible_in_its_own_initialiser() {
    for body in [
        "d := src()\n{ d := wrap(func() { sink(d) }); use(d) } // reached",
        "d := src()\n{ var d = wrap(func() { sink(d) }); use(d) } // reached",
        "d := src()\nif d, err := wrap(func() { sink(d) }); err != nil { use(d) } // reached",
        "d := src()\nd, err := \"\", run(func() { sink(d) }) // reached",
        "d := \"\"\n{ d := src() + get(func() { sink(d) }); use(d) }",
        "d := \"\"\n{ var d = src(); run(func() { sink(d) }) } // reached",
        "d := src()\n{ d := d; run(func() { sink(d) }) } // reached",
    ] {
        check_go(body);
    }
}

#[test]
fn a_cpp_function_calls_itself_through_its_variable() {
    check_cpp(
        "std::string x;\nstd::function<void(int)> w = [&](int n) { sink(x); x = src(); if (n) w(n - 1); }; // reached\nw(2);",
    );
    check_cpp(
        "std::string x;\nstd::function<void(int)> w = [&](int n) { sink(x); if (n) w(n - 1); };\nw(2);\nx = src();",
    );
}

#[test]
fn a_cpp_pointer_captured_by_value_points_to_the_same_object() {
    for body in [
        "T *t = make();\nrun([t]{ t->v = src(); });\nsink(t->v); // reached\nsink(t->w);",
        "T *t = make();\nrun([=]{ t->v = src(); });\nsink(t->v); // reached",
        "auto t = std::make_shared<T>();\nrun([t]{ t->v = src(); });\nsink(t->v); // reached",
        "auto t = make();\nrun([t]{ (*t).v = src(); });\nsink(t->v); // reached",
        "char *p = make();\nrun([p]{ strcpy(p, src()); });\nsink(p); // reached",
        "char *p = make();\nrun([p]{ *p = src(); });\nsink(p); // reached",
        "char *p = make();\nrun([p]() mutable { *p++ = src(); });\nsink(p); // reached",
        "auto p = std::span(b);\nrun([p]{ p[0] = src(); });\nsink(p); // reached",
        // The other way round, and from one lambda to another.
        "T *t = make();\nrun([t]{ sink(t->v); }); // reached\nt->v = src();",
        "auto t = std::make_shared<T>();\nauto g = [t]{ sink(t->v); }; // reached\nt->v = src();\ng();",
        "auto t = std::make_shared<T>();\nlater([t]{ sink(t->v); }); // reached\nrun([t]{ t->v = src(); });",
        // Under another name, and a reference to a part.
        "T *t = make();\nrun([u = t]{ u->v = src(); });\nsink(t->v); // reached",
        "T *t = make();\nrun([u = t->next]{ u->v = src(); });\nsink(t->next->v); // reached\nsink(t->v);",
        "T t;\nauto g = [&r = t.v]{ r = src(); };\ng();\nsink(t.v); // reached\nsink(t.w);",
        // The pointer itself is a copy.
        "char *p = make();\nrun([p]() mutable { p = src(); });\nsink(p);",
        "T *t = make();\nauto g = [t]() mutable { t = t->next; sink(t); };\ng();\nsink(t);",
        // A value is a copy with all that is in it.
        "T t;\nauto g = [t]{ sink(t.v); };\nt.v = src();\ng();",
        "T t;\nauto g = [t]() mutable { t.v = src(); };\ng();\nsink(t.v);",
        "char b[9];\nauto g = [b]() mutable { strcpy(b, src()); };\ng();\nsink(b);",
        "std::string s;\nauto g = [/* & */ s]() mutable { s = src(); };\ng();\nsink(s);",
        "T *t = make();\nrun([c = *t]{ sink(c.v); });\nt->v = src();",
        "T *t = make();\nrun([c = *t]() mutable { c.v = src(); });\nsink(t->v);",
    ] {
        check_cpp(body);
    }
    for (list, field) in [("*this", "v"), ("self = *this", "self.v")] {
        check(
            "cpp",
            &format!(
                "struct S {{\n  std::string v;\n  void f() {{\n    run([{list}]{{ sink({field}); }});\n    \
                 v = src();\n  }}\n}};\n"
            ),
        );
    }
}

#[test]
fn what_a_cpp_lambda_passes_its_pointer_to_writes_to_the_same_object() {
    const DECLS: &str = "struct T { std::string v, w; };\n\
         void fill(std::shared_ptr<T> t) { t->v = src(); }\n\
         void show(std::shared_ptr<T> t) { sink(t->v); sink(t->w); }\n";
    for (code, sinks) in [
        // `show` has the sink that is reached.
        (
            "void f(std::shared_ptr<T> p) { run([p] { fill(p); }); show(p); }",
            1,
        ),
        (
            "void f(std::shared_ptr<T> p) { run([p] { fill(p); }); sink(p->v); }",
            1,
        ),
        (
            "void f(std::shared_ptr<T> p) { run([=] { fill(p); }); sink(p->w); }",
            0,
        ),
        (
            "void f(std::shared_ptr<T> p) { auto g = [q = p] { fill(q); }; sink(p->v); g(); }",
            0,
        ),
        (
            "void f(std::shared_ptr<T> p) { run([p] { p->v = src(); }); show(p); }",
            1,
        ),
        // Another lambda sees it as well.
        (
            "void f(std::shared_ptr<T> p) { run([&] { show(p); }); run([p] { fill(p); }); }",
            1,
        ),
        (
            "using P = char*;\nvoid f(P p) { run([p] { strcpy(p, src()); }); sink(p); }",
            1,
        ),
        ("void f(T t) { run([t] { fill(t); }); sink(t.v); }", 0),
    ] {
        let code = format!("{DECLS}{code}\n");
        let report = scan("cpp", &code);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            sinks,
            "{code}"
        );
    }
}

#[test]
fn a_cpp_object_that_two_functions_may_share_is_reported() {
    // It depends on the type whether the lambda has the same object or a copy.
    for body in [
        "void f(std::optional<T> o) {\n  run([o]{ sink(o->v); });\n  o->v = src();\n}",
        "void f(X<T> o) {\n  run([o]{ show(o); });\n  o->v = src();\n}",
        "void put(X& t) { t.v = src(); }\nvoid f(X o) {\n  run([o]{ show(o); });\n  put(o);\n}",
        "void f(X<T> o) {\n  run([o]() mutable { o->v = src(); });\n  sink(o->v);\n}",
        // The same for the variable of a loop.
        "void put(T *t) { t->v = src(); }\nvoid f(X l) {\n  for (T *o : l) put(o);\n  sink(l[0]->v);\n}",
    ] {
        let code = format!("struct T {{ std::string v; }};\n{body}\nvoid g() {{ sink(1); }}\n");
        let report = check("cpp", &code);
        assert!(gaps(&code, &report).contains(&"o".to_string()), "{code}");
    }
    // Nothing is written to it after the lambda has its copy, or it is known to be a copy.
    for body in [
        "void f(X<T> o) {\n  o->v = src();\n  run([o]{ use(1); });\n}",
        "void f(X<T> o) {\n  run([o]{ use(1); });\n  o = src();\n}",
        "void f(T o) {\n  run([o]{ use(1); });\n  o.v = src();\n}",
    ] {
        let code = format!("struct T {{ std::string v; }};\n{body}\nvoid g() {{ sink(1); }}\n");
        let report = check("cpp", &code);
        assert_eq!(gaps(&code, &report), Vec::<String>::new(), "{code}");
    }
}

#[test]
fn an_argument_that_the_body_gives_to_unknown_code_may_be_in_the_result() {
    for body in [
        "q := func(s string) string { var b B; b.Write(s); return b.String() }\nsink(q(src())) // reached",
        "q := func(s string) T { var t T; parse(s, &t); return t }\nsink(q(src())) // reached",
        "q := func(s string) string { var b B; b.Write(s); return b.String() }\nsink(q(\"a\"))",
        // A literal does not have the name of its result type.
        "q := func(s string) string { return string(s) }\nsink(q(src())) // reached",
        // Its result is used, which says nothing about where else the value went.
        "q := func(s string) string { var b B; if err := b.Write(s); err != nil { return \"\" }; return b.String() }\nsink(q(src())) // reached",
        "q := func(s string) string { var b B; err := enc(b, s); use(err); return b.String() }\nsink(q(src())) // reached",
        "q := func(r *R) string { var b B; if err := r.Write(b); err != nil { return \"\" }; return b.String() }\nsink(q(src())) // reached",
        // Arguments that share a parameter, or have none.
        "q := func(m string, a ...any) string { return format(m, a...) }\nsink(q(\"%s %s\", \"x\", src())) // reached",
        // What the function itself passes on.
        "q := func(s string) string { var b B; run(func() { b.Write(s) }); return b.String() }\nsink(q(src())) // reached",
        "q := func(s string) string { var b B; func(t string) { b.Write(t) }(s); return b.String() }\nsink(q(src())) // reached",
        // The key of an element that is written.
        "q := func(s string) []string { m := map[string]bool{}; m[s] = true; return keys(m) }\nsink(q(src())) // reached",
        "q := func(s string) []string { m := map[string]bool{}; m[clean(s)] = true; return keys(m) }\nsink(q(src()))",
        // A statement that is not followed.
        "q := func(s string) string { select { case <-done: return \"\"; default: return s } }\nsink(q(src())) // reached",
        "q := func(s string) string { select { case <-done: return \"\"; default: return \"a\" } }\nsink(q(src()))",
        // Nothing of the value is left behind.
        "q := func(s string) string { return clean(upper(s)) }\nsink(q(src()))",
        "q := func(s string) string { t := upper(s); use(t); return \"a\" }\nsink(q(src())) // reached",
        "q := func(s string) string { if len(s) > 2 { return \"a\" }; return \"b\" }\nsink(q(src()))",
        "q := func(s string) string { var b B; b.Write(clean(s)); return b.String() }\nsink(q(src()))",
        "q := func(s string) string { return table[s] }\nsink(q(src())) // reached",
        "q := func(s string) string { return table[s] }\nsink(q(\"a\"))",
        "q := func(s string) string { return table[clean(s)] }\nsink(q(src()))",
    ] {
        check_go(body);
    }
    check_cpp(
        "auto q = [](std::string s) { std::vector<std::string> v; v.push_back(s); return v; };\nsink(q(src())); // reached",
    );
    check_cpp("auto q = [&](auto s) { return table[s]; };\nsink(q(src())); // reached");
    check_python("q = lambda s: table[s]\nsink(q(src())) # reached");
    check_python("q = lambda s: table[1]\nsink(q(src()))");
    for (body, reached) in [
        ("return t[s]", true),
        ("m = {}\n    m[s] = 1\n    return m", true),
        ("return t[clean(s)]", false),
        ("o = []\n    add(o, v=s)\n    return o", true),
    ] {
        let mark = if reached { " # reached" } else { "" };
        check_python(&format!(
            "n = 0\ndef q(s):\n    nonlocal n\n    n += 1\n    {body}\nsink(q(src())){mark}"
        ));
    }
    check_python("q = lambda *a: \"\".join(a)\nsink(q(\"a\", src())) # reached");
    check_python("q = lambda *a: \"\".join(a)\nsink(q(\"a\", \"b\", src())) # reached");
    check_python("q = lambda **k: k[\"a\"]\nsink(q(a=src())) # reached");
    for body in [
        "auto q = [](std::string s) { T t(s); return t.v; };\nsink(q(src())); // reached",
        "auto q = [](std::string s) { T t(s, 1); return t.v; };\nsink(q(\"a\"));",
        "auto q = [](auto s) { std::map<std::string, int> m; m[s] = 1; return m; };\nsink(q(src())); // reached",
        "auto q = [](auto... a) { return cat(a...); };\nsink(q(src())); // reached",
        "auto q = [](auto... a) { return cat(a...); };\nsink(q(\"a\", src())); // reached",
        "auto q = []<class... A>(A&&... a) { return cat(std::forward<A>(a)...); };\nsink(q(\"a\", \"b\", src())); // reached",
        "auto q = [](auto s, auto... a) { return cat(a...); };\nsink(q(\"a\", \"b\", \"c\"));",
    ] {
        check_cpp(body);
    }
    // A call of a named function was never a guess, unless it has a variable of another function.
    check_python("def q(s):\n    log(s)\n    return \"a\"\nsink(q(src()))");
    check_python(
        "n = 0\ndef q(s):\n    nonlocal n\n    n += 1\n    b = B()\n    b.add(s)\n    return b.get()\nsink(q(src())) # reached",
    );
}

#[test]
fn python_and_cpp_functions_kept_outside_functions_are_called_by_name() {
    for body in [
        "g = lambda: src()\nsink(g()) # reached",
        "g = lambda: src()\ndef f():\n    sink(g()) # reached",
        "g = lambda x: x\nsink(g(\"a\"))",
        "g = lambda: clean(src())\nsink(g())",
        "g = lambda: src()\ndef f():\n    g = lambda: \"a\"\n    sink(g())",
    ] {
        check("python", body);
    }
    for body in [
        "auto g = [] { return src(); };\nvoid f() { sink(g()); } // reached",
        "auto g = [] { return \"a\"; };\nvoid f() { sink(g()); }",
        "auto g = [y = src()] { sink(y); }; // reached",
        "auto g = [y = src()] { sink(\"a\"); };",
        "void f(F g = [] { return src(); }) { sink(g()); } // reached",
        "void f(F g = [] { return \"a\"; }) { sink(g()); }",
        "void f() { auto h = [](F g = [] { return src(); }) { sink(g()); }; h(); } // reached",
        "void f() { auto h = [](S s = src()) { sink(s); }; h(); } // reached",
        "void f(S s = src()) { sink(s); } // reached",
        "void f(S s = clean(src()), S t = \"a\", int u[3]) { sink(s + t + u); }",
    ] {
        check("cpp", body);
    }
}

#[test]
fn a_python_lambda_of_another_file_is_called_by_its_name() {
    for (module, user) in [
        ("g = lambda: src()", "from m import g\nsink(g()) # reached"),
        ("g = lambda: src()", "from m import *\nsink(g()) # reached"),
        ("g = lambda: src()", "import m\nsink(m.g()) # reached"),
        (
            "g = lambda: src()\nh = g",
            "from m import h\nsink(h()) # reached",
        ),
        ("g = lambda s: 1", "from m import g\nsink(g(src()))"),
        (
            "g = lambda s: t[s]",
            "from m import g\nsink(g(src())) # reached",
        ),
        // It may be another function as well.
        (
            "g = other\nif x:\n    g = lambda s: 1",
            "from m import g\nsink(g(src())) # reached",
        ),
        // The name means something else here.
        (
            "g = lambda s: 1\ndef f(g):\n    return g(src())",
            "from m import f\nsink(f(x)) # reached",
        ),
    ] {
        let report = scan_files("python", &[("m.py", module), ("user.py", user)]);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(
            findings.len(),
            lines_with(user, "reached").len(),
            "{module}\n--\n{user}"
        );
    }
}

#[test]
fn a_python_class_body_runs_in_the_function_around_it() {
    for body in [
        "d = src()\nclass A:\n    sink(d) # reached\n    x = d\n    sink(x) # reached",
        "d = src()\nclass A:\n    x = clean(d)\n    sink(x)",
        "d = src()\nclass A(sink(d)): # reached\n    pass",
        "@reg(1)\nclass A:\n    if a:\n        x = src()\n        sink(x) # reached",
        // What a class defines is not visible in its functions, nor afterwards.
        "x = \"a\"\nclass A:\n    x = src()\n    def m(self): sink(x)\n    n = lambda self: sink(x)\nsink(x)",
        "x = src()\nclass A:\n    x = \"a\"\n    def m(self): sink(x) # reached\n    n = lambda self: sink(x) # reached\nsink(x) # reached",
        "d = \"a\"\nclass A:\n    def m(self): sink(d) # reached\nd = src()",
        "class A:\n    def m(self, p=src()): sink(p) # reached",
        "class A:\n    x = src()\n    class B:\n        sink(x)",
    ] {
        check_python(body);
    }
}

#[test]
fn an_inner_function_that_would_run_too_often_is_reported() {
    // Each run moves the value on by one variable.
    let program = |count: usize| {
        let mut code = String::from("def f(run):\n");
        for var in 0..=count {
            code += &format!("    v{var} = \"\"\n");
        }
        code += "    def shift():\n";
        for var in 0..=count {
            code += &format!("        nonlocal v{var}\n");
        }
        for var in (0..count).rev() {
            code += &format!("        v{} = v{var}\n", var + 1);
        }
        code + &format!("    run(shift)\n    v0 = src()\n    sink(v{count})")
    };
    let code = "LOCAL_FIXPOINT_BUDGET_EXCEEDED";
    let few = check("python", &format!("{} # reached\n", program(10)));
    assert_eq!(
        few["completeness"]["summary"]["degradation"][code],
        Value::Null
    );
    let many = check("python", &format!("{}\n", program(30)));
    assert_eq!(many["completeness"]["summary"]["degradation"][code], 1);
}

#[test]
fn a_value_that_another_function_may_see_before_it_is_replaced_is_reported() {
    let program = |body: &str| {
        let code = format!(
            "def f(reg, mid):\n    d = \"\"\n    def r():\n        sink(d)\n    reg(r)\n    \
             def w():\n        nonlocal d\n        {}\n    w()\n",
            body.replace('\n', "\n        ")
        );
        let report = check("python", &code);
        report["completeness"]["complete"].as_bool().unwrap()
    };
    assert!(!program("d = src()\nmid()\nd = \"\""));
    assert!(program("d = \"a\"\nmid()\nd = \"\""));
    assert!(program("e = src()\ne = \"\""));
}
