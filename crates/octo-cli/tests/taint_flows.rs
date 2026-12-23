//! End-to-end taint data-flow regression tests, driven through the `octoscanner` binary.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_flows_{}_{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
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

/// Outcome of one `scan` run: exit code plus the parsed JSON report.
struct Scan {
    code: i32,
    report: Value,
}

impl Scan {
    /// `(file name, start line)` of every finding.
    fn findings(&self) -> BTreeSet<(String, u64)> {
        self.report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let file = f["file"].as_str().unwrap();
                (
                    file.rsplit('/').next().unwrap().to_string(),
                    f["start_line"].as_u64().unwrap(),
                )
            })
            .collect()
    }
}

/// Far more than any scan here needs. A solver that no longer converges fails its test instead of
/// running on.
const SCAN_LIMIT: Duration = Duration::from_secs(60);

fn run(rules: &str, files: &[(&str, &str)], extra: &[&str]) -> std::process::Output {
    let dir = TempDir::new();
    let rules_path = dir.0.join("rules.yaml");
    fs::write(&rules_path, rules).unwrap();
    let src = dir.0.join("src");
    for (rel, content) in files {
        let p = src.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }
    let [stdout, stderr] = ["stdout", "stderr"].map(|name| dir.0.join(name));
    let mut child = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args(["scan", "--rules"])
        .arg(&rules_path)
        .args(extra)
        .arg(&src)
        .stdout(fs::File::create(&stdout).unwrap())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > SCAN_LIMIT {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the scan did not finish within {SCAN_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    std::process::Output {
        status,
        stdout: fs::read(&stdout).unwrap(),
        stderr: fs::read(&stderr).unwrap(),
    }
}

/// What `scan` prints.
fn render(rules: &str, files: &[(&str, &str)], extra: &[&str]) -> String {
    String::from_utf8(run(rules, files, extra).stdout).unwrap()
}

fn scan(rules: &str, files: &[(&str, &str)], extra: &[&str]) -> Scan {
    let out = run(rules, files, &[&["--format", "json"], extra].concat());
    let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    Scan {
        code: out.status.code().unwrap(),
        report,
    }
}

fn lines(file: &str, lines: &[u64]) -> BTreeSet<(String, u64)> {
    lines.iter().map(|&l| (file.to_string(), l)).collect()
}

/// A single taint rule with `sink(...)` as the sink and the given source/sanitizer patterns.
fn taint_rule(language: &str, sources: &[&str], sanitizers: &[&str], exact: bool) -> String {
    let clause = |name: &str, patterns: &[&str]| {
        if patterns.is_empty() {
            return String::new();
        }
        let items: String = patterns
            .iter()
            .map(|p| format!("      - pattern: '{p}'\n        exact: {exact}\n"))
            .collect();
        format!("    {name}:\n{items}")
    };
    format!(
        "rules:\n  - id: flow\n    languages: [{language}]\n    mode: taint\n    message: flow\n    \
         severity: ERROR\n{}{}    pattern-sinks:\n      - pattern: sink(...)\n",
        clause("pattern-sources", sources),
        clause("pattern-sanitizers", sanitizers),
    )
}

const PY_BASE_READS: &str = "\
def a(event):
    sink(event[\"a\"])
def b(event):
    sink(event.a)
def c(request):
    sink(request.args[\"a\"])
def d(argv):
    sink(argv[1])
def e(event):
    y = event[\"a\"]
    sink(y)
def g(event):
    sink(event.a.b[\"c\"])
def h(event):
    x = event[\"a\"].strip()
    sink(x)
def i(other):
    sink(other[\"a\"])
";

#[test]
fn python_reads_through_a_source_base_are_tainted() {
    for exact in [false, true] {
        let out = scan(
            &taint_rule("python", &["event", "request.args", "argv"], &[], exact),
            &[("a.py", PY_BASE_READS)],
            &[],
        );
        assert_eq!(
            out.findings(),
            lines("a.py", &[2, 4, 6, 8, 11, 13, 16]),
            "exact: {exact}"
        );
    }
}

#[test]
fn go_reads_through_a_source_base_are_tainted() {
    let code = "\
package m

func a(event map[string]string) {
	sink(event[\"a\"])
}
func b(event *E) {
	sink(event.a)
}
func c(r *R) {
	sink(r.Form[\"a\"])
}
func d(argv []string) {
	sink(argv[1])
}
func e(event map[string]string) {
	y := event[\"a\"]
	sink(y)
}
func f(event *E) {
	sink(event.a.b[0])
}
";
    for exact in [false, true] {
        let out = scan(
            &taint_rule("go", &["event", "r.Form", "argv"], &[], exact),
            &[("a.go", code)],
            &[],
        );
        assert_eq!(
            out.findings(),
            lines("a.go", &[4, 7, 10, 13, 17, 20]),
            "exact: {exact}"
        );
    }
}

const C_BASE_READS: &str = "\
void a(char **event) {
	sink(event[\"a\"]);
}
void b(struct E event) {
	sink(event.a);
}
void c(struct E *event) {
	sink(event->a);
}
void d(int argc, char **argv) {
	sink(argv[1]);
}
void e(char **argv) {
	char *y = argv[1];
	sink(y);
}
void f(char **argv) {
	sink(*argv);
}
void g(struct R r) {
	sink(r.Form[0]);
}
";

#[test]
fn c_and_cpp_reads_through_a_source_base_are_tainted() {
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        for exact in [false, true] {
            let out = scan(
                &taint_rule(language, &["event", "r.Form", "argv"], &[], exact),
                &[(file, C_BASE_READS)],
                &[],
            );
            assert_eq!(
                out.findings(),
                lines(file, &[2, 5, 8, 11, 15, 18, 21]),
                "{language} exact: {exact}"
            );
        }
    }
}

#[test]
fn sanitizer_on_a_base_cleans_reads_through_it() {
    let code = "\
def a(event):
    sink(event.safe)
def b(event):
    sink(event.safe[\"a\"])
def c(event):
    sink(event.other[\"a\"])
def d(event):
    y = event.safe.deep
    sink(y)
def e(event):
    sink(event)
def f(event):
    request = event
    sink(request.x)
def g(event):
    event.safe = 1
    sink(event[\"k\"])
";
    for exact in [false, true] {
        let out = scan(
            &taint_rule("python", &["event"], &["event.safe", "request"], exact),
            &[("a.py", code)],
            &[],
        );
        assert_eq!(
            out.findings(),
            lines("a.py", &[6, 11, 17]),
            "exact: {exact}"
        );
    }
}

#[test]
fn source_on_a_longer_chain_wins_over_sanitizer_on_its_base() {
    let code = "\
def a(request):
    sink(request.args[\"a\"])
def b(request):
    sink(request.other)
";
    let out = scan(
        &taint_rule("python", &["request.args"], &["request"], false),
        &[("a.py", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[2]));
}

#[test]
fn chains_over_non_variable_bases_keep_their_source() {
    let go = "\
package m

import \"os\"

func a() {
	x := os.Args[2]
	sink(x)
}
func b() {
	sink(os.Args[1:])
}
";
    let out = scan(
        &taint_rule("go", &["os.Args"], &[], false),
        &[("a.go", go)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.go", &[7, 10]));

    let cpp = "\
void a() {
	sink(cfg::args[1]);
}
void b() {
	sink(getR().data[0]);
}
";
    let out = scan(
        &taint_rule("cpp", &["cfg::args", "getR()"], &[], false),
        &[("a.cpp", cpp)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.cpp", &[2, 5]));
}

#[test]
fn loop_walking_a_field_chain_converges_without_degradation() {
    let code = "\
def last(b, n):
    while n:
        b = b.next
    return b

def clean(a):
    x = last(a, 3)
    sink(x)
    return src()
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &["--strict-complete"],
    );
    assert_eq!(out.findings(), BTreeSet::new());
    assert_eq!(out.code, 0, "{}", out.report["completeness"]);
}

#[test]
fn widened_field_chains_do_not_lose_taint() {
    let code = "\
def last(b, n):
    while n:
        b = b.next
    return b

def leftright(b, n):
    while n:
        if n > 1:
            b = b.left
        else:
            b = b.right
    return b

def show(b, n):
    while n:
        b = b.next
    sink(b.name)

def deep_field(a):
    a.next.next.next.next.evil = src()
    sink(last(a, 3).evil)

def whole(a):
    a.next = src()
    sink(last(a, 3))

def tree(a):
    a.left.right.left.evil = src()
    sink(leftright(a, 3).evil)

def into_sink(a):
    a.next.next.next.name = src()
    show(a, 3)
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[17, 21, 25, 29]));
    assert_eq!(
        out.report["completeness"]["summary"]["degradation"],
        serde_json::json!({})
    );
}

#[test]
fn acyclic_field_paths_past_the_depth_limit_are_still_reported() {
    let code = "\
def pick(p):
    return p.a.b.c.d

def g():
    sink(pick(src()))
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &["--max-shape-depth", "2"],
    );
    assert_eq!(out.findings(), lines("a.py", &[5]));
    assert_eq!(
        out.report["completeness"]["summary"]["degradation"],
        serde_json::json!({ "SHAPE_DEPTH_BUDGET_EXCEEDED": 1 })
    );
}

#[test]
fn go_writes_through_pointers_and_named_results_reach_the_caller() {
    let code = "\
package m

func fill(p *string) {
	*p = src()
}
func named() (out string) {
	out = src()
	return
}
func pair() (a string, err error) {
	a = src()
	return
}
func keep(p *string) {
	p = other(src())
}
func copyInto(dst *string, v string) {
	*dst = v
}
func a() {
	var x string
	fill(&x)
	sink(x)
}
func b() {
	sink(named())
}
func c() {
	v, _ := pair()
	sink(v)
}
func d() {
	var y string
	keep(&y)
	sink(y)
}
func e() {
	var z string
	copyInto(&z, src())
	sink(z)
}
";
    let out = scan(
        &taint_rule("go", &["src()"], &[], false),
        &[("a.go", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.go", &[23, 26, 30, 40]));
}

const C_OUT_PARAMS: &str = "\
void get(char **p) {
	*p = getenv(\"A\");
}
void fill(char *dst, const char *s) {
	strcpy(dst, s);
}
void read_line(char *dst) {
	fgets(dst, 64, stdin);
}
void forward(char **q) {
	get(q);
}
void local_only(char *s) {
	s = getenv(\"B\");
}
void a(void) {
	char *x;
	get(&x);
	sink(x);
}
void b(void) {
	char buf[64];
	fill(buf, getenv(\"C\"));
	sink(buf);
}
void c(void) {
	char buf[64];
	read_line(buf);
	sink(buf);
}
void d(void) {
	char *x;
	forward(&x);
	sink(x);
}
void e(void) {
	char y[8];
	local_only(y);
	sink(y);
}
";

#[test]
fn c_and_cpp_out_parameters_reach_the_caller() {
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        let out = scan(
            &taint_rule(language, &["getenv(...)", "fgets(...)"], &[], false),
            &[(file, C_OUT_PARAMS)],
            &[],
        );
        assert_eq!(out.findings(), lines(file, &[19, 24, 29, 34]), "{language}");
    }
}

#[test]
fn cpp_reference_out_parameters_reach_the_caller() {
    let code = "\
void get(char*& out) {
	out = getenv(\"A\");
}
void set(std::string &out, const char *v) {
	out = v;
}
void by_value(char* s) {
	s = getenv(\"B\");
}
void a() {
	char* x = nullptr;
	get(x);
	sink(x);
}
void b() {
	std::string s;
	set(s, getenv(\"C\"));
	sink(s);
}
void c() {
	char* y = nullptr;
	by_value(y);
	sink(y);
}
";
    let out = scan(
        &taint_rule("cpp", &["getenv(...)"], &[], false),
        &[("a.cpp", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.cpp", &[13, 18]));
}

impl Scan {
    /// `(file name, code, source text)` of every precision-tier gap, excluding the build
    /// metadata notices that do not come from a call or construct.
    fn gaps(&self, files: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        self.report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["class"] == "precision_tier_gap" && d["code"] != "MISSING_BUILD_METADATA")
            .map(|d| {
                let file = d["file"].as_str().unwrap();
                let name = file.rsplit('/').next().unwrap();
                let text = files.iter().find(|(f, _)| *f == name).unwrap().1;
                let start = d["start_byte"].as_u64().unwrap() as usize;
                let end = d["end_byte"].as_u64().unwrap() as usize;
                (name.to_string(), text[start..end].to_string())
            })
            .collect()
    }
}

const REPORT: &str = "--report-lost-taint";

fn gap_sites(file: &str, sites: &[&str]) -> BTreeSet<(String, String)> {
    sites
        .iter()
        .map(|s| (file.to_string(), s.to_string()))
        .collect()
}

#[test]
fn unresolved_calls_are_reported_only_when_taint_reaches_them() {
    let cases: [(&str, &str, &str, &[&str]); 4] = [
        (
            "python",
            "a.py",
            "\
def helper(value):
    mystery_param(value)

def a():
    x = src()
    mystery(x)
    helper(src())
    mystery_clean(\"a\")
    print(x)
    len(x)

def elsewhere():
    sink(1)
",
            &["mystery(x)", "mystery_param(value)"],
        ),
        (
            "go",
            "a.go",
            "\
package m

func helper(value string) {
	mysteryParam(value)
}

func a() {
	x := src()
	mystery(x)
	helper(src())
	mysteryClean(\"a\")
	println(len(x), string(x))
}

func elsewhere() {
	sink(1)
}
",
            &["mystery(x)", "mysteryParam(value)"],
        ),
        (
            "c",
            "a.c",
            "\
static void helper(const char *value) {
	mystery_param(value);
}

void a(void) {
	char *x = src();
	mystery(x);
	helper(src());
	mystery_clean(\"a\");
	printf(\"%d\", (int)strlen(x));
}

void elsewhere(void) {
	sink(1);
}
",
            &["mystery(x)", "mystery_param(value)"],
        ),
        (
            "cpp",
            "a.cpp",
            "\
static void helper(const char *value) {
	mystery_param(value);
}

void a() {
	std::string x = src();
	mystery(x);
	helper(src());
	mystery_clean(\"a\");
	printf(\"%s\", x.c_str());
}

void elsewhere() {
	sink(1);
}
",
            &["mystery(x)", "mystery_param(value)"],
        ),
    ];
    for (language, file, code, sites) in cases {
        let files = [(file, code)];
        let rules = taint_rule(language, &["src()"], &[], false);
        let out = scan(&rules, &files, &[REPORT]);
        assert_eq!(out.gaps(&files), gap_sites(file, sites), "{language}");
        assert_eq!(out.code, 0, "{language}: gaps alone keep the exit code");
        let strict = scan(&rules, &files, &["--strict-complete"]);
        assert_eq!(strict.code, 3, "{language}");
    }
}

#[test]
fn calls_matched_by_the_rule_are_not_unresolved_gaps() {
    let code = "\
def a():
    x = src()
    clean(x)
    sink(x)
    x.items.append(1)
    wrap.run(src())
";
    let files = [("a.py", code)];
    let out = scan(
        &taint_rule(
            "python",
            &["src()", "wrap.run(...)"],
            &["clean(...)"],
            false,
        ),
        &files,
        &[REPORT],
    );
    assert_eq!(out.findings(), lines("a.py", &[4]));
    assert_eq!(out.gaps(&files), gap_sites("a.py", &[]));
}

/// Each program loses a tainted value in a construct the engine does not model; the loss must be
/// reported at `site`, once, and leave the default exit code alone.
fn assert_lost_flow(language: &str, file: &str, code: &str, site: &str) {
    let files = [(file, code)];
    let rules = taint_rule(language, &["src()"], &[], false);
    let out = scan(&rules, &files, &[REPORT]);
    assert_eq!(out.findings(), BTreeSet::new(), "{code}");
    assert!(
        out.gaps(&files)
            .contains(&(file.to_string(), site.to_string())),
        "expected a gap at {site:?}, got {:?}\n{code}",
        out.gaps(&files)
    );
    assert_eq!(out.code, 0, "{code}");
    // The same code with a constant in place of the source loses nothing tainted.
    let clean = code.replacen("src()", "\"c\"", usize::MAX) + unused_source(language);
    let files = [(file, clean.as_str())];
    let out = scan(&rules, &files, &["--strict-complete"]);
    assert!(
        !out.gaps(&files)
            .iter()
            .any(|(_, s)| s == &site.replace("src()", "\"c\"")),
        "gap without taint: {:?}\n{clean}",
        out.gaps(&files)
    );
}

fn unused_source(language: &str) -> &'static str {
    match language {
        "python" => "\ndef unrelated():\n    return src()\n",
        "go" => "\nfunc unrelated() string {\n\treturn src()\n}\n",
        _ => "\nchar *unrelated(void) {\n\treturn src();\n}\n",
    }
}

#[test]
fn go_lost_flows_are_reported() {
    assert_lost_flow(
        "go",
        "a.go",
        "\
package m

func show(prefix string, rest ...string) {
	sink(rest[1])
}

func a() {
	show(\"x\", \"y\", src())
}
",
        "show(\"x\", \"y\", src())",
    );
    assert_lost_flow(
        "go",
        "a.go",
        "\
package m

var g string

func set() {
	g = src()
}

func use() {
	sink(g)
}
",
        "g = src()",
    );
}

#[test]
fn c_global_written_in_one_function_is_reported() {
    assert_lost_flow(
        "c",
        "a.c",
        "\
char *g;
void set(void) {
	g = src();
}
void use(void) {
	sink(g);
}
",
        "g = src()",
    );
    assert_lost_flow(
        "c",
        "a.c",
        "\
char g[64];
void set(void) {
	strcpy(g, src());
}
void use(void) {
	sink(g);
}
",
        "strcpy(g, src())",
    );
}

#[test]
fn cpp_lost_flows_are_reported() {
    assert_lost_flow(
        "cpp",
        "a.cpp",
        "\
void a() {
	try {
		throw src();
	} catch (const char* e) {
		sink(e);
	}
}
",
        "src()",
    );
    assert_lost_flow(
        "cpp",
        "a.cpp",
        "\
void a() {
	std::vector<std::string> v;
	v.push_back(src());
	sink(v[0]);
}
",
        "v.push_back(src())",
    );
}

#[test]
fn python_lost_flows_are_reported() {
    for (code, site) in [
        (
            "\
class E(Exception):
    pass

def a():
    try:
        raise E(src())
    except E as e:
        sink(e)
",
            "E(src())",
        ),
        (
            "\
def a():
    try:
        raise ValueError(src())
    except ValueError as e:
        sink(e)
",
            "ValueError(src())",
        ),
        (
            "\
def gen():
    yield src()

def a():
    for x in gen():
        sink(x)
",
            "yield src()",
        ),
        (
            "\
def f(*args):
    sink(args[1])

def a():
    f(\"a\", src())
",
            "f(\"a\", src())",
        ),
        (
            "\
def f(**kwargs):
    sink(kwargs[\"k\"])

def a():
    f(k=src())
",
            "f(k=src())",
        ),
        (
            "\
def f(a, b):
    sink(b)

def c():
    xs = [\"a\", src()]
    f(*xs)
",
            "f(*xs)",
        ),
        (
            "\
def a():
    x = src()
    def inner():
        sink(x)
    inner()
",
            "x",
        ),
        (
            "\
def a(x):
    def inner():
        sink(x)
    inner()

def b():
    a(src())
",
            "x",
        ),
        (
            "\
g = None

def set_it():
    global g
    g = src()

def use():
    sink(g)
",
            "g = src()",
        ),
        (
            "\
g = src()

def use():
    sink(g)
",
            "g",
        ),
    ] {
        assert_lost_flow("python", "a.py", code, site);
    }
}

#[test]
fn cpp_methods_on_inferred_objects_are_followed() {
    let code = "\
struct S {
	void run(const char* v) { sink(v); }
	const char* get() { return src(); }
};
void a() {
	auto u = S();
	u.run(src());
}
void b() {
	auto s = std::make_unique<S>();
	sink(s->get());
}
void c() {
	S* s = new S();
	s->run(src());
}
";
    let out = scan(
        &taint_rule("cpp", &["src()"], &[], false),
        &[("a.cpp", code)],
        &[REPORT],
    );
    assert_eq!(out.findings(), lines("a.cpp", &[2, 11]));
}

#[test]
fn lost_taint_follows_returns_fields_and_out_parameters_across_functions() {
    let python = "\
import h

class C:
    def __init__(self, v):
        self.v = v

    def go(self):
        mystery(self.v)

def fetch():
    return src()

def constant(x):
    return \"c\"

def walk(x, n):
    if n:
        return walk(x, n - 1)
    mystery_walk(x)

def a():
    C(src()).go()
    obj = C(src())
    obj.go()

def b():
    mystery_b(fetch())

def c():
    mystery_c(constant(src()))

def d():
    walk(src(), 3)

def e():
    safe = clean(src())
    mystery_e(safe)

def elsewhere():
    sink(1)
";
    let c = "\
void fill(char *out) {
	strcpy(out, src());
}
void a(void) {
	char buf[64];
	fill(buf);
	mystery(buf);
}
void elsewhere(void) {
	sink(1);
}
";
    let files = [("a.py", python), ("b.c", c)];
    let out = scan(
        &taint_rule("python, c", &["src()"], &["clean(...)"], false),
        &files,
        &[REPORT],
    );
    let mut expected = gap_sites(
        "a.py",
        &["mystery(self.v)", "mystery_walk(x)", "mystery_b(fetch())"],
    );
    expected.extend(gap_sites("b.c", &["mystery(buf)"]));
    assert_eq!(out.gaps(&files), expected);
}

#[test]
fn methods_of_string_literals_are_not_unresolved_gaps() {
    let code = "\
def a():
    x = src()
    sink(\"a{}\".format(x))

def b():
    sink(\", \".join([src()]))
";
    let files = [("a.py", code)];
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &files,
        &[REPORT],
    );
    assert_eq!(out.findings(), lines("a.py", &[3, 6]));
    assert_eq!(out.gaps(&files), BTreeSet::new());
}

/// Lost taint can only hide a finding when the program has somewhere for it to end up.
#[test]
fn lost_taint_is_reported_only_when_the_program_has_a_sink() {
    let rules = taint_rule("python", &["src()"], &[], false);
    let lossy = ("a.py", "def a():\n    mystery(src())\n");

    let out = scan(&rules, &[lossy], &["--strict-complete"]);
    assert_eq!(out.gaps(&[lossy]), BTreeSet::new());
    assert_eq!(out.code, 0);

    // A sink no source reaches still counts: the lost value may have been headed for it.
    let files = [lossy, ("b.py", "def b():\n    sink(1)\n")];
    let out = scan(&rules, &files, &["--strict-complete"]);
    assert_eq!(out.gaps(&files), gap_sites("a.py", &["mystery(src())"]));
    assert_eq!(out.code, 3);
}

#[test]
fn straight_line_field_paths_stay_exact() {
    let py = "\
def parents(n):
    sink(n.parent.parent.parent.name)
def keys(cfg):
    sink(cfg[\"a\"][\"b\"][\"c\"])
def m(x):
    x.id = src()
    parents(x)
    keys(x)
def parents_hit(n):
    sink(n.parent.parent.parent.name)
def keys_hit(cfg):
    sink(cfg[\"a\"][\"b\"][\"c\"])
def hit(x, y):
    x.parent.parent.parent.name = src()
    parents_hit(x)
    y[\"a\"][\"b\"][\"c\"] = src()
    keys_hit(y)
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", py)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[10, 12]));

    let go = "\
package m

func g(n *Node, m map[string]map[string]map[string]string) {
	sink(n.parent.parent.parent.name)
	sink(m[\"a\"][\"b\"][\"c\"])
}
func a(x *Node) {
	x.id = src()
	g(x, x)
}
";
    let out = scan(
        &taint_rule("go", &["src()"], &[], false),
        &[("a.go", go)],
        &[],
    );
    assert_eq!(out.findings(), BTreeSet::new());

    let c = "\
void g(struct node *n, char ***v) {
	sink(n->parent->parent->parent->name);
	sink(v[0][1][2]);
}
void a(struct node *x) {
	x->id = src();
	g(x, x);
}
";
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        let out = scan(
            &taint_rule(language, &["src()"], &[], false),
            &[(file, c)],
            &[],
        );
        assert_eq!(out.findings(), BTreeSet::new(), "{language}");
    }
}

#[test]
fn a_loop_keeps_the_field_read_after_the_walk() {
    let cases = [
        (
            "python",
            "a.py",
            "\
def g(n):
    while n:
        sink(n.cmd)
        n = n.next
def other(n):
    n.name = src()
    g(n)
",
            "\
def h(n):
    while n:
        sink(n.cmd)
        n = n.next
def deep(n):
    n.next.next.next.cmd = src()
    h(n)
",
            3,
        ),
        (
            "go",
            "a.go",
            "\
package m

func g(n *Node) {
	for n != nil {
		sink(n.cmd)
		n = n.next
	}
}
func other(n *Node) {
	n.name = src()
	g(n)
}
",
            "\
package m

func h(n *Node) {
	for n != nil {
		sink(n.cmd)
		n = n.next
	}
}
func deep(n *Node) {
	n.next.next.next.cmd = src()
	h(n)
}
",
            5,
        ),
        (
            "c",
            "a.c",
            "\
void g(struct node *n) {
	while (n) {
		sink(n->cmd);
		n = n->next;
	}
}
void other(struct node *n) {
	n->name = src();
	g(n);
}
",
            "\
void h(struct node *n) {
	while (n) {
		sink(n->cmd);
		n = n->next;
	}
}
void deep(struct node *n) {
	n->next->next->next->cmd = src();
	h(n);
}
",
            3,
        ),
        (
            "cpp",
            "a.cpp",
            "\
void g(Node *n) {
	while (n) {
		sink(n->cmd);
		n = n->next;
	}
}
void other(Node *n) {
	n->name = src();
	g(n);
}
",
            "\
void h(Node *n) {
	while (n) {
		sink(n->cmd);
		n = n->next;
	}
}
void deep(Node *n) {
	n->next->next->next->cmd = src();
	h(n);
}
",
            3,
        ),
    ];
    for (language, file, clean, tainted, line) in cases {
        let rule = taint_rule(language, &["src()"], &[], false);
        let out = scan(&rule, &[(file, clean)], &[]);
        assert_eq!(out.findings(), BTreeSet::new(), "{language}");
        assert_eq!(out.code, 0, "{language}: {}", out.report["completeness"]);
        assert_eq!(
            out.report["completeness"]["summary"]["degradation"],
            serde_json::json!({}),
            "{language}"
        );
        let out = scan(&rule, &[(file, tainted)], &[]);
        assert_eq!(out.findings(), lines(file, &[line]), "{language}");
        assert_eq!(
            out.report["completeness"]["summary"]["degradation"],
            serde_json::json!({}),
            "{language}"
        );
    }
}

#[test]
fn a_walk_by_recursion_or_over_several_fields_keeps_the_field_read_after_it() {
    let code = "\
def walk(n):
    if n:
        sink(n.cmd)
        walk(n.next)
def tree(n):
    if n:
        sink(n.cmd)
        tree(n.left)
        tree(n.right)
def even(n):
    sink(n.cmd)
    odd(n.a)
def odd(n):
    even(n.b)
def several(n, k):
    while n:
        sink(n.cmd)
        if k == 1:
            n = n.a
        elif k == 2:
            n = n.b
        elif k == 3:
            n = n.c
        elif k == 4:
            n = n.d
        elif k == 5:
            n = n.e
        else:
            n = n.f.g
def clean(n):
    n.name = src()
    walk(n)
    tree(n)
    even(n)
    several(n, 1)
def walk_hit(n):
    if n:
        sink(n.cmd)
        walk_hit(n.next)
def tree_hit(n):
    if n:
        sink(n.cmd)
        tree_hit(n.left)
        tree_hit(n.right)
def hit(n, m):
    n.next.next.next.cmd = src()
    walk_hit(n)
    m.left.right.right.cmd = src()
    tree_hit(m)
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &["--strict-complete"],
    );
    assert_eq!(out.findings(), lines("a.py", &[38, 42]));
    assert_eq!(
        out.report["completeness"]["summary"]["degradation"],
        serde_json::json!({})
    );
}

/// The shape of a generated parser: one loop over many cases, each moving a value between shared
/// variables. The solver has to settle the loop within its iteration budget.
#[test]
fn a_loop_over_many_cases_converges_within_the_iteration_budget() {
    const CASES: usize = 20;
    let mut code = String::from("package m\n\nfunc parse(p *P) {\n\tx := src()\n");
    for i in 0..CASES {
        code += &format!("\tv{i} := p.f{i}\n");
    }
    code += "\tfor p.more() {\n\t\tswitch p.tok() {\n";
    for i in 0..CASES {
        let from = (i + 1) % CASES;
        code += &format!("\t\tcase {i}:\n\t\t\tv{i} = v{from}\n");
    }
    code += "\t\t}\n\t}\n\tsink(x + v0)\n";
    let sink = code.lines().count() as u64;
    code += "}\n";
    let out = scan(
        &taint_rule("go", &["src()"], &[], false),
        &[("a.go", &code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.go", &[sink]));
    let degradation = &out.report["completeness"]["summary"]["degradation"];
    assert!(
        degradation.get("LOCAL_FIXPOINT_BUDGET_EXCEEDED").is_none(),
        "{degradation}"
    );
}

/// A loop or a recursion that can step to twelve fields finds twelve walks at once. Together they
/// must stay one walk over twelve fields, not overflow into "anything below the parameter".
#[test]
fn a_walk_over_many_fields_keeps_the_field_read_after_it() {
    let fields = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    let program = |tainted: &str| {
        let mut code = String::from("def loop(n, k):\n    while n:\n        sink(n.cmd)\n");
        code += "        if k == 0:\n            n = n.a\n";
        for f in &fields[1..] {
            code += &format!("        elif k == \"{f}\":\n            n = n.{f}\n");
        }
        code += "def recurse(n):\n    if n:\n        sink(n.cmd)\n";
        for f in fields {
            code += &format!("        recurse(n.{f})\n");
        }
        code + &format!("def main(n):\n    n.{tainted} = src()\n    loop(n, 1)\n    recurse(n)\n")
    };
    let rules = taint_rule("python", &["src()"], &[], false);
    let hits = |tainted: &str| {
        let out = scan(&rules, &[("a.py", &program(tainted))], &[]);
        assert_eq!(
            out.report["completeness"]["summary"]["degradation"],
            serde_json::json!({}),
            "{tainted}"
        );
        out.findings()
    };
    assert_eq!(hits("name"), BTreeSet::new());
    assert_eq!(hits("a.name"), BTreeSet::new());
    let in_recursion = 3 + 2 * fields.len() as u64 + 3;
    for tainted in ["cmd", "l.cmd", "a.l.f.a.cmd"] {
        assert_eq!(
            hits(tainted),
            lines("a.py", &[3, in_recursion]),
            "{tainted}"
        );
    }
}

/// A function that reaches its own sinks again through recursion keeps telling them apart: only
/// `y` is ever tainted here, and only the first sink reads it.
#[test]
fn recursion_does_not_mix_up_the_sinks_of_a_function() {
    let code = "\
def show(n):
    sink(name(n))
    sink(n.x)
def name(n):
    show(n.b.c)
    return n.y
def main(t):
    t.b.c.y = src()
    name(t)
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[2]));
}

/// Two nested loops. Each pass of the outer one moves `sources` sources along the chain `r` into
/// `s`, from which the inner loop hands them down `steps` variables, and moves the last source
/// along the chain `d` until it reaches `q`, which the inner loop passes to the sink. Every source
/// starts out in all variables of the inner loop when `known` is set, so that later passes bring
/// it only shorter traces.
fn nested_loops(sources: usize, steps: usize, known: bool) -> (String, u64) {
    let mut code = String::from("def f(c, p):\n");
    for i in 0..sources {
        code += &format!("    r{i} = src()\n    d{i} = 0\n");
    }
    let all: Vec<String> = (0..sources).map(|i| format!("r{i}")).collect();
    code += &format!("    q = p\n    s = 0\n    w = [{}]\n", all.join(", "));
    for _ in 0..12 {
        code += "    x = w\n    w = x\n";
    }
    for i in 0..=steps {
        code += &format!("    v{i} = {}\n", if known { "w" } else { "0" });
    }
    code += "    while c():\n        while c():\n            sink(q)\n";
    let sink = code.lines().count() as u64;
    code += &format!("            if c() == 0:\n                v{steps} = s\n");
    for i in 0..steps {
        code += &format!(
            "            elif c() == {i}:\n                v{i} = v{}\n",
            i + 1
        );
    }
    code += "        q = d0\n        s = r0\n";
    for i in 1..sources {
        code += &format!("        r{} = r{i}\n        d{} = d{i}\n", i - 1, i - 1);
    }
    code += &format!("        d{} = src()\n", sources - 1);
    (code, sink)
}

/// Settling the inner loop again on every pass of the outer one, or handing a better trace
/// through it, takes more visits than the iteration budget has. Neither may cut off taint that
/// is still on its way.
#[test]
fn nested_loops_do_not_cut_off_taint_that_arrives_late() {
    let rules = taint_rule("python", &["src()"], &[], false);
    for (sources, steps, known) in [(12, 9, false), (16, 20, true)] {
        let (code, sink) = nested_loops(sources, steps, known);
        let out = scan(&rules, &[("a.py", &code)], &[]);
        assert_eq!(out.findings(), lines("a.py", &[sink]), "known: {known}");
        let degradation = &out.report["completeness"]["summary"]["degradation"];
        assert!(
            degradation.get("LOCAL_FIXPOINT_BUDGET_EXCEEDED").is_none(),
            "known: {known}: {degradation}"
        );
    }
}

/// The shortest trace is shown also when the solver finds it last: here only once it has been
/// through the loop, after a longer one has already gone on to the sink.
#[test]
fn a_shorter_trace_found_later_reaches_the_code_after_a_loop() {
    let code = "\
def f(c):
    y = src()
    a = y
    b = a
    x = b
    while c():
        x = y
    z = x
    sink(z)
";
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[9]));
    let mut steps: Vec<u64> = out.report["findings"][0]["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["start_line"].as_u64().unwrap())
        .collect();
    steps.dedup();
    assert_eq!(steps, [2, 7, 8, 9]);
}

const NOT_CHECKED: &str = "Note: lost taint was not checked. Pass --report-lost-taint to report \
                           where tainted data leaves the analyzed code.";

#[test]
fn lost_taint_is_reported_on_request_and_a_default_scan_says_it_was_not_checked() {
    let code = "\
def a():
    x = src()
    mystery(x)
def b():
    sink(1)
";
    let files = [("a.py", code)];
    let rules = taint_rule("python", &["src()"], &[], false);
    let note = serde_json::json!({ "flag": "--report-lost-taint" });
    let gap = serde_json::json!({ "UNSUPPORTED_LANGUAGE_CONSTRUCT": 1 });

    let out = scan(&rules, &files, &[]);
    assert_eq!(out.code, 0);
    assert_eq!(out.report["completeness"]["complete"], true);
    assert_eq!(out.report["completeness"]["lost_taint_not_checked"], note);
    assert_eq!(
        out.report["completeness"]["summary"]["precision_gap"],
        serde_json::json!({})
    );

    for (flag, code) in [("--report-lost-taint", 0), ("--strict-complete", 3)] {
        let out = scan(&rules, &files, &[flag]);
        assert_eq!(out.code, code, "{flag}");
        assert_eq!(
            out.report["completeness"]["summary"]["precision_gap"], gap,
            "{flag}"
        );
        assert!(
            out.report["completeness"]
                .get("lost_taint_not_checked")
                .is_none(),
            "{flag}"
        );
    }

    // Said once however many rules needed it, in every format.
    let two = format!(
        "{rules}{}",
        rules
            .replace("rules:\n", "")
            .replace("id: flow", "id: flow2")
    );
    let text = render(&two, &files, &["--format", "text"]);
    assert_eq!(text, format!("{NOT_CHECKED}\n"));
    let sarif: Value = serde_json::from_str(&render(&two, &files, &["--format", "sarif"])).unwrap();
    let notes: Vec<&Value> = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["descriptor"]["id"] == "LOST_TAINT_NOT_CHECKED")
        .collect();
    assert_eq!(notes.len(), 1, "{sarif}");
    assert_eq!(notes[0]["level"], "note");
    assert!(
        notes[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("--report-lost-taint")
    );
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );

    // A rule without a sink in the scanned code would not have run the check.
    let no_sink = [("a.py", "def a():\n    mystery(src())\n")];
    let out = scan(&rules, &no_sink, &[]);
    assert!(
        out.report["completeness"]
            .get("lost_taint_not_checked")
            .is_none()
    );
    assert_eq!(render(&rules, &no_sink, &["--format", "text"]), "");
}

/// The solver and the lost-taint pass bind a call's arguments the same way: where the one
/// follows a value to a sink, the other reports it reaching an unresolved call.
#[test]
fn lost_taint_follows_values_wherever_a_finding_would() {
    let python = "\
def fill(out):
    out.x = src()
def positional():
    got = Box()
    fill(got)
    USE(got.x)
def keyword():
    got = Box()
    fill(out=got)
    USE(got.x)
class Box:
    def load(self):
        self.x = src()
    def put(self, value):
        self.x = value
    def __init__(self, value=None, into=None):
        self.x = value
        if into:
            into.x = src()
def receiver():
    got = Box()
    got.load()
    USE(got.x)
def keyword_to_receiver():
    got = Box()
    got.put(value=src())
    USE(got.x)
def constructed():
    USE(Box(src()).x)
def constructed_by_keyword():
    USE(Box(value=src()).x)
def constructor_out_keyword():
    got = Holder()
    Box(into=got)
    USE(got.x)
def container():
    got = []
    got.append(src())
    USE(got[0])
def container_keyword():
    got = {}
    got.update(a=src())
    USE(got)
";
    let go = "\
package m

func fill(out *Box) {
	out.x = src()
}
func give() string {
	return src()
}
func detached() {
	var got Box
	go fill(&got)
	USE(got.x)
}
func dropped() {
	var got string
	go give()
	USE(got)
}
";
    for (language, file, code, hits) in [
        (
            "python",
            "a.py",
            python,
            &[6, 10, 23, 27, 29, 31, 35, 39, 43][..],
        ),
        ("go", "a.go", go, &[12][..]),
    ] {
        let rules = taint_rule(language, &["src()"], &[], false);
        let solved = code.replace("USE(", "sink(");
        let out = scan(&rules, &[(file, &solved)], &[]);
        assert_eq!(out.findings(), lines(file, hits), "{language}");

        // A sink elsewhere keeps the lost-taint pass running.
        let sink = match language {
            "python" => "\ndef elsewhere():\n    sink(1)\n",
            _ => "\nfunc elsewhere() {\n\tsink(1)\n}\n",
        };
        let lost = code.replace("USE(", "unknown_fn(") + sink;
        let out = scan(&rules, &[(file, &lost)], &[REPORT]);
        let reported: BTreeSet<(String, u64)> = out.report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                let start = d["start_byte"].as_u64().unwrap() as usize;
                let line = lost[..start].lines().count() as u64;
                (
                    file.to_string(),
                    line + u64::from(lost[..start].ends_with('\n')),
                )
            })
            .filter(|(_, line)| hits.contains(line) || lost_line(&lost, *line))
            .collect();
        assert_eq!(reported, lines(file, hits), "{language}");
    }
}

/// Whether line `line` of `code` is one of the unresolved calls under test.
fn lost_line(code: &str, line: u64) -> bool {
    code.lines()
        .nth(line as usize - 1)
        .is_some_and(|l| l.contains("unknown_fn("))
}

#[test]
fn conversions_are_not_unresolved_calls_and_pass_taint_through() {
    let go = "\
package m

type Box struct{ v string }

func a() {
	x := src()
	sink([]byte(x))
	sink([]rune(x))
	sink(interface{}(x))
	sink([4]byte(x))
	sink(map[string]int(x))
	sink(chan int(x))
	sink(struct{ a string }(x))
	sink((*Box)(x))
	sink((*string)(x))
	sink((func(string))(x))
	sink(([]byte)(x))
}
func indirect(fn *func(string)) {
	(*fn)(src())
}
";
    let cpp = "\
struct Box { int v; };
void a() {
	auto x = src();
	sink(static_cast<int>(x));
	sink(dynamic_cast<Box *>(x));
	sink(const_cast<char *>(x));
	sink(reinterpret_cast<Box *>(x));
	sink(int(x));
	sink(unsigned(x));
	sink(std::size_t(x));
	sink(typeid(x));
	sink(noexcept(x));
}
void indirect(void (*fn)(int)) {
	(*fn)(src());
}
";
    for (language, file, code, sinks, indirect) in [
        ("go", "a.go", go, 7..18, "(*fn)(src())"),
        // The last line, `noexcept(x)`, depends on the type of `x` and not on its value.
        ("cpp", "a.cpp", cpp, 4..12, "(*fn)(src())"),
    ] {
        let files = [(file, code)];
        let out = scan(
            &taint_rule(language, &["src()"], &[], false),
            &files,
            &[REPORT],
        );
        assert_eq!(
            out.findings(),
            sinks.map(|line| (file.to_string(), line)).collect(),
            "{language}"
        );
        assert_eq!(out.gaps(&files), gap_sites(file, &[indirect]), "{language}");
    }
}

/// Calling an element of a composite literal calls something, unlike converting to its type.
#[test]
fn a_call_through_an_indexed_go_literal_is_not_a_conversion() {
    for call in [
        "[]func(string){g}[0](s)",
        "map[string]func(string){\"a\": g}[\"a\"](s)",
        "[1]func(string){g}[0](s)",
        "[...]func(string){g}[0](s)",
        "([]func(string){g})[0](s)",
    ] {
        let code = format!("package m\n\nfunc f() {{\n\ts := src()\n\t{call}\n}}\n");
        let files = [("a.go", code.as_str())];
        let out = scan(&taint_rule("go", &["src()"], &[], false), &files, &[REPORT]);
        assert_eq!(out.gaps(&files), gap_sites("a.go", &[call]), "{call}");
    }
}

/// `static_cast<W>(x)` builds a `W` from `x` like `W(x)` when `W` has a constructor.
#[test]
fn a_static_cast_to_a_class_runs_its_constructor() {
    let classes = "\
struct W { W(const char *x) { sink(x); } };
namespace n { struct V { V(const char *x) { sink(x); } }; }
template <class T> struct U { U(const char *x) { sink(x); } };
struct P { int v; };
";
    let rules = taint_rule("cpp", &["src()"], &[], false);
    for (call, hits) in [
        ("W(s)", &[1][..]),
        ("static_cast<W>(s)", &[1]),
        ("auto w = static_cast<const W>(s)", &[1]),
        ("static_cast<n::V>(s)", &[2]),
        ("static_cast<U<int>>(s)", &[3]),
    ] {
        let code = format!("{classes}void f() {{\n    const char *s = src();\n    {call};\n}}\n");
        let out = scan(&rules, &[("a.cpp", &code)], &[REPORT]);
        assert_eq!(out.findings(), lines("a.cpp", hits), "{call}");
    }
    // Other casts build nothing and only pass their value through.
    for target in ["P", "int", "W *", "W &", "W &&", "const char *"] {
        let code = format!(
            "{classes}void f() {{\n    auto s = src();\n    sink(static_cast<{target}>(s));\n}}\n"
        );
        let files = [("a.cpp", code.as_str())];
        let out = scan(&rules, &files, &[REPORT]);
        assert_eq!(out.findings(), lines("a.cpp", &[7]), "{target}");
        assert_eq!(out.gaps(&files), gap_sites("a.cpp", &[]), "{target}");
    }
}

/// A known limit: Semgrep also reports line 2.
#[test]
fn a_cpp_parameter_with_a_default_is_not_a_source() {
    let rules = "rules:
  - id: flow
    languages: [cpp]
    mode: taint
    message: flow
    severity: ERROR
    pattern-sources:
      - patterns:
          - pattern: |
              void $F($T $P) { ... }
          - focus-metavariable: $P
    pattern-sinks:
      - pattern: sink(...)
";
    let code = "void f(int a) { sink(a); }\nvoid g(int b = 1) { sink(b); }\n";
    let out = scan(rules, &[("a.cpp", code)], &[]);
    assert_eq!(out.findings(), lines("a.cpp", &[1]));
}

#[test]
fn a_parameter_can_be_a_source() {
    let cases = [
        (
            "python",
            "a.py",
            "def handler($EVENT, ...):\n  ...",
            "$EVENT",
            "\
def handler(event, context):
    sink(event)
    sink(event[\"a\"])
    sink(context)
def other(event):
    sink(event)
def handler(event: dict, context=None):
    sink(event)
def relay(value):
    sink(value)
def handler(event):
    relay(event)
",
            vec![2, 3, 8, 10],
        ),
        (
            "go",
            "a.go",
            "func handler($W http.ResponseWriter, $R *http.Request) {\n  ...\n}",
            "$R",
            "\
package m

import \"net/http\"

func handler(w http.ResponseWriter, r *http.Request) {
	sink(r)
	sink(r.URL.Path)
	sink(w)
}

func other(w http.ResponseWriter, r *http.Request) {
	sink(r)
}
",
            vec![6, 7],
        ),
        (
            "c",
            "a.c",
            "int main(int $C, char **$V) {\n  ...\n}",
            "$V",
            "\
int main(int argc, char **argv) {
    sink(argv);
    sink(argv[1]);
    sink(argc);
    return 0;
}
int other(int argc, char **argv) {
    sink(argv);
    return 0;
}
",
            vec![2, 3],
        ),
        (
            "cpp",
            "a.cpp",
            "int main(int $C, char **$V) {\n  ...\n}",
            "$V",
            "\
int main(int argc, char **argv) {
    sink(argv);
    sink(argv[1]);
    sink(argc);
    return 0;
}
",
            vec![2, 3],
        ),
    ];
    for (language, file, pattern, focus, code, sinks) in cases {
        let indented = pattern.replace('\n', "\n              ");
        let rules = format!(
            "rules:
  - id: flow
    languages: [{language}]
    mode: taint
    message: flow
    severity: ERROR
    pattern-sources:
      - patterns:
          - pattern: |
              {indented}
          - focus-metavariable: {focus}
    pattern-sinks:
      - pattern: sink(...)
"
        );
        let out = scan(&rules, &[(file, code)], &[]);
        assert_eq!(out.findings(), lines(file, &sinks), "{language}");
    }
}

/// Runs `write` on a tainted `s`, once inside one function and once in a helper that hands `s`
/// back, and returns whether `s` is still tainted afterwards in each. The lost-taint pass has to
/// agree with the findings.
fn still_tainted_after(language: &str, write: &str) -> [bool; 2] {
    let file = if language == "c" { "a.c" } else { "a.cpp" };
    let code = format!(
        "char *change(char *s, char *t, int n) {{ {write} return s; }}
void within(char *t, int n) {{ char *s = src(); {write} USE_1(s); }}
void across(char *t) {{ char *s = change(src(), t, 4); USE_2(s); }}
void elsewhere(void) {{ sink(1); }}
"
    );
    let rules = taint_rule(language, &["src()"], &["clean(...)"], false);
    let sinks = code.replace("USE_1", "sink").replace("USE_2", "sink");
    let found = scan(&rules, &[(file, &sinks)], &[]).findings();
    let found = [2, 3].map(|line| found.contains(&(file.to_string(), line)));

    let files = [(file, code.as_str())];
    let lost = scan(&rules, &files, &[REPORT]).gaps(&files);
    let lost =
        ["USE_1(s)", "USE_2(s)"].map(|call| lost.contains(&(file.to_string(), call.to_string())));
    assert_eq!(lost, found, "lost taint in {language}: {write}");
    found
}

#[test]
fn a_write_to_part_of_a_buffer_keeps_the_taint_of_the_rest() {
    for language in ["c", "cpp"] {
        for write in [
            // Past the start, whatever the function.
            "strcpy(s + 3, t);",
            "stpcpy(s + strlen(s), t);",
            "sprintf(s + 3, \"%s\", t);",
            "snprintf(s + 3, n, \"%s\", t);",
            "strcpy((char *)(s + n), \"x\");",
            "strcpy(&s[3], t);",
            "memcpy(s + 3, t, 4);",
            "memmove(s + 3, t, n);",
            // From the start, without replacing what comes after.
            "memcpy(s, t, 4);",
            "memmove(s, t, n);",
            "strncpy(s, t, n);",
            "stpncpy(s, t, n);",
            "strcat(s, t);",
            "strncat(s, t, n);",
            // One of the strings a pointer to pointers leads to.
            "strcpy(*(char **)s, t);",
            "strcpy(*(char **)s, \"x\");",
            "strcpy(**(char ***)s, t);",
            // Behind a cast there may be a larger object than the string that is written.
            "strcpy((char *)s, t);",
            "sprintf((char *)&s, \"x\");",
            // Only one of the two is written.
            "strcpy(n ? s : t, t);",
        ] {
            let kept = still_tainted_after(language, write);
            assert_eq!(kept, [true, true], "{language}: {write}");
        }
    }
}

#[test]
fn a_write_of_the_whole_buffer_removes_its_taint() {
    for language in ["c", "cpp"] {
        for write in [
            "strcpy(s, t);",
            "strcpy(s, \"x\");",
            "stpcpy(s, t);",
            "sprintf(s, \"%d\", 1);",
            "snprintf(s, n, \"%s\", t);",
            "strcpy(s, t); strcpy(s + 1, t);",
            "s = t;",
            "s = clean(s);",
        ] {
            let kept = still_tainted_after(language, write);
            assert_eq!(kept, [false, false], "{language}: {write}");
        }
    }
}

/// Scans `code` twice, with `USE` as the sink and as an unresolved call, and returns the lines
/// where the taint arrives. The lost-taint pass has to agree with the findings.
fn lines_reached(language: &str, code: &str) -> BTreeSet<u64> {
    let file = if language == "c" { "a.c" } else { "a.cpp" };
    let rules = taint_rule(language, &["src()"], &[], false);
    let found = scan(&rules, &[(file, &code.replace("USE", "sink"))], &[]).findings();
    let found: BTreeSet<u64> = found.into_iter().map(|(_, line)| line).collect();

    let code = format!("{code}void elsewhere(void) {{ sink(1); }}\n");
    let out = scan(&rules, &[(file, &code)], &[REPORT]);
    let gaps = out.report["completeness"]["diagnostics"]
        .as_array()
        .unwrap();
    let starts = gaps
        .iter()
        .map(|d| d["start_byte"].as_u64().unwrap() as usize);
    let lost: BTreeSet<u64> = starts
        .filter(|&start| code[start..].starts_with("USE("))
        .map(|start| code[..start].matches('\n').count() as u64 + 1)
        .collect();
    assert_eq!(lost, found, "lost taint in {language}: {code}");
    found
}

#[test]
fn a_write_through_a_moved_pointer_keeps_what_is_before_it() {
    for language in ["c", "cpp"] {
        for moves in [
            "s += strlen(s);",
            "s = s + n;",
            "s = stpcpy(s, t);",
            "s = strchr(s, 0);",
            "while (*s) s++;",
            "while (*s++) ; s--;",
            "if (n) s += n;",
            "char *end = s + n; s = end;",
            "*s++ = '.';",
            "advance(&s);",
            "for (int i = 0; i < n; i++) { strcpy(s, \",\"); s++; }",
        ] {
            let code = format!(
                "void put(char *s, char *t, int n) {{ strcpy(s, t); {moves} strcpy(s, \"x\"); }}
void across(void) {{ char b[99]; put(b, src(), 3); USE(b); }}
void within(char *t, int n) {{ char *s = src(); {moves} strcpy(s, \"x\"); USE(s - 3); }}
"
            );
            let reached = lines_reached(language, &code);
            assert_eq!(reached, BTreeSet::from([2, 3]), "{language}: {moves}");
        }
        // Places that other code can move.
        let code = "\
struct C { char *p; };
char *g;
void add(struct C *c, char *t, int n) { strcpy(c->p, t); c->p += n; strcpy(c->p, \"x\"); }
void field(struct C c) { add(&c, src(), 3); USE(c.p - 3); }
void global(int n) { g = src(); g += n; strcpy(g, \"x\"); USE(g - 3); }
void moved_elsewhere(void) { g = src(); advance(); strcpy(g, \"x\"); USE(g - 3); }
void next(char **a) { a = src(); strcpy(*a++, \"x\"); USE(*a); }
void inside(void) { char *s = src(); char *e = s + 3; strcpy(e, \"x\"); USE(e - 3); }
";
        let reached = lines_reached(language, code);
        assert_eq!(reached, BTreeSet::from([4, 5, 6, 7, 8]), "{language}");
    }
}

/// A C++ function can move a pointer it is passed by reference.
#[test]
fn a_cpp_reference_can_move_a_pointer() {
    let code = "\
void append(char *&p, char *t) { strcpy(p, t); p += strlen(t); }
void put(char *s, char *t) { append(s, t); strcpy(s, \"x\"); }
void across(void) { char b[9]; put(b, src()); USE(b); }
void elsewhere_defined(char *t) { char *s = src(); obj.append(s, t); strcpy(s, \"x\"); USE(s - 3); }
void alias(void) { char *s = src(); char *&r = s; r += 3; strcpy(s, \"x\"); USE(s - 3); }
void an_array_stays(char *t) { char b[9]; append(b, src()); strcpy(b, \"x\"); USE(b); }
void constructed(char *t) { char *s = src(); Appender a(s, t); strcpy(s, \"x\"); USE(s - 3); }
void braces(void) { char *s = src(); char *&r{s}; r += 3; strcpy(s, \"x\"); USE(s - 3); }
void parens(void) { char *s = src(); char *&r(s); r += 3; strcpy(s, \"x\"); USE(s - 3); }
void library(char *t) { char *s = src(); std::puts(s); strcpy(s, \"x\"); USE(s); }
";
    assert_eq!(
        lines_reached("cpp", code),
        BTreeSet::from([3, 4, 5, 7, 8, 9])
    );
}

/// Buffers that stay where they are are still replaced.
#[test]
fn a_write_to_an_array_or_an_unchanged_pointer_replaces_the_value() {
    let code = "\
void array(void) { char b[9] = \"\"; strcpy(b, src()); strcpy(b, \"x\"); USE(b); }
void listed(void) { char b[9] = {0}; strcpy(b, src()); strcpy(b, \"x\"); USE(b); }
void allocated(void) { char *p = malloc(9); strcpy(p, src()); strcpy(p, \"x\"); USE(p); }
void assigned(void) { char *p; p = (char *)malloc(9); strcpy(p, src()); strcpy(p, \"x\"); USE(p); }
void other_moves(char *t) { char b[9]; strcpy(b, src()); t++; strcpy(b, \"x\"); USE(b); }
";
    // The lost-taint pass keeps what a function ever wrote to its caller's buffer.
    let across = "\
void put(char *s, char *t) { strcpy(s, t); strcpy(s, \"x\"); }
void across(void) { char b[9]; put(b, src()); sink(b); }
";
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        assert_eq!(lines_reached(language, code), BTreeSet::new(), "{language}");
        let rules = taint_rule(language, &["src()"], &[], false);
        let found = scan(&rules, &[(file, across)], &[]).findings();
        assert_eq!(found, BTreeSet::new(), "{language}");
    }
}

/// `x += y` holds both values, and `x++` still holds that of `x`.
#[test]
fn a_compound_assignment_keeps_the_taint_of_its_target() {
    let operators = ["+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="];
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        let rules = taint_rule(language, &["src()"], &[], false);
        let mut code = String::from("struct S { int f; int a[4]; };\n");
        for op in operators {
            code += &format!("void a(int y) {{ int x = src(); x {op} y; sink(x); }}\n");
            code += &format!("void b(int x) {{ x {op} src(); sink(x); }}\n");
            code += &format!("void c(int y) {{ int x = src(); sink(x {op} y); }}\n");
            code += &format!(
                "void d(struct S *s, int y) {{ s->f = src(); s->f {op} y; sink(s->f); }}\n"
            );
            code +=
                &format!("void e(int *a, int y) {{ a[1] = src(); a[2] {op} y; sink(a[1]); }}\n");
        }
        for step in ["x++", "++x", "x--", "--x"] {
            code += &format!("void a(void) {{ int x = src(); {step}; sink(x); }}\n");
            code += &format!("void b(void) {{ int x = src(); sink({step}); }}\n");
            code += &format!("void c(void) {{ int x = src(); int y = {step}; sink(y); }}\n");
        }
        code += "void d(struct S *s) { s->f = src(); sink(s->f++); }\n";
        code += "void e(void) { char *p = src(); int c = *p++; sink(c); }\n";
        code += "void f(void) { char *p = src(); int c = (*p)++; sink(c); }\n";
        let expected = code
            .lines()
            .zip(1..)
            .filter(|(line, _)| line.contains("sink("));
        let expected = expected
            .map(|(_, number)| (file.to_string(), number))
            .collect();
        assert_eq!(
            scan(&rules, &[(file, &code)], &[]).findings(),
            expected,
            "{language}"
        );
    }
    let code = "void a(void) {\n    std::string s = src();\n    s += \"x\";\n    sink(s);\n}\n";
    let out = scan(
        &taint_rule("cpp", &["src()"], &[], false),
        &[("a.cpp", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.cpp", &[4]));
}

/// A function that fills a buffer with a rule's source works like one that copies into it.
#[test]
fn a_source_read_into_part_of_a_buffer_keeps_the_taint_of_the_rest() {
    for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
        let rules = taint_rule(
            language,
            &["src()", "fgets(...)", "recv(...)", "scanf(...)"],
            &[],
            false,
        );
        for (read, sources) in [
            ("fgets(s + 3, 9, stdin);", 2),
            ("recv(0, s + 3, 9, 0);", 2),
            ("recv(0, s, 9, 0);", 2),
            ("scanf(\"%s\", s + 3);", 2),
            ("fgets(s, 9, stdin);", 1),
            // `%c` writes one character, and the format is not looked at.
            ("scanf(\"%c\", s);", 2),
        ] {
            let code = format!(
                "char *change(char *s) {{ {read} return s; }}
void within(void) {{ char *s = src(); {read} sink(s); }}
void across(void) {{ char *s = change(src()); sink(s); }}
"
            );
            let out = scan(&rules, &[(file, &code)], &[]);
            // One finding per sink, whose trace names every source that reaches it.
            for finding in out.report["findings"].as_array().unwrap() {
                let trace = finding["trace"].as_array().unwrap();
                let count = trace.iter().filter(|step| step["kind"] == "source").count();
                assert_eq!(count, sources, "{language}: {read}");
            }
            assert_eq!(out.findings(), lines(file, &[2, 3]), "{language}: {read}");
        }
    }
}

/// Whether `sink(value)` is a finding, with a tainted `x` and `p`, and when `value` is computed by
/// a helper from the same parameters.
fn tainted_value(language: &str, value: &str) -> [bool; 2] {
    let file = if language == "c" { "a.c" } else { "a.cpp" };
    let code = format!(
        "struct S {{ int a; char b[4]; }};
int pick(int x, int *p, int z) {{ return {value}; }}
void within(int z) {{ int x = src(); int *p = src(); sink({value}); }}
void across(int z) {{ sink(pick(src(), src(), z)); }}
"
    );
    let rules = taint_rule(language, &["src()"], &[], false);
    let found = scan(&rules, &[(file, &code)], &[]).findings();
    [3, 4].map(|line| found.contains(&(file.to_string(), line)))
}

#[test]
fn a_value_that_depends_only_on_a_type_is_not_tainted() {
    let shared = [
        "sizeof(x)",
        "sizeof x",
        "sizeof(*p)",
        "sizeof(src())",
        "z * sizeof(p[0])",
        "sizeof(int[sizeof(x)])",
        "alignof(x)",
        "__alignof__(x)",
    ];
    let c = [
        "_Alignof(x)",
        "_Alignof(int[x])",
        "_Generic(x, int: z, default: 0)",
        "__builtin_types_compatible_p(typeof(x), int)",
    ];
    let cpp = [
        "noexcept(x)",
        "noexcept(src())",
        "typeid(x)",
        "typeid(p)",
        "typeid(*p).name()",
    ];
    for (language, only) in [("c", &c[..]), ("cpp", &cpp[..])] {
        for value in shared.iter().chain(only) {
            let found = tainted_value(language, value);
            assert_eq!(found, [false, false], "{language}: {value}");
        }
    }
}

#[test]
fn a_value_that_depends_on_more_than_a_type_stays_tainted() {
    let shared = [
        "x",
        "sizeof(x) + x",
        "x * sizeof(int)",
        "p[sizeof(z)]",
        // The size of a variable-length array is computed from its bounds.
        "sizeof(int[x])",
        "sizeof(int[4][x])",
    ];
    let c = ["_Generic(z, int: x, default: 0)"];
    // The type an object has at run time, which its declaration does not tell.
    let cpp = ["typeid(*(Base *)p)"];
    for (language, only) in [("c", &c[..]), ("cpp", &cpp[..])] {
        for value in shared.iter().chain(only) {
            let found = tainted_value(language, value);
            assert_eq!(found, [true, true], "{language}: {value}");
        }
    }
}

/// An operand that is not evaluated runs no sink and calls nothing, and its parts stay separate
/// from the tainted values next to it.
#[test]
fn rules_match_in_and_around_an_operand_that_is_not_evaluated() {
    let focused = |sink: &str| {
        format!(
            "patterns:
          - pattern: {sink}
          - focus-metavariable: $X"
        )
    };
    let plain = |pattern: &str| format!("pattern: {pattern}");
    for (source, sink, line, found) in [
        ("src()", plain("sink(...)"), "z = sizeof(sink(x));", false),
        (
            "src()",
            plain("sink(...)"),
            "sink(sizeof(mystery(x)));",
            false,
        ),
        ("y", plain("sink(...)"), "sink(sizeof(y));", false),
        ("sizeof($A)", plain("sink(...)"), "sink(sizeof(z));", true),
        (
            "src()",
            focused("copy($A, $B, $X)"),
            "copy(z, z, sizeof(x));",
            false,
        ),
        (
            "src()",
            focused("copy($A, $B, $X)"),
            "copy(z, z, x * sizeof(z));",
            true,
        ),
        ("src()", focused("sizeof($X)"), "z = sizeof(x);", false),
        ("src()", focused("sizeof($X)"), "z = x + sizeof(z);", false),
    ] {
        for (language, file) in [("c", "a.c"), ("cpp", "a.cpp")] {
            let rules = format!(
                "rules:
  - id: flow
    languages: [{language}]
    mode: taint
    message: flow
    severity: ERROR
    pattern-sources:
      - pattern: {source}
    pattern-sinks:
      - {sink}
"
            );
            let code =
                format!("int f(int z) {{\n    int x = src();\n    {line}\n    sink(0); }}\n");
            let files = [(file, code.as_str())];
            let out = scan(&rules, &files, &[REPORT]);
            let expected = if found {
                lines(file, &[3])
            } else {
                lines(file, &[])
            };
            assert_eq!(out.findings(), expected, "{language}: {source}, {line}");
            assert_eq!(out.gaps(&files), gap_sites(file, &[]), "{language}: {line}");
        }
    }
}

/// `unsafe.Sizeof` and its two siblings are known by the package they are imported from, not by
/// how a call is spelled.
#[test]
fn go_type_properties_are_not_tainted() {
    let code = "\
package m

import (
	\"unsafe\"
	u \"unsafe\"
)

type Box struct{ v int }

func (b Box) Sizeof(x int) int { return b.v }

func size(x int) uintptr {
	return unsafe.Sizeof(x)
}
func same(x int) int {
	return x + int(unsafe.Sizeof(x))
}
func a() {
	x := src()
	b := Box{v: src()}
	sink(unsafe.Sizeof(x))
	sink(unsafe.Alignof(x))
	sink(unsafe.Offsetof(b.v))
	sink(u.Sizeof(x))
	sink(size(x))
	sink(same(x))
	sink(b.Sizeof(1))
	sink(other.Sizeof(x))
}
func shadowed() {
	unsafe := Box{v: src()}
	sink(unsafe.Sizeof(1))
}
";
    // Without the import, `unsafe` is some other name that the file does not explain.
    let elsewhere = "\
package m

func c() {
	sink(unsafe.Sizeof(src()))
}
";
    let files = [("a.go", code), ("b.go", elsewhere)];
    let out = scan(&taint_rule("go", &["src()"], &[], false), &files, &[REPORT]);
    let mut expected = lines("a.go", &[26, 27, 28, 32]);
    expected.extend(lines("b.go", &[4]));
    assert_eq!(out.findings(), expected);
    let mut lost = gap_sites("a.go", &["other.Sizeof(x)"]);
    lost.extend(gap_sites("b.go", &["unsafe.Sizeof(src())"]));
    assert_eq!(out.gaps(&files), lost);
}

/// The functions a buffer is handed to in the array tests, and one that hands on clean text.
const ARRAY_HELPERS: &str = "\
void put(char *s, char *t) { strcpy(s, t); }
void put_array(char s[], char *t) { strcpy(s, t); }
void put_row(char s[][9], char *t) { strcpy(s[0], t); }
void put_row_pointer(char (*s)[9], char *t) { strcpy(s[0], t); }
void put_string(char **s, char *t) { s[0] = t; }
void put_string_array(char *s[], char *t) { s[0] = t; }
";

/// An array decays to a pointer when it is passed on, however it was declared.
#[test]
fn an_array_reaches_a_pointer_parameter_however_it_is_declared() {
    let calls = [
        "char b[9]; put(b, src()); sink(b);",
        "char b[9] = \"\"; put(b, src()); sink(b);",
        "char b[] = \"text\"; put(b, src()); sink(b);",
        "char b[9] = {0}; put(b, src()); sink(b);",
        "char b[9] = {}; put(b, src()); sink(b);",
        "static char b[9] = \"\"; put(b, src()); sink(b);",
        "char a[9] = \"\", b[9] = \"\"; put(b, src()); sink(b);",
        "for (char b[9] = \"\";;) { put(b, src()); sink(b); }",
        "char b[9] = \"\"; put_array(b, src()); sink(b);",
        "char *b = malloc(9); put_array(b, src()); sink(b);",
        "char b[3][9]; put_row(b, src()); sink(b[0]);",
        "char b[3][9] = {}; put_row(b, src()); sink(b[0]);",
        "char b[3][9] = {}; put_row_pointer(b, src()); sink(b[0]);",
        "char b[3][9] = {}; put(b[1], src()); sink(b[1]);",
        "char *b[3]; put_string(b, src()); sink(b[0]);",
        "char *b[3] = {}; put_string(b, src()); sink(b[0]);",
        "char *b[3] = {}; put_string_array(b, src()); sink(b[0]);",
    ];
    let cpp_only = ["char b[9]{}; put(b, src()); sink(b);"];
    let caller = |i: usize, call: &str| {
        let clean = call.replace("src()", "\"x\"");
        format!("void tainted{i}(void) {{ {call} }}\nvoid clean{i}(void) {{ {clean} }}\n")
    };
    for (language, ext, extra) in [("c", "c", &[][..]), ("cpp", "cpp", &cpp_only)] {
        let calls = calls.iter().chain(extra);
        let callers: String = calls
            .clone()
            .enumerate()
            .map(|(i, c)| caller(i, c))
            .collect();
        // Every second line passes a source on, the line after it does the same with clean text.
        let tainted = |first: u64| -> Vec<u64> {
            (0..calls.clone().count() as u64)
                .map(|i| first + 2 * i)
                .collect()
        };
        let rules = taint_rule(language, &["src()"], &[], false);

        let within = format!("{ARRAY_HELPERS}{callers}");
        let found = scan(&rules, &[(&format!("a.{ext}"), &within)], &[]).findings();
        assert_eq!(
            found,
            lines(&format!("a.{ext}"), &tainted(7)),
            "{language}, one file"
        );

        let [main, helpers] = ["main", "helpers"].map(|name| format!("{name}.{ext}"));
        let found = scan(&rules, &[(&main, &callers), (&helpers, ARRAY_HELPERS)], &[]).findings();
        assert_eq!(found, lines(&main, &tainted(1)), "{language}, two files");
    }
}

/// The type of an array still picks the overload, and an array of objects is still destroyed.
#[test]
fn an_initialized_cpp_array_keeps_its_element_type() {
    let code = "\
void out(char c) { sink(c); }
void out(char *s) { puts(s); }
void only_pointer(void) { char b[9] = \"\"; strcpy(b, src()); out(b); }
struct Guard { char *p; ~Guard() { sink(p); } };
struct Listed { char *p; ~Listed() { sink(p); } };
struct Pointed { char *p; ~Pointed() { sink(p); } };
void objects(void) { Guard g[2]; g->p = src(); }
void listed_objects(void) { Listed g[2] = {}; g->p = src(); }
void pointers(void) { Pointed *g[2] = {}; g[0] = src(); }
";
    let out = scan(
        &taint_rule("cpp", &["src()"], &[], false),
        &[("a.cpp", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.cpp", &[4, 5]));
}

/// `= delete` and `= default` are not empty bodies: the call goes to another function, or to one
/// that the compiler writes.
#[test]
fn a_cpp_function_without_a_body_is_not_an_empty_one() {
    let code = "\
struct Path : Base { char *text() = delete; };
void deleted(Path p) { p = src(); sink(p.Base::text()); }
struct Copied { char *p; Copied() = default; Copied(const Copied &o) = default; };
void defaulted(void) { Copied a; a = src(); Copied b(a); sink(b); }
struct Empty { char *text() { return \"x\"; } };
void empty(Empty p) { p = src(); sink(p.text()); }
";
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let found = scan(&rules, &[("a.cpp", code)], &[]).findings();
    assert_eq!(found, lines("a.cpp", &[2, 4]));
}
