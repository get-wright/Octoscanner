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

    /// How many sites the report counts under an incomplete-analysis code.
    fn gap_count(&self, code: &str) -> usize {
        let summary = self.report["completeness"]["summary"].as_object().unwrap();
        let of_class = summary.values().filter_map(|class| class[code].as_u64());
        of_class.sum::<u64>() as usize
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

/// Which parameters unknown code gets is all that counts, however many of their fields it gets.
#[test]
fn many_fields_handed_to_unknown_code_exceed_no_limit() {
    let copies: String = (0..30)
        .map(|i| format!("    box.f{i} = p.f{i}\n"))
        .collect();
    let code = format!(
        "\
def g(p, box):
    sink(src())
    keep(p, box)

def keep(p, box):
{copies}    unknown.keep(box)
"
    );
    let out = scan(
        &taint_rule("python", &["src()"], &[], false),
        &[("a.py", &code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.py", &[2]));
    assert_eq!(out.gap_count("SHAPE_DEPTH_BUDGET_EXCEEDED"), 0);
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
fn each_channel_operation_of_a_go_select_is_reported_once() {
    let code = "\
package m

func f(c, e chan string) {
	select {
	case v := <-c:
		use(v)
	case e <- \"a\":
		<-e
	case <-get(c):
	default:
	}
	select {}
}
";
    let rules = taint_rule("go", &["src()"], &[], false);
    let files = [("a.go", code)];
    let out = scan(&rules, &files, &[]);
    assert_eq!(
        out.gaps(&files),
        gap_sites("a.go", &["<-c", "e <- \"a\"", "<-e", "<-get(c)"])
    );
    assert_eq!(out.gap_count("UNSUPPORTED_LANGUAGE_CONSTRUCT"), 4);
}

#[test]
fn a_go_select_that_does_not_parse_may_run_no_case() {
    let rules = taint_rule("go", &["src()"], &[], false);
    for cases in [")", "case <-c\n\tcase <-c:\n\t\td = \"ok\""] {
        let code = format!(
            "package m\n\nfunc f() {{\n\td := src()\n\tselect {{\n\t{cases}\n\t}}\n\tsink(d)\n}}\n"
        );
        let sink = code.lines().position(|line| line == "\tsink(d)").unwrap() as u64 + 1;
        let out = scan(&rules, &[("a.go", &code)], &[]);
        assert_eq!(out.findings(), lines("a.go", &[sink]), "{code}");
        assert_eq!(out.gap_count("SYNTAX_PARSE_ERROR"), 1, "{code}");
    }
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

/// Unlike the flows below, these are reported whether or not tainted data is lost there.
#[test]
fn python_statements_that_are_not_followed_are_reported() {
    // A `finally` this deep is not lowered once for each way to get there.
    let deep = "\
def f():
    x = \"\"
    try:
        pass
    finally:
        try:
            pass
        finally:
            try:
                pass
            finally:
                try:
                    try:
                        x = src()
                        g()
                        x = \"\"
                    finally:
                        pass
                    x = \"\"
                except E:
                    sink(x)
";
    // What is written through one name is not seen through the other.
    let second_name = "a = b = {}\na['k'] = src()\nsink(b['k'])\n";
    for (code, start) in [(deep, "finally:"), (second_name, "a = b = {}")] {
        let files = [("a.py", code)];
        let out = scan(&taint_rule("python", &["src()"], &[], false), &files, &[]);
        assert_eq!(out.findings(), BTreeSet::new(), "{code}");
        let gaps = out.gaps(&files);
        let is_reported = gaps.iter().any(|(_, site)| site.starts_with(start));
        assert!(is_reported, "{gaps:?}\n{code}");
    }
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
g = None

def set_it(v):
    global g
    g = v

def use():
    sink(g)

set_it(src())
",
            "g = v",
        ),
        // The variable hides the function of the module.
        (
            "\
def handler(x):
    sink(x)

def f(handler):
    handler(src())
",
            "handler(src())",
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

/// The way through a function that calls itself, or through two that call each other, is shown like
/// the way through any other function: a call back into the recursion adds nothing to a flow that
/// is there without it.
#[test]
fn a_trace_through_a_recursion_shows_every_step() {
    // Each `BACK` stands for the call that closes a cycle.
    let python = "\
def run(a):
    sink(a)
def hit(a):
    sink(a)
def walk(p):
    BACK1(p)
    run(p)
def even(p):
    odd(p)
def odd(p):
    BACK2(p)
    hit(p)
def last(p):
    BACK3(p)
    return p
def main():
    walk(src())
    even(src())
    sink(last(src()))
";
    let go = "\
package p
func run(a string) { sink(a) }
func hit(a string) { sink(a) }
func walk(p string) { BACK1(p); run(p) }
func even(p string) { odd(p) }
func odd(p string) { BACK2(p); hit(p) }
func last(p string) string { BACK3(p); return p }
func main() { walk(src()); even(src()); sink(last(src())) }
";
    let c = "\
void run(char *a) { sink(a); }
void hit(char *a) { sink(a); }
void walk(char *p) { BACK1(p); run(p); }
void odd(char *p);
void even(char *p) { odd(p); }
void odd(char *p) { BACK2(p); hit(p); }
char *last(char *p) { BACK3(p); return p; }
int main(void) { walk(src()); even(src()); sink(last(src())); }
";
    for (language, file, code) in [
        ("python", "a.py", python),
        ("go", "a.go", go),
        ("c", "a.c", c),
        ("cpp", "a.cc", c),
    ] {
        let rules = taint_rule(language, &["src()"], &[], false);
        let findings = |back: [&str; 3]| {
            let mut code = code.to_string();
            for (i, name) in back.into_iter().enumerate() {
                code = code.replace(&format!("BACK{}", i + 1), name);
            }
            scan(&rules, &[(file, &code)], &[]).report["findings"].clone()
        };
        let straight = findings(["skip"; 3]);
        let steps = |finding: &Value| finding["trace"].as_array().unwrap().len();
        let lengths: Vec<usize> = straight.as_array().unwrap().iter().map(steps).collect();
        assert_eq!(lengths.len(), 3, "{language}: {straight}");
        assert!(lengths.iter().all(|&n| n > 4), "{language}: {straight}");
        assert_eq!(findings(["walk", "even", "last"]), straight, "{language}");
    }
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

/// Seven functions that call each other in a ring, one of which puts the result into a list: every
/// time around adds a level. The callers stand before the functions that they call.
#[test]
fn a_ring_of_calls_that_nests_its_result_settles() {
    let mut code: String = (0..6)
        .map(|i| format!("def f{i}(p):\n    return f{}(p)\n", i + 1))
        .collect();
    code += "def f6(p):\n    if p.stop:\n        return p\n    l = [0]\n    l[0] = f0(p)\n    return l\n";
    code += "def main():\n    r = f0(src())\n    sink(r[0][0])\n    sink(1)\n";
    let rules = taint_rule("python", &["src()"], &[], false);
    let out = scan(&rules, &[("a.py", &code)], &[]);
    let last = code.lines().count() as u64;
    assert_eq!(out.findings(), lines("a.py", &[last - 1]));
    assert_eq!(out.gap_count("SCC_FIXPOINT_BUDGET_EXCEEDED"), 0);
}

/// `g` reads too many fields to tell them apart, so the sink gets "anything below" `n.p`. The
/// recursion walks to it over any number of `e`, which must become one path.
#[test]
fn a_recursion_to_anything_below_a_field_settles_at_once() {
    let mut code = String::from("def g(n):\n    x = 1\n");
    for i in 0..20 {
        code += &format!("    if n.k == {i}:\n        x = n.g{i}\n");
    }
    code += "    sink(x)\ndef f(n):\n    g(n.p)\n    f(n.e)\n";
    code += "def main(n):\n    n.e.e.p.g1 = src()\n    f(n)\n";
    let sink = 2 + 2 * 20 + 1;
    let rules = taint_rule("python", &["src()"], &[], false);
    let rounds = ["--max-scc-rounds", "5"];
    let out = scan(&rules, &[("a.py", &code)], &rounds);
    assert_eq!(out.findings(), lines("a.py", &[sink]));
    assert_eq!(out.gap_count("SCC_FIXPOINT_BUDGET_EXCEEDED"), 0);
    let beside = code.replace("n.e.e.p.g1", "n.e.e.q.g1");
    let out = scan(&rules, &[("a.py", &beside)], &rounds);
    assert_eq!(out.findings(), BTreeSet::new());
}

/// Joining two values with fields as deep as allowed cuts nothing off.
#[test]
fn a_field_at_the_depth_limit_is_not_reported_as_too_deep() {
    let program = |field: &str| {
        format!(
            "def main(x, c):\n    x.{field} = src()\n    if c:\n        x.n = 1\n    sink(x.{field})\n    sink(x.a.b.c.d.e.f.g.i)\n"
        )
    };
    let rules = taint_rule("python", &["src()"], &[], false);
    let scan = |field| scan(&rules, &[("a.py", &program(field))], &[]);
    let at_limit = scan("a.b.c.d.e.f.g.h");
    assert_eq!(at_limit.findings(), lines("a.py", &[5]));
    assert_eq!(at_limit.gap_count("SHAPE_DEPTH_BUDGET_EXCEEDED"), 0);
    let deeper = scan("a.b.c.d.e.f.g.h.i");
    assert!(deeper.findings().is_superset(&lines("a.py", &[5])));
    assert_eq!(deeper.gap_count("SHAPE_DEPTH_BUDGET_EXCEEDED"), 1);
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

#[test]
fn taint_stored_in_an_imported_python_module_is_reported_as_lost() {
    for import in ["import m\n", "from m import box as m\n"] {
        let code = format!("def f():\n    {import}    m.text = src()\n    m.show()\nsink(1)\n");
        let files = [
            ("a.py", code.as_str()),
            ("m.py", "def show():\n    sink(text)\n"),
        ];
        let out = scan(
            &taint_rule("python", &["src()"], &[], false),
            &files,
            &[REPORT],
        );
        assert_ne!(
            out.report["completeness"]["summary"]["precision_gap"],
            serde_json::json!({}),
            "{import}"
        );
    }
}

#[test]
fn a_python_condition_with_a_missing_operand_does_not_end_the_scan() {
    let whole = "sink(src())\n";
    let deep = format!("from m import g\nx = {}(p := b)\n", "a or ".repeat(400));
    for broken in [
        "from m import g\nx = a and and b\n",
        "def f(a, b):\n    x = (p := a) and and b\n",
        "def f(a, b):\n    if (p := a) and and b:\n        pass\n",
        "from m import g\nassert not\n",
        &deep,
    ] {
        let out = scan(
            &taint_rule("python", &["src()"], &[], false),
            &[("a.py", broken), ("b.py", whole)],
            &[],
        );
        let findings = out.report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{broken}");
    }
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
func filled() {
	var whole, part, other Box
	outside(src(), &whole)
	outside(src(), &part.x)
	USE(whole.x)
	USE(part.x)
	USE(other.x)
	var result string
	outside(func() string { return src() }, &result)
	USE(result)
}
func through(to *string, from string) {
	*to = \"ok\"
	outside(from, &to)
}
func caller() {
	var got string
	through(&got, src())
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
        ("go", "a.go", go, &[12, 23, 24, 28, 37][..]),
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

/// `code` in every way in which `language` can name a C library function, which is marked by `@`.
fn spellings(language: &str, code: &str) -> Vec<String> {
    let prefixes: &[&str] = match language {
        "cpp" if code.contains('@') => &["", "std::", "::", "::std::"],
        _ => &[""],
    };
    let spelled = prefixes.iter().map(|prefix| code.replace('@', prefix));
    spelled.collect()
}

#[test]
fn a_write_to_part_of_a_buffer_keeps_the_taint_of_the_rest() {
    for language in ["c", "cpp"] {
        for write in [
            // Past the start, whatever the function.
            "@strcpy(s + 3, t);",
            "@stpcpy(s + strlen(s), t);",
            "@sprintf(s + 3, \"%s\", t);",
            "@snprintf(s + 3, n, \"%s\", t);",
            "@strcpy((char *)(s + n), \"x\");",
            "@strcpy(&s[3], t);",
            "@memcpy(s + 3, t, 4);",
            "@memmove(s + 3, t, n);",
            // From the start, without replacing what comes after.
            "@memcpy(s, t, 4);",
            "@memmove(s, t, n);",
            "@strncpy(s, t, n);",
            "@stpncpy(s, t, n);",
            "@strcat(s, t);",
            "@strncat(s, t, n);",
            // One of the strings a pointer to pointers leads to.
            "@strcpy(*(char **)s, t);",
            "@strcpy(*(char **)s, \"x\");",
            "@strcpy(**(char ***)s, t);",
            // Behind a cast there may be a larger object than the string that is written.
            "@strcpy((char *)s, t);",
            "@sprintf((char *)&s, \"x\");",
            // Only one of the two is written.
            "@strcpy(n ? s : t, t);",
        ] {
            for write in spellings(language, write) {
                let kept = still_tainted_after(language, &write);
                assert_eq!(kept, [true, true], "{language}: {write}");
            }
        }
    }
}

#[test]
fn a_write_of_the_whole_buffer_removes_its_taint() {
    for language in ["c", "cpp"] {
        for write in [
            "@strcpy(s, t);",
            "@strcpy(s, \"x\");",
            "@stpcpy(s, t);",
            "@sprintf(s, \"%d\", 1);",
            "@snprintf(s, n, \"%s\", t);",
            "@strcpy(s, t); @strcpy(s + 1, t);",
            "s = t;",
            "s = clean(s);",
        ] {
            for write in spellings(language, write) {
                let kept = still_tainted_after(language, &write);
                assert_eq!(kept, [false, false], "{language}: {write}");
            }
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

/// The name of a library function stands for what that function does, which takes the value of a
/// pointer, in every spelling. A function of the project that does the same changes nothing.
#[test]
fn a_call_named_like_a_library_function_leaves_the_pointer() {
    let main = "\
void plain(void) { char *s = src(); ::puts(s); ::sprintf(s, \"x\"); USE(s); }
void copy(void) { char *s = src(); ::puts(s); ::strcpy(s, \"x\"); USE(s); }
void twice(char *b) { ::sprintf(b, \"%s\", src()); ::sprintf(b, \"x\"); USE(b); }
void index(char *q) { char *s = src(); *(q + ::strlen(s)) = 0; ::sprintf(s, \"x\"); USE(s); }
void size(void) { char *s = src(); char d[::strlen(s) + 1]; ::sprintf(s, \"x\"); USE(s); }
void inner(void) { char *s = src(); auto n = [=] { return ::strlen(s); }(); ::sprintf(s, \"x\"); USE(s); }
void g(void) { sink(1); }
";
    let own = "int puts(char *text) { return 0; }\n";
    let stub = "int puts(const char *text) { return 0; }\n";
    let rules = taint_rule("cpp", &["src()"], &[], false);
    for spelling in ["", "::", "std::", "::std::"] {
        let main = main.replace("::", spelling);
        for (main, stub) in [
            (main.clone(), ""),
            (main.clone(), stub),
            (format!("{own}{main}"), ""),
            (format!("namespace n {{\n{own}{main}}}\n"), ""),
        ] {
            let found = main.replace("USE", "sink");
            let files = [("a.cpp", found.as_str()), ("stub.cpp", stub)];
            let found = scan(&rules, &files, &[]).findings();
            assert_eq!(found, BTreeSet::new(), "{main}{stub}");
            let files = [("a.cpp", main.as_str()), ("stub.cpp", stub)];
            let mut lost = scan(&rules, &files, &[REPORT]).gaps(&files);
            lost.retain(|(_, code)| code.starts_with("USE"));
            assert_eq!(lost, gap_sites("a.cpp", &[]), "{main}{stub}");
        }
    }
}

/// An overload for a type of the project does not keep what a buffer held.
#[test]
fn an_overload_for_something_else_leaves_the_library_function() {
    let code = "\
struct Text { char *name; };
void strcpy(Text &to, const char *s) {}
void f(void) { char b[9]; b[0] = src(); strcpy(b, \"x\"); USE(b); }
";
    assert_eq!(lines_reached("cpp", code), BTreeSet::new());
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
        let readers = spellings(language, "@fgets(...) @recv(...) @scanf(...)");
        let mut patterns: Vec<&str> = readers.iter().flat_map(|r| r.split(' ')).collect();
        patterns.push("src()");
        let rules = taint_rule(language, &patterns, &[], false);
        for (read, sources) in [
            ("@fgets(s + 3, 9, stdin);", 2),
            ("@recv(0, s + 3, 9, 0);", 2),
            ("@recv(0, s, 9, 0);", 2),
            ("@scanf(\"%s\", s + 3);", 2),
            ("@fgets(s, 9, stdin);", 1),
            // `%c` writes one character, and the format is not looked at.
            ("@scanf(\"%c\", s);", 2),
        ] {
            for read in spellings(language, read) {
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
}

/// A rule that names a library function as a source is believed, wherever the call goes: a function
/// of the project with that name often wraps or replaces it, and one in a test may not even be
/// part of the same program.
#[test]
fn a_source_with_the_name_of_a_library_function_always_fills_its_buffer() {
    let main = "void f(int fd) {
  char b[9];
  CALL(fd, b, 9);
  USE(b);
}
void g(void) { sink(1); }
";
    let own = |body: &str| format!("int recv(int fd, char *b, int n) {{ {body} }}\n");
    for own in [
        String::new(),
        own("return 0;"),
        own("return real(fd, b, n);"),
        own("while (n--) b[n] = next(fd); return 1;"),
        format!("#ifndef HAVE_RECV\n{}#endif\n", own("return 0;")),
    ] {
        for (language, main_file, own_file, calls) in [
            ("c", "a.c", "stub.c", &["recv"][..]),
            ("cpp", "a.cpp", "stub.cpp", &["recv", "::recv"]),
        ] {
            for call in calls {
                let rules = taint_rule(language, &[&format!("{call}(...)")], &[], false);
                let main = main.replace("CALL", call);
                let found = main.replace("USE", "sink");
                let files = [(main_file, found.as_str()), (own_file, own.as_str())];
                let found = scan(&rules, &files, &[]).findings();
                assert_eq!(found, lines(main_file, &[4]), "{language}: {call}: {own}");

                let files = [(main_file, main.as_str()), (own_file, own.as_str())];
                let lost = scan(&rules, &files, &[REPORT]).gaps(&files);
                let expected = (main_file.to_string(), "USE(b)".to_string());
                assert!(lost.contains(&expected), "{language}: {call}: {own}");
            }
        }
    }
}

/// So does one whose parameters are not understood.
#[test]
fn a_source_fills_its_buffer_whatever_the_parameters_look_like() {
    let main = "void f(int fd) { char b[9]; recv(fd, b, 9); sink(b); }\n";
    for (language, main_file, own_file) in [("c", "a.c", "b.c"), ("cpp", "a.cpp", "b.cpp")] {
        let rules = taint_rule(language, &["recv(...)"], &[], false);
        for head in [
            "int recv(int, char *b, int n)",
            "int recv(UNUSED(int fd), char *b, int n)",
            "int recv(int fd, char *b __attribute__((nonnull)), int n)",
            "int recv(int fd, char *b UNUSED, int n)",
            "int recv(fd, b, n) int fd; char *b; int n;",
            "int recv(int fd, char *b, int n)\n#ifdef A\n{ b[0] = 1; return 0; }\n#else\n",
            "int recv(int fd, char *b, int n)\n#ifdef A\n{ return 0; }\n#endif\n",
        ] {
            let own = format!("{head} {{ b[0] = 1; return 0; }}\n");
            let files = [(main_file, main), (own_file, own.as_str())];
            let found = scan(&rules, &files, &[]).findings();
            assert_eq!(found, lines(main_file, &[1]), "{language}: {own}");
        }
    }
}

/// An overload that wraps the library function takes something else in front of the buffer, and a
/// method can be named with or without its object.
#[test]
fn a_wrapper_with_the_name_of_a_library_function_fills_its_buffer() {
    let code = "\
struct Sock { int fd; };
int recv(Sock &s, char *b, int n) { return ::recv(s.fd, b, n, 0); }
void f(Sock &s) { char b[9]; recv(s, b, 9); USE(b); }
struct Reader {
  int recv(int *seen, char *b, int n) { b[0] = 0; return 0; }
  int peek(int *seen, char *b, int n);
  void run() { char b[9]; int seen = 0; recv(&seen, b, 9); USE(b); }
};
struct Guarded {
  int recv(int *seen, char *b, int n) try { b[0] = 0; return 0; } catch (...) { return 1; }
  void run() { char b[9]; int seen = 0; recv(&seen, b, 9); USE(b); }
};
struct Fixed {
  static int recv(int *seen, char *b, int n) { b[0] = 0; return 0; }
  void run() { char b[9]; int seen = 0; recv(&seen, b, 9); USE(b); }
};
struct Spelled {
  int recv(int *seen, char *b, int n) { b[0] = 0; return 0; }
  void run() { char b[9]; int seen = 0; this->recv(&seen, b, 9); USE(b); }
};
void g() { sink(1); }
";
    let rules = taint_rule("cpp", &["recv(...)", "this->recv(...)"], &[], false);
    let found = scan(&rules, &[("a.cpp", &code.replace("USE", "sink"))], &[]).findings();
    assert_eq!(found, lines("a.cpp", &[3, 7, 11, 15, 19]));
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

/// Functions that write their second argument into the buffer that is their first, for each way to
/// declare such a parameter.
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

/// Arrays of a class, and of the library types whose construction is followed, keep the taint of
/// their initializer when they are passed on, however the parameter is written.
#[test]
fn an_initialized_cpp_array_of_objects_reaches_every_kind_of_array_parameter() {
    let kinds = [
        (
            "struct Item { char *name; int n; };\n",
            "Item",
            "{ { src(), 1 }, { 0, 2 } }",
            "[0].name",
        ),
        (
            "struct Made { char *name; Made(char *s) : name(s) {} };\n",
            "Made",
            "{ src(), 0 }",
            "[0].name",
        ),
        ("", "std::string", "{ src(), \"b\" }", "[0]"),
    ];
    let parameters = [
        "T *a",
        "T a[]",
        "T a[2]",
        "const T a[]",
        "const T *a",
        "T (&a)[2]",
    ];
    let rules = taint_rule("cpp", &["src()"], &[], false);
    for (class, ty, tainted, element) in kinds {
        for parameter in parameters {
            let parameter = parameter.replace('T', ty);
            let clean = tainted.replace("src()", "0");
            for init in [format!("= {tainted}"), tainted.to_string()] {
                let code = format!(
                    "{class}void show({parameter}, int n) {{ sink(a{element}); }}\n\
                     void quiet({parameter}, int n) {{ sink(a{element}); }}\n\
                     void f() {{ {ty} items[2] {init}; show(items, 2); }}\n\
                     void g() {{ {ty} items[2] = {clean}; quiet(items, 2); }}\n"
                );
                let line = if class.is_empty() { 1 } else { 2 };
                let found = scan(&rules, &[("a.cpp", &code)], &[]).findings();
                assert_eq!(found, lines("a.cpp", &[line]), "{code}");
            }
        }
    }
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

/// Functions that a source file sees through an `#include`: one only looks something up, one
/// writes to its argument, one has a sink of its own.
const HEADER_FUNCTIONS: &str = "\
struct rec { char *name; };
static struct { struct rec *r; } table[64];
static inline struct rec *rec_get(unsigned long key) { return table[(key >> 4) & 63].r; }
static inline void put(char *d, char *s) { strcpy(d, s); }
static inline void run(char *s) { sink(s); }
";

/// Uses of them, after whatever `#include` line the test needs.
const HEADER_USES: &str = "\
void lookup(void) { char *line = src(); struct rec *r = rec_get((unsigned long)line); sink(r->name); }
void copies(void) { char b[99] = \"\"; put(b, src()); sink(b); }
void copies_clean(void) { char b[99] = \"\"; put(b, \"x\"); sink(b); }
void runs(void) { run(src()); }
void runs_clean(void) { run(\"x\"); }
";

/// Scans `files` in C and C++. `.c` in their names becomes the extension of the language.
fn scan_c_family(files: &[(&str, &str)], extra: &[&str]) -> [(&'static str, Scan); 2] {
    [("c", ".c"), ("cpp", ".cpp")].map(|(language, ext)| {
        let renamed: Vec<(String, &str)> = files
            .iter()
            .map(|(path, text)| match path.strip_suffix(".c") {
                Some(stem) => (format!("{stem}{ext}"), *text),
                None => (path.to_string(), *text),
            })
            .collect();
        let renamed: Vec<(&str, &str)> = renamed.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        let rules = taint_rule(language, &["src()"], &[], false);
        (language, scan(&rules, &renamed, extra))
    })
}

/// `findings()` without the extension, which differs between C and C++.
fn places(out: &Scan) -> BTreeSet<(String, u64)> {
    let stem = |file: String| file.rsplit_once('.').unwrap().0.to_string();
    out.findings()
        .into_iter()
        .map(|(file, line)| (stem(file), line))
        .collect()
}

/// `static` functions belong to every file that includes their header, also when the include
/// could not be found and the header is one of the scanned files.
#[test]
fn functions_of_a_header_that_was_not_found_are_used() {
    for include in [
        r#""inc/map.h""#,
        r#""../inc/map.h""#,
        "<inc/map.h>",
        "<map.h>",
    ] {
        let main = format!("#include {include}\n{HEADER_USES}");
        let files = [
            ("deps/lib/inc/map.h", HEADER_FUNCTIONS),
            ("deps/lib/src/app/main.c", &main),
        ];
        for (language, out) in scan_c_family(&files, &[]) {
            let expected = [("main".to_string(), 3), ("map".to_string(), 5)];
            assert_eq!(
                places(&out),
                BTreeSet::from(expected),
                "{language}: {include}"
            );
        }
    }
}

/// `pick` as a header may define it: it returns its argument, or it does not.
const PASSES: &str = "static inline char *pick(char *s) { return s; }\n";
const DROPS: &str = "static inline char *pick(char *s) { return \"x\"; }\n";
const PICK: &str = "void f(void) { sink(pick(src())); }\n";

/// Lines of `src/main.c` with a finding, per language. The file starts with `include`.
fn main_lines(include: &str, headers: &[(&str, &str)]) -> [(&'static str, Vec<u64>); 2] {
    let main = format!("{include}\n{PICK}");
    let files = [headers, &[("src/main.c", &main)]].concat();
    scan_c_family(&files, &[]).map(|(language, out)| {
        let found = places(&out).into_iter();
        let main = found.filter(|(file, _)| file == "main");
        (language, main.map(|(_, line)| line).collect())
    })
}

/// Which headers an unresolved include reaches. An unknown `pick` passes its argument on, so the
/// finding is absent only where a body was used and every body drops the value.
#[test]
fn an_include_that_was_not_found_reaches_every_header_its_path_may_mean() {
    let include = "#include \"lib/pick.h\"";
    let cases: &[(&str, Files, bool)] = &[
        // Only a path that ends in the written one, at a directory boundary, is meant.
        (include, &[("a/lib/pick.h", DROPS)], false),
        (
            include,
            &[("a/lib/pick.h", DROPS), ("a/other/pick.h", PASSES)],
            false,
        ),
        (
            include,
            &[("a/lib/pick.h", PASSES), ("a/other/pick.h", DROPS)],
            true,
        ),
        (include, &[("a/mylib/pick.h", DROPS)], true),
        ("", &[("a/lib/pick.h", DROPS)], true),
        // All of several candidates count, also when one is nearer or has no such function: the
        // right one may be without it.
        (
            include,
            &[("a/lib/pick.h", DROPS), ("b/lib/pick.h", DROPS)],
            false,
        ),
        (
            include,
            &[("a/lib/pick.h", DROPS), ("b/lib/pick.h", PASSES)],
            true,
        ),
        (
            include,
            &[("src/inc/lib/pick.h", DROPS), ("b/lib/pick.h", PASSES)],
            true,
        ),
        (
            include,
            &[("a/lib/pick.h", DROPS), ("b/lib/pick.h", "int other;\n")],
            true,
        ),
        // A header reached only through another that was not found either.
        (
            "#include \"lib/all.h\"",
            &[
                ("a/lib/all.h", "#include \"deep/pick.h\"\n"),
                ("b/deep/pick.h", DROPS),
            ],
            false,
        ),
        // A header beside the one that was not found.
        (
            "#include \"lib/all.h\"",
            &[
                ("a/lib/all.h", "#include \"pick.h\"\n"),
                ("a/lib/pick.h", DROPS),
            ],
            false,
        ),
        // Headers that include each other.
        (
            "#include \"lib/all.h\"",
            &[
                ("a/lib/all.h", "#include \"deep/pick.h\"\n"),
                ("b/deep/pick.h", "#include \"lib/all.h\"\n"),
            ],
            true,
        ),
    ];
    for (include, headers, reported) in cases {
        for (language, lines) in main_lines(include, headers) {
            let expected: &[u64] = if *reported { &[2] } else { &[] };
            assert_eq!(lines, expected, "{language}: {include} {headers:?}");
        }
    }
}

/// A `pick` that has a sink and drops its argument. When a call surely means it, only the sink is
/// reported. When the call may mean something else, its result keeps the taint as well.
const TAKES: &str = "static char *pick(char *s) { sink(s); return \"x\"; }\n";

/// Paths and contents.
type Files<'a> = &'a [(&'a str, &'a str)];

/// Asserts whether `cases` are sure. Each has a name, what `src/main.c` starts with, and headers.
fn assert_sure(sure: bool, cases: &[(&str, &str, Files)]) {
    for (name, start, headers) in cases {
        let main = format!("{start}\n{PICK}");
        let call = main.lines().count() as u64;
        let files = [*headers, &[("src/main.c", main.as_str())]].concat();
        for (language, out) in scan_c_family(&files, &[]) {
            let found = places(&out);
            assert!(
                found.iter().any(|(file, _)| file == "pick"),
                "{language}: {name}: the body was not followed: {found:?}"
            );
            let in_main: Vec<u64> = found
                .into_iter()
                .filter_map(|(file, line)| (file == "main").then_some(line))
                .collect();
            let expected: &[u64] = if sure { &[] } else { &[call] };
            assert_eq!(in_main, expected, "{language}: {name}");
        }
    }
}

const INCLUDE_PICK: &str = "#include \"lib/pick.h\"";

#[test]
fn a_call_surely_means_a_header_function_that_every_match_defines() {
    let header = ("a/lib/pick.h", TAKES);
    let guarded = format!("#ifndef PICK_H\n#define PICK_H\n{TAKES}#endif\n");
    let prototyped = format!("static char *pick(char *s);\n{TAKES}");
    let both = "#include \"lib/pick.h\"\n#include \"lib/other.h\"";
    assert_sure(
        true,
        &[
            ("one header", INCLUDE_PICK, &[header]),
            (
                "an include guard",
                INCLUDE_PICK,
                &[("a/lib/pick.h", &guarded)],
            ),
            (
                "two headers",
                INCLUDE_PICK,
                &[header, ("b/lib/pick.h", TAKES)],
            ),
            (
                "a header above the including file",
                "#include <pick.h>",
                &[("src/pick.h", TAKES)],
            ),
            (
                "one that says nothing about the function",
                both,
                &[
                    header,
                    ("a/lib/other.h", "#define PICKS 3\nint other(int);\n"),
                ],
            ),
            (
                "a prototype of the function in its own header",
                INCLUDE_PICK,
                &[("a/lib/pick.h", &prototyped)],
            ),
            (
                "one that is reached through another",
                "#include \"lib/all.h\"",
                &[
                    ("a/lib/all.h", "#include \"deep/pick.h\"\n"),
                    ("b/deep/pick.h", TAKES),
                ],
            ),
        ],
    );
}

/// Whatever says that the name may be something else makes the body a possibility only.
#[test]
fn a_call_that_may_mean_something_else_keeps_its_taint_and_follows_the_body() {
    let header = ("a/lib/pick.h", TAKES);
    let conditional = |other: &str| format!("#ifdef HAVE_PICK\n{other}\n#else\n{TAKES}#endif\n");
    let prototype = conditional("char *pick(char *s);");
    let macro_ = conditional("#define pick(s) (s)");
    let only_one = format!("#ifndef HAVE_PICK\n{TAKES}#endif\n");
    let other_include = "#include \"lib/pick.h\"\n#include \"lib/other.h\"";
    let win = ("win32/lib/pick.h", TAKES);
    assert_sure(
        false,
        &[
            (
                "prototype or stub",
                INCLUDE_PICK,
                &[("a/lib/pick.h", &prototype)],
            ),
            ("macro or stub", INCLUDE_PICK, &[("a/lib/pick.h", &macro_)]),
            (
                "stub or nothing",
                INCLUDE_PICK,
                &[("a/lib/pick.h", &only_one)],
            ),
            (
                "a conditional include",
                "#ifdef HAVE_LIB\n#include \"lib/pick.h\"\n#endif",
                &[header],
            ),
            (
                "a prototype in another match",
                INCLUDE_PICK,
                &[win, ("linux/lib/pick.h", "char *pick(char *s);\n")],
            ),
            (
                "a macro in another match",
                INCLUDE_PICK,
                &[win, ("linux/lib/pick.h", "#define pick(s) (s)\n")],
            ),
            (
                "another match without the name",
                INCLUDE_PICK,
                &[win, ("linux/lib/pick.h", "int other;\n")],
            ),
            (
                "a prototype in another header",
                other_include,
                &[header, ("a/lib/other.h", "char *pick(char *s);\n")],
            ),
            (
                "a function pointer in another header",
                other_include,
                &[header, ("a/lib/other.h", "extern char *(*pick)(char *);\n")],
            ),
            (
                "a macro in a branch that is not taken",
                other_include,
                &[
                    header,
                    ("a/lib/other.h", "#if 0\n#define pick real_pick\n#endif\n"),
                ],
            ),
            (
                "a prototype in the including file",
                "#include \"lib/pick.h\"\nchar *pick(char *s);",
                &[header],
            ),
            (
                "a `static` prototype, so that the body is expected further on",
                "#include \"lib/pick.h\"\nstatic char *pick(char *s);\n#include \"pick_impl.inc\"",
                &[header],
            ),
            (
                "a header in an unrelated directory",
                INCLUDE_PICK,
                &[("test/stubs/lib/pick.h", TAKES)],
            ),
            (
                "an unrelated match next to the right one",
                INCLUDE_PICK,
                &[header, ("test/stubs/lib/pick.h", TAKES)],
            ),
            (
                "an unrelated directory further on",
                "#include \"lib/all.h\"",
                &[
                    ("a/lib/all.h", "#include \"deep/pick.h\"\n"),
                    ("x/stubs/deep/pick.h", TAKES),
                ],
            ),
        ],
    );
}

/// The functions that have a library model are known: a call to one is no unresolved call.
#[test]
fn calls_to_modeled_c_functions_are_not_unresolved_gaps() {
    for call in [
        "@strcpy(b, x)",
        "@stpcpy(b, x)",
        "@sprintf(b, x)",
        "@snprintf(b, 9, x)",
        "@vsprintf(b, x, l)",
        "@vsnprintf(b, 9, x, l)",
        "@strncpy(b, x, 9)",
        "@stpncpy(b, x, 9)",
        "@memcpy(b, x, 9)",
        "@memmove(b, x, 9)",
        "@strcat(b, x)",
        "@strncat(b, x, 9)",
        "@fgets(b, 9, x)",
        "@recv(x, b, 9, 0)",
        "@scanf(x, b)",
        "@fscanf(x, \"%s\", b)",
    ] {
        for language in ["c", "cpp"] {
            for call in spellings(language, call) {
                let file = if language == "c" { "a.c" } else { "a.cpp" };
                let code = format!(
                    "void f(char *b) {{ char *x = src(); {call}; }}\nvoid g() {{ sink(1); }}\n"
                );
                let files = [(file, code.as_str())];
                let rules = taint_rule(language, &["src()"], &[], false);
                let gaps = scan(&rules, &files, &[REPORT]).gaps(&files);
                assert_eq!(gaps, BTreeSet::new(), "{language}: {call}");
            }
        }
    }
}

/// Behind a function pointer the name does not say what a library function does.
#[test]
fn a_library_function_called_through_a_pointer_is_reported() {
    let code = "\
void f(void) { char b[9]; char *(*copy)(char *, const char *) = strcpy; copy(b, src()); }
void g(void) { sink(1); }
";
    let files = [("a.c", code)];
    let out = scan(&taint_rule("c", &["src()"], &[], false), &files, &[REPORT]);
    assert_eq!(out.gaps(&files), gap_sites("a.c", &["copy(b, src())"]));
}

/// A project may have functions with the names of library functions. A call that may mean one of
/// them and cannot be followed is reported, like a call to a function with any other name.
#[test]
fn a_call_that_may_mean_a_project_function_is_reported_whatever_its_name() {
    let rules = taint_rule("cpp", &["src()"], &[], false);
    // The arguments are pointers.
    let own = |name: &str| format!("void {name}(int to, int s) {{}}");
    let class = "struct string { string(int a, int b) {} };".to_string();
    for (name, declared) in [
        ("fetch", own("fetch")),
        ("read", own("read")),
        ("strcpy", own("strcpy")),
        ("strcpy", format!("static {}", own("strcpy"))),
        ("app::read", format!("namespace app {{ {} }}", own("read"))),
        ("string", class),
    ] {
        let call = format!("{name}(b, src())");
        let code =
            format!("{declared}\nvoid f() {{ char b[9]; {call}; }}\nvoid g() {{ sink(1); }}\n");
        let files = [("a.cpp", code.as_str())];
        let out = scan(&rules, &files, &[REPORT]);
        assert_eq!(out.gaps(&files), gap_sites("a.cpp", &[&call]), "{declared}");
    }
    // Here the library function is meant: the others are out of reach.
    let main =
        "void f() { char b[9]; read(0, src(), 9); strcpy(b, src()); }\nvoid g() { sink(1); }\n";
    let elsewhere = format!(
        "static {}\nstruct A {{ {} }};\nnamespace app {{ {} }}\n",
        own("strcpy"),
        own("strcpy"),
        own("read"),
    );
    let files = [("a.cpp", main), ("b.cpp", elsewhere.as_str())];
    assert_eq!(
        scan(&rules, &files, &[REPORT]).gaps(&files),
        BTreeSet::new()
    );
}

/// `T a(b);` in a function declares an object unless `b` can only be a type. It is a guess, and
/// reported, if nothing is known about `b`. So is an argument that is only read in part.
#[test]
fn an_object_with_an_unknown_argument_is_reported() {
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let cases = [
        ("a(LIMIT)", true, true),
        ("a(LIMIT, n)", true, false),
        ("a(n)", true, false),
        ("a(Row)", false, false),
        ("a(g((n)))", true, true),
        ("a(LIMIT[0])", true, true),
        ("a(n * g(n))", true, true),
        ("a(n, new int(n))", true, true),
        ("a(void)", false, false),
        ("a(size_t)", false, false),
        ("a(Row (*)(int))", false, false),
        ("a(Row(Row *p), int)", false, false),
        ("a(Other &b)", false, false),
    ];
    for (declared, is_object, is_guess) in cases {
        let code = format!(
            "struct Row {{}};\nvoid f(int n) {{\n    Text {declared};\n    a = src();\n    sink(a);\n}}\n"
        );
        let files = [("a.cpp", code.as_str())];
        let scan = scan(&rules, &files, &[]);
        let found = lines("a.cpp", if is_object { &[5] } else { &[] });
        let guessed: &[&str] = if is_guess { &[declared] } else { &[] };
        assert_eq!(scan.findings(), found, "{declared}");
        assert_eq!(scan.gaps(&files), gap_sites("a.cpp", guessed), "{declared}");
    }
}

/// A macro among the parameters of a template reads as a call, which must not hide what the grammar
/// cannot read in it.
#[test]
fn a_syntax_error_in_a_parameter_is_reported() {
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let code = "template <class T, class U, ENABLE_IF(sizeof(T) > sizeof(U))>\nvoid f(T t);\n";
    let report = scan(&rules, &[("a.cpp", code)], &[]).report;
    let diagnostics = report["completeness"]["diagnostics"].as_array().unwrap();
    let errors = diagnostics
        .iter()
        .filter(|d| d["code"] == "SYNTAX_PARSE_ERROR");
    assert_eq!(errors.count(), 2);
}

/// A call that needs a conversion or a default argument is followed, and only reported if several
/// overloads remain. What lands in `...` is not followed.
#[test]
fn a_call_that_needs_a_conversion_is_reported_if_it_stays_open() {
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let cases = [
        (
            "void f(const std::string &a, int n = 0) {}",
            "f(src())",
            false,
        ),
        (
            "void f(int n, const char *a) {}\nvoid f(char *b, const char *a) {}",
            "f(2L, src())",
            false,
        ),
        (
            "void f(bool n, const char *a) {}\nvoid f(Text n, const char *a) {}",
            "f(\"x\", src())",
            true,
        ),
        ("void f(int n, const char *a) {}", "f(\"x\", src())", true),
        // Neither the class nor a declaration without a body says enough.
        (
            "struct Row {};\nvoid f(Row n, const char *a) {}",
            "f(\"x\", src())",
            true,
        ),
        (
            "struct Text { Text(int n); };\nvoid f(const std::string &a);\nvoid f(int n) {}",
            "f((std::string)src())",
            true,
        ),
        (
            "void f(const std::string &a) {}\nvoid f(char *a, int n) {}",
            "f((char *)src())",
            true,
        ),
        // `Size` may be another name for `unsigned`.
        (
            "struct A { virtual void f(char *a, Size n) {} };\nstruct B : A { void f(char *a, unsigned n) {} };",
            "B b; A &a = b; a.f(src(), 1)",
            true,
        ),
        (
            "struct A { virtual void f(char *a, long n) {} };\nstruct B : A { void f(char *a, unsigned n) {} };",
            "B b; A &a = b; a.f(src(), 1)",
            false,
        ),
        (
            "struct A { virtual void f(char *a, unsigned n) {} };\nstruct B : A { void f(char *a, unsigned int n) {} };",
            "B b; A &a = b; a.f(src(), 1)",
            false,
        ),
        (
            "struct A { virtual void f(char *a) = 0; };\nstruct B : A { void f(char *a) {} };",
            "B b; A &a = b; a.f(src())",
            false,
        ),
        // The method that is meant has no body here.
        (
            "struct A { void f(const char *a) {} };\nstruct B : A { void f(const char *a); };",
            "B b; b.f(src())",
            true,
        ),
        (
            "struct A { virtual void f(const char *a) {} };\nstruct B : A { void f(const char *a); };",
            "B b; A &a = b; a.f(src())",
            true,
        ),
        (
            "struct A { virtual void f(const char *a) {} };\nstruct B : A { void f(const char *a) {} };",
            "B b; A &a = b; a.f(src())",
            false,
        ),
        ("void f(const char *a, ...) {}", "f(src())", false),
        ("void f(const char *a, ...) {}", "f(\"x\", src())", true),
    ];
    for (declared, call, is_open) in cases {
        let code = format!("{declared}\nvoid g() {{ {call}; }}\nvoid h() {{ sink(1); }}\n");
        let files = [("a.cpp", code.as_str())];
        let gaps = scan(&rules, &files, &[REPORT]).gaps(&files);
        let last = call.rsplit("; ").next().unwrap();
        let expected: &[&str] = if is_open { &[last] } else { &[] };
        assert_eq!(gaps, gap_sites("a.cpp", expected), "{declared}: {call}");
    }
}

/// A library function may be meant as well as the one in a header that was not found, so both are
/// followed.
#[test]
fn a_header_function_with_the_name_of_a_library_function_is_followed() {
    let header = "static inline char *strcpy(char *to, char *s) { sink(s); return to; }\n";
    let main = "#include \"lib/pick.h\"
void f(void) { char b[9]; strcpy(b, src()); sink(b); }
";
    for (path, expected) in [
        ("a/lib/pick.h", &[("main", 2), ("pick", 1)][..]),
        ("a/lib/other.h", &[("main", 2)]),
    ] {
        let expected = expected
            .iter()
            .map(|&(stem, line)| (stem.to_string(), line));
        let expected: BTreeSet<(String, u64)> = expected.collect();
        for (language, out) in scan_c_family(&[(path, header), ("src/main.c", main)], &[REPORT]) {
            assert_eq!(places(&out), expected, "{language}: {path}");
            let gaps = out.gap_count("UNSUPPORTED_LANGUAGE_CONSTRUCT");
            assert_eq!(gaps, 0, "{language}: {path}");
        }
    }
}

/// The two are alternatives: the library function does not undo what the one in the header did.
#[test]
fn a_library_function_does_not_replace_what_a_header_function_of_that_name_wrote() {
    let define =
        |body: &str| format!("static inline void strcpy(char *to, const char *s) {{ {body} }}\n");
    let writes = define("to[0] = src(); to[1] = 0;");
    let copies = define("to[0] = s[0]; to[1] = 0;");
    let main = "#include \"lib/pick.h\"
void clean(void) { char b[9] = \"\"; strcpy(b, \"x\"); USE(b); }
void tainted(void) { char c[9]; c[0] = src(); strcpy(c, \"x\"); USE(c); }
void g(void) { sink(1); }
";
    for (path, header, expected) in [
        ("a/lib/pick.h", &writes, &[2, 3][..]),
        ("lib/pick.h", &writes, &[2, 3]),
        // Only the library function is known to end the value with what it writes.
        ("a/lib/pick.h", &copies, &[3]),
        ("lib/pick.h", &copies, &[3]),
        ("a/lib/other.h", &writes, &[]),
    ] {
        let sinks = main.replace("USE", "sink");
        let scans = scan_c_family(&[(path, header), ("main.c", &sinks)], &[]);
        let found: BTreeSet<(String, u64)> = expected
            .iter()
            .map(|&line| ("main".to_string(), line))
            .collect();
        for (language, out) in scans {
            assert_eq!(places(&out), found, "{language}: {path}: {header}");
        }
        for (file, language) in [("main.c", "c"), ("main.cpp", "cpp")] {
            let files = [(path, header.as_str()), (file, main)];
            let rules = taint_rule(language, &["src()"], &[], false);
            let mut lost = scan(&rules, &files, &[REPORT]).gaps(&files);
            lost.retain(|(_, code)| code.starts_with("USE"));
            let names = expected
                .iter()
                .map(|&line| ["USE(b)", "USE(c)"][line as usize - 2]);
            let names: Vec<&str> = names.collect();
            assert_eq!(
                lost,
                gap_sites(file, &names),
                "{language}: {path}: {header}"
            );
        }
    }
}

/// In C the number of arguments decides whether a function can be meant at all.
#[test]
fn a_header_function_is_only_called_with_as_many_arguments_as_it_takes() {
    let main = format!("{INCLUDE_PICK}\n{PICK}");
    let rules = taint_rule("c", &["src()"], &[], false);
    let [dropped, kept] = [("pick.h", 1), ("main.c", 2)].map(|(file, line)| lines(file, &[line]));
    for (header, expected) in [
        (
            "static char *pick(char *s, int n) { sink(s); return s; }\n",
            &kept,
        ),
        (
            "static char *pick(char *s, ...) { sink(s); return 0; }\n",
            &dropped,
        ),
        // Empty parentheses say nothing about the arguments.
        ("static char *pick() { sink(src()); return 0; }\n", &dropped),
        // The body of an old-style definition with parameters is not analyzed.
        ("static char *pick(s) char *s; { return 0; }\n", &kept),
    ] {
        let files = [("a/lib/pick.h", header), ("src/main.c", &main)];
        assert_eq!(scan(&rules, &files, &[]).findings(), *expected, "{header}");
    }
}

/// C++ chooses an overload among the functions of one header. A header whose functions do not fit
/// may still be the one that is meant, since conversions are not modeled.
#[test]
fn an_overload_in_one_cpp_header_does_not_hide_another_header() {
    let main =
        "#include \"lib/pick.h\"\nvoid f() { char *q = src(); auto p = pick(q); sink(p); }\n";
    let string = (
        "b/lib/pick.h",
        "static std::string pick(std::string s) { return s; }\n",
    );
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let files = [("a/lib/pick.h", TAKES), string, ("src/main.cpp", main)];
    let mut expected = lines("main.cpp", &[2]);
    expected.insert(("pick.h".to_string(), 1));
    assert_eq!(scan(&rules, &files, &[]).findings(), expected);
}

/// An unqualified name inside a class is looked up in the class and its bases first, so a field
/// that can be called hides a function, unless the field is in a base that is not known.
#[test]
fn a_cpp_call_that_may_be_a_member_does_not_surely_mean_a_header_function() {
    let header_only: &[&str] = &["pick.h"];
    let field_only: &[&str] = &["main.cpp"];
    let both: &[&str] = &["main.cpp", "pick.h"];
    let field = "struct Y { Callable pick; };\n";
    let known = format!("{field}struct Z : Y");
    let parameter = format!("{field}template <class T> struct Z : T");
    let dependent = format!("template <class T> {field}template <class T> struct Z : Y<T>");
    let classes = [
        ("struct Z", "int n;", header_only),
        ("struct Y { int n; };\nstruct Z : Y", "", header_only),
        ("struct Z : Missing", "", both),
        ("struct Z", "Callable pick;", field_only),
        (&known, "", field_only),
        (&parameter, "", both),
        (&dependent, "", both),
    ];
    let rules = taint_rule("cpp", &["src()"], &[], false);
    for (class, member, found_in) in classes {
        let main = format!(
            "#include \"lib/pick.h\"\n{class} {{ {member}\nvoid m() {{ sink(pick(src())); }}\n}};\n"
        );
        let call = main.lines().count() as u64 - 1;
        let line_in = |file| if file == "main.cpp" { call } else { 1 };
        let expected = found_in
            .iter()
            .map(|&file| (file.to_string(), line_in(file)));
        let expected: BTreeSet<_> = expected.collect();
        let files = [("a/lib/pick.h", TAKES), ("src/main.cpp", main.as_str())];
        assert_eq!(scan(&rules, &files, &[]).findings(), expected, "{main}");
    }
    // A member that the class of the file only declares is not the one of a class in a header.
    let main = "\
#include \"lib/pick.h\"
struct Z { static char *pick(char *s); void m() { sink(pick(src())); } };
void f() { sink(Z::pick(src())); }
";
    let header = TAKES.replace("static", "struct Z { static") + "};\n";
    let files = [("a/lib/pick.h", header.as_str()), ("src/main.cpp", main)];
    let found = scan(&rules, &files, &[]).findings();
    assert!(found.is_superset(&lines("main.cpp", &[2, 3])), "{found:?}");
    // A method whose class is only known from a header.
    for (class, sure) in [("struct Z { void m(); };\n", true), ("", false)] {
        let main = "#include \"lib/pick.h\"\nvoid Z::m() { sink(pick(src())); }\n";
        let header = format!("{TAKES}{class}");
        let files = [("a/lib/pick.h", header.as_str()), ("src/main.cpp", main)];
        let mut expected = lines("pick.h", &[1]);
        if !sure {
            expected.extend(lines("main.cpp", &[2]));
        }
        assert_eq!(scan(&rules, &files, &[]).findings(), expected, "{header}");
    }
}

/// The function of a header found by its path is a guess. It gives way to whatever is known.
#[test]
fn a_header_found_by_its_path_does_not_override_what_is_known() {
    let include = "#include \"lib/pick.h\"";
    let header = ("a/lib/pick.h", DROPS);
    let external = "char *pick(char *s) { return s; }\n";

    // An external function of the project.
    for (language, lines) in main_lines(include, &[header, ("other.c", external)]) {
        assert_eq!(lines, [2], "{language}: external function");
    }
    // A function of the file itself.
    let own = format!("{include} // own function\n{PASSES}{PICK}");
    for (language, out) in scan_c_family(&[header, ("src/main.c", &own)], &[]) {
        let expected = BTreeSet::from([("main".to_string(), 3)]);
        assert_eq!(places(&out), expected, "{language}: own function");
    }
}

/// More matching headers than a call may have targets: some are not followed, which is reported,
/// and the call keeps its taint, since one of those may be meant.
#[test]
fn a_call_that_may_mean_too_many_headers_says_so() {
    let paths: Vec<String> = (0..33).map(|i| format!("d{i}/lib/pick.h")).collect();
    let many: Vec<(&str, &str)> = paths.iter().map(|path| (path.as_str(), TAKES)).collect();
    let main = format!("{INCLUDE_PICK}\n{PICK}");
    for (headers, exceeded) in [(&many[..], true), (&many[1..], false)] {
        let files = [headers, &[("src/main.c", &main)]].concat();
        for (language, out) in scan_c_family(&files, &[]) {
            let findings = out.report["findings"].as_array().unwrap();
            let in_main = findings
                .iter()
                .filter(|f| f["file"].as_str().unwrap().contains("main"))
                .count();
            assert_eq!(findings.len() - in_main, 32, "{language}");
            assert_eq!(in_main, usize::from(exceeded), "{language}");
            let gap = out.gap_count("POLYMORPHIC_TARGET_BUDGET_EXCEEDED");
            assert_eq!(gap, usize::from(exceeded), "{language}");
        }
    }
}

/// `<string.h>` is the header of the C library, also in a project with a header of that name. What
/// is known about a library function holds, and other functions of that header are still found.
#[test]
fn a_project_header_named_like_a_standard_one_keeps_library_functions() {
    let header = "\
static inline char *strdup(const char *s) { return 0; }
static inline char *strcpy(char *d, const char *s) { return 0; }
static inline void run(char *s) { sink(s); }
";
    let main = "\
#include <string.h>
void copied(void) { char b[9]; strcpy(b, src()); sink(b); }
void duplicated(void) { char *s = strdup(src()); sink(s); }
void runs(void) { run(src()); }
";
    let files = [("compat/string.h", header), ("src/main.c", main)];
    for (language, out) in scan_c_family(&files, &[]) {
        let expected = [("main", 2), ("main", 3), ("string", 3)];
        let expected = expected.map(|(file, line)| (file.to_string(), line));
        assert_eq!(places(&out), BTreeSet::from(expected), "{language}");
    }
}

/// Functions of a header that are not `static` are visible to the whole project and need no
/// include, whether they are `inline` or not.
#[test]
fn header_functions_with_external_linkage_need_no_include() {
    let header = "\
inline char *kept(char *s) { return s; }
inline char *dropped(char *s) { return \"x\"; }
void run(char *s) { sink(s); }
";
    let main = "\
void a(void) { sink(kept(src())); }
void b(void) { sink(dropped(src())); }
void c(void) { run(src()); }
";
    let files = [("a/lib/fns.h", header), ("src/main.c", main)];
    for (language, out) in scan_c_family(&files, &[]) {
        let expected = [("fns", 3), ("main", 1)].map(|(file, line)| (file.to_string(), line));
        assert_eq!(places(&out), BTreeSet::from(expected), "{language}");
    }
}

#[test]
fn cpp_functions_of_a_header_that_was_not_found_are_used() {
    let header = "\
#pragma once
namespace util {
static char *kept(char *s) { return s; }
static char *dropped(char *s) { return \"x\"; }
}
namespace {
char *hidden(char *s) { return \"x\"; }
struct Runner { void run(char *s) { sink(s); } };
}
template <typename T> static T pass(T value) { return value; }
static char *typed(int n) { return \"x\"; }
static char *typed(char *s) { return s; }
struct Shared {
  char *get(char *s) { return \"x\"; }
  static char *make(char *s) { return \"x\"; }
};
";
    let main = "\
#include <lib/util.hpp>
using namespace util;
void a() { char *s = src(); sink(util::kept(s)); }
void b() { char *s = src(); sink(util::dropped(s)); }
void c() { char *s = src(); sink(dropped(s)); }
void d() { char *s = src(); sink(hidden(s)); }
void e(Runner r) { r.run(src()); }
void f() { char *s = src(); sink(pass(s)); }
void g() { char *s = src(); sink(typed(s)); }
void h(Shared x) { char *s = src(); sink(x.get(s)); }
void i() { char *s = src(); sink(Shared::make(s)); }
";
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let files = [("inc/lib/util.hpp", header), ("src/main.cpp", main)];
    let mut expected = lines("main.cpp", &[3, 8, 9]);
    expected.insert(("util.hpp".to_string(), 8));
    assert_eq!(scan(&rules, &files, &[]).findings(), expected);
}

/// The header stays missing, since its macros and types are still unknown. A call to one of its
/// functions no longer loses taint, and one that may mean several headers says so.
#[test]
fn a_header_found_by_its_path_is_still_reported_as_missing() {
    let main = format!("#include \"lib/pick.h\"\n{PICK}void g(void) {{ LIMIT(src()); }}\n");
    let gaps = |headers: &[(&str, &str)]| {
        let files = [headers, &[("src/main.c", &main)]].concat();
        scan_c_family(&files, &[REPORT]).map(|(language, out)| {
            let gaps = out.report["completeness"]["diagnostics"]
                .as_array()
                .unwrap();
            let in_main = gaps.iter().filter(|gap| {
                let file = gap["file"].as_str().unwrap();
                file.contains("main") && gap["code"] != "MISSING_BUILD_METADATA"
            });
            let line = |gap: &Value| {
                let start = gap["start_byte"].as_u64().unwrap() as usize;
                main[..start].matches('\n').count() + 1
            };
            let found: BTreeSet<(usize, String)> = in_main
                .map(|gap| (line(gap), gap["code"].as_str().unwrap().to_string()))
                .collect();
            (language, found)
        })
    };
    let missing = (1, "MISSING_HEADER".to_string());
    let macro_call = (3, "UNSUPPORTED_LANGUAGE_CONSTRUCT".to_string());
    let header = "#define LIMIT(x) sink(x)\nstatic char *pick(char *s) { return s; }\n";

    for (language, found) in gaps(&[]) {
        let unknown_call = (2, "UNSUPPORTED_LANGUAGE_CONSTRUCT".to_string());
        let expected = [missing.clone(), unknown_call, macro_call.clone()];
        assert_eq!(found, BTreeSet::from(expected), "{language}: no header");
    }
    for (language, found) in gaps(&[("a/lib/pick.h", header)]) {
        let expected = [missing.clone(), macro_call.clone()];
        assert_eq!(found, BTreeSet::from(expected), "{language}: one header");
    }
    for (language, found) in gaps(&[("a/lib/pick.h", header), ("b/lib/pick.h", header)]) {
        let several = (2, "AMBIGUOUS_EXTERNAL_DEFINITION".to_string());
        let expected = [missing.clone(), several, macro_call.clone()];
        assert_eq!(found, BTreeSet::from(expected), "{language}: two headers");
    }
}

/// The body of a guessed header can end a flow that an unknown call would keep. The lost-taint
/// report names the call, and nothing else does.
#[test]
fn a_guessed_header_function_that_ends_a_flow_is_reported_as_lost_taint() {
    let main = "\
#include \"lib/pick.h\"
void a(void) { sink(pick(src())); }
void b(void) { sink(pass(src())); }
void c(void) { char b[9]; fill(b, src()); sink(b); }
void d(void) { sink(pick(\"x\")); }
";
    let header = "\
static char *pick(char *s) { return \"x\"; }
static char *pass(char *s) { return s; }
static void fill(char *b, char *s) { strcpy(b, s); }
";
    for (language, name) in [("c", "main.c"), ("cpp", "main.cpp")] {
        let rules = taint_rule(language, &["src()"], &[], false);
        let files = [("a/lib/pick.h", header), (name, main)];
        let out = scan(&rules, &files, &[REPORT]);
        assert_eq!(out.findings(), lines(name, &[3, 4]), "{language}");
        assert_eq!(
            out.gaps(&files),
            gap_sites(name, &[INCLUDE_PICK, "pick(src())"]),
            "{language}"
        );
        let quiet = scan(&rules, &files, &[]);
        assert_eq!(quiet.findings(), out.findings(), "{language}");
        assert_eq!(
            quiet.gaps(&files),
            gap_sites(name, &[INCLUDE_PICK]),
            "{language}"
        );
    }
}

/// Which language a header is analyzed in follows from the same matches as its calls. A C file that
/// includes it does not take it away from a C++ file whose include may also mean another header.
#[test]
fn a_header_is_analyzed_in_the_language_of_every_file_that_may_include_it() {
    let sink = "static void run(char *s) { sink(s); }\n";
    let rules = taint_rule("cpp", &["src()"], &[], false);
    let with = |include: &str| {
        let main = format!("#include {include}\nvoid f() {{ run(src()); }}\n");
        let files = [
            ("src/pick.h", sink),
            ("src/near/pick.h", "static int other(int x) { return x; }\n"),
            ("src/near/main.cpp", main.as_str()),
            ("src/plain/plain.c", "#include \"../pick.h\"\nint z;\n"),
        ];
        scan(&rules, &files, &[]).findings()
    };
    assert_eq!(with("<pick.h>"), lines("pick.h", &[1]));
    // In quotes it is the header next to the file.
    assert_eq!(with("\"pick.h\""), BTreeSet::new());
}

/// A header that C and C++ files include under different paths is analyzed in both languages.
#[test]
fn a_header_included_through_a_parent_directory_is_analyzed_in_that_language() {
    let main = "#include \"../lib/run.h\"\nvoid f(void) { run(src()); }\n";
    let files = [
        (
            "x/deps/lib/run.h",
            "static void run(char *s) { sink(s); }\n",
        ),
        ("x/one/plain.c", "#include \"lib/run.h\"\n"),
        ("x/two/main.cpp", main),
    ];
    let rules = taint_rule("cpp", &["src()"], &[], false);
    assert_eq!(scan(&rules, &files, &[]).findings(), lines("run.h", &[1]));
}

/// `(file name, line)` of every rule match that is reported because its code is not analyzed.
fn unanalyzed(out: &Scan, files: &[(&str, &str)]) -> BTreeSet<(String, u64)> {
    let diagnostics = out.report["completeness"]["diagnostics"]
        .as_array()
        .unwrap();
    diagnostics
        .iter()
        .filter(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT" && d["rule"] == "flow")
        .map(|d| {
            let file = d["file"].as_str().unwrap();
            let name = file.rsplit('/').next().unwrap();
            let (_, text) = files.iter().find(|(f, _)| f.ends_with(name)).unwrap();
            let start = d["start_byte"].as_u64().unwrap() as usize;
            (
                name.to_string(),
                text[..start].matches('\n').count() as u64 + 1,
            )
        })
        .collect()
}

/// Scans one file with the sources `src()`, `secret` and `req.body`. The lines that end in `LOST`
/// hold a match that is not analyzed, and no other line may be reported as such.
fn assert_unanalyzed(language: &str, file: &str, code: &str) {
    let rules = taint_rule(
        language,
        &["src()", "secret", "req.body"],
        &["clean(...)"],
        false,
    );
    let lost = code
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("LOST"));
    let lost: Vec<u64> = lost.map(|(index, _)| index as u64 + 1).collect();
    let files = [(file, code)];
    let out = scan(&rules, &files, &[]);
    assert_eq!(unanalyzed(&out, &files), lines(file, &lost), "{code}");
}

#[test]
fn matches_in_code_that_is_not_analyzed_are_reported() {
    let python = "\
class A:
    x = sink(src())  # LOST
    y = clean(1)
def f(x=src()):  # LOST
    sink(x)
@route(secret)  # LOST
def g():
    x = src()
    sink(x)
";
    assert_unanalyzed("python", "a.py", python);
    let go = "\
package m

func f(x []T) {
	var a [src()]int // LOST
	src().x = 1
	x[src():][0] = 1
	clean(1).x = 1
	x[0] = src()
	sink(x)
}
";
    assert_unanalyzed("go", "a.go", go);
    let c = "\
char *g = src(); // LOST
void f(int *x) {
    x[src()] = 1; // LOST
    x[clean(1)] = 1;
    sink(src());
}
";
    assert_unanalyzed("c", "a.c", c);
    let cpp = "\
struct A { char *p = src(); }; // LOST
void f() try { sink(src()); } // LOST
catch (...) { }
void g(int *x) { x[src()] = 1; }
";
    assert_unanalyzed("cpp", "a.cpp", cpp);
}

/// A match in a function literal is analyzed with it, whether or not anything calls it. It is lost
/// where the literal itself is, and then reported once.
#[test]
fn matches_in_function_literals_are_analyzed_or_reported_once() {
    let go = "\
package m

var f = func() { sink(src()) } // reached

func g(x []T) {
	_ = func() { sink(src()) } // reached
	T{func() { sink(src()) }}.x = 1 // reached
	var a [g(func() { sink(src()) })]int // LOST
	func() {
		for {
			break
			sink(src())
		}
		return
		sink(src())
	}()
	return
	_ = func() { sink(src()) }
}
";
    let python = "\
def f():
    lambda: sink(src())  # reached
class A:
    g = lambda self: sink(src())  # reached
";
    let cpp = "\
auto f = [] { sink(src()); }; // reached
void g(int *y) {
    [] { sink(src()); }; // reached
    auto h = [] {
        for (int x : y) {
            break;
            sink(src());
        }
        return;
        sink(src());
    };
    for (int x : y) {
        return;
        sink(src());
    }
    return;
    auto i = [] { sink(src()); };
}
";
    for (language, file, code) in [
        ("go", "a.go", go),
        ("python", "a.py", python),
        ("cpp", "a.cpp", cpp),
    ] {
        assert_unanalyzed(language, file, code);
        assert_reached(language, file, code);
        let rules = taint_rule(language, &["src()"], &[], false);
        let out = scan(&rules, &[(file, code)], &[REPORT]);
        let gaps = out.gaps(&[(file, code)]);
        let of_match = gaps.iter().filter(|(_, text)| text == "sink(src())");
        let lost = usize::from(language == "go");
        assert_eq!(of_match.count(), lost, "{language}: {gaps:?}");
        assert_eq!(out.gap_count("UNSUPPORTED_LANGUAGE_CONSTRUCT"), 2 * lost);
    }
}

/// Like that of `sizeof`, which `a_name_that_is_declared_or_assigned_to_is_not_reported` has.
#[test]
fn an_operand_that_is_not_evaluated_is_not_reported() {
    let code = "\
void f(int *x) {
    decltype(sink(src())) y;
    bool b = noexcept(sink(src()));
    delete sink(src()); // LOST
}
auto g() -> decltype(src()) { return 1; }
void h() noexcept(noexcept(src())) {}
decltype(auto) i() try { return src(); } catch (...) {} // LOST
";
    assert_unanalyzed("cpp", "a.cpp", code);
    let code = "\
#define CHECKED(x) if constexpr (requires { x; }) { x; }
void f() {
    CHECKED(sink(src()))
    bool b = requires { sink(src()); };
    b = requires(int i) { sink(src()); };
}
";
    assert_unanalyzed("cpp", "a.cpp", code);
    let code = "\
#define PICK(x) _Generic((x), int: g, default: h)(x)
void f(int y) {
    PICK(sink(src()));
    y = _Generic(sink(src()), int: 1, default: 2);
    y = _Generic(y, int: sink(src()), default: 2);
}
";
    assert_unanalyzed("c", "a.c", code);
}

/// Code after a `return` or an endless loop does not run, so nothing is lost there.
#[test]
fn matches_in_code_that_is_never_reached_are_not_reported() {
    let python = "\
def f():
    return 1
    sink(src())
def g():
    while True:
        pass
    x = src()
    if x:
        sink(x)
def h():
    for x in y:
        continue
        sink(src())
    raise E
    class A:
        x = src()
";
    assert_unanalyzed("python", "a.py", python);
    let go = "\
package m

func f(x int) int {
	switch x {
	case 1:
		return 1
		sink(src())
	}
	for {
	}
	sink(src())
}
";
    assert_unanalyzed("go", "a.go", go);
    let c = "\
void f(int x) {
    if (x) {
        return;
        sink(src());
    }
    for (;;) {
        break;
        sink(src());
    }
    goto end;
    { sink(src()); }
end:
    sink(src());
}
";
    assert_unanalyzed("c", "a.c", c);
    assert_unanalyzed("cpp", "a.cpp", c);
    // The jump goes into the block, so its end is reached. C++ leaves it out nevertheless.
    let jump = |note: &str| {
        format!(
            "void f(int x) {{\n    if (x) goto in;\n    return;\n    {{\n        x = 1;\nin:\n        sink(src());{note}\n    }}\n}}\n"
        )
    };
    assert_unanalyzed("c", "a.c", &jump(""));
    assert_unanalyzed("cpp", "a.cpp", &jump(" // LOST"));
}

/// A pattern that is a plain name or field also matches where the program reads no value.
#[test]
fn a_name_that_is_declared_or_assigned_to_is_not_reported() {
    let python = "\
import secret
from m import secret as other
def secret(): pass
class secret: pass
def e():
    global secret
def f(secret, a: secret = 1) -> secret:
    secret = 2
    secret, b = 1, 2
    req.body = 1
    req.body.z = 1
    req.body[0], b = 1, 2
    x[secret] = 1  # LOST
    for req.body in y: pass
    with o as secret: pass
    del req.body
    g(secret=1)
    g(lambda secret: 1)
    g(lambda secret, b=2: 1)
    sink(req.body.z[0])
";
    assert_unanalyzed("python", "a.py", python);
    let go = "\
package m

type secret struct{ secret int }

func (r T) secret(a int, secret string) {
	var secret int
	secret, b := 1, 2
	req.body = 1
	req.body[0] = 1
	x[secret] = 1 // LOST
	for secret, req.body = range y {
	}
	goto secret
secret:
	g()
}
";
    assert_unanalyzed("go", "a.go", go);
    let c = "\
extern int secret;
struct secret { int secret; };
int f(int secret) {
    int secret = 1;
    secret = 2;
    *secret = 1;
    secret->a = 1;
    x.secret = 1;
    x[secret] = 1; // LOST
    g(sizeof(secret));
    int y = secret && 1 ? 1 : 2;
    goto secret;
secret:
    return 1;
}
";
    assert_unanalyzed("c", "a.c", c);
    assert_unanalyzed("cpp", "a.cpp", c);
}

/// Whether or not the function has code that uses it.
#[test]
fn a_parameter_that_is_a_source_is_not_reported() {
    let rules = "\
rules:
  - id: flow
    languages: [python]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources:
      - patterns: [{pattern: 'def $F(..., $X, ...): ...'}, {focus-metavariable: $X}]
    pattern-sinks: [{pattern: sink(...)}]
";
    let code = "def f(x: str, y=1):\n    sink(x)\ndef g(x: str):\n    pass\n";
    let files = [("a.py", code)];
    let out = scan(rules, &files, &[]);
    assert_eq!(out.findings(), lines("a.py", &[2]));
    assert_eq!(unanalyzed(&out, &files), BTreeSet::new());
}

#[test]
fn a_match_in_a_part_that_does_not_parse_is_reported() {
    let code = "\
void f(void) {
    sink(src());
}
void g(void) {
    READ(x, struct)
    sink(src());
}
} else {
    sink(src()); // LOST
}
void h(void) { sink(src()); }
";
    let files = [("a.c", code)];
    let out = scan(&taint_rule("c", &["src()"], &[], false), &files, &[]);
    assert_eq!(out.findings(), lines("a.c", &[2, 6, 11]));
    assert_eq!(unanalyzed(&out, &files), lines("a.c", &[9]));
}

/// A header is analyzed once for each file that includes it. What one of them takes up is not lost.
#[test]
fn a_match_in_a_header_is_reported_when_no_file_takes_it_up() {
    let whole = "static char *global = src();\nstatic void run(void) { sink(src()); }\n";
    let files = [
        ("part.h", "sink(src());\n"),
        ("whole.h", whole),
        (
            "one.c",
            "#include \"whole.h\"\nvoid f(void) {\n#include \"part.h\"\n}\n",
        ),
        ("two.c", "#include \"whole.h\"\nint x;\n"),
    ];
    for (language, out) in scan_c_family(&files, &["--jobs", "2"]) {
        assert_eq!(
            unanalyzed(&out, &files),
            lines("whole.h", &[1]),
            "{language}"
        );
        let findings = [("part".to_string(), 1), ("whole".to_string(), 2)];
        assert_eq!(places(&out), BTreeSet::from(findings), "{language}");
    }
}

/// Everything that a macro writes is at the place of its call. That one part of it is checked says
/// nothing about another.
#[test]
fn a_match_in_a_macro_is_reported_next_to_one_that_is_checked() {
    let header = "#define RUN(a) run(pick(a) ? 1 : 2, g(src()))
static void h(char **v) {
  RUN(v);
}
";
    let include = "#include \"run.h\"\n";
    for language in ["c", "cpp"] {
        let rules = format!(
            "\
rules:
  - id: flow
    languages: [{language}]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources: [{{pattern: src()}}]
    pattern-sinks:
      - patterns: [{{pattern: 'run($X ? $Y : $Z, $B)'}}, {{focus-metavariable: $X}}]
      - patterns: [{{pattern: 'run($A, g($X))'}}, {{focus-metavariable: $X}}]
"
        );
        let (one, two) = (format!("one.{language}"), format!("two.{language}"));
        let files = [("run.h", header), (&*one, include), (&*two, include)];
        let out = scan(&rules, &files, &[]);
        assert_eq!(out.findings(), lines("run.h", &[3]), "{language}");
        assert_eq!(unanalyzed(&out, &files), lines("run.h", &[3]), "{language}");
        // Once, not once for each file that includes the header.
        let diagnostics = out.report["completeness"]["diagnostics"].as_array();
        let notes = diagnostics.unwrap().iter().filter(|d| d["rule"] == "flow");
        assert_eq!(notes.count(), 1, "{language}");
    }
}

/// Only taint rules need the code around a match.
#[test]
fn a_search_match_in_code_that_is_not_analyzed_is_found_as_before() {
    let files = [("a.py", "class A:\n    x = sink(1)\n")];
    let rules = "\
rules: [{id: flow, languages: [python], message: m, severity: ERROR, pattern: sink(...)}]
";
    let out = scan(rules, &files, &["--strict-complete"]);
    assert_eq!((out.code, out.findings()), (1, lines("a.py", &[2])));
    assert_eq!(out.report["completeness"]["complete"], true);
}

#[test]
fn an_unanalyzed_match_makes_a_strict_scan_fail() {
    let rules = taint_rule("python", &["src()"], &[], false);
    let files = [("a.py", "class A:\n    x = sink(1)\n")];
    assert_eq!(scan(&rules, &files, &[]).code, 0);
    assert_eq!(scan(&rules, &files, &["--strict-complete"]).code, 3);
    let clean = [("a.py", "x = sink(1)\n")];
    assert_eq!(scan(&rules, &clean, &["--strict-complete"]).code, 0);
}

/// In `code`, a line with `reached` has a sink that a tainted value reaches, and no other has.
fn assert_reached(language: &str, file: &str, code: &str) {
    let marked = (1..).zip(code.lines());
    let marked: Vec<u64> = marked
        .filter(|(_, line)| line.contains("reached"))
        .map(|(number, _)| number)
        .collect();
    let rules = taint_rule(language, &["src()"], &["clean(...)"], false);
    let out = scan(&rules, &[(file, code)], &[]);
    assert_eq!(out.findings(), lines(file, &marked), "{code}");
}

#[test]
fn go_compound_assignment_adds_to_the_variable() {
    for body in [
        "q := \"a\"\nq += src()\nsink(q) // reached",
        "q := src()\nq += \"a\"\nsink(q) // reached",
        "q := \"a\"\nq += clean(src())\nsink(q)",
        "s := T{}\ns.a += src()\nsink(s.a) // reached\nsink(s.b)",
        "m := map[string]string{}\nm[\"a\"] += src()\nsink(m[\"a\"]) // reached",
        "q, n := \"a\", 1\nn += 2\nq += \"b\"\nsink(q)\nsink(n)",
    ] {
        assert_reached(
            "go",
            "a.go",
            &format!("package m\nfunc f() {{\n{body}\n}}\n"),
        );
    }
    assert_reached(
        "go",
        "a.go",
        "package m\nfunc add(p *string, v string) { *p += v }\nfunc f() {\n\tq, r := \"\", \"\"\n\
         \tadd(&q, src())\n\tadd(&r, \"a\")\n\tsink(q) // reached\n\tsink(r)\n}\n",
    );
}

#[test]
fn go_writes_through_an_explicit_dereference_reach_the_variable() {
    for body in [
        "p := &T{}\n(*p).a = src()\nsink(p.a) // reached\nsink(p.b)",
        "p := &T{}\n(*p).a += src()\nsink(p.a) // reached",
        "m := &map[string]string{}\n(*m)[\"a\"] = src()\nsink((*m)[\"a\"]) // reached",
        "p := &T{}\n(*p).a = src()\n(*p).a = \"\"\nsink(p.a)",
    ] {
        assert_reached(
            "go",
            "a.go",
            &format!("package m\nfunc f() {{\n{body}\n}}\n"),
        );
    }
}

#[test]
fn go_copy_adds_to_the_destination() {
    for body in [
        "b := make([]byte, 9)\ncopy(b, src())\nsink(b) // reached",
        "b := make([]byte, 9)\nn := copy(b[2:], src())\nsink(b) // reached\nuse(n)",
        "b := src()\ncopy(b, \"a\")\nsink(b) // reached",
        "b := make([]byte, 9)\ncopy(b, clean(src()))\nsink(b)",
        "s := T{}\ncopy(s.a, src())\nsink(s.a) // reached\nsink(s.b)",
        "copy := func(b, s []byte) {}\nb := make([]byte, 9)\ncopy(b, src())\nsink(b)",
        "b := make([]byte, 9)\nx.copy(b, src())\nsink(b)",
        "b := make([]byte, 9)\nfunc() { copy(b, src()) }()\nsink(b) // reached",
        "b := make([]byte, 9)\nrun(func() { copy(b, src()) })\nsink(b) // reached",
        "copy := get()\nb := make([]byte, 9)\ncopy(b, src())\nsink(b)",
    ] {
        assert_reached(
            "go",
            "a.go",
            &format!("package m\nfunc f() {{\n{body}\n}}\n"),
        );
    }
    assert_reached(
        "go",
        "a.go",
        "package m\nfunc put(b []byte, v string) { copy(b, v) }\nfunc f() {\n\tb := make([]byte, 9)\n\
         \tput(b, src())\n\tsink(b) // reached\n}\n",
    );
    // A function of the package has the name.
    assert_reached(
        "go",
        "a.go",
        "package m\nfunc copy(s, d string) error { return nil }\nfunc f() {\n\tb := \"k\"\n\
         \tcopy(b, src())\n\tsink(b)\n}\n",
    );
    assert_reached(
        "go",
        "a.go",
        "package m\nfunc len(s string) string { return \"a\" }\nfunc f() { sink(len(src())) }\n",
    );
}

#[test]
fn cpp_range_loops_and_declarations_in_conditions_keep_taint() {
    for body in [
        "std::string s = src(), r;\nfor (char c : s) { r += c; }\nsink(r); // reached",
        "std::string s = src(), r;\nfor (char c : s) r += c;\nsink(r); // reached",
        "for (auto &s : get(src())) { sink(s); } // reached",
        "for (const std::string &s : list) { sink(s); }",
        "std::map<int, std::string> m = src();\nfor (auto &[k, v] : m) { sink(v); } // reached",
        "std::map<int, std::string> m = src();\nfor (auto [k, v] : m) { v = \"\"; sink(v); }",
        "std::string l[2];\nfor (auto &s : l) { s = src(); }\nsink(l[0]); // reached",
        "std::string l[2];\nfor (auto s : l) { s = src(); }\nsink(l[0]);",
        // However the body is left.
        "std::string l[2];\nfor (auto &s : l) { s = src(); break; }\nsink(l[0]); // reached",
        "std::string l[2];\nfor (auto &s : l) { if (x) { s = src(); break; } }\nsink(l[0]); // reached",
        "std::string l[2];\nfor (auto &s : l) { s = src(); continue; }\nsink(l[0]); // reached",
        "std::string l[2];\ntry { for (auto &s : l) { s = src(); throw 1; } } catch (...) {}\nsink(l[0]); // reached",
        "std::string l[2];\nfor (auto &s : l) { for (;;) { s = src(); break; } break; }\nsink(l[0]); // reached",
        "std::string l[2];\nfor (auto &s : l) { s = clean(src()); break; }\nsink(l[0]);",
        "std::string l[2];\nauto g = [&] { for (auto &s : l) { s = src(); return; } };\ng();\nsink(l[0]); // reached",
        // Only what cannot be assigned is `const`.
        "std::vector<constraint> l;\nfor (constraint &s : l) s.v = src();\nsink(l[0].v); // reached",
        "std::vector<const char *> l;\nfor (const char *&s : l) s = src();\nsink(l[0]); // reached",
        "std::vector<A<const T>> l;\nfor (A<const T> &s : l) s.v = src();\nsink(l[0].v); // reached",
        // With an initialiser.
        "std::string l[2];\nfor (int n = 1; auto &s : l) { s = src(); }\nsink(l[0]); // reached",
        "for (std::string p = src(); auto &s : l) { sink(p); } // reached",
        // A pointer element.
        "std::vector<T *> l;\nfor (T *p : l) p->v = src();\nsink(l[0]->v); // reached",
        "std::vector<T *> l;\nfor (const auto &p : l) { p->v = src(); break; }\nsink(l[0]->v); // reached",
        "std::vector<T *> l;\nfor (auto p : l) { p = src(); }\nsink(l[0]);",
        "if (char *p = src()) { sink(p); } // reached",
        "if (char *p = get(); p) { sink(p); } else { sink(p); }",
        "if (auto p = src(); ok(p)) { sink(p); } // reached",
        "if (auto p = src()) { use(p); }\nelse {\nsink(p); // reached\n}",
        "std::string p;\nif (auto p = src()) { use(p); }\nsink(p);",
        "while (char *p = src()) { sink(p); } // reached",
        "switch (auto p = src(); p[0]) { case 1: sink(p); } // reached",
        "switch (int p = src()) { case 1: sink(p); } // reached",
    ] {
        assert_reached("cpp", "a.cc", &format!("void f() {{\n{body}\n}}\n"));
    }
    let code = "std::string join(std::vector<std::string> v) {\n\tstd::string r;\n\t\
                for (auto &s : v) { if (s.empty()) continue; r += s; }\n\treturn r;\n}\n\
                void f() { sink(join(src())); }\n";
    let out = scan(
        &taint_rule("cpp", &["src()"], &[], false),
        &[("a.cc", code)],
        &[],
    );
    assert_eq!(out.findings(), lines("a.cc", &[6]));
    assert_eq!(out.gap_count("SHAPE_DEPTH_BUDGET_EXCEEDED"), 0);
}

#[test]
fn cpp_shift_statements_move_taint_through_streams() {
    for body in [
        "std::ostringstream o;\no << \"a\" << src() << 1;\nsink(o.str()); // reached",
        "std::ostringstream o;\no << \"a\" << clean(src());\nsink(o.str());",
        "std::ostringstream o;\no << src();\no << \"a\";\nsink(o.str()); // reached",
        "std::string s = src(), a, b, c;\nstd::istringstream i(s);\ni >> a >> b;\nsink(b); // reached\nsink(c);",
        "int n = src(), m = 1;\nint k = m << n;\nsink(m);\nsink(k); // reached",
    ] {
        assert_reached("cpp", "a.cc", &format!("void f() {{\n{body}\n}}\n"));
    }
}

/// A value that is the variable itself, or a name of which nothing is known, says nothing more.
#[test]
fn an_unknown_object_is_reported_whatever_its_variable_was_assigned() {
    for value in ["str(x)", "x or {}", "x if x else y", "y"] {
        let code = format!("def f(x, y):\n    x = {value}\n    x.run()\n");
        let rule = taint_rule("python", &["src()"], &[], false);
        let out = scan(&rule, &[("a.py", &code)], &[]);
        assert_eq!(
            out.gap_count("DYNAMIC_DISPATCH_OR_REFLECTION"),
            1,
            "{value}"
        );
    }
    for code in [
        "def f(x, y, get=getattr):\n    get(x, y)\n",
        "def f(x, y):\n    get = getattr\n    get(x, y)\n",
    ] {
        let rule = taint_rule("python", &["src()"], &[], false);
        let out = scan(&rule, &[("a.py", code)], &[]);
        let gaps = out.gap_count("DYNAMIC_DISPATCH_OR_REFLECTION");
        assert_eq!(gaps, 1, "{code}");
    }
}

#[test]
fn an_unknown_call_is_reported_whatever_other_functions_call() {
    // Both calls are the first of their function.
    let code = "void a(void) { src(); }\nvoid b(char *(*g)(void)) { g(); }\n";
    for (language, file) in [("c", "a.c"), ("cpp", "a.cc")] {
        let out = scan(
            &taint_rule(language, &["src()"], &[], false),
            &[(file, code)],
            &[],
        );
        assert_eq!(out.gap_count("DYNAMIC_DISPATCH_OR_REFLECTION"), 1, "{file}");
    }
}

/// A taint rule from `src()` to the `$X` in `sink`.
fn focused_rule(language: &str, sink: &str) -> String {
    format!(
        "\
rules:
  - id: flow
    languages: [{language}]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources: [{{pattern: src()}}]
    pattern-sinks:
      - patterns: [{{pattern: '{sink}'}}, {{focus-metavariable: $X}}]
"
    )
}

/// `statements` in a function of each language that is in `languages`, on the lines from 2 on.
fn in_functions(languages: &[&str], statements: &str) -> Vec<(String, &'static str, String)> {
    let wrap = |language: &&str| {
        let (file, head, end, tail) = match *language {
            "python" => ("a.py", "def f(a, b):", "", ""),
            "go" => ("a.go", "package m; func f(a, b T) {", "", "}\n"),
            "c" => ("a.c", "void f(struct T a, struct T b) {", ";", "}\n"),
            _ => ("a.cpp", "void f(T a, T b) {", ";", "}\n"),
        };
        let body = statements.lines().map(|line| format!("    {line}{end}\n"));
        let code = format!("{head}\n{}{tail}", body.collect::<String>());
        (language.to_string(), file, code)
    };
    languages.iter().map(wrap).collect()
}

const LANGUAGES: [&str; 4] = ["python", "go", "c", "cpp"];

/// The sink is the part of the match that the focus names, wherever that is computed. What is
/// tainted next to it does not matter.
#[test]
fn a_focus_picks_out_a_part_of_a_nested_call() {
    let python = &["python"][..];
    let c_family = &["c", "cpp"][..];
    let not_go = &["python", "c", "cpp"][..];
    let not_c = &["python", "go", "cpp"][..];
    // The sink, a line where `$X` is tainted, and one where only something else is.
    for (languages, sink, tainted, other) in [
        (
            &LANGUAGES[..],
            "run(g($X), $Y)",
            "run(g(src()), a)",
            "run(g(a), src())",
        ),
        (
            &LANGUAGES,
            "run(g(h($X, $Y)))",
            "run(g(h(src(), a)))",
            "run(g(h(a, src())))",
        ),
        (
            &LANGUAGES,
            "$O.run(g($X))",
            "a.run(g(src()))",
            "src().run(g(a))",
        ),
        (&LANGUAGES, "return g($X, $Y)", "return g(src(), a)", ""),
        (
            &LANGUAGES,
            "return h(g($X), $Y)",
            "",
            "return h(g(a), src())",
        ),
        (
            &LANGUAGES,
            "$V = h(g($X), $Y)",
            "a = h(g(src()), b)",
            "a = h(g(b), src())",
        ),
        (
            &LANGUAGES,
            "$O.v = g($X, $Y)",
            "a.v = g(src(), b)",
            "a.v = g(b, src())",
        ),
        (
            &LANGUAGES,
            "$D.execute($Q.format($X))",
            "a.execute(b.format(src()))",
            "a.execute(src().format(b))",
        ),
        // The base of what is read.
        (
            &LANGUAGES,
            "run($X.v, $Y)",
            "run(src().v, a)",
            "run(a.v, src())",
        ),
        (
            &LANGUAGES,
            "run($X[0], $Y)",
            "run(src()[0], a)",
            "run(a[0], src())",
        ),
        (not_c, "$X.w.run($Y)", "src().w.run(a)", "a.w.run(src())"),
        (
            python,
            "run(k=g($X), j=$Y)",
            "run(k=g(src()), j=a)",
            "run(k=g(a), j=src())",
        ),
        (
            python,
            "run($Y if g($X) else 1)",
            "run(a if g(src()) else 1)",
            "run(src() if g(a) else 1)",
        ),
        (
            python,
            "run([g($X), $Y])",
            "run([g(src()), a])",
            "run([g(a), src()])",
        ),
        (python, "raise E(g($X), $Y)", "raise E(g(src()), a)", ""),
        (python, "raise E(g($X), $Y)", "", "raise E(g(a), src())"),
        (&LANGUAGES, "return g($X, $Y)", "", "return g(a, src())"),
        // Only a part of the focus is kept (`src()` of the cast), or it is read more than once.
        (python, "run($X, $Y)", "run(*src(), a)", "run(*a, src())"),
        (
            python,
            "run($X, $Y)",
            "run([i for i in src()], a)",
            "run([i for i in a], src())",
        ),
        (
            c_family,
            "run($X, $Y)",
            "run((char *)src(), a)",
            "run((char *)a, src())",
        ),
        (not_go, "return $X", "return src()", ""),
    ] {
        for (language, file, code) in in_functions(languages, &format!("{tainted}\n{other}")) {
            let out = scan(&focused_rule(&language, sink), &[(file, &code)], &[]);
            let expected = if tainted.is_empty() { &[][..] } else { &[2] };
            assert_eq!(
                out.findings(),
                lines(file, expected),
                "{language}: {sink}\n{code}"
            );
        }
    }
}

/// A focus that names no value which the analysis sees is reported. Nothing is reported where the
/// program has no value there: a function name, what is assigned to, and an operand of `sizeof`.
#[test]
fn a_focus_on_something_that_is_not_analyzed_is_reported() {
    let c_family = &["c", "cpp"][..];
    for (languages, sink, code, lost) in [
        (
            &LANGUAGES[..],
            "run($Y[g($X)])",
            "run(a[1])\nrun(b[src()])",
            false,
        ),
        (&LANGUAGES, "$X($Y)", "src().v(a)", true),
        (&LANGUAGES, "$X($Y)", "run(src())", false),
        (&["python"], "run(lambda: $X)", "run(lambda: a)", false),
        // Nothing takes the value.
        (&["python"], "assert $X", "assert g(src(), a)", true),
        (&["python"], "assert $X", "assert a", true),
        (
            c_family,
            "run($X ? $Y : 1)",
            "run(g(src(), a) ? a : 1)",
            true,
        ),
        (&LANGUAGES, "$X = g($Y)", "a = g(src())", false),
        (&LANGUAGES, "$X.v = g($Y)", "a.v = g(src())", false),
        (c_family, "run(sizeof($X))", "run(sizeof(a))", false),
    ] {
        for (language, file, code) in in_functions(languages, code) {
            let files = [(file, code.as_str())];
            let out = scan(&focused_rule(&language, sink), &files, &[]);
            let expected = if lost { &[2][..] } else { &[] };
            assert_eq!(out.findings(), lines(file, &[]), "{language}: {code}");
            assert_eq!(
                unanalyzed(&out, &files),
                lines(file, expected),
                "{language}: {sink}\n{code}"
            );
        }
    }
}

/// An element is not tainted by its index, so a source that is only an index is noted as not
/// followed. A sink that is a value or has a focus sees it all the same, and reports it.
#[test]
fn a_source_that_is_only_an_index_is_noted() {
    let rules = "\
rules:
  - id: flow
    languages: [python]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources:
      - patterns: [{pattern-inside: \"def f($P):\\n  ...\\n\"}, {pattern: $P}]
    pattern-sinks:
      - pattern: run(...)
      - patterns: [{pattern: 'put($A, $X)'}, {focus-metavariable: $X}]
";
    let code = "def f(key):\n    run(TABLE[key])\n    y = TABLE[key]\n    put(1, TABLE[key])\n";
    let files = [("a.py", code)];
    let out = scan(rules, &files, &[]);
    assert_eq!(out.findings(), lines("a.py", &[4]));
    assert_eq!(unanalyzed(&out, &files), lines("a.py", &[2, 3, 4]));
}

/// An element that is only read through, as `key[0]` of `key[0].name`, is no value of its own. A
/// sink that matches it is noted, and the index inside it does not stand for it.
#[test]
fn a_sink_on_an_element_that_is_read_through_is_noted() {
    let rules = "\
rules:
  - id: flow
    languages: [python]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources:
      - patterns: [{pattern-inside: \"def f($P):\\n  ...\\n\"}, {pattern: $P}]
    pattern-sinks:
      - pattern: $T[$I]
";
    let files = [("a.py", "def f(key):\n    x = key[0].name\n")];
    let out = scan(rules, &files, &[]);
    assert_eq!(out.findings(), lines("a.py", &[]));
    assert_eq!(unanalyzed(&out, &files), lines("a.py", &[2]));
}

/// What is assigned to a name that cannot be placed, as an undeclared member, is not followed any
/// further. A sink that is a value still sees the index of an element read there.
#[test]
fn a_value_sink_sees_an_index_in_what_is_not_followed() {
    let rules = "\
rules:
  - id: flow
    languages: [c, cpp]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: $T[$I]
";
    let code =
        "void f(void) {\n  int k = src();\n  name = table[k];\n  name = table[k].handle;\n}\n";
    // C keeps no value for `table[k]` under `.handle`, and notes it instead.
    for (file, found) in [("a.c", &[3][..]), ("a.cpp", &[3, 4])] {
        let files = [(file, code)];
        let out = scan(rules, &files, &[]);
        assert_eq!(out.findings(), lines(file, found), "{file}");
    }
}

/// The sink is only what the focus names, not the rest of the function that the match reaches around.
#[test]
fn a_focus_in_an_inner_function_does_not_hide_what_is_lost_there() {
    let go = "package m; func f(c chan int) {\nrun(func() {\nc <- 1000000000 + 1000000000\nsrc().v(1)\n})\n}\n";
    let files = [("a.go", go)];
    let out = scan(
        &focused_rule("go", "run(func() { ...; $X(1) })"),
        &files,
        &[],
    );
    assert_eq!(out.findings(), lines("a.go", &[]));
    assert_eq!(unanalyzed(&out, &files), lines("a.go", &[4]));

    let python = "import other\nother.start(lambda: [other.unknown(src(), 100000), run(1)])\n";
    let files = [("a.py", python)];
    let rule = focused_rule("python", "other.start(lambda: [$F, run($X)])");
    let out = scan(&rule, &files, &[REPORT]);
    assert_eq!(out.findings(), lines("a.py", &[]));
    let lost = gap_sites("a.py", &["other.unknown(src(), 100000)"]);
    assert_eq!(out.gaps(&files), lost);
    // Also where the lost call is what the sink checks.
    let rule = focused_rule("python", "other.start(lambda: [$X, run(1)])");
    let out = scan(&rule, &files, &[REPORT]);
    assert_eq!(out.findings(), lines("a.py", &[2]));
    assert_eq!(out.gaps(&files), lost);
}

/// The rule describes the call that the sink matches. The unknown calls inside are reported with
/// and without a focus.
#[test]
fn a_focus_does_not_change_which_calls_lose_taint() {
    for (language, file, code) in in_functions(&LANGUAGES, "run(g(h(src())))") {
        let focused = focused_rule(&language, "run(g(h($X)))");
        let whole = focused.replace(", {focus-metavariable: $X}", "");
        assert_ne!(focused, whole);
        let files = [(file, code.as_str())];
        for rules in [focused, whole] {
            let out = scan(&rules, &files, &[REPORT]);
            assert_eq!(out.findings(), lines(file, &[2]), "{rules}");
            let gaps = gap_sites(file, &["g(h(src()))", "h(src())"]);
            assert_eq!(out.gaps(&files), gaps, "{rules}");
        }
    }
}

/// A field of the focused value counts as a part of it. Semgrep and OpenGrep do not report it.
#[test]
fn a_focus_on_an_object_includes_the_field_that_is_passed() {
    for (language, file, code) in in_functions(&LANGUAGES, "a.v = src()\nrun(a.v)\nrun(a.w)") {
        let out = scan(
            &focused_rule(&language, "run($X.$F)"),
            &[(file, &code)],
            &[],
        );
        assert_eq!(out.findings(), lines(file, &[3]), "{language}");
    }
}

/// The sink is evaluated before the sanitizer that it is an argument of has a result (ADR 0001).
#[test]
fn a_focus_in_a_sanitizer_is_clean_only_if_the_sanitizer_is_not_exact() {
    for (exact, found) in [(true, &[2][..]), (false, &[])] {
        for (language, file, code) in in_functions(&LANGUAGES, "run(clean(src()))\nrun(clean(a))") {
            let sanitizer = format!(
                "    pattern-sanitizers: [{{pattern: clean(...), exact: {exact}}}]\n    pattern-sinks:"
            );
            let rules =
                focused_rule(&language, "run(clean($X))").replace("    pattern-sinks:", &sanitizer);
            let out = scan(&rules, &[(file, &code)], &[]);
            assert_eq!(
                out.findings(),
                lines(file, found),
                "{language}, exact: {exact}"
            );
        }
    }
}

/// With `exact: false`, everything inside the focused part is a sink, and nothing next to it.
#[test]
fn a_focused_sink_that_is_not_exact_checks_the_parts_of_its_focus() {
    let code = "run(1 if src() else 2, a)\nrun(1 if a else 2, src())";
    for (exact, found) in [(true, &[][..]), (false, &[2])] {
        for (language, file, code) in in_functions(&["python"], code) {
            let rules = focused_rule(&language, "run($X, $Y)").replace(
                "- patterns:",
                &format!("- exact: {exact}\n        patterns:"),
            );
            let out = scan(&rules, &[(file, &code)], &[]);
            assert_eq!(out.findings(), lines(file, found), "exact: {exact}");
        }
    }
}

/// A call in the focus counts for what it returns, not for what it takes.
#[test]
fn a_focus_on_a_call_checks_its_result() {
    let c_family = &["c", "cpp"][..];
    for (languages, sink, code) in [
        (&LANGUAGES[..], "run($X.v)", "run(CALL.v)"),
        (&LANGUAGES, "run($X[0])", "run(CALL[0])"),
        (&LANGUAGES, "run(g($X))", "run(g(CALL))"),
        (&LANGUAGES, "return $X", "return CALL"),
        (c_family, "run($X)", "run((char *)CALL)"),
        (&["python"], "run($X)", "run(*CALL)"),
    ] {
        for (call, found) in [
            ("h(src(), a.long_name)", &[2][..]),
            ("h(a.long_name, src())", &[2]),
            ("clean(src(), a.long_name)", &[]),
        ] {
            let code = code.replace("CALL", call);
            for (language, file, code) in in_functions(languages, &code) {
                let sanitizer = "    pattern-sanitizers: [{pattern: clean(...), exact: true}]\n";
                let rules = focused_rule(&language, sink) + sanitizer;
                let out = scan(&rules, &[(file, &code)], &[]);
                assert_eq!(out.findings(), lines(file, found), "{language}: {code}");
            }
        }
    }
}

/// What a macro adds has the place of the whole macro call, like the argument next to it.
#[test]
fn a_focus_in_a_macro_is_told_apart_from_what_is_next_to_it() {
    for (sink, body, tainted, other) in [
        (
            "$V = query($D, $X);",
            "query(esc(v), esc(w))",
            "a = Q(b, src())",
            "a = Q(src(), b)",
        ),
        (
            "$V = query($D, $X);",
            "query(\"db\", g(v, w))",
            "a = Q(b, src())",
            "a = Q(b, 1)",
        ),
        (
            "run(g($D, $X))",
            "run(g(esc(v), esc(w)))",
            "Q(b, src())",
            "Q(src(), b)",
        ),
        (
            "run(g($D, $X))",
            "run(g(\"db\", w))",
            "Q(b, src())",
            "Q(src(), b)",
        ),
    ] {
        for (language, file, code) in in_functions(&["c", "cpp"], &format!("{tainted}\n{other}")) {
            let code = format!("#define Q(v, w) {body}\n{code}");
            let out = scan(&focused_rule(&language, sink), &[(file, &code)], &[]);
            assert_eq!(out.findings(), lines(file, &[3]), "{language}: {code}");
        }
    }
}

/// `inner(1)` in a method stands for `this->inner(1)`. Nobody wrote that `this`, so no pattern can
/// name it, whatever the object holds.
#[test]
fn a_focus_on_the_name_of_a_method_does_not_check_the_object() {
    for call in ["inner(1)", "up(1)", "part(1)", "INNER(1)"] {
        let code = format!(
            "#define INNER(x) inner(x)
struct B {{ int up(int x) {{ return 0; }} }};
struct A : B {{
  char *v;
  int inner(int x) {{ return 0; }}
  static int part(int x) {{ return 0; }}
  void f() {{
    this->v = src();
    outer({call});
    outer(this->v);
  }}
}};
"
        );
        for sink in ["outer($X($A))", "outer($X)"] {
            let out = scan(&focused_rule("cpp", sink), &[("a.cpp", &code)], &[]);
            let expected = if sink == "outer($X)" { &[10][..] } else { &[] };
            assert_eq!(out.findings(), lines("a.cpp", expected), "{sink}: {code}");
        }
    }
    let written = "struct A {
  char *v;
  int inner(int x) { return 0; }
  void f(A &o) {
    o.v = src();
    outer(o.inner(1));
  }
};
";
    let rule = focused_rule("cpp", "outer($X.inner($A))");
    let out = scan(&rule, &[("a.cpp", written)], &[]);
    assert_eq!(out.findings(), lines("a.cpp", &[6]));
}

/// A `finally` block is analyzed once for each way into it.
#[test]
fn a_focus_is_checked_in_every_copy_of_a_finally_block() {
    for (sink, call) in [
        ("run($X)", "run(*x)"),
        ("run($X[0])", "run(x[0])"),
        ("run(g($X))", "run(g(x))"),
    ] {
        for (early, late, found) in [
            ("src()", "1", &[8][..]),
            ("1", "src()", &[8]),
            ("1", "1", &[]),
        ] {
            let code = format!(
                "def f(a):\n    try:\n        x = {early}\n        if a: return 1\n        x = {late}\n    \
                 finally:\n        y = 1\n        {call}\n"
            );
            let out = scan(&focused_rule("python", sink), &[("a.py", &code)], &[]);
            assert_eq!(out.findings(), lines("a.py", found), "{code}");
        }
    }
}

/// A statement that is not followed is only known as a whole, with and without a focus.
#[test]
fn a_focus_in_a_statement_that_is_not_followed_checks_all_of_it() {
    for (sink, statement) in [
        ("co_yield $X;", "co_yield g(x);"),
        ("co_return $X;", "co_return x;"),
    ] {
        for (value, found) in [("src()", &[3][..]), ("1", &[])] {
            let code = format!("T f(T x) {{\n    x = {value};\n    {statement}\n}}\n");
            let out = scan(&focused_rule("cpp", sink), &[("a.cpp", &code)], &[]);
            assert_eq!(out.findings(), lines("a.cpp", found), "{code}");
        }
    }
}

/// A source can be a part of a nested call as well.
#[test]
fn a_source_can_be_a_part_of_a_nested_call() {
    for (source, tainted, other) in [
        ("h(g($S), $T)", "run(h(g(a), b))", "run(g(a), h(b, a))"),
        ("h($S.v, $T)", "run(h(a.v, b))", "run(a.v, h(b, a.v))"),
    ] {
        for (language, file, code) in in_functions(&LANGUAGES, &format!("{tainted}\n{other}")) {
            let rules = focused_rule(&language, "run(...)")
                .replace(", {focus-metavariable: $X}", "")
                .replace(
                    "[{pattern: src()}]",
                    &format!(
                        "[{{patterns: [{{pattern: '{source}'}}, {{focus-metavariable: $S}}]}}]"
                    ),
                );
            let out = scan(&rules, &[(file, &code)], &[]);
            assert_eq!(out.findings(), lines(file, &[2]), "{language}: {code}");
        }
    }
}

/// Which of many subclasses is meant is not known, which the note at the call says. That is no reason
/// for the exit code of a scan that reached a limit.
#[test]
fn a_method_of_an_object_with_many_subclasses_reaches_no_limit() {
    for (value, call) in [
        ("h", "h = self.h\n        h(src())"),
        ("g", "self.g(src())"),
    ] {
        let mut code = format!(
            "class B:\n    g = None\n    def go(self):\n        {call}\n    def h(self, x):\n        sink(1)\n"
        );
        for at in 0..40 {
            code +=
                &format!("def f{at}(self, x):\n    pass\nclass C{at}(B):\n    {value} = f{at}\n");
        }
        let rule = taint_rule("python", &["src()"], &["sink(...)"], false);
        let out = scan(&rule, &[("a.py", &code)], &["--report-lost-taint"]);
        assert_eq!(
            out.gap_count("POLYMORPHIC_TARGET_BUDGET_EXCEEDED"),
            0,
            "{call}"
        );
        let notes = out.report["completeness"]["diagnostics"].as_array();
        assert!(notes.is_some_and(|notes| !notes.is_empty()), "{call}");
    }
}

/// `...` after an operator stands for all further operands, so a sink can match a chain at several
/// links. It is one sink, reported once with the whole chain, and a value in any link is found.
#[test]
fn a_sink_that_matches_a_chain_at_several_links_is_reported_once() {
    let rules = "\
rules:
  - id: flow
    languages: [python]
    mode: taint
    message: m
    severity: ERROR
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: '\"$S\" + ...'
";
    let code = "x = src()\nrun(\"a\" + x + \"b\")\nrun(\"a\" + \"b\" + x)\n";
    let out = scan(rules, &[("a.py", code)], &[]);
    let found: Vec<&str> = out.report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let start = f["start_byte"].as_u64().unwrap() as usize;
            &code[start..f["end_byte"].as_u64().unwrap() as usize]
        })
        .collect();
    assert_eq!(found, ["\"a\" + x + \"b\"", "\"a\" + \"b\" + x"]);

    // Two sources in two links are both on the way to the one report.
    let code = "x = src()\ny = src()\nrun(\"a\" + x + y)\n";
    let out = scan(rules, &[("a.py", code)], &[]);
    let found = out.report["findings"].as_array().unwrap();
    let sources: BTreeSet<u64> = found
        .iter()
        .flat_map(|f| f["trace"].as_array().unwrap())
        .filter(|step| step["kind"] == "source")
        .map(|step| step["start_line"].as_u64().unwrap())
        .collect();
    assert_eq!(sources, BTreeSet::from([1, 2]), "{found:?}");
}

/// Only a sanitizer of the same rule cleans an index, and only in the range that it cleans. An
/// exact sanitizer cleans what it returns, not what a sink sees inside its arguments (ADR 0001).
#[test]
fn an_index_is_cleaned_by_a_sanitizer_of_its_own_rule() {
    let rule = |id: &str, sink: &str, sanitizer: &str| {
        format!(
            "  - id: {id}\n    languages: [python]\n    mode: taint\n    message: m\n    \
             severity: ERROR\n    pattern-sources:\n      - pattern: src()\n    \
             pattern-sinks:\n      - patterns:\n          - pattern: {sink}\n          \
             - focus-metavariable: $Y\n{sanitizer}"
        )
    };
    let sanitizer = |body: &str| format!("    pattern-sanitizers:\n      - {body}\n");
    let code = "i = src()\nsink(1, clean(t[i]))\nsink(1, clean(x, t[i]))\nsink(1, t[clean(i)])\n";
    let cases = [
        (String::new(), &[2, 3, 4][..]),
        (sanitizer("pattern: clean(...)"), &[]),
        (sanitizer("{pattern: clean(...), exact: true}"), &[]),
        (
            sanitizer("patterns: [{pattern: 'clean($A, ...)'}, {focus-metavariable: $A}]"),
            &[3],
        ),
    ];
    for (body, found) in &cases {
        let rules = format!("rules:\n{}", rule("flow", "sink($X, $Y)", body));
        let out = scan(&rules, &[("a.py", code)], &[]);
        assert_eq!(out.findings(), lines("a.py", found), "{body}");
        // A second rule with another sanitizer changes nothing.
        let other = rule("other", "other($Y)", &sanitizer("pattern: clean(...)"));
        let out = scan(&format!("{rules}{other}"), &[("a.py", code)], &[]);
        assert_eq!(
            out.findings(),
            lines("a.py", found),
            "{body} with another rule"
        );
    }
    // The sink stands inside the sanitizer's argument, so what it returns does not matter.
    let exact = sanitizer("{pattern: clean(...), exact: true}");
    let rules = format!("rules:\n{}", rule("flow", "clean($Y)", &exact));
    let out = scan(&rules, &[("a.py", "i = src()\nclean(t[i])\n")], &[]);
    assert_eq!(out.findings(), lines("a.py", &[2]));
}
