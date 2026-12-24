use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

struct TempProject {
    dir: PathBuf,
}

impl TempProject {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "octoscanner-cpp-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp project dir");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write fixture file");
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempProject {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn scan_json(dir: &Path, rules: &Path, extra_args: &[&str]) -> (i32, Value, String) {
    let mut cmd = Command::new(bin_path());
    cmd.args(["scan", "--format", "json", "--rules"])
        .arg(rules)
        .args(extra_args)
        .arg(dir);
    let out = cmd.output().expect("run octoscanner");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON (code={code}): {e}\nstdout={}\nstderr={stderr}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (code, json, stderr)
}

fn finding_files_and_lines(json: &Value) -> Vec<(String, String, u64)> {
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["file"].as_str().unwrap().to_string(),
                f["start_line"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn write_cmd_taint_rule(proj: &TempProject) -> PathBuf {
    let path = proj.path().join("rules.yaml");
    fs::write(
        &path,
        r#"
rules:
  - id: cpp-cmd-injection
    mode: taint
    languages: [cpp]
    message: Tainted input reaches command execution sink
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input()
      - pattern: getenv(...)
    pattern-sanitizers:
      - pattern: shell_escape($X)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
      - patterns:
          - pattern: popen($CMD, ...)
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();
    path
}

#[test]
fn cpp_structural_search_and_fail_closed_validation() {
    let proj = TempProject::new("struct");
    proj.write(
        "app.cpp",
        r#"
#include <cstdlib>
#define RUN_CMD(x) do { std::system(x); } while (0)
int main() {
    std::system("ls");
    RUN_CMD("whoami");
    return 0;
}
"#,
    );
    let rule = proj.path().join("search.yaml");
    fs::write(
        &rule,
        r#"
rules:
  - id: cpp-std-system
    languages: [cpp]
    message: Direct std::system call
    severity: WARNING
    pattern: std::system($CMD)
"#,
    )
    .unwrap();

    // Structural search matches original unpreprocessed source (1 match inside main, plus 1 inside #define macro body text).
    let (code, json, _) = scan_json(proj.path(), &rule, &["-I", &proj.path().to_string_lossy()]);
    assert_eq!(code, 1);
    let hits = finding_files_and_lines(&json);
    assert!(
        hits.iter()
            .any(|(r, p, l)| r == "cpp-std-system" && p == "app.cpp" && *l == 5),
        "expected direct std::system match on line 5: {hits:?}"
    );
    // `RUN_CMD("whoami");` on line 6 MUST NOT be expanded for `mode: search`!
    assert!(
        !hits.iter().any(|(_, _, l)| *l == 6),
        "mode: search must NOT expand macros: {hits:?}"
    );

    // Invalid C++ rule pattern fails closed with exit 2.
    let bad = proj.path().join("bad.yaml");
    fs::write(
        &bad,
        r#"
rules:
  - id: bad-cpp
    languages: [cpp]
    message: broken
    severity: WARNING
    pattern: "std::system($X"
"#,
    )
    .unwrap();
    let out = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cpp_overload_selection_and_isolation() {
    let proj = TempProject::new("overload");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "overloads.hpp",
        r#"
void run_op(const char *cmd);
void run_op(int code);
"#,
    );
    proj.write(
        "overloads.cpp",
        r#"
#include "overloads.hpp"
void run_op(const char *cmd) {
    system(cmd);
}
void run_op(int code) {
    (void)code;
}
"#,
    );
    proj.write(
        "main.cpp",
        r#"
#include "overloads.hpp"
void vuln() {
    const char *src = get_user_input();
    run_op(src);
}
void safe() {
    const char *src = get_user_input();
    int n = atoi(src);
    run_op(n);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert_eq!(
        hits.len(),
        1,
        "expected exactly 1 finding (string overload only): {hits:?}"
    );
    assert_eq!(hits[0].1, "overloads.cpp");
    assert_eq!(hits[0].2, 4);
}

#[test]
fn cpp_virtual_cha_finds_vuln_sibling_without_blaming_safe_sibling() {
    let proj = TempProject::new("cha");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "exec.hpp",
        r#"
class Executor {
public:
    virtual void exec(const char *cmd) = 0;
};
class VulnExecutor : public Executor {
public:
    void exec(const char *cmd) override {
        system(cmd);
    }
};
class SafeExecutor : public Executor {
public:
    void exec(const char *cmd) override {
        (void)cmd;
    }
};
"#,
    );
    proj.write(
        "main.cpp",
        r#"
#include "exec.hpp"
void dispatch(Executor *e) {
    const char *src = get_user_input();
    e->exec(src);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert_eq!(
        hits.len(),
        1,
        "expected exactly 1 finding on VulnExecutor::exec: {hits:?}"
    );
    assert_eq!(hits[0].1, "exec.hpp");
    assert_eq!(hits[0].2, 9);
}

#[test]
fn cpp_header_template_pass_through() {
    let proj = TempProject::new("template");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "util.hpp",
        r#"
template <typename T>
T pass_through(T x) {
    return x;
}
"#,
    );
    proj.write(
        "main.cpp",
        r#"
#include "util.hpp"
void vuln() {
    const char *in = get_user_input();
    const char *out = pass_through<const char *>(in);
    system(out);
}
void safe() {
    const char *ok = pass_through<const char *>("echo ok");
    system(ok);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert_eq!(
        hits.len(),
        1,
        "expected only vuln() to fire via template: {hits:?}"
    );
    assert_eq!(hits[0].1, "main.cpp");
    assert_eq!(hits[0].2, 6);
}

#[test]
fn cpp_constructor_decl_and_raii_destructor_flows() {
    let proj = TempProject::new("ctor_raii");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "widget.hpp",
        r#"
class Widget {
    const char *cmd;
public:
    Widget(const char *s) : cmd(s) {}
    void run() {
        system(cmd);
    }
};
class Guard {
    const char *cmd;
public:
    Guard(const char *s) {
        this->cmd = s;
    }
    ~Guard() {
        popen(cmd, "r");
    }
};
"#,
    );
    proj.write(
        "main.cpp",
        r#"
#include "widget.hpp"
void vuln_ctor() {
    const char *src = get_user_input();
    Widget w(src);
    w.run();
}
void safe_ctor() {
    Widget w("echo hi");
    w.run();
}
void vuln_raii() {
    const char *src = get_user_input();
    Guard g(src);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert_eq!(
        hits.len(),
        2,
        "expected Widget::run and ~Guard findings: {hits:?}"
    );
    assert!(hits.iter().any(|(_, p, l)| p == "widget.hpp" && *l == 7));
    assert!(hits.iter().any(|(_, p, l)| p == "widget.hpp" && *l == 17));
}

#[test]
fn cpp_20_module_emits_precision_tier_gap_exit_codes() {
    let proj = TempProject::new("module");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "mod.cpp",
        r#"
export module sample;
export int safe_fn(int x) { return x + 1; }
"#,
    );
    let rule = write_cmd_taint_rule(&proj);

    // Default exit code is 0 (routine Precision-tier gap, zero findings, zero hard degradations).
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(
        code, 0,
        "expected exit 0 on clean C++20 module gap, stderr: {stderr}\njson: {json}"
    );
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT"
                && d["class"] == "precision_tier_gap"),
        "expected UNSUPPORTED_LANGUAGE_CONSTRUCT precision_tier_gap: {diags:?}"
    );

    // With --strict-complete, exit code is 3.
    let (strict_code, _, _) = scan_json(proj.path(), &rule, &["--strict-complete"]);
    assert_eq!(strict_code, 3);
}

#[test]
fn shared_h_header_analyzed_in_each_includers_language() {
    let proj = TempProject::new("dual_lang_header");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "shared.h",
        r#"
static void run_shared(const char *arg) {
#ifdef __cplusplus
    system(arg);
#else
    system(arg);
#endif
}
"#,
    );
    proj.write(
        "c_tu.c",
        r#"
#include "shared.h"
void c_entry(void) {
    char *s = getenv("CMD");
    run_shared(s);
}
"#,
    );
    proj.write(
        "cpp_tu.cpp",
        r#"
#include "shared.h"
void cpp_entry() {
    const char *s = getenv("CMD");
    run_shared(s);
}
"#,
    );
    let rule = proj.path().join("both.yaml");
    fs::write(
        &rule,
        r#"
rules:
  - id: dual-cmd
    mode: taint
    languages: [c, cpp]
    message: Command injection via shared header
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert!(
        !hits.is_empty(),
        "expected findings from shared.h included by C and C++ TUs: {hits:?}"
    );
    // Verify traces from both `c_tu.c` and `cpp_tu.cpp`!
    let findings = json["findings"].as_array().unwrap();
    let trace_files: Vec<String> = findings
        .iter()
        .flat_map(|f| {
            f["trace"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|s| s["file"].as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        trace_files.iter().any(|p| p == "c_tu.c"),
        "expected C TU trace through shared.h: {trace_files:?}"
    );
    assert!(
        trace_files.iter().any(|p| p == "cpp_tu.cpp"),
        "expected C++ TU trace through shared.h: {trace_files:?}"
    );
    // Because `__cplusplus` is defined for C++ TUs and undefined for C TUs, shared `.h`
    // `#ifdef __cplusplus` guards must NOT emit spurious `AMBIGUOUS_PREPROCESSOR_BRANCH`.
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        !diags
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH"),
        "unexpected AMBIGUOUS_PREPROCESSOR_BRANCH for #ifdef __cplusplus: {diags:?}"
    );
}

#[test]
fn cpp_paired_vuln_safe_suites_and_job_determinism() {
    let proj = TempProject::new("paired");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "vuln_and_safe.cpp",
        r#"
void cmd_vuln() {
    const char *x = getenv("CMD");
    system(x);
}
void cmd_safe() {
    const char *x = getenv("CMD");
    const char *clean = shell_escape(x);
    system(clean);
}
void sql_vuln() {
    const char *q = getenv("Q");
    sqlite3_exec(db, q);
}
void sql_safe() {
    const char *q = getenv("Q");
    const char *clean = sql_escape(q);
    sqlite3_exec(db, clean);
}
void path_vuln() {
    const char *p = getenv("FILE");
    fopen(p, "r");
}
void path_safe() {
    fopen("/etc/hostname", "r");
}
void fmt_vuln() {
    const char *m = getenv("MSG");
    printf(m);
}
void fmt_safe() {
    const char *m = getenv("MSG");
    printf("%s", m);
}
void mem_vuln(char *dst) {
    const char *src = getenv("DATA");
    strcpy(dst, src);
}
void mem_safe(char *dst) {
    strcpy(dst, "const");
}
"#,
    );
    let rule = proj.path().join("all.yaml");
    fs::write(
        &rule,
        r#"
rules:
  - id: cpp-cmd
    mode: taint
    languages: [cpp]
    message: cmd
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sanitizers:
      - pattern: shell_escape($X)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: system($X)
          - focus-metavariable: $X
  - id: cpp-sql
    mode: taint
    languages: [cpp]
    message: sql
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sanitizers:
      - pattern: sql_escape($X)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: sqlite3_exec($DB, $Q)
          - focus-metavariable: $Q
  - id: cpp-path
    mode: taint
    languages: [cpp]
    message: path
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - patterns:
          - pattern: fopen($P, ...)
          - focus-metavariable: $P
  - id: cpp-fmt
    mode: taint
    languages: [cpp]
    message: fmt
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - patterns:
          - pattern: printf($FMT)
          - focus-metavariable: $FMT
  - id: cpp-mem
    mode: taint
    languages: [cpp]
    message: mem
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - patterns:
          - pattern: strcpy($DST, $SRC)
          - focus-metavariable: $SRC
"#,
    )
    .unwrap();

    let (code1, json1, stderr1) = scan_json(proj.path(), &rule, &["--jobs", "1"]);
    assert_eq!(code1, 1, "stderr: {stderr1}");
    let hits = finding_files_and_lines(&json1);
    assert_eq!(
        hits.len(),
        5,
        "expected 1 vuln finding per class (5 total): {hits:?}"
    );

    // Determinism check: --jobs 1 vs --jobs 4 byte-for-byte JSON & SARIF equality!
    let j1 = Command::new(bin_path())
        .args(["scan", "--format", "json", "--jobs", "1", "--rules"])
        .arg(&rule)
        .arg(proj.path())
        .output()
        .unwrap();
    let j4 = Command::new(bin_path())
        .args(["scan", "--format", "json", "--jobs", "4", "--rules"])
        .arg(&rule)
        .arg(proj.path())
        .output()
        .unwrap();
    assert_eq!(
        j1.stdout, j4.stdout,
        "JSON output must be identical across --jobs 1 vs 4"
    );

    let s1 = Command::new(bin_path())
        .args(["scan", "--format", "sarif", "--jobs", "1", "--rules"])
        .arg(&rule)
        .arg(proj.path())
        .output()
        .unwrap();
    let s4 = Command::new(bin_path())
        .args(["scan", "--format", "sarif", "--jobs", "4", "--rules"])
        .arg(&rule)
        .arg(proj.path())
        .output()
        .unwrap();
    assert_eq!(
        s1.stdout, s4.stdout,
        "SARIF output must be identical across --jobs 1 vs 4"
    );
}

#[test]
fn cpp_try_catch_namespace_and_anon_ns_isolation() {
    let proj = TempProject::new("try_ns");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "tu_a.cpp",
        r#"
namespace {
    void helper(const char *s) {
        system(s);
    }
}
namespace app {
    void run_cmd(const char *s) {
        system(s);
    }
}
void a_entry() {
    using namespace app;
    const char *src = get_user_input();
    try {
        if (src) {
            throw 1;
        }
    } catch (...) {
        run_cmd(src);
    }
}
"#,
    );
    proj.write(
        "tu_b.cpp",
        r#"
namespace {
    void helper(const char *s) {
        (void)s;
    }
}
void b_entry() {
    const char *src = get_user_input();
    helper(src);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    // Only `a_entry()` -> `app::run_cmd` fires; `b_entry()` calls its OWN anonymous-namespace safe `helper`!
    assert_eq!(
        hits.len(),
        1,
        "expected only app::run_cmd via try/catch + using namespace: {hits:?}"
    );
    assert_eq!(hits[0].1, "tu_a.cpp");
    assert_eq!(hits[0].2, 9);
}

#[test]
fn cpp_std_ifstream_path_traversal_and_raw_string_and_tied_overload_gap() {
    let proj = TempProject::new("ifstream_tie");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "io.cpp",
        r#"
void open_vuln() {
    const char *p = getenv("FILE");
    std::ifstream ifs(p);
    std::string banner = R"(hello "system(x)" world)";
    (void)banner;
}
void open_safe() {
    std::ifstream ifs("/etc/hosts");
}
"#,
    );
    let rule = proj.path().join("io.yaml");
    fs::write(
        &rule,
        r#"
rules:
  - id: cpp-ifstream-path
    mode: taint
    languages: [cpp]
    message: Path traversal via std::ifstream
    severity: ERROR
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - patterns:
          - pattern: std::ifstream $F($P);
          - focus-metavariable: $P
"#,
    )
    .unwrap();
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert_eq!(
        hits.len(),
        1,
        "expected only open_vuln() std::ifstream finding: {hits:?}"
    );
    assert_eq!(hits[0].1, "io.cpp");
    assert_eq!(hits[0].2, 4);
}

#[test]
fn cpp_tied_overload_polymorphic_may_taint_and_dynamic_call_gap() {
    let proj = TempProject::new("tied_dyn");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "a.cpp",
        r#"
void ambig(const char *s) {
    system(s);
}
"#,
    );
    proj.write(
        "b.cpp",
        r#"
void ambig(const char *s) {
    (void)s;
}
void call_ambig_and_dyn(void (*cb)(const char *)) {
    const char *src = get_user_input();
    ambig(src);
    cb(src);
}
"#,
    );
    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert!(
        hits.iter().any(|(_, p, l)| p == "a.cpp" && *l == 3),
        "expected PolymorphicMayTaint finding in a.cpp:3: {hits:?}"
    );
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_EXTERNAL_DEFINITION"),
        "expected AMBIGUOUS_EXTERNAL_DEFINITION gap: {diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "DYNAMIC_DISPATCH_OR_REFLECTION"),
        "expected DYNAMIC_DISPATCH_OR_REFLECTION gap for cb(src): {diags:?}"
    );
}

#[test]
fn cpp_try_body_taint_switch_cases_class_template_using_shadow_implicit_this_and_ns_metavar() {
    let proj = TempProject::new("review_cases");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "features.hpp",
        r#"
template <typename T>
class Box {
public:
    T get(T x) {
        return x;
    }
};

class Runner {
public:
    void exec_sink(const char *s) {
        system(s);
    }
    void start(const char *s) {
        exec_sink(s);
    }
};

void dispatch(const char *s) {
    (void)s;
}

namespace danger {
    void dispatch(const char *s) {
        system(s);
    }
}
"#,
    );
    proj.write(
        "features.cpp",
        r#"
#include "features.hpp"

void test_try_and_switch(int k) {
    const char *x = nullptr;
    try {
        x = get_user_input();
        might_throw();
    } catch (...) {
        switch (k) {
        case 1:
            break;
        case 2:
            system(x);
            break;
        }
    }
}

void test_class_template() {
    Box<const char *> b;
    const char *src = get_user_input();
    const char *out = b.get(src);
    system(out);
}

void test_using_shadow() {
    using danger::dispatch;
    const char *src = get_user_input();
    dispatch(src);
}

void test_implicit_this() {
    Runner r;
    const char *src = get_user_input();
    r.start(src);
}

void test_ns_metavar() {
    danger::dispatch("ls");
}
"#,
    );

    let rule = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert!(
        hits.iter().any(|(_, p, l)| p == "features.cpp" && *l == 14),
        "expected try -> catch -> switch case 2 finding: {hits:?}"
    );
    assert!(
        hits.iter().any(|(_, p, l)| p == "features.cpp" && *l == 24),
        "expected class template Box<T>::get finding: {hits:?}"
    );
    assert!(
        hits.iter().any(|(_, p, l)| p == "features.hpp" && *l == 26),
        "expected `using danger::dispatch;` shadowing global safe dispatch: {hits:?}"
    );
    assert!(
        hits.iter().any(|(_, p, l)| p == "features.hpp" && *l == 13),
        "expected implicit-`this` call `exec_sink(s)` inside Runner::start: {hits:?}"
    );

    // Structural search with metavariable in qualified identifier: `$NS::dispatch($X)`.
    let srule = proj.path().join("ns_search.yaml");
    fs::write(
        &srule,
        r#"
rules:
  - id: cpp-ns-dispatch
    languages: [cpp]
    message: Qualified dispatch call
    severity: WARNING
    pattern: $NS::dispatch($X)
"#,
    )
    .unwrap();
    let (scode, sjson, sstderr) = scan_json(proj.path(), &srule, &[]);
    assert_eq!(scode, 1, "stderr: {sstderr}");
    let shits = finding_files_and_lines(&sjson);
    assert!(
        shits
            .iter()
            .any(|(r, p, l)| r == "cpp-ns-dispatch" && p == "features.cpp" && *l == 40),
        "expected `$NS::dispatch($X)` match on line 40: {shits:?}"
    );
}

#[test]
fn cpp_namespaced_ifndef_cha_and_out_of_line_dtor_and_recv_ptr_arith() {
    let proj = TempProject::new("ns_ifndef_cha_dtor");
    proj.write("compile_flags.txt", "-I.\n");
    proj.write(
        "mod.h",
        r#"
namespace Mod {
class Base {
public:
    virtual void action(char *data) = 0;
};
#ifndef OMITBAD
class Bad : public Base {
public:
    void action(char *data);
};
class Holder {
public:
    Holder(char *dataCopy);
    ~Holder();
private:
    char *data;
};
#endif
}
"#,
    );
    proj.write(
        "mod_impl.cpp",
        r#"
#include "mod.h"
namespace Mod {
#ifndef OMITBAD
void Bad::action(char *data) {
    system(data);
}
Holder::Holder(char *dataCopy) {
    data = dataCopy;
    recv(0, (char *)(data + 0), 99, 0);
}
Holder::~Holder() {
    system(data);
}
#endif
}
"#,
    );
    proj.write(
        "mod_entry.cpp",
        r#"
#include "mod.h"
namespace Mod {
#ifndef OMITBAD
void entry() {
    char buf[100] = "";
    char *data = buf;
    recv(0, (char *)(data + 0), 99, 0);
    Base *b = new Bad;
    b->action(data);
    Holder h(data);
}
#endif
}
"#,
    );
    let rule = proj.path().join("rule.yaml");
    fs::write(
        &rule,
        r#"
rules:
  - id: cpp-recv-system
    mode: taint
    languages: [cpp]
    message: Network input flows into system
    severity: ERROR
    pattern-sources:
      - pattern: recv($S, $B, ...)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();
    let (code, json, stderr) = scan_json(proj.path(), &rule, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let hits = finding_files_and_lines(&json);
    assert!(
        hits.iter().any(|(_, p, l)| p == "mod_impl.cpp" && *l == 6),
        "expected namespaced CHA virtual override finding at mod_impl.cpp:6: {hits:?}"
    );
    assert!(
        hits.iter().any(|(_, p, l)| p == "mod_impl.cpp" && *l == 13),
        "expected cross-file constructor->implicit destructor finding at mod_impl.cpp:13: {hits:?}"
    );
}

/// C and C++ files are solved apart, so a call from one to the other is not followed. The tainted
/// argument is reported as lost, if the rule has a sink in the language of the caller.
#[test]
fn a_call_between_a_c_and_a_cpp_file_is_reported_as_not_followed() {
    let run = "void run(const char *s) { system(s); }\n";
    let in_cpp = format!("extern \"C\" {{\n{run}}}\n");
    let from_c = "void run(const char *s);\nvoid f(void) { run(getenv(\"A\")); system(\"x\"); }\n";
    let from_cpp =
        "extern \"C\" void run(const char *s);\nvoid f() { run(getenv(\"A\")); system(\"x\"); }\n";
    for (label, caller, callee) in [
        ("c-calls-cpp", ("a.c", from_c), ("b.cc", in_cpp.as_str())),
        ("cpp-calls-c", ("a.cc", from_cpp), ("b.c", run)),
        (
            "cpp-calls-cpp",
            ("a.cc", from_cpp),
            ("b.cc", in_cpp.as_str()),
        ),
    ] {
        let proj = TempProject::new(label);
        let rules = write_cmd_taint_rule(&proj);
        let both = fs::read_to_string(&rules).unwrap();
        fs::write(&rules, both.replace("[cpp]", "[c, cpp]")).unwrap();
        for (file, text) in [caller, callee] {
            proj.write(&format!("src/{file}"), text);
        }
        let args = ["--report-lost-taint"];
        let (_, json, _) = scan_json(&proj.path().join("src"), &rules, &args);
        let call_start = caller.1.find("run(getenv").unwrap() as u64;
        let is_reported = json["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["file"] == caller.0 && d["start_byte"] == call_start);
        let is_followed = !finding_files_and_lines(&json).is_empty();
        assert_eq!(is_followed, label == "cpp-calls-cpp", "{label}");
        assert_eq!(is_reported, !is_followed, "{label}: {json}");
    }
}

/// A value written to a place that is not followed, and a call on a loop variable whose method is
/// not found, are reported.
#[test]
fn what_is_not_followed_in_writes_and_loops_is_reported() {
    let place = "int *place(void);\nvoid f(void) { *place() ";
    let class =
        "struct R { void run(const char *s); };\nvoid f(R (&all)[2]) { for (auto &r : all) ";
    // Either of the two may be the pointer.
    let sum = "void f(struct B *b, index i) { *(i + b->at) ";
    let written = "(long)getenv(\"A\")";
    for (file, start, lost) in [
        ("a.c", place, format!("= {written}")),
        ("a.c", place, format!("+= {written}")),
        ("a.cc", place, format!("+= {written}")),
        ("a.cc", class, "r.run(getenv(\"A\"))".to_string()),
        ("a.c", sum, format!("= {written}")),
        ("a.cc", sum, format!("= {written}")),
    ] {
        for (value, is_reported) in [(lost.clone(), true), (lost.replace("getenv", "f"), false)] {
            let proj = TempProject::new("lost-write");
            let rules = write_cmd_taint_rule(&proj);
            let both = fs::read_to_string(&rules).unwrap();
            fs::write(&rules, both.replace("[cpp]", "[c, cpp]")).unwrap();
            let program = format!("{start}{value}; system(\"x\"); }}\n");
            proj.write(&format!("src/{file}"), &program);
            let args = ["--report-lost-taint"];
            let (_, json, _) = scan_json(&proj.path().join("src"), &rules, &args);
            let diagnostics = json["completeness"]["diagnostics"].as_array().unwrap();
            let is_lost = |d: &serde_json::Value| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT";
            assert_eq!(
                diagnostics.iter().any(is_lost),
                is_reported,
                "{program}{json}"
            );
        }
    }
}

/// `class API S { ... }` when nothing says what `API` is, because its header was not found.
#[test]
fn a_class_with_an_unknown_macro_before_its_name_is_analyzed() {
    let proj = TempProject::new("class-macro");
    proj.write(
        "app.cpp",
        r#"#include "generated/export.h"
class API Command {
    std::string text, other;
public:
    Command() : other("ls") {}
    void set(std::string x) { text = x; }
    void run() { system(text); }
    void safe() { system(other); }
};
class API(1) OLD Worker final : public Command {
    std::string text;
public:
    Worker() : text("ls") {}
    void set(std::string x);
    void run() { system(text); }
};
void Worker::set(std::string x) { text = x; }
struct API Box { std::string text; };
int main() {
    struct stat info{};
    Command c;
    c.set(getenv("A"));
    c.run();
    c.safe();
    Worker w;
    w.set(getenv("B"));
    w.run();
    Box b;
    b.text = getenv("C");
    system(b.text);
    system(info.name);
}
"#,
    );
    let taint = write_cmd_taint_rule(&proj);
    let (code, json, stderr) = scan_json(proj.path(), &taint, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let lines: Vec<u64> = finding_files_and_lines(&json)
        .iter()
        .map(|(_, _, line)| *line)
        .collect();
    assert_eq!(lines, [7, 15, 30]);
    let codes: Vec<&str> = json["completeness"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"MISSING_HEADER"), "{codes:?}");
    assert!(!codes.contains(&"SYNTAX_PARSE_ERROR"), "{codes:?}");
}

/// Names before `{` that look like a macro and a class, but are not.
#[test]
fn only_macros_before_a_class_name_are_left_out() {
    let proj = TempProject::new("class-lookalikes");
    proj.write(
        "app.cpp",
        r#"// The settings of this class
Config options{};
struct Entry { std::string text; };
struct API Holder { const char *end = "}"; std::string text; void set(std::string x) { text = x; } void run() { system(text); } };
class OLD(1) API(2) Runner : public Base<int(int)> {
public:
#ifdef WITH_COUNT
    int count;
#endif
    std::string text;
    void set(std::string x) { text = x; }
    void run() { system(text); }
};
struct Entry make(std::string x) { struct Entry e{}; e.text = x; return e; }
int main() {
    Holder h;
    h.set(getenv("A"));
    h.run();
    Runner r;
    r.set(getenv("B"));
    r.run();
    struct Entry e = make(getenv("C"));
    system(e.text);
    struct Entry clean = make("ls");
    system(clean.text);
}
"#,
    );
    let rules = write_cmd_taint_rule(&proj);
    let (_, json, stderr) = scan_json(proj.path(), &rules, &[]);
    let lines: Vec<u64> = finding_files_and_lines(&json)
        .iter()
        .map(|(_, _, line)| *line)
        .collect();
    assert_eq!(lines, [4, 12, 23], "stderr: {stderr}");
    let search = proj.path().join("search.yaml");
    fs::write(
        &search,
        "rules: [{id: config, languages: [cpp], message: m, severity: ERROR, pattern: 'Config $X{};'}]",
    )
    .unwrap();
    let (_, json, stderr) = scan_json(proj.path(), &search, &[]);
    assert_eq!(finding_files_and_lines(&json).len(), 1, "stderr: {stderr}");
}

/// `class Config options{}` defines a variable, and `class API S { ... }` a class.
#[test]
fn a_variable_with_braces_is_no_class_with_a_macro() {
    let proj = TempProject::new("class-variable");
    proj.write(
        "app.cpp",
        r#"class Config options{};
struct Config more{1, [](int x) { return x; }};
union Config last{[] { int k = 1; return k; }()};
struct Config quiet{[](int x) noexcept(true) { return x; }};
struct Config unread{[](int x) { return x; }, va_arg(ap, int)};
struct Config after{call([] { return 1; }), sizeof(int) SEPARATOR 1};
class API Runner { void run(std::string x) { system(x); } };
struct API Other { void run(std::string x) { system(x); } };
class API Late { auto run(std::string x) -> void { system(x); } };
class API Made { Made() : a(1) {} ~Made() {} operator int() const& { return 1; } };
struct API Guarded { int run() try { return 1; } catch (...) { return 0; } };
union API Generic { template <class T> T* run(T x) { return &x; } };
class API Marked { DECLARE(int) void run(std::string x) { system(x); } };
class API Named { DECLARE(int, x) Named() {} };
class API Derived : Runner {};
int main() {
    class Config inner{first(1), {2}};
}
"#,
    );
    let rules = write_cmd_taint_rule(&proj);
    let (_, json, stderr) = scan_json(proj.path(), &rules, &[]);
    let hidden: Vec<u64> = json["completeness"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT")
        .map(|d| d["start_byte"].as_u64().unwrap())
        .collect();
    let source = fs::read_to_string(proj.path().join("app.cpp")).unwrap();
    let macros: Vec<u64> = source
        .match_indices("API")
        .map(|(at, _)| at as u64)
        .collect();
    assert_eq!(hidden, macros, "stderr: {stderr}");
}

/// Each statement stands in two copies of the one around it.
#[test]
fn nested_statements_with_alternatives_keep_the_rest_of_the_file() {
    let proj = TempProject::new("nested-alternatives");
    let rules = write_cmd_taint_rule(&proj);
    for (depth, is_reported) in [(3, false), (18, true)] {
        let mut code = String::from("work();");
        for _ in 0..depth {
            code = format!("OUT = run([&] {{ {code} }});");
        }
        proj.write(
            "app.cpp",
            &format!(
                "#ifdef A\n#define OUT out[0]\n#else\n#define OUT out[1]\n#endif\nvoid all(int *out) {{ {code} }}\nint main() {{ system(getenv(\"A\")); }}\n"
            ),
        );
        let (_, json, stderr) = scan_json(proj.path(), &rules, &[]);
        assert_eq!(finding_files_and_lines(&json).len(), 1, "stderr: {stderr}");
        let over_budget = json["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "PREPROC_BUDGET_EXCEEDED");
        assert_eq!(over_budget, is_reported, "depth {depth}");
    }
}
