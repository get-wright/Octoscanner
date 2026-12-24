//! End-to-end C cross-file taint, `compile_commands.json` / `compile_flags.txt`,
//! linkage isolation, unknown `#ifdef`, function-pointer resolution, and precision-tier gap
//! acceptance tests (Issue #13 / ADR 0002 / ADR 0003).

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "octoscanner_c_cross_{label}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_cmdi_rule(dir: &Path) -> PathBuf {
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cross-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Cross-file command injection
    pattern-sources:
      - pattern: getenv($K)
      - pattern: argv[$I]
    pattern-sanitizers:
      - pattern: sanitize_cmd($X)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();
    rules
}

fn run_scan_raw(
    rules_path: &Path,
    target: &Path,
    format: &str,
    extra_args: &[&str],
) -> (i32, String, String) {
    let out = Command::new(bin_path())
        .args(["scan", "--rules"])
        .arg(rules_path)
        .args(["--format", format])
        .args(extra_args)
        .arg(target)
        .output()
        .expect("failed to execute octoscanner");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (code, stdout, stderr)
}

fn run_scan_json(rules_path: &Path, target: &Path, extra_args: &[&str]) -> (i32, Value, String) {
    let (code, stdout, stderr) = run_scan_raw(rules_path, target, "json", extra_args);
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("invalid JSON output (exit={code}): {err}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, json, stderr)
}

#[test]
fn header_declaration_matched_to_external_definition_with_stitched_cross_file_trace() {
    let dir = make_temp_dir("hdr_ext_trace");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("include")).unwrap();

    fs::write(
        proj.join("include/util.h"),
        "#ifndef UTIL_H\n#define UTIL_H\nint run_cmd(const char *cmd);\n#endif\n",
    )
    .unwrap();
    let util_c = r#"#include "util.h"
int run_cmd(const char *cmd) {
    return system(cmd);
}
"#;
    fs::write(proj.join("util.c"), util_c).unwrap();
    let main_c = r#"#include "util.h"
int main(int argc, char **argv) {
    char *input = argv[1];
    return run_cmd(input);
}
"#;
    fs::write(proj.join("main.c"), main_c).unwrap();

    let rules = write_cmdi_rule(&dir);
    let inc_arg = proj.join("include").to_string_lossy().into_owned();
    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", &inc_arg]);
    assert_eq!(code, 1, "stderr: {stderr}");

    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "got {findings:?}");
    let f = &findings[0];
    assert_eq!(f["file"], "util.c");
    assert_eq!(f["start_line"], 3);

    // Verify stitched cross-file trace spans `main.c` -> `util.c`.
    let trace = f["trace"].as_array().unwrap();
    let files: Vec<&str> = trace.iter().map(|s| s["file"].as_str().unwrap()).collect();
    let kinds: Vec<&str> = trace.iter().map(|s| s["kind"].as_str().unwrap()).collect();
    assert!(files.contains(&"main.c"), "trace: {trace:?}");
    assert!(files.contains(&"util.c"), "trace: {trace:?}");
    assert_eq!(kinds.first(), Some(&"source"), "trace: {trace:?}");
    assert!(kinds.contains(&"call"), "trace: {trace:?}");
    assert!(kinds.contains(&"parameter"), "trace: {trace:?}");
    assert_eq!(kinds.last(), Some(&"sink"), "trace: {trace:?}");

    // Header include guard must NOT emit `AMBIGUOUS_PREPROCESSOR_BRANCH`, and `-I` prevents `MISSING_BUILD_METADATA`.
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        !diags
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH"),
        "unexpected branch ambiguity: {diags:?}"
    );
    assert!(
        !diags.iter().any(|d| d["code"] == "MISSING_BUILD_METADATA"),
        "unexpected missing build metadata when -I passed: {diags:?}"
    );

    // Determinism across `--jobs 1` vs `--jobs 4` for JSON and SARIF.
    let (c1, j1, _) = run_scan_raw(&rules, &proj, "json", &["-I", &inc_arg, "--jobs", "1"]);
    let (c4, j4, _) = run_scan_raw(&rules, &proj, "json", &["-I", &inc_arg, "--jobs", "4"]);
    assert_eq!(c1, 1);
    assert_eq!(c4, 1);
    assert_eq!(j1, j4, "JSON must be byte-for-byte identical across --jobs");

    let (sc1, s1, _) = run_scan_raw(&rules, &proj, "sarif", &["-I", &inc_arg, "--jobs", "1"]);
    let (sc4, s4, _) = run_scan_raw(&rules, &proj, "sarif", &["-I", &inc_arg, "--jobs", "4"]);
    assert_eq!(sc1, 1);
    assert_eq!(sc4, 1);
    assert_eq!(
        s1, s4,
        "SARIF must be byte-for-byte identical across --jobs"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn macro_wrapped_sink_across_files_reports_exact_original_source_spans() {
    let dir = make_temp_dir("macro_cross_file");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("inc")).unwrap();

    fs::write(
        proj.join("inc/macros.h"),
        "#define EXEC_CMD(x) system(x)\nint dispatch(const char *arg);\n",
    )
    .unwrap();
    let exec_c = r#"#include "macros.h"
int dispatch(const char *arg) {
    return EXEC_CMD(arg);
}
"#;
    fs::write(proj.join("exec.c"), exec_c).unwrap();
    let main_c = r#"#include "macros.h"
int main(void) {
    char *u = getenv("USER_CMD");
    return dispatch(u);
}
"#;
    fs::write(proj.join("main.c"), main_c).unwrap();

    let rules = write_cmdi_rule(&dir);
    let inc = proj.join("inc").to_string_lossy().into_owned();
    let (code, json, stderr) = run_scan_json(&rules, &proj, &["--include-dir", &inc]);
    assert_eq!(code, 1, "stderr: {stderr}");

    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "got {findings:?}");
    let f = &findings[0];
    assert_eq!(f["file"], "exec.c");
    assert_eq!(f["start_line"], 3);
    let expected_arg_start = exec_c.find("EXEC_CMD(arg)").unwrap() + "EXEC_CMD(".len();
    assert_eq!(f["start_byte"], expected_arg_start as u64);
    assert_eq!(f["end_byte"], (expected_arg_start + "arg".len()) as u64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compile_commands_compile_flags_and_cli_overrides_select_active_ifdef_branch() {
    let dir = make_temp_dir("compile_db_ifdef");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("hdrs")).unwrap();

    fs::write(proj.join("hdrs/api.h"), "int run_cmd(const char *c);\n").unwrap();
    fs::write(
        proj.join("exec.c"),
        r#"#include "api.h"
#ifdef USE_SAFE
int run_cmd(const char *c) {
    return safe_exec(c);
}
#else
int run_cmd(const char *c) {
    return system(c);
}
#endif
"#,
    )
    .unwrap();
    fs::write(
        proj.join("main.c"),
        r#"#include "api.h"
int main(int argc, char **argv) {
    return run_cmd(argv[1]);
}
int list(void) {
    return system("ls");
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    // 1. Explicit `--compile-commands` with `-DUSE_SAFE` (shell-escaped `command` form) -> safe (exit 0)!
    let db_safe_path = dir.join("db_safe.json");
    let db_safe = format!(
        r#"[
  {{"directory": "{}", "file": "exec.c", "command": "cc -Ihdrs -DUSE_SAFE -c exec.c"}},
  {{"directory": "{}", "file": "main.c", "arguments": ["cc", "-I", "hdrs", "-c", "main.c"]}}
]"#,
        proj.display(),
        proj.display()
    );
    fs::write(&db_safe_path, db_safe).unwrap();
    let db_safe_str = db_safe_path.to_string_lossy().into_owned();
    let (code_safe, json_safe, stderr_safe) =
        run_scan_json(&rules, &proj, &["--compile-commands", &db_safe_str]);
    assert_eq!(code_safe, 0, "stderr: {stderr_safe}\njson: {json_safe}");
    assert_eq!(json_safe["findings"].as_array().unwrap().len(), 0);
    assert_eq!(json_safe["completeness"]["complete"], true);
    // Tainted `argv[1]` reaches the external `safe_exec`, the only thing left unfollowed.
    let (_, json_reported, _) = run_scan_json(
        &rules,
        &proj,
        &["--compile-commands", &db_safe_str, "--report-lost-taint"],
    );
    assert_eq!(
        json_reported["completeness"]["summary"],
        serde_json::json!({
            "degradation": {},
            "precision_gap": { "UNSUPPORTED_LANGUAGE_CONSTRUCT": 1 }
        })
    );

    // 2. Explicit `--compile-commands` with `-UUSE_SAFE` -> `#else` vulnerable branch, ZERO ambiguity!
    let db_vuln_path = dir.join("db_vuln.json");
    let db_vuln = format!(
        r#"[
  {{"directory": "{}", "file": "exec.c", "arguments": ["cc", "-Ihdrs", "-UUSE_SAFE", "-c", "exec.c"]}},
  {{"directory": "{}", "file": "main.c", "arguments": ["cc", "-Ihdrs", "-c", "main.c"]}}
]"#,
        proj.display(),
        proj.display()
    );
    fs::write(&db_vuln_path, db_vuln).unwrap();
    let db_vuln_str = db_vuln_path.to_string_lossy().into_owned();
    let (code_vuln, json_vuln, _) =
        run_scan_json(&rules, &proj, &["--compile-commands", &db_vuln_str]);
    assert_eq!(code_vuln, 1);
    assert_eq!(json_vuln["findings"].as_array().unwrap().len(), 1);
    let diags_v = json_vuln["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        !diags_v
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH"),
        "explicit -UUSE_SAFE must not emit ambiguity: {diags_v:?}"
    );

    // 3. CLI `-D USE_SAFE` overrides `-UUSE_SAFE` from compile_commands.json -> safe (exit 0)!
    let (code_override, json_override, _) = run_scan_json(
        &rules,
        &proj,
        &["--compile-commands", &db_vuln_str, "-D", "USE_SAFE"],
    );
    assert_eq!(code_override, 0);
    assert_eq!(json_override["findings"].as_array().unwrap().len(), 0);

    // 4. Auto-discovered `compile_flags.txt` at scan root with `-Ihdrs` + `-DUSE_SAFE` -> safe (exit 0)!
    fs::write(
        proj.join("compile_flags.txt"),
        "# auto-discovered flags\n-Ihdrs\n-DUSE_SAFE\n",
    )
    .unwrap();
    let (code_flags, json_flags, _) = run_scan_json(&rules, &proj, &[]);
    assert_eq!(code_flags, 0);
    assert_eq!(json_flags["findings"].as_array().unwrap().len(), 0);
    assert_eq!(json_flags["completeness"]["complete"], true);
    let (_, json_reported, _) = run_scan_json(&rules, &proj, &["--report-lost-taint"]);
    assert_eq!(
        json_reported["completeness"]["summary"],
        serde_json::json!({
            "degradation": {},
            "precision_gap": { "UNSUPPORTED_LANGUAGE_CONSTRUCT": 1 }
        })
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_ifdef_analyzes_both_branches_conservatively_with_precision_gap() {
    let dir = make_temp_dir("unknown_ifdef");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Case 1: Vulnerable code is inside `#ifdef UNKNOWN_FLAG` (NOT `#else`) — both top-level and in-function!
    fs::write(
        proj.join("exec.c"),
        r#"
#ifdef ENABLE_SHELL
int run_top(const char *c) {
    return system(c);
}
#else
int run_top(const char *c) {
    return safe_exec(c);
}
#endif

void run_inline(const char *c) {
#ifdef INLINE_SHELL
    system(c);
#else
    safe_exec(c);
#endif
}
"#,
    )
    .unwrap();
    fs::write(
        proj.join("main.c"),
        r#"
int run_top(const char *c);
void run_inline(const char *c);
int main(int argc, char **argv) {
    run_top(argv[1]);
    run_inline(argv[1]);
    return 0;
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    let (code, json, stderr) = run_scan_json(&rules, &proj, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "both top-level and in-function unknown `#ifdef` branches must fire: {findings:?}"
    );
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    let ambig_count = diags
        .iter()
        .filter(|d| d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH")
        .count();
    assert_eq!(
        ambig_count, 2,
        "expected 2 site-deduplicated AMBIGUOUS_PREPROCESSOR_BRANCH gaps: {diags:?}"
    );
    assert_eq!(json["completeness"]["has_degradation"], false);

    // Also verifies `MISSING_BUILD_METADATA` was emitted once when no metadata / -I / -D was supplied.
    let meta_count = diags
        .iter()
        .filter(|d| d["code"] == "MISSING_BUILD_METADATA")
        .count();
    assert_eq!(
        meta_count, 1,
        "expected 1 MISSING_BUILD_METADATA: {diags:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Every sink is reached in one way of defining the macros. `safe` stands for the paired calls that
/// no way reaches with the input.
#[test]
fn branches_that_go_on_with_an_if_from_before_are_all_analyzed() {
    let dir = make_temp_dir("joined_ifdef");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("main.c"),
        r#"int main(int argc, char **argv) {
    char *safe = argv[1];
    if (argc == 2) {
        return 1;
#if defined(A)
    } else if (argc == 3) {
        system(argv[1]);
        return 2;
#elif defined(B)
    } else {
        safe = "x";
        system(argv[1]);
        system(safe);
        return 3;
#else
    } else {
        safe = "y";
        system(argv[1]);
        system(safe);
        return 4;
#endif
    }
    int most;
#ifdef A
    most = limit(argc,
#else
    most = limit(9,
#endif
        8);
    if (argc < most)
        system(argv[1]);
    return 0;
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    let lines = |json: &Value| -> Vec<u64> {
        let findings = json["findings"].as_array().unwrap();
        findings
            .iter()
            .map(|f| f["start_line"].as_u64().unwrap())
            .collect()
    };

    let (_, json, _) = run_scan_json(&rules, &proj, &[]);
    assert_eq!(lines(&json), [7, 12, 18, 31]);
    // The conditions are unknown, and of the split call only the last form is analyzed.
    assert_eq!(
        json["completeness"]["summary"],
        serde_json::json!({
            "degradation": {},
            "precision_gap": {
                "AMBIGUOUS_PREPROCESSOR_BRANCH": 3,
                "MISSING_BUILD_METADATA": 1,
                "UNSUPPORTED_LANGUAGE_CONSTRUCT": 1
            }
        })
    );

    // With the macros known, only the lines of that way are left.
    for (flags, expected) in [
        ("-DA", &[7, 31][..]),
        ("-UA\n-DB", &[12]),
        ("-UA\n-UB", &[18]),
    ] {
        fs::write(proj.join("compile_flags.txt"), flags).unwrap();
        let (_, json, _) = run_scan_json(&rules, &proj, &[]);
        assert_eq!(lines(&json), expected, "{flags}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn direct_and_struct_field_function_pointers_resolve_cross_file_and_local_sinks() {
    let dir = make_temp_dir("fn_ptr_cross_file");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("helper.c"),
        r#"
int exec_shell(const char *c) {
    return system(c);
}
int exec_safe(const char *c) {
    return puts(c);
}
"#,
    )
    .unwrap();
    fs::write(
        proj.join("main.c"),
        r#"
struct Runner {
    int (*exec)(const char *);
};

int exec_shell(const char *c);
int exec_safe(const char *c);

void test_struct_dot(void) {
    struct Runner r;
    r.exec = exec_shell;
    char *cmd = getenv("CMD1");
    r.exec(cmd);
}

void test_struct_arrow(struct Runner *r) {
    r->exec = exec_shell;
    char *cmd = getenv("CMD2");
    r->exec(cmd);
}

void test_direct_fp(void) {
    int (*fn)(const char *) = exec_shell;
    char *cmd = getenv("CMD3");
    fn(cmd);
}

void test_local_direct_sink_fp(void) {
    struct Runner r;
    r.exec = system;
    char *cmd = getenv("CMD4");
    r.exec(cmd);
}

void test_safe_fp(void) {
    struct Runner r;
    r.exec = exec_safe;
    char *cmd = getenv("CMD5");
    r.exec(cmd);
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    // 3 cross-file calls to `helper.c::exec_shell` (distinct sources CMD1/CMD2/CMD3) + 1 local `r.exec = system` (CMD4).
    assert_eq!(
        findings.len(),
        4,
        "expected 4 findings (3 cross-file fn-ptr + 1 local sink fn-ptr), got {findings:?}"
    );
    let helper_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["file"] == "helper.c")
        .collect();
    assert_eq!(helper_hits.len(), 3, "got {helper_hits:?}");
    let local_hits: Vec<&Value> = findings.iter().filter(|f| f["file"] == "main.c").collect();
    assert_eq!(local_hits.len(), 1, "got {local_hits:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_linkage_is_isolated_between_translation_units() {
    let dir = make_temp_dir("static_isolation");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    // `a.c` has vulnerable `static handle`, called via `run_a`.
    fs::write(
        proj.join("a.c"),
        r#"
static int handle(const char *c) {
    return system(c);
}
int run_a(const char *c) {
    return handle(c);
}
"#,
    )
    .unwrap();
    // `b.c` has SAFE `static handle`, called with tainted data. Must NEVER resolve to `a.c::handle`!
    fs::write(
        proj.join("b.c"),
        r#"
static int handle(const char *c) {
    return puts(c);
}
void entry_b(void) {
    char *cmd = getenv("CMD_B");
    handle(cmd);
}
"#,
    )
    .unwrap();
    // `c.c` calls `handle(cmd)` with NO local `static handle`: must NEVER see `a.c`'s `static handle`!
    fs::write(
        proj.join("c.c"),
        r#"
int handle(const char *c);
void entry_c(void) {
    char *cmd = getenv("CMD_C");
    handle(cmd);
}
"#,
    )
    .unwrap();
    // `main.c` calls `run_a` through struct fn-ptr (exercises external `run_a` -> TU-local `static handle`).
    fs::write(
        proj.join("main.c"),
        r#"
struct Dispatch {
    int (*call)(const char *);
};
int run_a(const char *c);
int main(void) {
    struct Dispatch d;
    d.call = run_a;
    char *cmd = getenv("CMD_A");
    return d.call(cmd);
}
"#,
    )
    .unwrap();

    let rules = write_cmdi_rule(&dir);
    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 1, "stderr: {stderr}");

    let findings = json["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "ONLY main.c -> a.c::run_a -> a.c::handle should fire (b.c and c.c must be isolated): {findings:?}"
    );
    assert_eq!(findings[0]["file"], "a.c");
    let trace_files: Vec<&str> = findings[0]["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["file"].as_str().unwrap())
        .collect();
    assert!(trace_files.contains(&"main.c"));
    assert!(trace_files.contains(&"a.c"));
    assert!(!trace_files.contains(&"b.c"));
    assert!(!trace_files.contains(&"c.c"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_external_definitions_are_flagged_as_ambiguous_precision_gap() {
    let dir = make_temp_dir("dup_ext");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("bin1.c"),
        "int run_cmd(const char *c) { return puts(c); }\n",
    )
    .unwrap();
    fs::write(
        proj.join("bin2.c"),
        "int run_cmd(const char *c) { return system(c); }\n",
    )
    .unwrap();
    fs::write(
        proj.join("caller.c"),
        "int run_cmd(const char *c);\nint main(void) { return run_cmd(getenv(\"CMD\")); }\n",
    )
    .unwrap();

    let rules = write_cmdi_rule(&dir);
    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 1, "stderr: {stderr}");

    // Must flag AMBIGUOUS_EXTERNAL_DEFINITION AND still surface the vulnerable duplicate via PolymorphicMayTaint.
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "got {findings:?}");
    assert_eq!(findings[0]["file"], "bin2.c");

    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_EXTERNAL_DEFINITION"
                && d["class"] == "precision_tier_gap"),
        "expected AMBIGUOUS_EXTERNAL_DEFINITION precision gap: {diags:?}"
    );
    assert_eq!(json["completeness"]["has_degradation"], false);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn opaque_callbacks_emit_precision_tier_gap_and_honor_strict_complete() {
    let dir = make_temp_dir("opaque_cb");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("cb.c"),
        r#"
struct Hooks {
    void (*on_cmd)(const char *);
};

void invoke_param_cb(void (*cb)(const char *), const char *x) {
    cb(x);
}

void invoke_field_cb(struct Hooks *h, const char *x) {
    h->on_cmd(x);
}
"#,
    )
    .unwrap();

    let rules = write_cmdi_rule(&dir);
    let (code0, json0, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code0, 0, "stderr: {stderr}");
    assert_eq!(json0["findings"].as_array().unwrap().len(), 0);
    assert_eq!(json0["completeness"]["complete"], false);
    assert_eq!(json0["completeness"]["has_degradation"], false);

    let diags = json0["completeness"]["diagnostics"].as_array().unwrap();
    let dyn_count = diags
        .iter()
        .filter(|d| {
            d["code"] == "DYNAMIC_DISPATCH_OR_REFLECTION" && d["class"] == "precision_tier_gap"
        })
        .count();
    assert_eq!(dyn_count, 2, "expected 2 opaque callback gaps: {diags:?}");

    let (code_strict, _, _) = run_scan_json(
        &rules,
        &proj,
        &["-I", proj.to_str().unwrap(), "--strict-complete"],
    );
    assert_eq!(code_strict, 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cross_file_field_sensitivity_out_param_and_sanitizer_negatives() {
    let dir = make_temp_dir("field_san_neg");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("types.h"),
        r#"
#ifndef TYPES_H
#define TYPES_H
struct Req {
    char *cmd;
    char *safe;
};
void run_safe_field(struct Req *r);
void run_vuln_field(struct Req *r);
void set_cmd_out(struct Req *r, char *s);
char *clean_wrapper(char *s);
void sink_wrapper(char *s);
#endif
"#,
    )
    .unwrap();
    fs::write(
        proj.join("helpers.c"),
        r#"
#include "types.h"
void run_safe_field(struct Req *r) {
    system(r->safe);
}
void run_vuln_field(struct Req *r) {
    system(r->cmd);
}
void set_cmd_out(struct Req *r, char *s) {
    r->cmd = s;
}
char *clean_wrapper(char *s) {
    return sanitize_cmd(s);
}
void sink_wrapper(char *s) {
    system(s);
}
"#,
    )
    .unwrap();
    fs::write(
        proj.join("main.c"),
        r#"
#include "types.h"
void test_fields(void) {
    struct Req r;
    r.cmd = getenv("CMD_FIELD");
    r.safe = "constant";
    run_safe_field(&r);
    run_vuln_field(&r);
}

void test_out_param(void) {
    struct Req r;
    r.cmd = "clean";
    r.safe = "clean";
    set_cmd_out(&r, getenv("CMD_OUT"));
    system(r.safe);
    system(r.cmd);
}

void test_sanitizer(void) {
    char *raw = getenv("CMD_SAN");
    char *clean = clean_wrapper(raw);
    sink_wrapper(clean);
}
"#,
    )
    .unwrap();

    let rules = write_cmdi_rule(&dir);
    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 1, "stderr: {stderr}");

    let findings = json["findings"].as_array().unwrap();
    // Expected ONLY 2 findings:
    // 1. `run_vuln_field(&r)` -> `helpers.c` line 7 (`system(r->cmd)`) — NOT `run_safe_field` line 4!
    // 2. `test_out_param` -> `main.c` line 17 (`system(r.cmd)`) — NOT line 16 (`r.safe`)!
    // And ZERO findings from `test_sanitizer`!
    let locs: Vec<(&str, u64)> = findings
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap(),
                f["start_line"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        locs,
        vec![("helpers.c", 7), ("main.c", 17)],
        "unexpected findings: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_metadata_errors_degrade_with_exit_3_while_invalid_define_syntax_exits_2() {
    let dir = make_temp_dir("build_meta_degrade");
    let clean_c = dir.join("clean.c");
    fs::write(&clean_c, "int main(void) { return 0; }\n").unwrap();
    let vuln_c = dir.join("vuln.c");
    fs::write(
        &vuln_c,
        "int main(int argc, char **argv) { return system(argv[1]); }\n",
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    // 1. Invalid `-D` CLI flag syntax fails closed with exit `2`.
    let (code_def, _, stderr_def) = run_scan_raw(&rules, &clean_c, "json", &["-D", "123BAD=1"]);
    assert_eq!(code_def, 2, "stderr: {stderr_def}");

    // 2. Missing explicit `--compile-commands` degrades cleanly (ADR 0003):
    //    - 0 findings -> exit `3` with `BUILD_METADATA_ERROR` (`analysis_degradation`)
    //    - >=1 findings -> exit `1` (findings take precedence over degradation)
    let missing_db = dir.join("missing_db.json");
    let missing_str = missing_db.to_string_lossy().into_owned();
    let (code_miss_clean, json_miss_clean, stderr_miss) =
        run_scan_json(&rules, &clean_c, &["--compile-commands", &missing_str]);
    assert_eq!(code_miss_clean, 3, "stderr: {stderr_miss}");
    assert_eq!(json_miss_clean["completeness"]["has_degradation"], true);
    let diags_miss = json_miss_clean["completeness"]["diagnostics"]
        .as_array()
        .unwrap();
    assert!(
        diags_miss
            .iter()
            .any(|d| d["code"] == "BUILD_METADATA_ERROR" && d["class"] == "analysis_degradation"),
        "expected BUILD_METADATA_ERROR degradation diagnostic: {diags_miss:?}"
    );

    let (code_miss_vuln, json_miss_vuln, _) =
        run_scan_json(&rules, &vuln_c, &["--compile-commands", &missing_str]);
    assert_eq!(
        code_miss_vuln, 1,
        "findings (exit 1) must take precedence over analysis degradation (exit 3)"
    );
    assert_eq!(json_miss_vuln["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json_miss_vuln["completeness"]["has_degradation"], true);

    // 3. Malformed explicit `--compile-commands` also degrades with exit `3` (0 findings).
    let bad_db = dir.join("bad_db.json");
    fs::write(&bad_db, "{ not valid json").unwrap();
    let bad_str = bad_db.to_string_lossy().into_owned();
    let (code_bad, json_bad, _) =
        run_scan_json(&rules, &clean_c, &["--compile-commands", &bad_str]);
    assert_eq!(code_bad, 3);
    assert_eq!(json_bad["completeness"]["has_degradation"], true);
    assert!(
        json_bad["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "BUILD_METADATA_ERROR" && d["class"] == "analysis_degradation")
    );

    // 4. Malformed auto-discovered `compile_commands.json` must NOT be silently swallowed!
    let auto_proj = dir.join("auto_corrupt");
    fs::create_dir_all(&auto_proj).unwrap();
    fs::write(auto_proj.join("compile_commands.json"), "{ corrupt json").unwrap();
    fs::write(auto_proj.join("app.c"), "int main(void) { return 0; }\n").unwrap();
    let (code_auto, json_auto, stderr_auto) = run_scan_json(&rules, &auto_proj, &[]);
    assert_eq!(code_auto, 3, "stderr: {stderr_auto}");
    assert_eq!(json_auto["completeness"]["has_degradation"], true);
    assert!(
        json_auto["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "BUILD_METADATA_ERROR" && d["class"] == "analysis_degradation"),
        "malformed auto-discovered compile_commands.json must emit BUILD_METADATA_ERROR: {json_auto}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn relative_include_dir_resolves_against_current_working_directory() {
    let dir = make_temp_dir("rel_inc_cwd");
    let inc = dir.join("inc");
    let src = dir.join("src");
    fs::create_dir_all(&inc).unwrap();
    fs::create_dir_all(&src).unwrap();

    fs::write(inc.join("run.h"), "#define RUN_IT(x) system(x)\n").unwrap();
    fs::write(
        src.join("main.c"),
        r#"#include "run.h"
int main(int argc, char **argv) {
    return RUN_IT(argv[1]);
}
"#,
    )
    .unwrap();
    let _rules = write_cmdi_rule(&dir);

    let out = Command::new(bin_path())
        .current_dir(&dir)
        .args([
            "scan",
            "--rules",
            "rules.yaml",
            "--format",
            "json",
            "-I",
            "inc",
            "src",
        ])
        .output()
        .expect("failed to execute octoscanner");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        !diags.iter().any(|d| d["code"] == "MISSING_HEADER"),
        "relative -I inc from CWD must resolve inc/run.h cleanly: {diags:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unbound_global_fn_ptr_copied_to_struct_field_emits_precision_gap() {
    let dir = make_temp_dir("unbound_global_fp");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("main.c"),
        r#"
struct Ops {
    void (*exec)(char *);
};
void (*g_cb)(char *);

void f(char *u) {
    struct Ops o;
    o.exec = g_cb;
    o.exec(u);
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().any(|d| {
            d["code"] == "DYNAMIC_DISPATCH_OR_REFLECTION" && d["class"] == "precision_tier_gap"
        }),
        "expected DYNAMIC_DISPATCH_OR_REFLECTION for unbound global fn-ptr: {diags:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_ifdef_conflicting_macros_and_non_leaking_defines() {
    let dir = make_temp_dir("unknown_macro_variants");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("app.c"),
        r#"
#ifdef UNKNOWN_MODE
#define RUN(x) system(x)
#define ONLY_IN_UNKNOWN 1
#else
#define RUN(x) puts(x)
#endif

void test_macro_conflict(void) {
    char *user = getenv("U1");
    RUN(user);
}

void test_no_define_leak(void) {
    char *cmd = getenv("U2");
#ifdef ONLY_IN_UNKNOWN
    puts(cmd);
#else
    system(cmd);
#endif
}
"#,
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);

    let (code, json, stderr) = run_scan_json(&rules, &proj, &["-I", proj.to_str().unwrap()]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "both conflicting RUN(user) macro branch and non-leaking #else system(cmd) must fire: {findings:?}"
    );
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH"),
        "expected AMBIGUOUS_PREPROCESSOR_BRANCH diagnostic: {diags:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn standalone_header_inherits_compile_commands_flags() {
    let dir = make_temp_dir("standalone_hdr_db");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("inc")).unwrap();

    fs::write(proj.join("inc/sub.h"), "#define SUB_READY 1\n").unwrap();
    fs::write(
        proj.join("helper.h"),
        r#"#ifndef HELPER_H
#define HELPER_H
#include "sub.h"
#ifdef ENABLE_X
static inline int helper_run(const char *s) { return puts(s); }
#else
static inline int helper_run(const char *s) { return system(s); }
#endif
#endif
"#,
    )
    .unwrap();
    fs::write(
        proj.join("app.c"),
        r#"#include "helper.h"
int main(int argc, char **argv) {
    return helper_run(argv[1]);
}
"#,
    )
    .unwrap();
    let db = format!(
        r#"[{{"directory": "{}", "file": "app.c", "arguments": ["cc", "-Iinc", "-DENABLE_X", "-c", "app.c"]}}]"#,
        proj.display()
    );
    fs::write(proj.join("compile_commands.json"), db).unwrap();
    let rules = write_cmdi_rule(&dir);

    let (code, json, stderr) = run_scan_json(&rules, &proj, &[]);
    assert_eq!(code, 0, "stderr: {stderr}\njson: {json}");
    assert_eq!(json["findings"].as_array().unwrap().len(), 0);
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        !diags
            .iter()
            .any(|d| d["code"] == "MISSING_HEADER" || d["code"] == "AMBIGUOUS_PREPROCESSOR_BRANCH"),
        "standalone helper.h must inherit -Iinc -DENABLE_X with zero spurious gaps: {diags:?}"
    );
    assert_eq!(json["completeness"]["complete"], true);

    let _ = fs::remove_dir_all(&dir);
}

/// Reading the options must not take longer for each header the more entries there are.
#[test]
fn many_headers_and_entries_do_not_slow_the_scan_down() {
    let dir = make_temp_dir("many_headers_db");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("inc")).unwrap();
    for i in 0..60 {
        fs::write(proj.join(format!("inc/h{i}.h")), format!("int x{i};\n")).unwrap();
    }
    fs::write(
        proj.join("a.c"),
        "int main(int argc, char **argv) { return RUN(argv[1]); }\n",
    )
    .unwrap();
    let root = proj.to_string_lossy().replace('\\', "/");
    let entries: Vec<Value> = (0..400)
        .map(|i| {
            let mut args = vec!["cc".to_string(), "-DRUN=system".to_string()];
            args.extend((0..20).map(|d| format!("-I{root}/d{}", (i * 7 + d) % 200)));
            let file = if i == 0 {
                "a.c".into()
            } else {
                format!("gone/{i}.c")
            };
            serde_json::json!({"directory": root, "file": file, "arguments": args})
        })
        .collect();
    fs::write(
        proj.join("compile_commands.json"),
        serde_json::to_string(&entries).unwrap(),
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    let start = std::time::Instant::now();
    let (code, _, stderr) = run_scan_raw(&rules, &proj, "json", &[]);
    assert_eq!(code, 1, "{stderr}");
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 10, "took {elapsed:?}");
}

/// The headers borrow the options of all targets, each of which has its own precompiled header.
#[test]
fn many_precompiled_headers_do_not_slow_the_scan_down() {
    let mut files = vec![("a.c".to_string(), "int a;\n".to_string())];
    files.extend((0..100).map(|i| (format!("inc/h{i}.h"), format!("int x{i};\n"))));
    files.extend((0..100).map(|i| (format!("t{i}/pch.h"), format!("#define T{i}\n"))));
    let options: Vec<[String; 2]> = (0..100)
        .map(|i| ["-include".to_string(), format!("t{i}/pch.h")])
        .collect();
    let options: Vec<[&str; 2]> = options.iter().map(|[a, b]| [&a[..], &b[..]]).collect();
    let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], &t[..])).collect();
    let start = std::time::Instant::now();
    report_with_entries(&files, &entries);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 10, "took {elapsed:?}");
}

/// `-include` and `-imacros` name files that count as included before the first line.
#[test]
fn files_included_by_build_options_are_used() {
    let dir = make_temp_dir("forced_includes");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::create_dir_all(proj.join("inc")).unwrap();
    let main = |body: &str| format!("int main(int argc, char **argv) {{ {body} }}\n");
    fs::write(proj.join("src/a.c"), main("return RUN(argv[1]);")).unwrap();
    // The folder of the build comes before the include folders, and that of the file does not count.
    fs::write(proj.join("conf.h"), "#define RUN(x) system(x)\n").unwrap();
    fs::write(proj.join("inc/conf.h"), "#define RUN(x) puts(x)\n").unwrap();
    fs::write(proj.join("src/conf.h"), "#define RUN(x) puts(x)\n").unwrap();
    fs::write(proj.join("inc/far.h"), "#define RUN(x) system(x)\n").unwrap();
    // Only its macros count with `-imacros`. As text, it would end the function that follows.
    fs::write(
        proj.join("text.inc"),
        "#define RUN2(x) system(x)\nint broken(void) { return 0;\n",
    )
    .unwrap();
    fs::write(
        proj.join("uses.h"),
        "#ifdef RUN2\n#define RUN(x) RUN2(x)\n#endif\n",
    )
    .unwrap();
    fs::write(
        proj.join("defs.h"),
        "#ifdef ON\n#define RUN(x) system(x)\n#else\n#define RUN(x) puts(x)\n#endif\n",
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    for (options, finds) in [
        (&["-include", "conf.h", "-Iinc"][..], true),
        (&["-include", "far.h", "-Iinc"], true),
        (&["-Xclang", "-include", "-Xclang", "conf.h"], true),
        (&["-imacros", "conf.h"], true),
        // `-imacros` files come first, wherever they are written.
        (&["-include", "uses.h", "-imacros", "text.inc"], true),
        // All `-D` and `-U` count before.
        (&["-include", "defs.h", "-DON"], true),
        (&["-DON", "-include", "defs.h", "-UON"], false),
        (&["-include-pch", "conf.h"], false),
    ] {
        let mut arguments = vec!["cc"];
        arguments.extend(options);
        arguments.extend(["-c", "src/a.c"]);
        let db = serde_json::json!([{
            "directory": proj.to_string_lossy(), "file": "src/a.c", "arguments": arguments
        }]);
        fs::write(proj.join("compile_commands.json"), db.to_string()).unwrap();
        let (code, json, stderr) = run_scan_json(&rules, &proj, &[]);
        assert_eq!(code, i32::from(finds), "{options:?}: {stderr}\n{json}");
    }

    // Also from `compile_flags.txt`, and a file that is not there is reported.
    fs::remove_file(proj.join("compile_commands.json")).unwrap();
    fs::write(proj.join("compile_flags.txt"), "-include\nconf.h\n").unwrap();
    let (code, _, stderr) = run_scan_json(&rules, &proj, &[]);
    assert_eq!(code, 1, "{stderr}");
    fs::write(proj.join("compile_flags.txt"), "-include\nnowhere.h\n").unwrap();
    let (_, json, _) = run_scan_json(&rules, &proj.join("."), &[]);
    let diagnostics = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics.iter().any(|d| d["code"] == "MISSING_HEADER"),
        "{json}"
    );
}

/// A header is also analyzed on its own, with the options that it borrows. It can be the file
/// that they include, or be included by it.
#[test]
fn a_header_that_a_build_option_includes_is_analyzed_once() {
    let dir = make_temp_dir("forced_include_of_itself");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("pch.h"),
        "#include \"part.h\"\n#define RUN(x) system(x)\n",
    )
    .unwrap();
    fs::write(
        proj.join("part.h"),
        "static int part(void) { return system(getenv(\"X\")); }\n",
    )
    .unwrap();
    fs::write(
        proj.join("a.c"),
        "int a(void) { return RUN(getenv(\"Y\")); }\n",
    )
    .unwrap();
    let db = serde_json::json!([{
        "directory": proj.to_string_lossy(), "file": "a.c",
        "arguments": ["cc", "-include", "pch.h", "-c", "a.c"]
    }]);
    fs::write(proj.join("compile_commands.json"), db.to_string()).unwrap();
    let (code, json, stderr) = run_scan_json(&write_cmdi_rule(&dir), &proj, &[]);
    assert_eq!(code, 1, "{stderr}");
    let places: Vec<&str> = (json["findings"].as_array().unwrap().iter())
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(places, ["a.c", "part.h"], "{json}");
    assert_eq!(json["completeness"]["complete"], true, "{json}");
}

/// The scanned project decides what is found under the name of a build file.
#[cfg(unix)]
#[test]
fn build_files_that_are_not_ordinary_files_are_reported() {
    for (kind, reason) in [("pipe", "not a regular file"), ("huge", "larger than")] {
        for (name, option) in [
            ("compile_commands.json", None),
            ("build/compile_commands.json", None),
            ("compile_flags.txt", None),
            ("other.json", Some("--compile-commands")),
            ("testdata/m/go.mod", None),
        ] {
            let dir = make_temp_dir("odd_build_file");
            let proj = dir.join("proj");
            fs::create_dir_all(proj.join("build")).unwrap();
            fs::create_dir_all(proj.join("testdata/m")).unwrap();
            fs::write(proj.join("a.c"), "int main(void) { return 0; }\n").unwrap();
            fs::write(proj.join("a.go"), "package m\n").unwrap();
            fs::write(proj.join("go.work"), "go 1.22\n\nuse ./testdata/m\n").unwrap();
            let odd = proj.join(name);
            if kind == "pipe" {
                assert!(Command::new("mkfifo").arg(&odd).status().unwrap().success());
            } else {
                // Takes no room on the disk.
                fs::File::create(&odd).unwrap().set_len(1 << 30).unwrap();
            }
            let rules = write_cmdi_rule(&dir);
            let text = fs::read_to_string(&rules).unwrap();
            fs::write(&rules, text.replace("[c]", "[c, go]")).unwrap();

            let mut child = Command::new(bin_path())
                .args(["scan", "--format", "json", "--rules"])
                .arg(&rules)
                .args(option.map(|flag| [Path::new(flag), &odd]).iter().flatten())
                .arg(&proj)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let start = std::time::Instant::now();
            while child.try_wait().unwrap().is_none() {
                if start.elapsed().as_secs() > 20 {
                    child.kill().unwrap();
                    panic!("{kind} {name}: still running");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let output = child.wait_with_output().unwrap();
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(3), "{kind} {name}: {json}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(reason), "{kind} {name}: {stderr}");
        }
    }
}

#[test]
fn a_database_that_matches_no_scanned_file_is_reported() {
    let dir = make_temp_dir("db_without_match");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join("inc")).unwrap();
    // The macro is only known from the database, so without it the sink is missed.
    let source = "int main(int argc, char **argv) { return RUN(argv[1]); }\n";
    fs::write(proj.join("a.c"), source).unwrap();
    fs::write(proj.join("inc/only.h"), "int x;\n").unwrap();
    let rules = write_cmdi_rule(&dir);
    let db = proj.join("compile_commands.json");
    let named = ["--compile-commands", db.to_str().unwrap()];
    let entry = |directory: &str, file: &str| {
        serde_json::json!([{
            "directory": directory, "file": file, "arguments": ["cc", "-DRUN=system", "-c", file]
        }])
        .to_string()
    };
    let here = proj.to_string_lossy();
    let codes = |json: &Value| -> Vec<String> {
        let diagnostics = json["completeness"]["diagnostics"].as_array().unwrap();
        (diagnostics
            .iter()
            .map(|d| d["code"].as_str().unwrap().to_string()))
        .collect()
    };

    for content in [entry("/elsewhere/build", "a.c"), "[]".to_string()] {
        fs::write(&db, &content).unwrap();
        let (code, json, stderr) = run_scan_json(&rules, &proj, &named);
        assert_eq!(code, 3, "{content}: {stderr}");
        assert_eq!(codes(&json), ["BUILD_METADATA_ERROR"], "{content}");
        assert!(stderr.contains("no entry for any scanned"), "{stderr}");

        // Found on its own, it is as if there were none.
        let (code, json, _) = run_scan_json(&rules, &proj, &[]);
        assert_eq!(code, 0, "{content}");
        assert_eq!(codes(&json), ["MISSING_BUILD_METADATA"], "{content}");
        // Options given by hand still count.
        let (code, json, _) = run_scan_json(&rules, &proj, &["-D", "RUN=system"]);
        assert_eq!(code, 1, "{content}");
        assert_eq!(codes(&json), [""; 0], "{content}");
    }

    // One match is enough: other files may be new or generated.
    fs::write(proj.join("new.c"), "int y;\n").unwrap();
    fs::write(&db, entry(&here, "a.c")).unwrap();
    for args in [&named[..], &[]] {
        let (code, json, stderr) = run_scan_json(&rules, &proj, args);
        assert_eq!(code, 1, "{stderr}");
        assert_eq!(codes(&json), [""; 0]);
    }
    // Headers have no entry of their own.
    let (code, json, stderr) = run_scan_json(&rules, &proj.join("inc"), &named);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(codes(&json), [""; 0]);
}

/// How many meanings of a macro are followed is bounded, and what is left out is reported.
#[test]
fn too_many_alternatives_of_a_macro_are_reported() {
    let dir = make_temp_dir("macro_alternatives");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let rules = write_cmdi_rule(&dir);
    let one_of = |count: usize| {
        let mut code = String::from("#if 0\n");
        for i in 1..count {
            code += &format!("#elif defined(PLATFORM_{i})\n#define RUN(x) run_{i}(x)\n");
        }
        code + "#else\n#define RUN(x) system(x)\n#endif\n"
    };
    let nested = |depth: usize| {
        let call = "RUN(".repeat(depth) + "getenv(\"A\")" + &")".repeat(depth);
        format!("{}void f(void) {{\n    {call};\n}}\n", one_of(2))
    };
    let flat = |count: usize| {
        format!(
            "{}void f(void) {{\n    RUN(getenv(\"A\"));\n}}\n",
            one_of(count)
        )
    };
    for (name, code, reported) in [
        ("64 definitions", flat(64), false),
        ("65 definitions", flat(65), true),
        ("four calls", nested(4), false),
        ("forty calls", nested(40), true),
    ] {
        fs::write(proj.join("app.c"), code).unwrap();
        let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
        let diagnostics = json["completeness"]["diagnostics"].as_array().unwrap();
        let has = |code: &str| diagnostics.iter().any(|d| d["code"] == code);
        assert_eq!(
            has("PREPROC_BUDGET_EXCEEDED"),
            reported,
            "{name}: {diagnostics:?} {stderr}"
        );
        assert!(has("AMBIGUOUS_PREPROCESSOR_BRANCH"), "{name}");
        if !reported {
            assert!(!json["findings"].as_array().unwrap().is_empty(), "{name}");
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A macro that is `static` only in some builds does not hide the functions from other files.
#[test]
fn a_macro_that_may_be_static_keeps_functions_visible_to_other_files() {
    let dir = make_temp_dir("macro_static");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let header = "#ifdef ONE_FILE\n#define FUNC static\n#else\n#define FUNC extern\n#endif\nFUNC void run(char *cmd);\n";
    fs::write(proj.join("run.h"), header).unwrap();
    fs::write(
        proj.join("run.c"),
        "#include \"run.h\"\nvoid run(char *cmd) {\n    system(cmd);\n}\n",
    )
    .unwrap();
    fs::write(
        proj.join("main.c"),
        "#include \"run.h\"\nint main(void) {\n    run(getenv(\"A\"));\n    return 0;\n}\n",
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?} {stderr}");
    assert_eq!(findings[0]["file"], "run.c");
    let _ = fs::remove_dir_all(&dir);
}

/// `#x` in a macro turns an argument over two lines into one string.
#[test]
fn a_macro_that_quotes_an_argument_over_two_lines_leaves_valid_code() {
    let dir = make_temp_dir("macro_quotes");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("app.c"),
        "#define CHECK(x) ((x) ? 0 : failed(#x))\nvoid f(int c) {\n    CHECK(c == 1 ||\n          c == 2);\n    system(getenv(\"A\"));\n    system(\"ls\");\n}\n",
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?} {stderr}");
    assert_eq!(findings[0]["start_line"], 5);
    let diagnostics = json["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics
            .iter()
            .all(|d| d["code"] != "SYNTAX_PARSE_ERROR"),
        "{diagnostics:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Inside `#ifndef MODE`, a header that is not found may still define `MODE`.
#[test]
fn a_missing_header_may_define_what_the_condition_says_is_undefined() {
    let dir = make_temp_dir("missing_header_defines");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let app = |include: &str| {
        format!(
            "#ifndef MODE\n{include}\n#ifdef MODE\nvoid run(char *p) {{ system(p); }}\n#else\nvoid run(char *p) {{ (void)p; }}\n#endif\n#endif\nint main(void) {{ run(getenv(\"A\")); return 0; }}\n"
        )
    };
    let rules = write_cmdi_rule(&dir);
    for (include, findings) in [("#include \"config.h\"", 1), ("", 0)] {
        fs::write(proj.join("app.c"), app(include)).unwrap();
        let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
        let found = json["findings"].as_array().unwrap();
        assert_eq!(found.len(), findings, "{include}: {found:?} {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// `#include CONFIG` where the macro has another value, or none, in each unknown branch.
#[test]
fn a_header_named_by_a_macro_of_an_unknown_branch_is_read() {
    let dir = make_temp_dir("include_macro_per_branch");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("one.h"),
        "#define NAME one\nstatic void one(char *p) { system(p); }\n",
    )
    .unwrap();
    fs::write(
        proj.join("two.h"),
        "#define NAME two\nstatic void two(char *p) { system(p); }\n",
    )
    .unwrap();
    let rules = write_cmdi_rule(&dir);
    let main = "int main(void) { NAME(getenv(\"A\")); return 0; }\n";
    let guarded = "#ifdef A\n#define CONFIG \"one.h\"\n#endif\n#ifdef A\n#include CONFIG\n#endif\n";
    let either = "#ifdef A\n#define CONFIG \"one.h\"\n#else\n#define CONFIG \"two.h\"\n#endif\n#include CONFIG\n";
    let missing = "#ifdef A\n#define CONFIG \"no.h\"\n#endif\n#include CONFIG\n";
    for (include, headers) in [
        (guarded, &["one.h"][..]),
        (either, &["one.h", "two.h"]),
        (missing, &[]),
    ] {
        fs::write(proj.join("app.c"), format!("{include}{main}")).unwrap();
        let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
        let mut found: Vec<&str> = json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().rsplit('/').next().unwrap())
            .collect();
        found.sort();
        assert_eq!(found, headers, "{include} {stderr}");
        let is_reported = json["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "MISSING_HEADER");
        assert_eq!(is_reported, headers.is_empty(), "{include}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// With FOO and BAR, an `#undef` between the groups makes the code `two = one`: the same condition, but
/// not the same answer. A `#define` before both changes nothing.
#[test]
fn macros_choose_together_until_their_condition_changes() {
    let dir = make_temp_dir("undef_between_groups");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let rules = write_cmdi_rule(&dir);
    let define = "#ifdef BAR\n#define FOO\n#endif\n";
    let undef = "#ifdef BAR\n#undef FOO\n#endif\n";
    for (before, between, count) in [("", "", 0), ("", undef, 1), (define, "", 0)] {
        let group =
            |name| format!("#ifdef FOO\n#define {name} two\n#else\n#define {name} one\n#endif\n");
        let main =
            "int main(void) { char *one = getenv(\"A\"), *two = \"x\"; TO = FROM; system(two); }\n";
        let code = [before, &group("TO"), between, &group("FROM"), main].concat();
        fs::write(proj.join("app.c"), code).unwrap();
        let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
        let findings = json["findings"].as_array().unwrap();
        assert_eq!(findings.len(), count, "{before}{between} {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Scans `files` with a database that has an entry `(file, options)` for each build, and checks that
/// the order of the entries does not matter. Returns the places of the findings and the gaps.
fn scan_with_entries(
    files: &[(&str, &str)],
    entries: &[(&str, &[&str])],
) -> (Vec<String>, Vec<String>) {
    let json = report_with_entries(files, entries);
    let reversed: Vec<_> = entries.iter().rev().copied().collect();
    let reversed = report_with_entries(files, &reversed);
    assert_eq!(json["findings"], reversed["findings"], "{entries:?}");
    assert_eq!(json["completeness"], reversed["completeness"]);
    places_and_gaps(&json)
}

fn report_with_entries(files: &[(&str, &str)], entries: &[(&str, &[&str])]) -> Value {
    let dir = make_temp_dir("several_entries");
    let proj = dir.join("proj");
    for (name, text) in files {
        let path = proj.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let rules = write_cmdi_rule(&dir);
    let db: Vec<Value> = (entries.iter())
        .map(|(file, options)| {
            let mut arguments = vec!["cc", "-c", file];
            arguments.extend(*options);
            serde_json::json!({
                "directory": proj.to_string_lossy(), "file": file, "arguments": arguments
            })
        })
        .collect();
    let text = serde_json::to_string(&db).unwrap();
    fs::write(proj.join("compile_commands.json"), text).unwrap();
    let json = run_scan_json(&rules, &proj, &[]).1;
    let _ = fs::remove_dir_all(&dir);
    json
}

fn places_and_gaps(json: &Value) -> (Vec<String>, Vec<String>) {
    let findings = json["findings"].as_array().unwrap().iter();
    let gaps = json["completeness"]["diagnostics"].as_array().unwrap();
    (
        findings
            .map(|f| format!("{}:{}", f["file"].as_str().unwrap(), f["start_line"]))
            .collect(),
        (gaps.iter())
            .map(|d| d["code"].as_str().unwrap().to_string())
            .collect(),
    )
}

/// A file that is built more than once counts with the options of each build.
#[test]
fn every_entry_of_a_file_is_used() {
    let ifdef = "#ifdef SAFE\nint f(void) { return puts(getenv(\"X\")); }\n\
                 #else\nint f(void) { return system(getenv(\"X\")); }\n#endif\n";
    let value = "int f(void) {\n#if MODE == 1\nreturn system(getenv(\"X\"));\n#elif MODE == 2\n\
                 return system(getenv(\"Y\"));\n#else\nreturn 0;\n#endif\n}\n";
    // Through another macro, and as a truth value.
    let nested = "#define LEVEL MODE\nint f(void) {\n#if LEVEL\nreturn puts(\"\");\n\
                  #else\nreturn system(getenv(\"X\"));\n#endif\n}\n";
    let call = "int f(void) { return RUN(getenv(\"X\")); }\n";
    // The macro exists in one build only, where it hides the call.
    let defaults =
        "#ifndef RUN\n#define RUN puts\n#endif\nint f(void) { return RUN(getenv(\"X\")); }\n";
    let with_parameter =
        "#ifndef RUN\n#define RUN(x) puts(x)\n#endif\nint f(void) { return RUN(getenv(\"X\")); }\n";
    let two_lines = "int f(void) { return RUN(\ngetenv(\"X\")); }\n";
    let ambiguous = "AMBIGUOUS_PREPROCESSOR_BRANCH".to_string();
    for (source, first, second, places) in [
        (ifdef, &["-DSAFE"][..], &[][..], &["a.c:4"][..]),
        (ifdef, &["-DSAFE"], &["-USAFE"], &["a.c:4"]),
        // Nothing tells whether the compiler defines it.
        (ifdef, &["-USAFE"], &[], &["a.c:4"]),
        (value, &["-DMODE=1"], &["-DMODE=2"], &["a.c:3", "a.c:5"]),
        // No build has the second branch.
        (value, &["-DMODE=1"], &["-DMODE=3"], &["a.c:3"]),
        (nested, &["-DMODE=1"], &["-DMODE=0"], &["a.c:6"]),
        (nested, &["-DMODE"], &["-UMODE"], &["a.c:6"]),
        (call, &["-DRUN=puts"], &["-DRUN=system"], &["a.c:1"]),
        (call, &["-DRUN=puts"], &["-DRUN=printf"], &[]),
        (call, &["-DRUN=system"], &[], &["a.c:1"]),
        (defaults, &["-DRUN=system"], &[], &["a.c:4"]),
        (defaults, &["-DRUN=printf"], &[], &[]),
        (with_parameter, &["-DRUN=system"], &[], &["a.c:4"]),
        (with_parameter, &["-DRUN=printf"], &[], &[]),
        (two_lines, &["-DRUN=puts"], &["-DRUN=system"], &["a.c:2"]),
        (two_lines, &["-DRUN=puts"], &["-DRUN=printf"], &[]),
    ] {
        let entries = [("a.c", first), ("a.c", second)];
        let (found, gaps) = scan_with_entries(&[("a.c", source)], &entries);
        assert_eq!(found, places, "{first:?} {second:?}\n{source}");
        assert!(gaps.contains(&ambiguous), "{first:?} {second:?}: {gaps:?}");
    }

    // Four values are followed, with that of the first build, and the rest is reported.
    let values = ["-DRUN=a", "-DRUN=b", "-DRUN=c", "-DRUN=d", "-DRUN=system"];
    let options: Vec<[&str; 1]> = values.iter().map(|value| [*value]).collect();
    let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
    let json = report_with_entries(&[("a.c", call)], &entries);
    let (found, gaps) = places_and_gaps(&json);
    assert_eq!(found.len(), 0);
    assert!(gaps.contains(&ambiguous), "{gaps:?}");

    // One of those left out can turn on other code.
    let truth = "int f(void) {\n#if RUN\nreturn system(getenv(\"X\"));\n#endif\nreturn 0;\n}\n";
    let values = ["-DRUN=0", "-DRUN=00", "-DRUN=0L", "-DRUN=0U", "-DRUN=ON"];
    let options: Vec<[&str; 1]> = values.iter().map(|value| [*value]).collect();
    let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
    let (found, _) = scan_with_entries(&[("a.c", truth)], &entries);
    assert_eq!(found, ["a.c:3"]);

    // What is the same in all builds is known, whatever else they differ in.
    let entries = [("a.c", &["-DSAFE"][..]), ("a.c", &["-fPIC", "-DSAFE=1"])];
    let (found, gaps) = scan_with_entries(&[("a.c", ifdef)], &entries);
    assert_eq!((found.len(), gaps.len()), (0, 0), "{found:?} {gaps:?}");
    let entries = [("a.c", &["-DRUN=1"][..]), ("a.c", &["-DRUN=2"])];
    let (found, gaps) = scan_with_entries(&[("a.c", truth)], &entries);
    assert_eq!((found.len(), gaps.len()), (1, 0), "{found:?} {gaps:?}");
    // Also with so many macros that not every combination of their values is read.
    let names: Vec<String> = (0..8).map(|i| format!("N{i}")).collect();
    let options = [1, 2].map(|v| names.iter().map(|n| format!("-D{n}={v}")).collect());
    let options: [Vec<String>; 2] = options;
    let options = options
        .each_ref()
        .map(|o| o.iter().map(String::as_str).collect::<Vec<_>>());
    let disabled = format!(
        "int f(void) {{ return system(\n#if 0 && {}\n\"\"\n#else\ngetenv(\"X\")\n#endif\n); }}\n",
        names.join(" + ")
    );
    let entries = [("a.c", &options[0][..]), ("a.c", &options[1])];
    let (found, gaps) = scan_with_entries(&[("a.c", &disabled)], &entries);
    assert_eq!((found.len(), gaps.len()), (1, 0), "{found:?} {gaps:?}");
}

/// Two builds often differ in the folder with their `config.h`, or in the file that they include
/// before the first line.
#[test]
fn every_entry_finds_its_own_headers() {
    let safe = "#ifndef CONF_H\n#define CONF_H\n#define RUN(x) puts(x)\n#endif\n";
    let unsafe_ = "#ifndef CONF_H\n#define CONF_H\n#define RUN(x) system(x)\n#endif\n";
    let include = "#include \"conf.h\"\nint f(void) { return RUN(getenv(\"X\")); }\n";
    let plain = "\nint f(void) { return RUN(getenv(\"X\")); }\n";
    let files = |source| {
        [
            ("src/a.c", source),
            ("one/conf.h", safe),
            ("two/conf.h", unsafe_),
            ("three/conf.h", safe),
            ("three/other.h", "int x;\n"),
        ]
    };
    for (source, first, second, finds) in [
        (include, &["-Ione"][..], &["-Itwo"][..], true),
        (include, &["-Ione", "-Itwo"], &["-Itwo", "-Ione"], true),
        (include, &["-Ione"], &["-Ithree"], false),
        // The first folder that has the file counts, in each build.
        (include, &["-Ione", "-Itwo"], &["-Ithree", "-Itwo"], false),
        (
            plain,
            &["-include", "one/conf.h"],
            &["-include", "two/conf.h"],
            true,
        ),
        (
            plain,
            &["-include", "conf.h", "-Ione"],
            &["-include", "conf.h", "-Itwo"],
            true,
        ),
        (
            plain,
            &["-imacros", "one/conf.h"],
            &["-imacros", "two/conf.h"],
            true,
        ),
        (
            plain,
            &["-imacros", "one/conf.h"],
            &["-include", "two/conf.h"],
            true,
        ),
        (plain, &["-include", "two/conf.h"], &[], true),
        (
            plain,
            &["-include", "one/conf.h"],
            &["-include", "three/conf.h"],
            false,
        ),
    ] {
        let entries = [("src/a.c", first), ("src/a.c", second)];
        let (found, gaps) = scan_with_entries(&files(source), &entries);
        let places = if finds { vec!["src/a.c:2"] } else { Vec::new() };
        assert_eq!(found, places, "{first:?} {second:?}");
        assert!(!finds || !gaps.is_empty(), "{first:?} {second:?}");
    }
    // The same folder, written in two ways.
    let entries = [("src/a.c", &["-Itwo"][..]), ("src/a.c", &["-Ione/../two"])];
    let (found, gaps) = scan_with_entries(&files(include), &entries);
    assert_eq!((found.len(), gaps.len()), (1, 0), "{found:?} {gaps:?}");
}

/// The system can have the header that another build brings along.
#[test]
fn a_header_that_only_one_build_finds_is_reported() {
    let source = "#include <regex.h>\n#ifdef BUNDLED\nint f(void) { return puts(getenv(\"X\")); }\n\
                  #else\nint f(void) { return system(getenv(\"X\")); }\n#endif\n";
    let files = [("a.c", source), ("compat/regex.h", "#define BUNDLED 1\n")];
    let (found, gaps) = scan_with_entries(&files, &[("a.c", &["-Icompat"]), ("a.c", &[])]);
    assert_eq!(found, ["a.c:5"]);
    assert!(gaps.contains(&"MISSING_HEADER".to_string()), "{gaps:?}");
    let (found, gaps) = scan_with_entries(
        &files,
        &[("a.c", &["-Icompat"]), ("a.c", &["-Icompat", "-O2"])],
    );
    assert_eq!((found.len(), gaps.len()), (0, 0), "{found:?} {gaps:?}");

    // For a header that borrows options, the builds that do not find it are not its own.
    let files = [
        (
            "inc/h.h",
            "#include <safe.h>\n#ifndef SAFE\nstatic int h(void) { return system(getenv(\"X\")); }\n#endif\n",
        ),
        ("lib/safe.h", "#define SAFE\n"),
        ("s/a.c", "int a;\n"),
        ("t/b.c", "int b;\n"),
    ];
    let (found, gaps) = scan_with_entries(&files, &[("s/a.c", &["-Ilib"]), ("t/b.c", &[])]);
    assert_eq!((found.len(), gaps.len()), (0, 0), "{found:?} {gaps:?}");
}

/// The missing header may define `A`, for the second build as for the first.
#[test]
fn a_header_that_no_build_finds_is_missing_in_each() {
    let main = "#ifndef A\n#include <conf.h>\n#endif\nint f(void) { return run(getenv(\"X\")); }\n";
    let safe = "#include <missing.h>\nstatic int run(char *p) { return puts(p); }\n";
    let either = "#include <missing.h>\n#ifdef A\nstatic int run(char *p) { return system(p); }\n\
                  #else\nstatic int run(char *p) { return puts(p); }\n#endif\n";
    let files = [("a.c", main), ("one/conf.h", safe), ("two/conf.h", either)];
    let entries = [("a.c", &["-Ione"][..]), ("a.c", &["-Itwo"])];
    let (found, _) = scan_with_entries(&files, &entries);
    assert_eq!(found, ["two/conf.h:3"]);
}

/// Each build has its own precompiled header, and all of them the same big one in it.
#[test]
fn big_headers_of_many_builds_leave_room_for_the_code() {
    let prototypes: String = (0..3000)
        .map(|i| {
            format!("extern int api{i}(int a, const char *b, struct s{i} *c, unsigned long d);\n")
        })
        .collect();
    let big = format!("#ifndef BIG\n#define BIG\n{prototypes}#endif\n");
    let own = "#define RUN(x) system(x)\n#include \"../big.h\"\n";
    let code = "static int f(void) { return RUN(getenv(\"X\")); }\n";
    let names = ["one", "two", "three", "four"].map(|name| format!("{name}/pch.h"));
    let options = names.each_ref().map(|name| ["-include", name]);
    let mut files = vec![("a.c", code), ("inc/h.h", code), ("big.h", &big)];
    files.extend(names.iter().map(|name| (&name[..], own)));
    let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
    let (found, gaps) = scan_with_entries(&files, &entries);
    assert_eq!(found, ["a.c:1", "inc/h.h:1"]);
    assert!(gaps.contains(&"PREPROC_BUDGET_EXCEEDED".to_string()));
}

/// A header that is found for one build includes the headers of that build.
#[test]
fn headers_of_different_builds_do_not_mix() {
    let mut files = vec![
        (
            "a.c".to_string(),
            "#include <h0.h>\nint f(void) { return RUN(getenv(\"X\")); }\n".to_string(),
        ),
        (
            "one/last.h".to_string(),
            "#ifdef ONE\n#define RUN puts\n#else\n#define RUN system\n#endif\n".to_string(),
        ),
        (
            "two/last.h".to_string(),
            "#ifdef ONE\n#define RUN system\n#else\n#define RUN puts\n#endif\n".to_string(),
        ),
    ];
    // Reading both trees again in each header would take 2^14 times as long.
    for i in 0..14 {
        let next = if i == 13 {
            "last.h".to_string()
        } else {
            format!("h{}.h", i + 1)
        };
        let guarded =
            |rest: &str| format!("#ifndef H{i}\n#define H{i}\n{rest}#include <{next}>\n#endif\n");
        files.push((format!("one/h{i}.h"), guarded("#undef ONE\n#define ONE\n")));
        files.push((format!("two/h{i}.h"), guarded("#undef ONE\n")));
    }
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(name, text)| (&name[..], &text[..]))
        .collect();
    let start = std::time::Instant::now();
    let (found, _) = scan_with_entries(&files, &[("a.c", &["-Ione"]), ("a.c", &["-Itwo"])]);
    assert_eq!(found, [""; 0]);
    assert!(start.elapsed().as_secs() < 10, "took {:?}", start.elapsed());
}

/// Libraries let a macro name their configuration.
#[test]
fn an_include_named_by_a_macro_follows_each_build() {
    let source = "#include CONF\nint f(void) { return RUN(getenv(\"X\")); }\n";
    let files = [
        ("a.c", source),
        ("one.h", "#define RUN puts\n"),
        ("two.h", "#define RUN system\n"),
        ("three.h", "#define RUN printf\n"),
    ];
    for (second, places) in [
        ("-DCONF=\"two.h\"", &["a.c:2"][..]),
        ("-DCONF=\"three.h\"", &[]),
    ] {
        let entries: [(&str, &[&str]); 2] = [("a.c", &["-DCONF=\"one.h\""]), ("a.c", &[second])];
        let (found, _) = scan_with_entries(&files, &entries);
        assert_eq!(found, places, "{second}");
    }
}

/// The same rule holds for the options that a header borrows from the files next to it.
#[test]
fn a_header_borrows_the_options_of_all_its_neighbours() {
    let header = "#ifdef SAFE\nstatic int h(void) { return puts(getenv(\"X\")); }\n\
                  #else\nstatic int h(void) { return system(getenv(\"X\")); }\n#endif\n";
    let files = [("h.h", header), ("a.c", "int a;\n"), ("b.c", "int b;\n")];
    for (first, second, finds) in [
        (&["-DSAFE"][..], &[][..], true),
        (&["-DSAFE"], &["-USAFE"], true),
        (&["-DSAFE=1"], &["-DSAFE=2"], false),
        (&["-DSAFE", "-O2"], &["-DSAFE"], false),
    ] {
        let (found, _) = scan_with_entries(&files, &[("a.c", first), ("b.c", second)]);
        assert_eq!(!found.is_empty(), finds, "{first:?} {second:?}: {found:?}");
    }
}

/// Whether two macros have the same condition is known from the code, but not from the order in which
/// their values or files are followed.
#[test]
fn macros_of_several_builds_do_not_choose_together() {
    let main =
        "int f(void) { char *one = getenv(\"X\"), *two = \"x\"; DST = SRC; return system(two); }\n";
    let headers = format!("#include <to.h>\n#include <from.h>\n{main}");
    let flag = "#if A == 1\n#define DST two\n#else\n#define DST one\n#endif\n\
                #if A == 1\n#define SRC two\n#else\n#define SRC one\n#endif\n";
    let flag = format!("{flag}{main}");
    for (source, first, second, count) in [
        (
            main,
            &["-DDST=one", "-DSRC=two"][..],
            &["-DDST=two", "-DSRC=one"][..],
            1,
        ),
        (&headers[..], &["-Ix"], &["-Iy"], 1),
        (&flag, &["-DA=1"], &["-DA=2"], 0),
    ] {
        let files = [
            ("a.c", source),
            ("x/to.h", "#define DST two\n"),
            ("x/from.h", "#define SRC one\n"),
            ("y/to.h", "#define DST one\n"),
            ("y/from.h", "#define SRC two\n"),
        ];
        let (found, _) = scan_with_entries(&files, &[("a.c", first), ("a.c", second)]);
        assert_eq!(found.len(), count, "{first:?} {second:?}");
    }
}

/// Where a group cuts through a call or a block, its branches cannot be followed next to each other.
/// The first entry decides then, if it tells the answer.
#[test]
fn a_group_that_cuts_through_code_follows_the_first_entry() {
    let call = "#ifdef A\n1,\n#else\n2,\n#endif\n";
    let unknown = "#ifdef UNKNOWN\nputs(\"\");\n#endif\n";
    // The header decides, with a macro of its own.
    let header = "#include <conf.h>\n#ifdef B\n1,\n#else\n2,\n#endif\n";
    let run = "static void run(int n, char *s) { system(s); }\n";
    let calls = |between: &str, args: &str| {
        let (include, args) = args.split_at(args.find("#ifdef").unwrap());
        format!("{include}{run}int f(void) {{\n{between}run(\n{args}getenv(\"X\"));\n}}\n")
    };
    let block = |between: &str| {
        format!(
            "int f(int x) {{\nchar *p = getenv(\"X\");\n{between}#ifdef A\nif (x) {{\nsystem(p);\n#endif\n\
             puts(p);\n#ifdef A\n}}\n#endif\nreturn 0;\n}}\n"
        )
    };
    let condition = "int f(int x) {\nchar *p = \"x\";\nif (x\n#ifdef A\n&& (p = getenv(\"X\"))\n#endif\n)\n\
                     return system(p);\nreturn 0;\n}\n";
    let a = &["-DA", "-Ione"][..];
    let other = &["-Itwo"][..];
    let undefined = &["-UA", "-Itwo"][..];
    for (source, first, second, count) in [
        (calls("", call), a, other, 1),
        (calls(unknown, call), a, other, 1),
        (calls("", call), undefined, a, 1),
        (calls("", header), a, other, 1),
        (block(""), a, other, 1),
        (block(unknown), a, other, 1),
        // The second build alone has the call.
        (block(""), undefined, a, 0),
        // What only one of the builds adds to a condition can stand after the rest.
        (condition.to_string(), undefined, a, 1),
        // Whether the compiler defines `A` is not known.
        (calls("", call), other, a, 0),
        (block(""), other, a, 0),
    ] {
        let files = [
            ("a.c", &source[..]),
            ("one/conf.h", "#define B\n"),
            ("two/conf.h", "#undef B\n"),
        ];
        let entries = [("a.c", first), ("a.c", second)];
        let (found, gaps) = places_and_gaps(&report_with_entries(&files, &entries));
        assert_eq!(found.len(), count, "{first:?} {second:?}\n{source}");
        assert!(gaps.contains(&"AMBIGUOUS_PREPROCESSOR_BRANCH".to_string()));
    }
}

/// Headers that different builds find in the middle of a function are alternatives, and not one
/// after the other.
#[test]
fn headers_with_code_are_alternatives() {
    let statement = "int f(void) {\n#include \"body.inc\"\n}\n";
    let argument = "int f(void) {\nreturn system(\n#include \"body.inc\"\n);\n}\n";
    let value = "int f(void) {\nchar *p =\n#include \"body.inc\"\n;\nreturn system(p);\n}\n";
    let half =
        "int f(int x) {\n#include \"body.inc\"\nreturn system(getenv(\"X\"));\n}\nreturn 0;\n}\n";
    for (source, first, second, count) in [
        (
            statement,
            "return 0;\n",
            "return system(getenv(\"X\"));\n",
            1,
        ),
        (
            statement,
            "return system(getenv(\"X\"));\n",
            "return 0;\n",
            1,
        ),
        // These cannot stand next to each other: the first build decides.
        (argument, "getenv(\"X\")\n", "\"x\"\n", 1),
        (argument, "\"x\"\n", "getenv(\"X\")\n", 0),
        (value, "getenv(\"X\")\n", "\"x\"\n", 1),
        (half, "if (x) {\n", "return 0;\n{\n", 1),
        (half, "if (x) {\n", "return 0;\n{{}\n", 1),
    ] {
        let files = [
            ("a.c", source),
            ("one/body.inc", first),
            ("two/body.inc", second),
        ];
        let entries = [("a.c", &["-Ione"][..]), ("a.c", &["-Itwo"])];
        let (found, gaps) = places_and_gaps(&report_with_entries(&files, &entries));
        assert_eq!(found.len(), count, "{source}{first}{second}{found:?}");
        assert!(gaps.contains(&"AMBIGUOUS_PREPROCESSOR_BRANCH".to_string()));
    }
}

/// What is left out because of a limit is unknown, and what the first build has is never left out.
#[test]
fn what_a_limit_leaves_out_is_unknown() {
    let call = "int f(void) { return system(getenv(\"X\")); }\n";
    let flags =
        |value: &str| -> Vec<String> { (1..7).map(|i| format!("-DF{i}={value}")).collect() };
    let with = |mut options: Vec<String>, more: &str| {
        options.push(more.to_string());
        options
    };
    let defined: Vec<String> = (1..7).map(|i| format!("defined(F{i})")).collect();
    let many = format!(
        "#if !defined(LAST) && {}\n{call}#endif\n",
        defined.join(" && ")
    );
    let function = format!(
        "#if (0 && LAST(3) && {}) || 1\n{call}#endif\n",
        defined.join(" && ")
    );
    let truth = format!("#if MODE\n{call}#endif\n");
    let header = format!("#include <conf.h>\n#if ON\n{call}#endif\n");
    let run = "int f(void) { return RUN(getenv(\"X\")); }\n";
    let run_header = format!("#include <conf.h>\n{run}");
    let each = |options: &[&str]| -> Vec<Vec<String>> {
        options
            .iter()
            .map(|option| vec![option.to_string()])
            .collect()
    };
    let folders = each(&["-Ie", "-Ia", "-Ib", "-Ic", "-Id"]);
    let forced = |name: &str| ["e", "a", "b", "c", "d"].map(|dir| format!("{dir}/{name}"));
    let forced = |name| -> Vec<Vec<String>> {
        (forced(name).into_iter())
            .map(|file| vec!["-include".to_string(), file])
            .collect()
    };
    let cases: Vec<(&str, Vec<Vec<String>>)> = vec![
        (&many, vec![flags("1"), with(flags("2"), "-DLAST")]),
        (&function, vec![flags("1"), with(flags("2"), "-DLAST")]),
        // The same value, written in different ways.
        (
            &truth,
            each(&[
                "-DMODE=0",
                "-DMODE= 0",
                "-DMODE=  0",
                "-DMODE=0 ",
                "-DMODE= 0 ",
                "-DMODE=1",
            ]),
        ),
        (
            &truth,
            each(&[
                "-DMODE=0",
                "-DMODE=00",
                "-DMODE=000",
                "-DMODE=0U",
                "-DMODE=ON",
                "-DMODE=1",
            ]),
        ),
        (&header, folders.clone()),
        (&header, folders.iter().rev().cloned().collect()),
        (&truth, forced("mode.h")),
        (
            run,
            each(&["-DRUN=system", "-DRUN=a", "-DRUN=b", "-DRUN=c", "-DRUN=d"]),
        ),
        (&run_header, folders),
        (run, forced("conf.h")),
    ];
    for (source, options) in cases {
        let mut files = vec![("a.c".to_string(), source.to_string())];
        for dir in ["a", "b", "c", "d", "e"] {
            let (on, name) = if dir == "e" {
                (1, "system")
            } else {
                (0, "puts")
            };
            files.push((
                format!("{dir}/conf.h"),
                format!("#define ON {on}\n#define RUN {name}\nint {dir};\n"),
            ));
            files.push((format!("{dir}/mode.h"), format!("#define MODE {on}\n")));
        }
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], &t[..])).collect();
        let options: Vec<Vec<&str>> = (options.iter())
            .map(|list| list.iter().map(String::as_str).collect())
            .collect();
        let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
        let (found, gaps) = places_and_gaps(&report_with_entries(&files, &entries));
        assert_eq!(found.len(), 1, "{source}{options:?}");
        let is_known = source.contains("|| 1");
        assert_eq!(
            gaps.contains(&"AMBIGUOUS_PREPROCESSOR_BRANCH".to_string()),
            !is_known
        );
    }
}

/// A file that the options include is looked for in the folders of that build.
#[test]
fn a_forced_header_is_found_by_its_own_build() {
    let source = "#ifdef ON\nint f(void) { return system(getenv(\"X\")); }\n#endif\n";
    let files = [
        ("a.c", source),
        ("one/pch.h", "#define ON 1\n"),
        ("two/x.h", "\n"),
    ];
    let entries = [
        ("a.c", &["-Ione", "-include", "pch.h"][..]),
        ("a.c", &["-Itwo"]),
    ];
    let (found, gaps) = scan_with_entries(&files, &entries);
    assert_eq!(found, ["a.c:2"]);
    assert!(!gaps.contains(&"MISSING_HEADER".to_string()), "{gaps:?}");
}

/// Both folders have a link to the same header, which includes what is next to the link.
#[cfg(unix)]
#[test]
fn a_linked_header_is_followed_from_each_folder() {
    let main = "#if ON\nint f(void) { return system(getenv(\"X\")); }\n#endif\n";
    let dir = make_temp_dir("linked_header");
    let proj = dir.join("proj");
    for name in ["real", "one", "two"] {
        fs::create_dir_all(proj.join(name)).unwrap();
    }
    fs::write(proj.join("real/api.h"), "#include \"settings.h\"\n").unwrap();
    fs::write(proj.join("one/settings.h"), "#define ON 0\n").unwrap();
    fs::write(proj.join("two/settings.h"), "#define ON 1\n").unwrap();
    for name in ["one", "two"] {
        std::os::unix::fs::symlink("../real/api.h", proj.join(name).join("api.h")).unwrap();
    }
    let rules = write_cmdi_rule(&dir);
    let by_name = ["-DAPI=\"one/api.h\"", "-DAPI=\"two/api.h\""].map(|option| vec![option]);
    let forced = ["one/api.h", "two/api.h"].map(|file| vec!["-include", file]);
    let folders = ["-Ione", "-Itwo"].map(|option| vec![option]);
    for (include, options) in [
        ("#include API\n", by_name),
        ("#include <api.h>\n", folders),
        ("", forced),
    ] {
        fs::write(proj.join("a.c"), format!("{include}{main}")).unwrap();
        let entry = |options: &Vec<&str>| {
            let arguments = [&["cc", "-c", "a.c"], &options[..]].concat();
            serde_json::json!({"directory": proj.to_string_lossy(), "file": "a.c", "arguments": arguments})
        };
        let db: Vec<Value> = options.iter().map(entry).collect();
        let text = serde_json::to_string(&db).unwrap();
        fs::write(proj.join("compile_commands.json"), text).unwrap();
        let (_, json, stderr) = run_scan_json(&rules, &proj, &[]);
        assert_eq!(
            json["findings"].as_array().unwrap().len(),
            1,
            "{include} {stderr}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Of what cannot be followed for each build, the one of the first build is kept, however it is
/// written and wherever it comes in the list.
#[test]
fn the_first_build_is_kept_at_each_limit() {
    let name = "char *GET(void) { return getenv(\"X\"); }\n\
                int f(void) { return system(get_a()); }\nint g(void) { return system(get_b()); }\n";
    let names = "#ifdef A\n#define GET get_a\n#else\n#define GET get_b\n#endif\n";
    let chosen = format!("{names}{name}");
    let value = "#ifdef A\n#define TO p\n#else\n#define TO q\n#endif\nint f(char *p, char *q) {\nTO =\n\
                 #pragma once\ngetenv(\"X\");\nsystem(p);\nreturn system(q);\n}\n";
    let plain = "int f(char *p, char *q) {\n#ifdef A\n#define p q\n#endif\np =\n#pragma once\n\
                 getenv(\"X\");\nreturn system(q);\n}\n";
    // `TO` is one of the names that `p` may be, or not a macro.
    let through = "int f(char *p, char *q) {\n#ifndef H\n#define TO p\n#endif\n#ifdef A\n#define p q\n#endif\n\
                   TO =\n#pragma once\ngetenv(\"X\");\nreturn system(TO);\n}\n";
    let call = "int f(void) { return RUN(getenv(\"X\")); }\n";
    // Each of the outer macros has four values, and so has the one inside.
    let nested = "int f(void) { return W1(W2(W3(W4(RUN(getenv(\"X\")))))); }\n";
    let values = |value: &str, run: &str| -> Vec<String> {
        let outer = (1..5).map(|i| format!("-DW{i}={value}"));
        outer.chain([format!("-DRUN={run}")]).collect()
    };
    let one = |option: &str| vec![option.to_string()];
    let nested_builds = |run: &str| {
        let mut builds = vec![values("u", run)];
        builds.extend(["a", "b", "c"].map(|v| values(v, v)));
        builds
    };
    // The first build finds the header in its own folder, and the others in theirs.
    let forced = |dir: &str| {
        ["-include", "mode.h", &format!("-I{dir}")]
            .map(String::from)
            .to_vec()
    };
    let mode = "#if MODE\nint f(void) { return system(getenv(\"X\")); }\n#endif\n";
    let cases: Vec<(&str, Vec<Vec<String>>, &str)> = vec![
        (name, vec![one("-DGET=get_a"), one("-DGET=get_b")], "a.c:2"),
        (name, vec![one("-DGET=get_b"), one("-DGET=get_a")], "a.c:3"),
        (&chosen, vec![one("-DA"), one("-UA")], "a.c:7"),
        (&chosen, vec![one("-UA"), one("-DA")], "a.c:8"),
        (value, vec![one("-DA"), one("-UA")], "a.c:10"),
        (value, vec![one("-UA"), one("-DA")], "a.c:11"),
        // Another build does not define it.
        (plain, vec![one("-DA"), one("-UA")], "a.c:8"),
        (through, vec![one("-DA"), one("-UA")], "a.c:11"),
        (nested, nested_builds("system"), "a.c:1"),
        (
            call,
            [
                "-DRUN= system",
                "-DRUN=a",
                "-DRUN=b",
                "-DRUN=c",
                "-DRUN=d",
                "-DRUN=system",
            ]
            .map(one)
            .to_vec(),
            "a.c:1",
        ),
        (
            mode,
            ["e", "a", "b", "c", "d"].map(forced).to_vec(),
            "a.c:2",
        ),
    ];
    for (source, options, place) in cases {
        let mut files = vec![("a.c".to_string(), source.to_string())];
        for dir in ["a", "b", "c", "d", "e"] {
            let on = u8::from(dir == "e");
            files.push((format!("{dir}/mode.h"), format!("#define MODE {on}\n")));
        }
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], &t[..])).collect();
        let options: Vec<Vec<&str>> = (options.iter())
            .map(|list| list.iter().map(String::as_str).collect())
            .collect();
        let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
        let (found, gaps) = places_and_gaps(&report_with_entries(&files, &entries));
        assert!(
            found.contains(&place.to_string()),
            "{source}{options:?} {found:?}"
        );
        assert!(!gaps.is_empty(), "{source}{options:?}");
    }
}

/// An `#include` that is too deep or cannot be read may define what the condition around it says is
/// undefined.
#[test]
fn a_header_that_is_not_read_leaves_macros_open() {
    let mut files: Vec<(String, String)> = (0..19)
        .map(|i| (format!("h{i}.h"), format!("#include \"h{}.h\"\n", i + 1)))
        .collect();
    files.push(("h19.h".to_string(), "#define ON 1\n".to_string()));
    for header in ["\"h0.h\"", "NOWHERE(x)"] {
        let source = format!(
            "#ifndef ON\n#include {header}\n#ifdef ON\n\
             int f(void) {{ return system(getenv(\"X\")); }}\n#endif\n#endif\n"
        );
        let mut files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], &t[..])).collect();
        files.push(("a.c", &source));
        let (found, gaps) = scan_with_entries(&files, &[("a.c", &["-O2"])]);
        assert_eq!(found, ["a.c:4"], "{gaps:?}");
    }
}

/// What the first build has is followed first, also if only one can be, whatever its path or name.
#[test]
fn the_first_build_comes_first() {
    let run = "int f(void) { return RUN(getenv(\"X\")); }\n";
    let many: String = (0..9000)
        .map(|i| format!("int api{i}(int a, const char *b);\n"))
        .collect();
    let [puts, system] = ["puts", "system"].map(|name| format!("{many}#define RUN {name}\n"));
    let big = format!("#include \"big.h\"\n{run}");
    let copies = "int f(void) { return W1(W2(W3(W4(system(getenv(\"X\")))))); }\n";
    let half =
        "int f(int x) {\n#include \"body.inc\"\nreturn system(getenv(\"X\"));\n}\nreturn 0;\n}\n";
    // Included twice, with another answer each time.
    let visits = "int f(int x) {\n#define KIND 1\n#include \"t.inc\"\n#undef KIND\n#define KIND 2\n\
                  #include \"t.inc\"\nreturn 0;\n}\n";
    let visited = "#if KIND == MODE\nif (x) {\nsystem(getenv(\"X\"));\n#endif\nx = 1;\n\
                   #if KIND == MODE\n}\n#endif\n";
    let values = |value: &str, more: &str| {
        let outer: Vec<String> = (1..5).map(|i| format!("-DW{i}={value}")).collect();
        format!("{} {more}", outer.join(" "))
    };
    let of_copies = [
        values("u", ""),
        values("a", "-Dsystem=pa"),
        values("b", "-Dsystem=pb"),
        values("c", "-Dsystem=pc"),
    ];
    let list =
        |options: &[&str]| -> Vec<String> { options.iter().map(|o| o.to_string()).collect() };
    let forced: Vec<String> = ["e/c.h", "e/../e/c.h", "a/c.h", "b/c.h", "c/c.h", "d/c.h"]
        .map(|file| format!("-include {file}"))
        .to_vec();
    let mut files: Vec<(String, &str)> = vec![
        ("a/big.h".into(), &puts),
        ("b/big.h".into(), &system),
        ("one/body.inc".into(), "if (x) {\n"),
        ("two/body.inc".into(), "return 0;\n{\n"),
        ("t.inc".into(), visited),
        ("other.c".into(), "int other;\n"),
    ];
    for dir in ["a", "b", "c", "d"] {
        files.push((format!("{dir}/c.h"), "#define RUN puts\n"));
    }
    files.push(("e/c.h".into(), "#define RUN system\n"));
    for (source, builds) in [
        (&big[..], list(&["-Ib", "-Ia"])),
        (run, list(&["-include b/big.h", "-include a/big.h"])),
        (copies, of_copies.to_vec()),
        // Another path to the same folder.
        (half, list(&["-Itwo/../one", "-Ione", "-Itwo"])),
        (run, forced),
        (visits, list(&["-DMODE=1", "-DMODE=2"])),
    ] {
        let mut files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], *t)).collect();
        files.push(("a.c", source));
        let options: Vec<Vec<&str>> = (builds.iter())
            .map(|build| build.split_whitespace().collect())
            .collect();
        let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
        let (found, gaps) = places_and_gaps(&report_with_entries(&files, &entries));
        assert_eq!(found.len(), 1, "{source}{builds:?}");
        assert!(!gaps.is_empty(), "{source}{builds:?}");
    }
}

/// A group that adds to a condition is optional: what it assigns counts, and so does what it hides.
#[test]
fn a_group_in_a_condition_is_optional() {
    let [appended, prepended] = [
        "x\n#ifdef A\n&& (p = NEW)\n#elif defined(B)\n&& x\n#endif\n",
        "\n#ifdef A\n(p = NEW) &&\n#else\n#endif\nx",
    ]
    .map(|condition| {
        format!(
            "int f(int x) {{\nchar *p = OLD;\nif ({condition}) return system(p);\nreturn 0;\n}}\n"
        )
    });
    let get = "getenv(\"X\")";
    for source in [&appended, &prepended] {
        for (old, new) in [(get, "\"x\""), ("\"x\"", get)] {
            let source = source.replace("OLD", old).replace("NEW", new);
            for options in [
                ["-UA", "-O2"],
                ["-UA", "-DA"],
                ["-DA", "-O2"],
                ["-DB", "-DA"],
            ] {
                let [first, second] = options.each_ref().map(std::slice::from_ref);
                let entries = [("a.c", first), ("a.c", second)];
                let (found, _) = scan_with_entries(&[("a.c", &source)], &entries);
                assert_eq!(found.len(), 1, "{options:?}\n{source}");
            }
        }
    }
}

/// What the first build makes of a macro is asked where it is used: later it can be something else.
#[test]
fn the_first_build_chooses_a_name_by_its_place() {
    let names = "#ifdef A\n#define GET get_a\n#else\n#define GET get_b\n#endif\n";
    let code = "char *GET(void) { return getenv(\"X\"); }\n\
                int f(void) { return system(get_a()); }\nint g(void) { return system(get_b()); }\n";
    let plain = "#ifdef A\n#define get_b get_a\n#endif\nchar *get_b(void) { return getenv(\"X\"); }\n\
                 #undef get_b\nint f(void) { return system(get_a()); }\nint g(void) { return system(get_b()); }\n";
    // The header is read twice, and has another name each time.
    let twice = "#define ONCE\n#include \"names.h\"\n#undef ONCE\n#include \"names.h\"\n";
    let in_header = "#undef GET\n#if defined(A) == defined(ONCE)\n#define GET get_a\n#else\n\
                     #define GET get_b\n#endif\n#ifdef ONCE\nchar *GET(void) { return getenv(\"X\"); }\n#endif\n";
    let twice = format!("{twice}{}", &code[code.find("int f").unwrap()..]);
    for (source, lines) in [
        (format!("{names}{code}"), ["a.c:7", "a.c:8"]),
        (
            format!("{names}{code}#undef GET\n#define GET get_b\n"),
            ["a.c:7", "a.c:8"],
        ),
        (
            format!("{names}{code}#undef GET\n#define GET get_a\n"),
            ["a.c:7", "a.c:8"],
        ),
        (plain.to_string(), ["a.c:6", "a.c:7"]),
        (twice, ["a.c:5", "a.c:6"]),
    ] {
        let files = [
            ("a.c", &source[..]),
            ("names.h", in_header),
            ("b.c", "int b;\n"),
        ];
        for (options, line) in [["-DA", "-UA"], ["-UA", "-DA"]].iter().zip(lines) {
            let [first, second] = options.each_ref().map(std::slice::from_ref);
            let entries = [("a.c", first), ("a.c", second)];
            let (found, _) = places_and_gaps(&report_with_entries(&files, &entries));
            assert!(
                found.contains(&line.to_string()),
                "{options:?} {found:?}\n{source}"
            );
        }
    }
}

/// If each build finds a header, the code of one of them runs.
#[test]
fn one_of_the_headers_of_a_statement_runs() {
    let source =
        "int f(void) {\nchar *p = getenv(\"X\");\n#include \"body.inc\"\nreturn system(p);\n}\n";
    let clear = |name: &str| format!("p = \"{name}\";\n");
    let dirs = ["a", "b", "c", "d", "e"];
    for (count, other, expected) in [
        (2, clear("b"), 0),
        (3, clear("b"), 0),
        (2, "puts(\"\");\n".to_string(), 1),
        // One of them is not read.
        (5, clear("b"), 1),
    ] {
        let mut files = vec![("a.c".to_string(), source.to_string())];
        files.push(("b/body.inc".to_string(), other));
        for dir in dirs.iter().filter(|dir| **dir != "b") {
            files.push((format!("{dir}/body.inc"), clear(dir)));
        }
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], &t[..])).collect();
        let options: Vec<[String; 1]> = dirs[..count]
            .iter()
            .map(|dir| [format!("-I{dir}")])
            .collect();
        let options: Vec<[&str; 1]> = options.iter().map(|[o]| [&o[..]]).collect();
        let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
        let (found, _) = scan_with_entries(&files, &entries);
        assert_eq!(found.len(), expected, "{count} {files:?}");
    }
}

/// A header that a limit leaves out may give any macro another value, also one that the headers before
/// it do not touch.
#[test]
fn a_header_that_is_left_out_may_change_any_macro() {
    let source = "#include <conf.h>\n#if MODE\nint f(void) { return system(getenv(\"X\")); }\n#endif\n\
                  #define LATER 0\n#if LATER\nint g(void) { return system(getenv(\"X\")); }\n#endif\n";
    let dirs = ["a", "b", "c", "d", "e"];
    let mut files = vec![("a.c".to_string(), source)];
    files.extend(dirs.map(|dir| (format!("{dir}/conf.h"), "\n")));
    files[5].1 = "#undef MODE\n#define MODE 1\n";
    let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (&n[..], *t)).collect();
    let options = dirs.map(|dir| ["-DMODE=0".to_string(), format!("-I{dir}")]);
    let options = options.each_ref().map(|[a, b]| [&a[..], &b[..]]);
    let entries: Vec<(&str, &[&str])> = options.iter().map(|o| ("a.c", &o[..])).collect();
    let (found, gaps) = scan_with_entries(&files, &entries);
    assert_eq!(found, ["a.c:3"], "{gaps:?}");
}
