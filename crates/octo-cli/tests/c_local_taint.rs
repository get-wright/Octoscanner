use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "octoscanner_c_local_{label}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_scan_json(
    rules_path: &PathBuf,
    target: &PathBuf,
    extra_args: &[&str],
) -> (i32, Value, String) {
    let out = Command::new(bin_path())
        .args(["scan", "--rules"])
        .arg(rules_path)
        .arg("--format")
        .arg("json")
        .args(extra_args)
        .arg(target)
        .output()
        .expect("failed to execute octoscanner");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("invalid JSON output (exit={code}): {err}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, json, stderr)
}

#[test]
fn c_validate_rules_accepts_valid_and_rejects_invalid_patterns() {
    let dir = make_temp_dir("validate");
    let valid = dir.join("valid.yaml");
    fs::write(
        &valid,
        r#"
rules:
  - id: c-search-run
    languages: [c]
    severity: WARNING
    message: Direct call to RUN macro
    pattern: RUN($CMD)
  - id: c-taint-cmd
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: sanitize_cmd($X)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    let ok = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&valid)
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let invalid = dir.join("invalid.yaml");
    fs::write(
        &invalid,
        r#"
rules:
  - id: c-bad-pat
    languages: [c]
    severity: ERROR
    message: Bad C pattern
    pattern: system($lower)
"#,
    )
    .unwrap();
    let bad = Command::new(bin_path())
        .args(["validate-rules", "--rules"])
        .arg(&invalid)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("E_PATTERN_PARSE"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_dual_view_search_matches_original_and_taint_matches_macro_expansion() {
    let dir = make_temp_dir("dual_view");
    fs::write(
        dir.join("macros.h"),
        "#define RUN(x) system(x)\n#define READ_USER() getenv(\"CMD\")\n",
    )
    .unwrap();
    let src = r#"#include "macros.h"

void vuln_macro(void) {
    char *cmd = READ_USER();
    RUN(cmd);
}

void arrow_vs_dot(struct Req *rp, struct Req rv) {
    system(rp->cmd);
    system(rv.cmd);
}
"#;
    let main_c = dir.join("main.c");
    fs::write(&main_c, src).unwrap();

    // 1. `mode: search` matches ORIGINAL unpreprocessed `RUN($X)` and distinguishes `->` from `.`.
    let search_rules = dir.join("search.yaml");
    fs::write(
        &search_rules,
        r#"
rules:
  - id: c-match-run-macro
    languages: [c]
    severity: INFO
    message: Macro call RUN
    pattern: RUN($X)
  - id: c-match-arrow-only
    languages: [c]
    severity: INFO
    message: Arrow field access
    pattern: $P->cmd
"#,
    )
    .unwrap();

    let (code, json, stderr) = run_scan_json(&search_rules, &main_c, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    let run_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["rule"] == "c-match-run-macro")
        .collect();
    assert_eq!(run_hits.len(), 1, "expected 1 RUN hit, got {findings:?}");
    let run_start = src.find("RUN(cmd)").unwrap() as u64;
    assert_eq!(run_hits[0]["start_byte"], run_start);
    assert_eq!(run_hits[0]["end_byte"], run_start + "RUN(cmd)".len() as u64);

    let arrow_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["rule"] == "c-match-arrow-only")
        .collect();
    assert_eq!(
        arrow_hits.len(),
        1,
        "expected only rp->cmd (not rv.cmd) to match $P->cmd, got {findings:?}"
    );
    assert_eq!(
        arrow_hits[0]["start_byte"],
        src.find("rp->cmd").unwrap() as u64
    );

    // 2. `mode: taint` expands macros from `macros.h` and reports original call-site span of `RUN(cmd)`!
    let taint_rules = dir.join("taint.yaml");
    fs::write(
        &taint_rules,
        r#"
rules:
  - id: c-cmdi-macro
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection via macro
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    let (tcode, tjson, tstderr) = run_scan_json(&taint_rules, &main_c, &[]);
    assert_eq!(tcode, 1, "stderr: {tstderr}");
    let tfindings = tjson["findings"].as_array().unwrap();
    assert_eq!(
        tfindings.len(),
        1,
        "expected 1 macro taint finding, got {tfindings:?}"
    );
    let sink = &tfindings[0];
    assert_eq!(sink["start_byte"], run_start);
    assert_eq!(sink["end_byte"], run_start + "RUN(cmd)".len() as u64);
    assert_eq!(sink["start_line"], 5);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_discovers_headers_and_selects_default_ifdef_branch() {
    let dir = make_temp_dir("ifdef");
    fs::write(
        dir.join("helper.h"),
        r#"
static inline void run_user(void) {
    char *cmd = getenv("CMD");
#ifdef USE_SAFE
    safe_exec(cmd);
#else
    system(cmd);
#endif
}
"#,
    )
    .unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    // Without `USE_SAFE` defined, `#else` branch reaches `system(cmd)` inside discovered `helper.h`.
    let (code_vuln, json_vuln, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code_vuln, 1);
    let findings = json_vuln["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "helper.h");

    // When `helper.h` defines `USE_SAFE`, `#ifdef USE_SAFE` branch calls `safe_exec(cmd)` -> clean!
    fs::write(
        dir.join("helper.h"),
        r#"
#define USE_SAFE 1
static inline void run_user(void) {
    char *cmd = getenv("CMD");
#ifdef USE_SAFE
    safe_exec(cmd);
#else
    system(cmd);
#endif
}
"#,
    )
    .unwrap();
    let (code_safe, json_safe, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code_safe, 0);
    assert_eq!(json_safe["findings"].as_array().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_included_header_reports_true_header_file_span_and_incomplete_diagnostics() {
    let dir = make_temp_dir("header_provenance");
    let helper_src = "#include \"missing_nested.h\"\nstatic inline void h_vuln(void) {\n    char *c = getenv(\"CMD\");\n    system(c);\n}\n";
    fs::write(dir.join("helper.h"), helper_src).unwrap();
    let main_c = dir.join("main.c");
    fs::write(
        &main_c,
        "#include \"helper.h\"\nint main(void) { return 0; }\n",
    )
    .unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    // Scan ONLY `main.c` so `helper.h` is reached strictly via `#include "helper.h"`.
    let (code, json, stderr) = run_scan_json(&rules, &main_c, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");

    // 1. Finding inside `helper.h` reports `file: "helper.h"` and exact UTF-8 byte span / line 4.
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "got {findings:?}");
    let f = &findings[0];
    assert_eq!(f["file"], "helper.h", "finding misattributed: {f:?}");
    let expected_start = helper_src.find("system(c)").unwrap() as u64;
    assert_eq!(f["start_byte"], expected_start);
    assert_eq!(f["end_byte"], expected_start + "system(c)".len() as u64);
    assert_eq!(f["start_line"], 4);

    // 2. Trace steps inside `helper.h` also carry `file: "helper.h"`.
    for step in f["trace"].as_array().unwrap() {
        assert_eq!(
            step["file"], "helper.h",
            "trace step misattributed: {step:?}"
        );
    }

    // 3. `MISSING_HEADER` diagnostic from `#include "missing_nested.h"` inside `helper.h` reports `helper.h`.
    let diags = json["completeness"]["diagnostics"].as_array().unwrap();
    let miss_diag = diags
        .iter()
        .find(|d| d["code"] == "MISSING_HEADER")
        .expect("expected MISSING_HEADER diagnostic");
    assert_eq!(
        miss_diag["file"], "helper.h",
        "diagnostic misattributed: {miss_diag:?}"
    );
    let expected_inc_start = helper_src.find("#include \"missing_nested.h\"").unwrap() as u64;
    assert_eq!(miss_diag["start_byte"], expected_inc_start);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_goto_reaches_label_after_dead_statement_and_dual_view_does_not_leak() {
    let dir = make_temp_dir("goto_dead_and_dual_filter");
    let src = r#"#define RUN(x) system(x)

void goto_after_dead(void) {
    char *cmd = getenv("CMD");
    goto err;
    int dead = 1;
    dead = dead + 1;
err:
    RUN(cmd);
}
"#;
    let main_c = dir.join("main.c");
    fs::write(&main_c, src).unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-search-system
    languages: [c]
    severity: INFO
    message: Direct call to system
    pattern: system($X)
  - id: c-taint-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    let (code, json, stderr) = run_scan_json(&rules, &main_c, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();

    // Taint rule MUST reach `err: RUN(cmd);` across the dead intervening statements.
    let taint_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["rule"] == "c-taint-cmdi")
        .collect();
    assert_eq!(
        taint_hits.len(),
        1,
        "expected 1 taint hit after dead stmt, got {findings:?}"
    );
    assert_eq!(taint_hits[0]["start_line"], 9);

    // Structural search rule `system($X)` runs ONLY on unpreprocessed source — must NOT match `RUN(cmd)`!
    let search_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["rule"] == "c-search-system")
        .collect();
    assert_eq!(
        search_hits.len(),
        0,
        "mode: search must NOT match expanded view, got {search_hits:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_indirect_fn_ptr_honors_arity_literals_pattern_not_and_pattern_inside() {
    let dir = make_temp_dir("fn_ptr_constraints");
    let src = r#"
void popen_read_vuln(void) {
    char *cmd = getenv("CMD");
    FILE *(*fp)(const char *, const char *) = popen;
    fp(cmd, "r");
}

void popen_write_safe(void) {
    char *cmd = getenv("CMD");
    FILE *(*fp)(const char *, const char *) = popen;
    fp(cmd, "w");
}

void popen_wrong_arity_safe(void) {
    char *cmd = getenv("CMD");
    FILE *(*fp)(const char *) = popen;
    fp(cmd);
}

void inside_only_target(void) {
    char *cmd = getenv("CMD");
    FILE *(*fp)(const char *, const char *) = popen;
    fp(cmd, "r");
}

void outside_target_safe(void) {
    char *cmd = getenv("CMD");
    FILE *(*fp)(const char *, const char *) = popen;
    fp(cmd, "r");
}
"#;
    let c_file = dir.join("fp_args.c");
    fs::write(&c_file, src).unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-popen-read-only
    languages: [c]
    mode: taint
    severity: ERROR
    message: popen read mode command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: popen($CMD, "r")
          - focus-metavariable: $CMD
  - id: c-popen-inside-target
    languages: [c]
    mode: taint
    severity: ERROR
    message: popen inside target function only
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern-inside: |
              void inside_only_target(void) {
                ...
              }
          - pattern: popen($CMD, "r")
          - focus-metavariable: $CMD
  - id: c-popen-any-mode
    languages: [c]
    mode: taint
    severity: ERROR
    message: popen with any literal mode
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: popen($CMD, "...")
          - focus-metavariable: $CMD
  - id: c-popen-excluded
    languages: [c]
    mode: taint
    severity: ERROR
    message: popen excluded by pattern-not
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: popen($CMD, "r")
          - pattern-not: popen($CMD, "r")
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();

    let (code, json, stderr) = run_scan_json(&rules, &c_file, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    let pairs: Vec<(&str, u64)> = findings
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap(),
                f["start_line"].as_u64().unwrap(),
            )
        })
        .collect();

    assert!(pairs.contains(&("c-popen-read-only", 5)), "got {pairs:?}");
    assert!(pairs.contains(&("c-popen-read-only", 23)), "got {pairs:?}");
    assert!(pairs.contains(&("c-popen-read-only", 29)), "got {pairs:?}");
    assert!(
        !pairs
            .iter()
            .any(|(r, l)| *r == "c-popen-read-only" && (*l == 11 || *l == 17)),
        "write mode / wrong arity must NOT fire: {pairs:?}"
    );

    assert!(
        pairs.contains(&("c-popen-inside-target", 23)),
        "got {pairs:?}"
    );
    assert!(
        !pairs
            .iter()
            .any(|(r, l)| *r == "c-popen-inside-target" && *l != 23),
        "pattern-inside must restrict indirect fn-ptr matches: {pairs:?}"
    );

    // `"..."` stands for any string literal in indirect sink hints too.
    for line in [5, 11, 23, 29] {
        assert!(pairs.contains(&("c-popen-any-mode", line)), "got {pairs:?}");
    }

    assert!(
        !pairs.iter().any(|(r, _)| *r == "c-popen-excluded"),
        "pattern-not must suppress indirect fn-ptr matches: {pairs:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_local_taint_models_goto_switch_fallthrough_loops_structs_and_pointers() {
    let dir = make_temp_dir("cfg_semantics");
    let c_file = dir.join("cfg.c");
    fs::write(
        &c_file,
        r#"
struct Req {
    char *cmd;
    char *safe;
};

void goto_vuln(void) {
    char *cmd = getenv("CMD");
    goto exec;
exec:
    system(cmd);
}

void goto_safe_overwrite(void) {
    char *cmd = getenv("CMD");
    cmd = "ls";
    goto exec;
exec:
    system(cmd);
}

void switch_fallthrough_vuln(int tag) {
    char *cmd = "safe";
    switch (tag) {
    case 1:
        cmd = getenv("CMD");
    case 2:
        system(cmd);
        break;
    default:
        break;
    }
}

void switch_break_safe(int tag) {
    char *cmd = "safe";
    switch (tag) {
    case 1:
        cmd = getenv("CMD");
        break;
    case 2:
        system(cmd);
        break;
    }
}

void loop_dowhile_vuln(int n) {
    char *cmd = "safe";
    int i = 0;
    do {
        system(cmd);
        cmd = getenv("CMD");
        i++;
    } while (i < n);
}

void struct_arrow_field_sensitive(struct Req *r) {
    r->cmd = getenv("CMD");
    r->safe = "ok";
    system(r->safe);
    system(r->cmd);
}

void struct_dot_field_sensitive(void) {
    struct Req r;
    r.cmd = getenv("CMD");
    r.safe = "ok";
    system(r.safe);
    system(r.cmd);
}

void ptr_addr_deref_vuln(void) {
    char *buf = "ok";
    char **p = &buf;
    *p = (char *)getenv("CMD");
    system(buf);
}

void argv_subscript_vuln(int argc, char **argv) {
    char *cmd = argv[1];
    popen(cmd, "r");
}
"#,
    )
    .unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
      - pattern: argv[$I]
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

    let (code, json, stderr) = run_scan_json(&rules, &c_file, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    let lines: Vec<u64> = findings
        .iter()
        .map(|f| f["start_line"].as_u64().unwrap())
        .collect();

    // Expected vulnerable sink lines:
    // - goto_vuln: line 11 (`system(cmd)`)
    // - switch_fallthrough_vuln: line 28 (`system(cmd)`)
    // - loop_dowhile_vuln: line 51 (`system(cmd)` — tainted on 2nd iteration)
    // - struct_arrow_field_sensitive: line 61 (`system(r->cmd)` — NOT line 60 `r->safe`!)
    // - struct_dot_field_sensitive: line 69 (`system(r.cmd)` — NOT line 68 `r.safe`!)
    // - ptr_addr_deref_vuln: line 76 (`system(buf)`)
    // - argv_subscript_vuln: line 81 (`popen(cmd, "r")`)
    assert_eq!(
        lines,
        vec![11, 28, 51, 61, 69, 76, 81],
        "unexpected finding lines: {lines:?}\nfull findings: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_local_function_pointer_and_struct_field_bindings() {
    let dir = make_temp_dir("fn_ptrs");
    let c_file = dir.join("fp.c");
    fs::write(
        &c_file,
        r#"
struct Ops {
    int (*run)(const char *);
};

void direct_fp_vuln(void) {
    int (*fn)(const char *) = system;
    char *cmd = getenv("CMD");
    fn(cmd);
}

void direct_fp_reassigned_safe(void) {
    int (*fn)(const char *) = system;
    fn = puts;
    char *cmd = getenv("CMD");
    fn(cmd);
}

void struct_fp_vuln(void) {
    struct Ops ops;
    ops.run = system;
    char *cmd = getenv("CMD");
    ops.run(cmd);
}

void struct_arrow_fp_vuln(struct Ops *ops) {
    ops->run = system;
    char *cmd = getenv("CMD");
    ops->run(cmd);
}

void struct_fp_safe(void) {
    struct Ops ops;
    ops.run = safe_exec;
    char *cmd = getenv("CMD");
    ops.run(cmd);
}
"#,
    )
    .unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cmdi-fp
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection via fn ptr
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: system($CMD)
          - focus-metavariable: $CMD
"#,
    )
    .unwrap();

    let (code, json, stderr) = run_scan_json(&rules, &c_file, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    let lines: Vec<u64> = findings
        .iter()
        .map(|f| f["start_line"].as_u64().unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![9, 23, 29],
        "unexpected fn-ptr finding lines: {lines:?}\nfull findings: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_paired_path_traversal_format_string_and_strcpy_fixtures() {
    let dir = make_temp_dir("vuln_classes");
    let c_file = dir.join("sinks.c");
    fs::write(
        &c_file,
        r#"
void path_vuln(void) {
    char *path = getenv("PATH_IN");
    fopen(path, "r");
}

void path_safe(void) {
    char *path = getenv("PATH_IN");
    char *clean = validate_path(path);
    fopen(clean, "r");
}

void fmt_vuln(void) {
    char *user = getenv("MSG");
    printf(user);
}

void fmt_safe(void) {
    char *user = getenv("MSG");
    printf("%s", user);
}

void strcpy_vuln(char *dst) {
    char *user = getenv("NAME");
    strcpy(dst, user);
}

void strcpy_safe(char *dst) {
    strcpy(dst, "constant");
}

void strcpy_transitive_cmdi(void) {
    char buf[128];
    char *user = getenv("CMD");
    strcpy(buf, user);
    system(buf);
}
"#,
    )
    .unwrap();

    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-path-traversal
    languages: [c]
    mode: taint
    severity: ERROR
    message: Path traversal
    pattern-sources:
      - pattern: getenv($K)
    pattern-sanitizers:
      - pattern: validate_path($X)
    pattern-sinks:
      - patterns:
          - pattern: fopen($P, ...)
          - focus-metavariable: $P
  - id: c-format-string
    languages: [c]
    mode: taint
    severity: ERROR
    message: Format string vulnerability
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: printf($FMT, ...)
          - focus-metavariable: $FMT
  - id: c-unsafe-strcpy
    languages: [c]
    mode: taint
    severity: ERROR
    message: Unsafe strcpy of untrusted data
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - patterns:
          - pattern: strcpy($DST, $SRC)
          - focus-metavariable: $SRC
  - id: c-cmdi-transitive
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection via strcpy
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    let (code, json, stderr) = run_scan_json(&rules, &c_file, &[]);
    assert_eq!(code, 1, "stderr: {stderr}");
    let findings = json["findings"].as_array().unwrap();
    let pairs: Vec<(&str, u64)> = findings
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap(),
                f["start_line"].as_u64().unwrap(),
            )
        })
        .collect();

    assert!(pairs.contains(&("c-path-traversal", 4)), "got {pairs:?}");
    assert!(
        !pairs
            .iter()
            .any(|(r, l)| *r == "c-path-traversal" && *l == 10),
        "got {pairs:?}"
    );

    assert!(pairs.contains(&("c-format-string", 15)), "got {pairs:?}");
    assert!(
        !pairs
            .iter()
            .any(|(r, l)| *r == "c-format-string" && *l == 20),
        "got {pairs:?}"
    );

    assert!(pairs.contains(&("c-unsafe-strcpy", 25)), "got {pairs:?}");
    assert!(
        !pairs
            .iter()
            .any(|(r, l)| *r == "c-unsafe-strcpy" && *l == 29),
        "got {pairs:?}"
    );

    assert!(pairs.contains(&("c-cmdi-transitive", 36)), "got {pairs:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_complex_preprocessor_diagnostics_honor_adr_0003_exit_codes() {
    let dir = make_temp_dir("preproc_exit");
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: c-cmdi
    languages: [c]
    mode: taint
    severity: ERROR
    message: Command injection
    pattern-sources:
      - pattern: getenv($K)
    pattern-sinks:
      - pattern: system($CMD)
"#,
    )
    .unwrap();

    // PrecisionTierGap only (`##` + missing header): exit 0 normally, exit 3 with `--strict-complete`.
    let gap_c = dir.join("gap.c");
    fs::write(
        &gap_c,
        "#include \"missing_hdr.h\"\n#define JOIN(a, b) a ## b\nint f(void) { return JOIN(x, y); }\n",
    )
    .unwrap();
    let (code0, json0, _) = run_scan_json(&rules, &gap_c, &[]);
    assert_eq!(code0, 0);
    assert_eq!(json0["completeness"]["complete"], false);
    assert_eq!(json0["completeness"]["has_degradation"], false);
    let gap_total: u64 = json0["completeness"]["summary"]["precision_gap"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_u64().unwrap())
        .sum();
    assert!(gap_total >= 2, "expected >= 2 precision gaps, got {json0}");
    let (code_strict, _, _) = run_scan_json(&rules, &gap_c, &["--strict-complete"]);
    assert_eq!(code_strict, 3);

    // AnalysisDegradation (recursive macro -> PREPROC_BUDGET_EXCEEDED): exit 3 when zero findings.
    let deg_c = dir.join("deg.c");
    fs::write(
        &deg_c,
        "#define A B\n#define B A\nint f(void) { return A; }\n",
    )
    .unwrap();
    let (code3, json3, _) = run_scan_json(&rules, &deg_c, &[]);
    assert_eq!(code3, 3);
    assert_eq!(json3["completeness"]["has_degradation"], true);
    let deg_total: u64 = json3["completeness"]["summary"]["degradation"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_u64().unwrap())
        .sum();
    assert!(deg_total >= 1, "expected >= 1 degradation, got {json3}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_byte_order_mark_and_other_scripts_do_not_stop_the_scan() {
    let dir = make_temp_dir("non_ascii");
    let rules = dir.join("rule.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: taint
    languages: [c, cpp]
    mode: taint
    severity: ERROR
    message: m
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#,
    )
    .unwrap();
    // The mark comes before a directive, which still counts: without it, `RUN` would
    // not be known and the call would be missed.
    let header = "\u{feff}#ifndef TWICE_H\n#define TWICE_H\n#define RUN(x) sink(x)\n#endif\n";
    let code = "\u{feff}#include \"twice.h\"\n#include \"twice.h\"\nvoid f(void) { RUN(src()); }\n";
    for name in ["a.c", "a.cc"] {
        let target = dir.join(name);
        let _ = fs::remove_dir_all(&target);
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("twice.h"), header).unwrap();
        fs::write(target.join(name), code).unwrap();
        // Characters that no C program may contain outside strings and comments.
        fs::write(
            target.join(format!("bad_{name}")),
            "#define A 1\nint x = A \u{2013} 1; \u{1f600} \u{a0}\u{feff}\n",
        )
        .unwrap();
        let (code, json, stderr) = run_scan_json(&rules, &target, &[]);
        assert_eq!(code, 1, "{stderr}");
        let findings = json["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0]["file"].as_str().unwrap().ends_with(name));
        assert_eq!(findings[0]["start_line"], 3);
    }
}

/// A condition nested deeper than it is read is not understood: its code is kept, with a note.
/// It used to end the whole scan.
#[test]
fn an_if_condition_nested_too_deeply_keeps_its_code_and_is_noted() {
    let dir = make_temp_dir("deep_condition");
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        "rules: [{id: r, languages: [c], severity: ERROR, message: m, mode: taint, \
         pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}]",
    )
    .unwrap();
    let nested = |n: usize, open: &str, middle: &str, close: &str| {
        format!("{}{middle}{}", open.repeat(n), close.repeat(n))
    };
    let many = 100_000;
    // What is not read: (name, condition that is false or unknown if read, whether it is kept).
    let cases = [
        ("read", nested(256, "(", "0", ")"), false),
        ("one_deeper", nested(257, "(", "0", ")"), true),
        ("parentheses", nested(many, "(", "0", ")"), true),
        ("nots", nested(many, "!", "1", ""), true),
        ("choices", nested(many, "0?0:", "0", ""), true),
        (
            "calls",
            format!("0 && {}", nested(many, "f(", "0", ")")),
            true,
        ),
    ];
    for (name, condition, is_kept) in cases {
        let file = dir.join(format!("{name}.c"));
        fs::write(
            &file,
            format!("#if {condition}\nvoid f(void) {{ sink(src()); }}\n#endif\n"),
        )
        .unwrap();
        let (_, report, _) = run_scan_json(&rules, &file, &["--file-timeout", "600"]);
        let found = report["findings"].as_array().unwrap().len();
        let noted = report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "PREPROC_BUDGET_EXCEEDED");
        assert_eq!((found, noted), (usize::from(is_kept), is_kept), "{name}");
    }

    // Where the condition splits a block, its code is left out, so the scan must not look clean.
    let condition = nested(257, "(", "1", ")");
    let file = dir.join("split.c");
    fs::write(
        &file,
        format!("void f(int a) {{\n#if {condition}\nif (a) {{ sink(src());\n#else\nif (!a) {{\n#endif\n}}\n}}\n"),
    )
    .unwrap();
    let (code, report, stderr) = run_scan_json(&rules, &file, &[]);
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(code, 3, "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}
