use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("octo-go-xfile-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn common_cmd_rules() -> &'static str {
    r#"
rules:
  - id: go-cmd-injection
    languages: [go]
    mode: taint
    severity: ERROR
    message: Untrusted input flows to exec.Command
    pattern-sources:
      - pattern: $REQ.URL.Query().Get(...)
    pattern-sanitizers:
      - pattern: sanitizeCmd($X)
    pattern-sinks:
      - pattern: exec.Command(...)
"#
}

fn run_scan_json(
    rules: &Path,
    target: &Path,
    extra_args: &[&str],
) -> (Option<i32>, Value, Vec<u8>) {
    let mut cmd = Command::new(bin_path());
    cmd.args(["scan", "--format", "json", "--rules"])
        .arg(rules)
        .args(extra_args)
        .arg(target);
    let out = cmd.output().unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), json, out.stdout)
}

#[test]
fn aliased_cross_package_dot_import_and_determinism() {
    let dir = tmp_dir("aliased-dot");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/app\ngo 1.24\n");
    write_file(
        &dir,
        "helpers/exec.go",
        r#"package helpers

import "os/exec"

func RunAliased(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "dotpkg/run.go",
        r#"package dotpkg

import "os/exec"

func RunDot(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package app

import (
    . "example.com/app/dotpkg"
    h "example.com/app/helpers"
    "net/http"
)

func HandleAliased(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    h.RunAliased(cmd)
}

func HandleDot(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    RunDot(cmd)
}
"#,
    );

    let (code_j1, report, bytes_j1) = run_scan_json(&rules, &dir, &["--jobs", "1"]);
    let (code_j4, _, bytes_j4) = run_scan_json(&rules, &dir, &["--jobs", "4"]);
    assert_eq!(code_j1, Some(1));
    assert_eq!(code_j4, Some(1));
    assert_eq!(
        bytes_j1, bytes_j4,
        "JSON must be deterministic across --jobs"
    );

    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "expected aliased and dot-import findings: {findings:#?}"
    );
    let files: Vec<&str> = findings
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(files.contains(&"helpers/exec.go"), "files: {files:?}");
    assert!(files.contains(&"dotpkg/run.go"), "files: {files:?}");
    // Cross-file trace must start in handler.go and end in callee file.
    for f in findings {
        let trace = f["trace"].as_array().unwrap();
        assert!(
            trace.len() >= 3,
            "expected stitched cross-file trace: {trace:#?}"
        );
        assert_eq!(trace[0]["file"], "handler.go");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_work_and_replace_resolve_cross_module_calls() {
    let dir = tmp_dir("gowork-replace");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(
        &dir,
        "go.work",
        r#"go 1.24

use (
    ./service
    ./shared
)

replace example.com/ext => ./shared
"#,
    );
    write_file(
        &dir,
        "service/go.mod",
        r#"module example.com/service
go 1.24
replace example.com/ext => ./wrong_dir
"#,
    );
    write_file(
        &dir,
        "shared/go.mod",
        "module example.com/shared\ngo 1.24\n",
    );
    write_file(
        &dir,
        "shared/runner.go",
        r#"package shared

import "os/exec"

func Exec(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "service/main.go",
        r#"package main

import (
    "example.com/ext"
    "net/http"
)

func Handle(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    shared.Exec(cmd)
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1));
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "go.work replace must override go.mod: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "shared/runner.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_constraints_switch_active_file_and_report_skipped_scope() {
    let dir = tmp_dir("build-constraints");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/plat\ngo 1.24\n");
    write_file(
        &dir,
        "exec_linux.go",
        r#"//go:build linux

package plat

import "os/exec"

func RunOS(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "exec_windows.go",
        r#"//go:build windows

package plat

func RunOS(cmd string) {
    _ = cmd
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package plat

import "net/http"

func Handle(r *http.Request) {
    RunOS(r.URL.Query().Get("cmd"))
}
"#,
    );

    // Under --goos linux: exec_linux.go fires; exec_windows.go is SkippedScope.
    let (code_linux, rep_linux, _) =
        run_scan_json(&rules, &dir, &["--goos", "linux", "--goarch", "amd64"]);
    assert_eq!(code_linux, Some(1));
    let linux_findings = rep_linux["findings"].as_array().unwrap();
    assert_eq!(linux_findings.len(), 1, "{linux_findings:#?}");
    assert_eq!(linux_findings[0]["file"], "exec_linux.go");
    assert_eq!(
        rep_linux["completeness"]["summary"]["skipped_scope"]["EXCLUDED_BY_BUILD_CONSTRAINT"], 1,
        "expected exec_windows.go skipped: {:#?}",
        rep_linux["completeness"]
    );

    // Under --goos windows: ZERO findings; exec_linux.go is SkippedScope.
    let (code_win, rep_win, _) =
        run_scan_json(&rules, &dir, &["--goos", "windows", "--goarch", "amd64"]);
    assert_eq!(
        code_win,
        Some(0),
        "windows build must be clean: {rep_win:#?}"
    );
    assert_eq!(rep_win["findings"].as_array().unwrap().len(), 0);
    assert_eq!(
        rep_win["completeness"]["summary"]["skipped_scope"]["EXCLUDED_BY_BUILD_CONSTRAINT"], 1,
        "expected exec_linux.go skipped: {:#?}",
        rep_win["completeness"]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn structural_interface_may_taint_finds_vuln_impl_and_ignores_safe_and_unrelated() {
    let dir = tmp_dir("iface");
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        r#"
rules:
  - id: go-sql-injection
    languages: [go]
    mode: taint
    severity: ERROR
    message: Untrusted input flows to SQL Query
    pattern-sources:
      - pattern: $REQ.URL.Query().Get(...)
    pattern-sinks:
      - patterns:
          - pattern: $DB.Query($Q, ...)
          - focus-metavariable: $Q
"#,
    )
    .unwrap();

    write_file(&dir, "go.mod", "module example.com/store\ngo 1.24\n");
    write_file(
        &dir,
        "store.go",
        r#"package store

type Store interface {
    Put(val string)
}
"#,
    );
    write_file(
        &dir,
        "sql_store.go",
        r#"package store

type sqlStore struct {
    db DB
}

func (s *sqlStore) Put(val string) {
    s.db.Query("INSERT " + val)
}
"#,
    );
    write_file(
        &dir,
        "mem_store.go",
        r#"package store

type memStore struct {
    last string
}

func (m *memStore) Put(val string) {
    m.last = val
}
"#,
    );
    write_file(
        &dir,
        "unrelated.go",
        r#"package store

type unrelated struct {
    db DB
}

// Different arity: does NOT structurally implement Store!
func (u *unrelated) Put(k string, v string) {
    u.db.Query("BAD " + k + v)
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package store

import "net/http"

func Handle(r *http.Request, s Store) {
    s.Put(r.URL.Query().Get("val"))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1));
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "expected only sqlStore.Put finding: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "sql_store.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn promoted_embedded_method_across_packages() {
    let dir = tmp_dir("embedded");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/emb\ngo 1.24\n");
    write_file(
        &dir,
        "base/runner.go",
        r#"package base

import "os/exec"

type Runner struct{}

func (r *Runner) Execute(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "app/service.go",
        r#"package app

import (
    b "example.com/emb/base"
    "net/http"
)

type Service struct {
    *b.Runner
}

func Handle(r *http.Request, svc *Service) {
    svc.Execute(r.URL.Query().Get("cmd"))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1));
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "expected promoted Execute finding: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "base/runner.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pointer_receiver_mutation_and_field_sensitivity_across_files() {
    let dir = tmp_dir("ptr-recv");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/mut\ngo 1.24\n");
    write_file(
        &dir,
        "req.go",
        r#"package mut

type Req struct {
    Body string
    Safe string
}

func (r *Req) SetBody(v string) {
    r.Body = v
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package mut

import (
    "net/http"
    "os/exec"
)

func Handle(httpReq *http.Request) {
    r := &Req{Safe: "ok"}
    r.SetBody(httpReq.URL.Query().Get("cmd"))
    _ = exec.Command("echo", r.Safe).Run()
    _ = exec.Command("sh", "-c", r.Body).Run()
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1));
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "expected only r.Body sink to fire (r.Safe must stay clean): {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "handler.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_statement_fire_and_forget_and_cgo_gap() {
    let dir = tmp_dir("go-and-cgo");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/async\ngo 1.24\n");
    write_file(
        &dir,
        "worker.go",
        r#"package async

import "os/exec"

type Box struct {
    Cmd string
}

func (b *Box) Store(cmd string) {
    b.Cmd = cmd
}

func worker(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "main.go",
        r#"package async

import (
    "net/http"
    "os/exec"
)

func Handle(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    go worker(cmd)

    b := &Box{}
    go b.Store(cmd)
    _ = exec.Command("sh", "-c", b.Cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "cgo_gap.go",
        r#"package async

import "C"
import "net/http"

func CallC(r *http.Request) {
    C.run(r.URL.Query().Get("cmd"))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1));
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "expected go worker(cmd) sink and go b.Store(cmd) side-effect findings: {findings:#?}"
    );
    let files: Vec<&str> = findings
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(files.contains(&"worker.go"), "files: {files:?}");
    assert!(files.contains(&"main.go"), "files: {files:?}");

    assert_eq!(report["completeness"]["complete"], false);
    let diags = report["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "UNSUPPORTED_LANGUAGE_CONSTRUCT" && d["file"] == "cgo_gap.go"),
        "expected cgo precision-tier gap for cgo_gap.go: {diags:#?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cross_file_sanitization_context_sensitivity_and_missing_go_mod() {
    let dir = tmp_dir("negatives");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    // Intentionally omit go.mod to also verify MISSING_BUILD_METADATA diagnostic.
    write_file(
        &dir,
        "helper.go",
        r#"package neg

func identity(s string) string {
    return s
}

func clean(s string) string {
    return sanitizeCmd(s)
}
"#,
    );
    write_file(
        &dir,
        "caller.go",
        r#"package neg

import (
    "net/http"
    "os/exec"
)

func Handle(r *http.Request) {
    _ = identity(r.URL.Query().Get("cmd"))
    safe := identity("echo ok")
    _ = exec.Command("sh", "-c", safe).Run()

    sanitized := clean(r.URL.Query().Get("cmd2"))
    _ = exec.Command("sh", "-c", sanitized).Run()
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(0), "safe negatives must exit 0: {report:#?}");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["completeness"]["complete"], false);
    let diags = report["completeness"]["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().any(|d| d["code"] == "MISSING_BUILD_METADATA"),
        "expected MISSING_BUILD_METADATA diagnostic: {diags:#?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_statement_nested_arg_call_propagates_return_value() {
    let dir = tmp_dir("go-nested-arg");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/nested\ngo 1.24\n");
    write_file(
        &dir,
        "worker.go",
        r#"package nested

import "os/exec"

func wrap(s string) string {
    return "prefix-" + s
}

func worker(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "main.go",
        r#"package nested

import "net/http"

func Handle(r *http.Request) {
    go worker(wrap(r.URL.Query().Get("cmd")))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1), "expected finding: {report:#?}");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "wrap(userInput) inside `go worker(wrap(...))` must propagate return value into worker: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "worker.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unnamed_and_blank_receivers_bind_method_arguments_correctly() {
    let dir = tmp_dir("unnamed-recv");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/recv\ngo 1.24\n");
    write_file(
        &dir,
        "runner.go",
        r#"package recv

import "os/exec"

type Runner struct{}

func (*Runner) ExecUnnamed(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}

func (_ *Runner) ExecBlank(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package recv

import "net/http"

func Handle(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    t := &Runner{}
    t.ExecUnnamed(cmd)
    t.ExecBlank(cmd)
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1), "expected findings: {report:#?}");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "both unnamed and `_` receiver methods must bind `cmd` at param 1: {findings:#?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn value_receiver_mutation_is_safe_while_pointer_receiver_taints_caller() {
    let dir = tmp_dir("val-vs-ptr-recv");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/valptr\ngo 1.24\n");
    write_file(
        &dir,
        "req.go",
        r#"package valptr

type Req struct {
    Body string
}

func (r Req) SetByValue(v string) {
    r.Body = v
}

func (r *Req) SetByPointer(v string) {
    r.Body = v
}
"#,
    );
    write_file(
        &dir,
        "handler.go",
        r#"package valptr

import (
    "net/http"
    "os/exec"
)

func HandleValueSafe(httpReq *http.Request) {
    r := Req{Body: "safe"}
    r.SetByValue(httpReq.URL.Query().Get("cmd"))
    _ = exec.Command("echo", r.Body).Run()
}

func HandlePointerTainted(httpReq *http.Request) {
    r := &Req{Body: "safe"}
    r.SetByPointer(httpReq.URL.Query().Get("cmd"))
    _ = exec.Command("sh", "-c", r.Body).Run()
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(
        code,
        Some(1),
        "expected pointer-receiver finding: {report:#?}"
    );
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "value-receiver mutation must NOT taint caller while pointer-receiver mutation MUST: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "handler.go");
    // Verify the single finding is on the pointer-receiver sink (`sh -c`), not `echo`.
    let line = findings[0]["start_line"].as_u64().unwrap();
    assert!(
        line >= 15,
        "expected finding inside HandlePointerTainted, got line {line}: {findings:#?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cross_package_field_chain_taint_uses_defining_package_imports() {
    let dir = tmp_dir("xpkg-field-chain");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/fc\ngo 1.24\n");
    write_file(
        &dir,
        "runner/runner.go",
        r#"package runner

import "os/exec"

type Runner struct{}

func (r *Runner) Exec(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "mid/holder.go",
        r#"package mid

import rn "example.com/fc/runner"

type Holder struct {
    R *rn.Runner
}
"#,
    );
    write_file(
        &dir,
        "app/handler.go",
        r#"package app

import (
    m "example.com/fc/mid"
    "net/http"
)

func HandleDirect(httpReq *http.Request, h *m.Holder) {
    h.R.Exec(httpReq.URL.Query().Get("cmd"))
}

func HandleCopied(httpReq *http.Request, h *m.Holder) {
    x := h.R
    x.Exec(httpReq.URL.Query().Get("cmd2"))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1), "expected field-chain findings: {report:#?}");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        2,
        "expected both h.R.Exec and copied x := h.R; x.Exec findings: {findings:#?}"
    );
    for f in findings {
        assert_eq!(f["file"], "runner/runner.go");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_work_use_resolves_sibling_module_without_replace() {
    let dir = tmp_dir("gowork-use-sibling");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(
        &dir,
        "app/go.work",
        r#"go 1.24

use (
    .
    ../sibling
)
"#,
    );
    write_file(&dir, "app/go.mod", "module example.com/app\ngo 1.24\n");
    write_file(
        &dir,
        "sibling/go.mod",
        "module example.com/sibling\ngo 1.24\n",
    );
    write_file(
        &dir,
        "sibling/exec.go",
        r#"package sibling

import "os/exec"

func Run(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}
"#,
    );
    write_file(
        &dir,
        "app/main.go",
        r#"package main

import (
    "example.com/sibling"
    "net/http"
)

func Handle(r *http.Request) {
    sibling.Run(r.URL.Query().Get("cmd"))
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(code, Some(1), "expected sibling finding: {report:#?}");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        1,
        "go.work `use ../sibling` must resolve sibling module without replace: {findings:#?}"
    );
    assert_eq!(findings[0]["file"], "sibling/exec.go");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn external_interface_call_emits_precision_gap_without_builtin_spam() {
    let dir = tmp_dir("ext-iface-gap");
    let rules = dir.join("rules.yaml");
    fs::write(&rules, common_cmd_rules()).unwrap();

    write_file(&dir, "go.mod", "module example.com/extgap\ngo 1.24\n");
    write_file(
        &dir,
        "handler.go",
        r#"package extgap

import (
    "example.com/ext"
    "io"
    "net/http"
)

func Handle(r *http.Request, w io.Writer, s ext.Store) int {
    cmd := r.URL.Query().Get("cmd")
    b := []byte(cmd)
    _ = string(b)
    _, _ = w.Write(b)
    s.Put(cmd)
    return len(b)
}
"#,
    );

    let (code, report, _) = run_scan_json(&rules, &dir, &[]);
    assert_eq!(
        code,
        Some(0),
        "no sink hit, routine gap exits 0: {report:#?}"
    );
    assert_eq!(report["completeness"]["complete"], false);
    let dyn_diags: Vec<_> = report["completeness"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "DYNAMIC_DISPATCH_OR_REFLECTION")
        .collect();
    assert_eq!(
        dyn_diags.len(),
        2,
        "expected exactly 2 external-interface gaps (w.Write and s.Put), no spam on builtins/conversions/sources: {:#?}",
        report["completeness"]["diagnostics"]
    );

    let _ = fs::remove_dir_all(&dir);
}
