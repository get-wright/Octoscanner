use octo_core::{CallResolution, FileId, IncompleteCode, LanguageId, PathExistenceProbe};
use octo_lang::{
    GoIndexConfig, GoTargetConfig, GoWorkspaceMetadata, IndexedFileSummary, ProgramIndex,
    eval_go_build_expr, eval_go_file_build_constraint, eval_plus_build_line,
    extract_go_file_summary, lower_file_to_cfgs, matches_go_filename_constraints,
    parse_and_lower_file, parse_go_mod, parse_go_work,
};
use std::collections::BTreeSet;
use std::sync::Arc;

struct RecordingProbe {
    existing: BTreeSet<String>,
    probed: Vec<String>,
}

impl RecordingProbe {
    fn new(existing: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            existing: existing.into_iter().map(str::to_string).collect(),
            probed: Vec::new(),
        }
    }
}

impl PathExistenceProbe for RecordingProbe {
    fn exists(&mut self, path: &str) -> bool {
        self.probed.push(path.to_string());
        self.existing.contains(path)
    }
}

fn summarize(
    file_id: FileId,
    rel_path: &str,
    src: &str,
    target: &GoTargetConfig,
) -> octo_lang::GoFileIndexSummary {
    let lowered = parse_and_lower_file(file_id, LanguageId::Go, Arc::from(src));
    let cfgs = lower_file_to_cfgs(&lowered.ast, file_id);
    extract_go_file_summary(file_id, rel_path, &lowered.ast, &cfgs, target)
}

#[test]
fn parses_go_mod_and_go_work_directives_including_blocks_and_comments() {
    let go_mod = r#"
// Main module comment
module "example.com/app/v2"

go 1.24

replace example.com/single => ./vendor_local/single // inline comment
replace (
    example.com/block v1.2.3 => ../shared/block
    example.com/remote v1.0.0 => example.com/fork v1.1.0
    "example.com/quoted" => "./local/quoted"
)
"#;
    let m = parse_go_mod("services/api", go_mod).expect("go.mod must parse");
    assert_eq!(m.dir, "services/api");
    assert_eq!(m.module_path, "example.com/app/v2");
    assert_eq!(m.replaces.len(), 3, "remote module replace must be skipped");
    assert_eq!(m.replaces[0].old_path, "example.com/single");
    assert_eq!(m.replaces[0].new_dir, "services/api/vendor_local/single");
    assert_eq!(m.replaces[1].old_path, "example.com/block");
    assert_eq!(m.replaces[1].new_dir, "services/shared/block");
    assert_eq!(m.replaces[2].old_path, "example.com/quoted");
    assert_eq!(m.replaces[2].new_dir, "services/api/local/quoted");

    let go_work = r#"
go 1.24

use ./cmd/server
use (
    ./pkg/core // member
    "./pkg/auth"
)

replace example.com/block => ./override/block
"#;
    let ws = parse_go_work("", go_work);
    assert_eq!(ws.uses, vec!["cmd/server", "pkg/core", "pkg/auth"]);
    assert_eq!(ws.replaces.len(), 1);
    assert_eq!(ws.replaces[0].new_dir, "override/block");
}

#[test]
fn evaluates_go_build_expressions_legacy_plus_build_and_filename_suffixes() {
    let linux_amd64 = GoTargetConfig::new("linux", "amd64");
    let win_amd64 = GoTargetConfig::new("windows", "amd64");
    let darwin_arm64 = GoTargetConfig::new("darwin", "arm64");

    // Filename suffixes
    assert!(matches_go_filename_constraints(
        "exec_linux.go",
        &linux_amd64
    ));
    assert!(!matches_go_filename_constraints(
        "exec_linux.go",
        &win_amd64
    ));
    assert!(matches_go_filename_constraints(
        "exec_windows.go",
        &win_amd64
    ));
    assert!(matches_go_filename_constraints(
        "asm_amd64.go",
        &linux_amd64
    ));
    assert!(!matches_go_filename_constraints(
        "asm_amd64.go",
        &darwin_arm64
    ));
    assert!(matches_go_filename_constraints(
        "sys_linux_amd64.go",
        &linux_amd64
    ));
    assert!(!matches_go_filename_constraints(
        "sys_linux_amd64.go",
        &win_amd64
    ));
    assert!(matches_go_filename_constraints("fs_unix.go", &linux_amd64));
    assert!(matches_go_filename_constraints("fs_unix.go", &darwin_arm64));
    assert!(!matches_go_filename_constraints("fs_unix.go", &win_amd64));
    assert!(!matches_go_filename_constraints(
        "foo_test.go",
        &linux_amd64
    ));
    assert!(!matches_go_filename_constraints(
        "_ignored.go",
        &linux_amd64
    ));
    assert!(!matches_go_filename_constraints(".hidden.go", &linux_amd64));

    let mut with_tests = linux_amd64.clone();
    with_tests.include_tests = true;
    assert!(matches_go_filename_constraints("foo_test.go", &with_tests));

    // //go:build expressions
    assert_eq!(
        eval_go_build_expr("(linux || darwin) && amd64", &linux_amd64),
        Some(true)
    );
    assert_eq!(
        eval_go_build_expr("(linux || darwin) && amd64", &win_amd64),
        Some(false)
    );
    assert_eq!(
        eval_go_build_expr("(linux || darwin) && amd64", &darwin_arm64),
        Some(false)
    );
    assert_eq!(eval_go_build_expr("unix && !cgo", &linux_amd64), Some(true));
    assert_eq!(eval_go_build_expr("cgo", &linux_amd64), Some(false));
    assert_eq!(
        eval_go_build_expr("go1.21 && !ignore", &linux_amd64),
        Some(true)
    );
    assert_eq!(eval_go_build_expr("ignore", &linux_amd64), Some(false));
    assert_eq!(eval_go_build_expr("customtag", &linux_amd64), Some(false));
    assert_eq!(eval_go_build_expr("(linux &&", &linux_amd64), None);

    // Legacy // +build lines
    assert_eq!(
        eval_plus_build_line("linux,amd64 darwin", &linux_amd64),
        Some(true)
    );
    assert_eq!(
        eval_plus_build_line("linux,amd64 darwin", &darwin_arm64),
        Some(true)
    );
    assert_eq!(
        eval_plus_build_line("linux,amd64 darwin", &win_amd64),
        Some(false)
    );
    assert_eq!(eval_plus_build_line("!windows", &win_amd64), Some(false));
    assert_eq!(eval_plus_build_line("!windows", &linux_amd64), Some(true));

    // //go:build takes precedence over legacy // +build
    let dual = "//go:build windows\n// +build linux\n\npackage p\n";
    let eval_linux = eval_go_file_build_constraint("p.go", dual, &linux_amd64);
    assert!(!eval_linux.active);
    assert_eq!(
        eval_linux.diagnostic,
        Some(IncompleteCode::ExcludedByBuildConstraint)
    );
    let eval_win = eval_go_file_build_constraint("p.go", dual, &win_amd64);
    assert!(eval_win.active);
}

#[test]
fn go_file_export_summary_is_zero_offset_for_adr_0005_early_cutoff() {
    let target = GoTargetConfig::new("linux", "amd64");
    let v1 = r#"package app

import h "example.com/app/helpers"

type Service struct {
    Name string
}

type Other struct{}

var DefaultSvc *Service

func NewService() *Service {
    return DefaultSvc
}

func (s *Service) Run(x string) {
    h.Log(x)
}
"#;
    let v2 = r#"package app

// Added comment and extra blank lines shift every byte offset.


import h "example.com/app/helpers"

type Service struct {
    Name string
}

type Other struct{}

var DefaultSvc *Service

func NewService() *Service {
    return DefaultSvc
}

func (s *Service) Run(x string) {
    other := x + "!"
    h.Log(other)
}
"#;
    let s1 = summarize(FileId(0), "app.go", v1, &target);
    let s2 = summarize(FileId(0), "app.go", v2, &target);
    assert_eq!(
        s1.export_summary(),
        s2.export_summary(),
        "in-body and whitespace edits must not change GoFileExportSummary"
    );

    let v3 = v1.replace("Run(x string)", "Run(x string, y int)");
    let s3 = summarize(FileId(0), "app.go", &v3, &target);
    assert_ne!(
        s1.export_summary(),
        s3.export_summary(),
        "signature change must invalidate GoFileExportSummary"
    );

    let v4 = v1.replace("func NewService() *Service", "func NewService() *Other");
    let s4 = summarize(FileId(0), "app.go", &v4, &target);
    assert_ne!(
        s1.export_summary(),
        s4.export_summary(),
        "return-type change must invalidate GoFileExportSummary"
    );

    let v5 = v1.replace("var DefaultSvc *Service", "var DefaultSvc *Other");
    let s5 = summarize(FileId(0), "app.go", &v5, &target);
    assert_ne!(
        s1.export_summary(),
        s5.export_summary(),
        "package global type change must invalidate GoFileExportSummary"
    );

    let v6 = v1.replace("func (s *Service) Run", "func (s Service) Run");
    let s6 = summarize(FileId(0), "app.go", &v6, &target);
    assert_ne!(
        s1.export_summary(),
        s6.export_summary(),
        "pointer-vs-value receiver change must invalidate GoFileExportSummary"
    );
}

#[test]
fn reports_missing_build_metadata_and_probed_missing_paths_and_go_fire_and_forget() {
    let target = GoTargetConfig::new("linux", "amd64");
    let main_src = r#"package main

import "example.com/app/missingpkg"

func worker(x string) {
    _ = x
}

func main() {
    go worker("hi")
    missingpkg.Run("x")
}
"#;
    let helper_src = "package main\nfunc helper() {}\n";

    // Without go.mod / go.work -> MissingBuildMetadata emitted!
    let s0 = summarize(FileId(0), "main.go", main_src, &target);
    let s1 = summarize(FileId(1), "helper.go", helper_src, &target);
    let mut probe = RecordingProbe::new([]);
    let no_mod_model = ProgramIndex::go_only(GoIndexConfig {
        target: target.clone(),
        metadata: GoWorkspaceMetadata::default(),
        max_polymorphic_targets: 32,
    })
    .build_program_model(
        LanguageId::Go,
        &[
            IndexedFileSummary::Go(s0.clone()),
            IndexedFileSummary::Go(s1.clone()),
        ],
        &mut probe,
    );

    assert!(
        no_mod_model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MissingBuildMetadata),
        "expected MissingBuildMetadata when go.mod/go.work absent: {:?}",
        no_mod_model.incomplete
    );

    // `go worker("hi")` must resolve as CallResolution::FireAndForget!
    assert!(
        no_mod_model
            .call_graph
            .sites
            .values()
            .any(|meta| matches!(meta.resolution, CallResolution::FireAndForget(_))),
        "expected FireAndForget call resolution for `go worker(...)`"
    );

    // With go.mod -> missing import dir is recorded in probed_missing_paths!
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/app\n").unwrap());
    let mut probe2 = RecordingProbe::new([]);
    let with_mod_model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(
        LanguageId::Go,
        &[IndexedFileSummary::Go(s0), IndexedFileSummary::Go(s1)],
        &mut probe2,
    );

    assert!(
        !with_mod_model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MissingBuildMetadata)
    );
    assert!(
        with_mod_model.probed_missing_paths.contains("missingpkg"),
        "expected probed_missing_paths to contain `missingpkg`: {:?}",
        with_mod_model.probed_missing_paths
    );
}

#[test]
fn enforces_polymorphic_target_budget_and_external_interface_gaps() {
    let target = GoTargetConfig::new("linux", "amd64");
    let src = r#"package p

type Store interface {
    Put(v string)
}

type Empty interface{}

type A struct{}
func (a *A) Put(v string) {}

type B struct{}
func (b *B) Put(v string) {}

type C struct{}
func (c *C) Put(v string) {}

func run(s Store, e Empty) {
    s.Put("x")
    e.Put("y")
}
"#;
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/p\n").unwrap());
    let s = summarize(FileId(0), "p.go", src, &target);
    let mut probe = RecordingProbe::new([]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 2,
    })
    .build_program_model(LanguageId::Go, &[IndexedFileSummary::Go(s)], &mut probe);

    assert!(
        model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::PolymorphicTargetBudgetExceeded),
        "expected PolymorphicTargetBudgetExceeded with 3 impls and budget 2: {:?}",
        model.incomplete
    );
    assert!(
        model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::DynamicDispatchOrReflection),
        "expected DynamicDispatchOrReflection for empty interface call: {:?}",
        model.incomplete
    );
    let poly_site = model
        .call_graph
        .sites
        .values()
        .find(|m| matches!(m.resolution, CallResolution::PolymorphicMayTaint(_)))
        .expect("expected PolymorphicMayTaint site");
    assert_eq!(poly_site.resolution.targets().len(), 2);
}

#[test]
fn resolves_promoted_embedded_method_and_outer_shadowing_across_aliased_packages() {
    let target = GoTargetConfig::new("linux", "amd64");
    let base_src = r#"package base

type Base struct{}
func (b *Base) Run(x string) {}
func (b *Base) Shadow(x string) {}
"#;
    let app_src = r#"package app

import b "example.com/root/internal/base"

type Outer struct {
    *b.Base
}

func (o *Outer) Shadow(x string) {}

func call(o *Outer) {
    o.Run("x")
    o.Shadow("y")
}
"#;
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/root\n").unwrap());
    let s_base = summarize(FileId(0), "internal/base/base.go", base_src, &target);
    let s_app = summarize(FileId(1), "app/app.go", app_src, &target);
    let mut probe = RecordingProbe::new(["internal/base", "app"]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(
        LanguageId::Go,
        &[
            IndexedFileSummary::Go(s_base),
            IndexedFileSummary::Go(s_app),
        ],
        &mut probe,
    );

    let call_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("call"))
        .unwrap()
        .id;
    let callee_names: Vec<String> = model
        .call_graph
        .callees_of(call_fid)
        .iter()
        .filter_map(|&fid| model.func(fid).qualified_name.clone())
        .collect();
    assert_eq!(
        callee_names,
        vec!["app.Outer.Shadow", "base.Base.Run"],
        "expected promoted base.Base.Run and shadowed app.Outer.Shadow"
    );
}

#[test]
fn external_interfaces_emit_incomplete_while_builtins_and_conversions_do_not() {
    let target = GoTargetConfig::new("linux", "amd64");
    let src = r#"package extgap

import (
    "io"
    "example.com/ext"
)

type LocalWriter interface {
    io.Writer
    Flush()
}

func UseExternal(w io.Writer, s ext.Store, a any, lw LocalWriter, data string) int {
    b := []byte(data)
    n := len(b)
    _ = string(b)
    _, _ = w.Write(b)
    s.Put(data)
    _ = a.String()
    _, _ = lw.Write(b)
    return n
}
"#;
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/extgap\n").unwrap());
    let s = summarize(FileId(0), "ext.go", src, &target);
    let mut probe = RecordingProbe::new([]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(LanguageId::Go, &[IndexedFileSummary::Go(s)], &mut probe);

    let dyn_gaps: Vec<_> = model
        .incomplete
        .iter()
        .filter(|k| k.code == IncompleteCode::DynamicDispatchOrReflection)
        .collect();
    assert_eq!(
        dyn_gaps.len(),
        4,
        "expected exactly 4 DynamicDispatchOrReflection gaps (io.Writer, ext.Store, any, embedded io.Writer) and zero on builtins/conversions: {:?}",
        model.incomplete
    );
}

#[test]
fn go_stmt_only_marks_direct_call_fire_and_forget_not_nested_arg_calls() {
    let target = GoTargetConfig::new("linux", "amd64");
    let src = r#"package p

func wrap(x string) string {
    return x
}

func worker(x string) {
    _ = x
}

func run(x string) {
    go worker(wrap(x))
}
"#;
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/p\n").unwrap());
    let s = summarize(FileId(0), "p.go", src, &target);
    let mut probe = RecordingProbe::new([]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(LanguageId::Go, &[IndexedFileSummary::Go(s)], &mut probe);

    let wrap_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("wrap"))
        .unwrap()
        .id;
    let worker_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("worker"))
        .unwrap()
        .id;

    let wrap_resolved = model
        .call_graph
        .sites
        .values()
        .any(|m| matches!(&m.resolution, CallResolution::Resolved(ts) if ts == &[wrap_fid]));
    let worker_faf =
        model.call_graph.sites.values().any(
            |m| matches!(&m.resolution, CallResolution::FireAndForget(ts) if ts == &[worker_fid]),
        );
    assert!(
        wrap_resolved,
        "nested argument call wrap(x) inside `go worker(wrap(x))` must be CallResolution::Resolved"
    );
    assert!(
        worker_faf,
        "direct spawned call worker(...) inside `go worker(wrap(x))` must be CallResolution::FireAndForget"
    );
}

#[test]
fn go_work_use_prioritizes_sibling_workspace_module_over_non_member() {
    let target = GoTargetConfig::new("linux", "amd64");
    let app_src = r#"package app

import "example.com/sibling"

func Call(x string) {
    sibling.Run(x)
}
"#;
    let sib_src = "package sibling\nfunc Run(x string) { _ = x }\n";
    let decoy_src = "package sibling\nfunc Run(x string) { _ = x }\n";

    let mut metadata = GoWorkspaceMetadata::default();
    metadata.workspaces.push(parse_go_work(
        "app",
        "go 1.24\nuse (\n  .\n  ../sibling\n)\n",
    ));
    metadata
        .modules
        .push(parse_go_mod("decoy", "module example.com/sibling\n").unwrap());
    metadata
        .modules
        .push(parse_go_mod("app", "module example.com/app\n").unwrap());
    metadata
        .modules
        .push(parse_go_mod("sibling", "module example.com/sibling\n").unwrap());

    let s_app = summarize(FileId(0), "app/main.go", app_src, &target);
    let s_sib = summarize(FileId(1), "sibling/run.go", sib_src, &target);
    let s_decoy = summarize(FileId(2), "decoy/run.go", decoy_src, &target);
    let mut probe = RecordingProbe::new(["app", "sibling", "decoy"]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(
        LanguageId::Go,
        &[
            IndexedFileSummary::Go(s_app),
            IndexedFileSummary::Go(s_sib),
            IndexedFileSummary::Go(s_decoy),
        ],
        &mut probe,
    );

    let call_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("Call"))
        .unwrap()
        .id;
    let callees = model.call_graph.callees_of(call_fid);
    assert_eq!(callees.len(), 1);
    assert_eq!(
        model.func(callees[0]).file,
        FileId(1),
        "must resolve to sibling module listed in go.work `use`, not decoy"
    );
}

#[test]
fn cross_package_field_chain_uses_defining_struct_package_imports() {
    let target = GoTargetConfig::new("linux", "amd64");
    let runner_src = r#"package runner

type Runner struct{}
func (r *Runner) Exec(cmd string) { _ = cmd }
"#;
    let mid_src = r#"package mid

import r "example.com/root/runner"

type Holder struct {
    R *r.Runner
}
"#;
    let app_src = r#"package app

import m "example.com/root/mid"

func Call(h *m.Holder, cmd string) {
    h.R.Exec(cmd)
    x := h.R
    x.Exec(cmd)
}
"#;
    let mut metadata = GoWorkspaceMetadata::default();
    metadata
        .modules
        .push(parse_go_mod("", "module example.com/root\n").unwrap());
    let s_runner = summarize(FileId(0), "runner/runner.go", runner_src, &target);
    let s_mid = summarize(FileId(1), "mid/holder.go", mid_src, &target);
    let s_app = summarize(FileId(2), "app/app.go", app_src, &target);
    let mut probe = RecordingProbe::new(["runner", "mid", "app"]);
    let model = ProgramIndex::go_only(GoIndexConfig {
        target,
        metadata,
        max_polymorphic_targets: 32,
    })
    .build_program_model(
        LanguageId::Go,
        &[
            IndexedFileSummary::Go(s_runner),
            IndexedFileSummary::Go(s_mid),
            IndexedFileSummary::Go(s_app),
        ],
        &mut probe,
    );

    let call_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("Call"))
        .unwrap()
        .id;
    let exec_fid = model
        .funcs
        .iter()
        .find(|f| f.qualified_name.as_deref() == Some("runner.Runner.Exec"))
        .unwrap()
        .id;
    let resolved_exec_count = model
        .call_graph
        .sites
        .values()
        .filter(|m| {
            m.caller == call_fid
                && matches!(&m.resolution, CallResolution::Resolved(ts) if ts == &[exec_fid])
        })
        .count();
    assert_eq!(
        resolved_exec_count, 2,
        "both h.R.Exec(cmd) and x := h.R; x.Exec(cmd) must resolve to runner.Runner.Exec"
    );
}
