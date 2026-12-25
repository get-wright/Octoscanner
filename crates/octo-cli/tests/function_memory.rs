//! A function that needs too much memory ends early and is reported. What was found until then
//! stays, and everything else is analysed in full.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{EngineConfig, WorkspaceEngine};
use octo_core::memory::Counted;
use octo_core::{IncompleteCode, IncompleteDiagnostic, ScanReport};
use octo_match::RuleSource;
use std::alloc::System;

#[global_allocator]
static GLOBAL: Counted<System> = Counted(System);

const RULES: [RuleSource<'_>; 1] = [RuleSource {
    file: "rules.yaml",
    content: "rules: [{id: r, languages: [python], severity: ERROR, message: m, mode: taint, \
              pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}]",
}];

/// Adds `sources` sources to one variable, which then holds all of them at once.
fn collect(sources: usize) -> String {
    let more = "    if x:\n        a = a + src()\n".repeat(sources);
    format!("def collect(x):\n    a = src()\n    sink(a)\n{more}    sink(a)\n    return a\n")
}

fn engine(adapter: &InMemoryWatchAdapter, jobs: usize) -> WorkspaceEngine {
    let config = EngineConfig {
        max_function_memory: 256 * 1024,
        jobs,
        ..EngineConfig::default()
    };
    WorkspaceEngine::initialize(config, &RULES, adapter).unwrap()
}

fn places(report: &ScanReport) -> Vec<(&str, u32)> {
    let findings = report.findings.iter();
    findings.map(|f| (&*f.file, f.start_line)).collect()
}

/// The files with a function that ended early.
fn ended_early(report: &ScanReport) -> Vec<&str> {
    let notes = report.completeness.diagnostics.iter();
    notes
        .filter(|note| note.code == IncompleteCode::LocalFixpointBudgetExceeded)
        .map(|note| &*note.file)
        .collect()
}

#[test]
fn a_function_that_needs_too_much_memory_ends_early_and_is_reported() {
    let caller = "from large import collect\ndef call():\n    sink(collect(1))\n    sink(src())\n";
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("caller.py", caller),
        ("large.py", &collect(150)),
        ("small.py", &collect(20)),
    ]);
    let engine_with_one_thread = engine(&adapter, 1);
    let first = &engine_with_one_thread.last_result().report;
    // Where the taint would come after the end, it is lost: line 304 of `large.py`, and line 3 of
    // its caller. The note says so.
    let found = [
        ("caller.py", 4),
        ("large.py", 3),
        ("small.py", 3),
        ("small.py", 44),
    ];
    assert_eq!(places(first), found);
    assert_eq!(ended_early(first), ["large.py"]);
    assert!(!first.completeness.complete);

    // The report is the same with more threads, and after edits.
    let mut watched = engine(&adapter, 4);
    let report = |engine: &WorkspaceEngine| format!("{:?}", engine.last_result().report);
    assert_eq!(report(&watched), format!("{first:?}"));
    let edits = [
        ("large.py", collect(20), 0),
        ("large.py", collect(150), 1),
        ("large.py", collect(151), 1),
        ("caller.py", format!("{caller}    sink(src())\n"), 1),
    ];
    for (file, code, notes) in edits {
        adapter.write(file, code);
        watched.poll_and_apply(&mut adapter);
        let new = engine(&adapter, 1);
        assert_eq!(report(&watched), report(&new));
        assert_eq!(ended_early(&new.last_result().report).len(), notes);
    }
}

#[test]
fn the_search_for_lost_taint_has_the_same_limit() {
    let adapter = InMemoryWatchAdapter::from_files([("large.py", &collect(150))]);
    let config = EngineConfig {
        max_function_memory: 10 * 1024,
        report_lost_taint: true,
        ..EngineConfig::default()
    };
    let engine = WorkspaceEngine::initialize(config, &RULES, &adapter).unwrap();
    let notes = &engine.last_result().report.completeness.diagnostics;
    // The notes of the search have no rule.
    let is_from_search = |note: &IncompleteDiagnostic| {
        note.code == IncompleteCode::LocalFixpointBudgetExceeded && note.rule.is_none()
    };
    assert!(notes.iter().any(is_from_search), "{notes:?}");
}
