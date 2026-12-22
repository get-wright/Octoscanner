//! Language-agnostic intraprocedural taint engine for Octoscanner.
//!
//! This crate depends **only** on `octo-core` (workspace crate) and `rustc-hash` (ADR 0004).

mod bind;
mod interproc;
mod lost;
mod models;
mod shape;
mod solver;

pub use bind::{
    BoundSink, BoundSource, BoundTaintSpecs, RvalKey, bind_taint_specs, bind_taint_specs_resolved,
    bind_taint_specs_with_ast, bind_taint_specs_with_hints,
};
pub use interproc::{
    AccessPath, CallableSpanTable, FileSpanMap, FunctionSummary, IncrementalRuleCache,
    IncrementalSolveInput, IncrementalSolveStats, InterprocFinding, InterprocOutput,
    compute_relevant_funcs, compute_tarjan_sccs, solve_taint_rule, solve_taint_rule_incremental,
    solve_taint_rule_with_bound_specs,
};
pub use models::{LibraryCallModel, LibraryModelCatalog};
pub use octo_core::ExactnessDefaults;
pub use shape::{TaintOrigin, TaintSet, TaintShape, TraceStepEntry};
pub use solver::{
    LocalTaintOutput, TaintFinding, TaintLimits, TaintTraceStep, analyze_local_taint,
    analyze_local_taint_with_hints, analyze_local_taint_with_rule,
};
