//! Language-agnostic intraprocedural taint engine for Octoscanner.
//!
//! This crate depends **only** on `octo-core` (ADR 0004).

mod bind;
mod interproc;
mod models;
mod shape;
mod solver;

pub use bind::{BoundSink, BoundSource, BoundTaintSpecs, RvalKey, bind_taint_specs};
pub use interproc::{
    AccessPath, CallableSpanTable, FileSpanMap, FunctionSummary, IncrementalRuleCache,
    IncrementalSolveInput, IncrementalSolveStats, InterprocFinding, InterprocOutput,
    compute_tarjan_sccs, solve_taint_rule, solve_taint_rule_incremental,
};
pub use models::{LibraryCallModel, LibraryModelCatalog};
pub use octo_core::ExactnessDefaults;
pub use shape::{TaintOrigin, TaintSet, TaintShape, TraceStepEntry};
pub use solver::{
    LocalTaintOutput, TaintFinding, TaintLimits, TaintTraceStep, analyze_local_taint,
    analyze_local_taint_with_rule,
};
