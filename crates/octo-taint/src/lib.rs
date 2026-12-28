//! Language-agnostic taint engine for Octoscanner.
//!
//! This crate depends **only** on `octo-core` (workspace crate), `rustc-hash`, and `rpds` with
//! `archery` for maps whose copies share what has not changed (ADR 0004).

mod bind;
mod call;
mod env;
mod groups;
mod held;
mod inner;
mod interproc;
mod lost;
mod models;
mod path;
mod solver;
mod trace;

pub use bind::{
    BoundSink, BoundSource, BoundTaintSpecs, RvalKey, bind_taint_specs, bind_taint_specs_resolved,
    unanalyzed_matches, unanalyzed_matches_by_role,
};
pub use interproc::{
    AccessPath, CallableSpanTable, FileSpanMap, FunctionSummary, IncrementalRuleCache,
    IncrementalSolveInput, IncrementalSolveStats, InterprocFinding, InterprocOutput,
    compute_lost_scope, compute_relevant_funcs, compute_tarjan_sccs, solve_taint_flows,
    solve_taint_flows_incremental, solve_taint_rule, solve_taint_rule_with_bound_specs,
};
pub use lost::{LostTaintPass, callee_first_file_batches};
pub use models::{LibraryCallModel, LibraryModelCatalog};
pub use octo_core::ExactnessDefaults;
pub use solver::{TaintLimits, TaintTraceStep};
