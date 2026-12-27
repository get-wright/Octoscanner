//! Runs the taint rules, for a scan and for a watch revision alike.

use crate::scan::TuSpecs;
use octo_core::{FileCfgs, FileId, FuncId, FunctionCfg, ProgramModel, RawSpecMatch, RuleId};
use octo_taint::{
    BoundTaintSpecs, InterprocOutput, LibraryModelCatalog, TaintLimits, solve_taint_flows,
    solve_taint_rule, solve_taint_rule_with_bound_specs,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

/// A file whose rule matches are bound while solving.
pub(crate) type RawFile<'a> = (FileId, &'a FileCfgs, &'a [RawSpecMatch]);
/// A file whose rule matches are bound already, with the rules that match in it.
pub(crate) type BoundFile<'a> = (FileId, &'a FileCfgs, &'a TuSpecs, &'a BTreeSet<RuleId>);

/// Who runs the lost-taint pass of a solve.
#[derive(Copy, Clone)]
pub(crate) enum LostTaint {
    /// The solve, over the CFGs it is given.
    FoundBySolve,
    /// The caller, because those are only the CFGs of the source-to-sink flows.
    FoundByCaller,
}

/// The stack of a main thread on Linux. A walk of a syntax tree goes one call deeper for each level
/// of nesting, so watch must not get less on a worker than with `--jobs 1`.
const WORKER_STACK_BYTES: usize = 8 << 20;

pub(crate) fn worker_pool(jobs: usize) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .stack_size(WORKER_STACK_BYTES)
        .build()
}

/// Solves every job on `pool`, or one after another without one. The results keep the order.
pub(crate) fn solve_each<J: Send, R: Send>(
    pool: Option<&rayon::ThreadPool>,
    jobs: Vec<J>,
    solve: impl Fn(J) -> R + Send + Sync,
) -> Vec<R> {
    match pool {
        Some(pool) => pool.install(|| jobs.into_par_iter().map(solve).collect()),
        None => jobs.into_iter().map(solve).collect(),
    }
}

/// Solves the rules that match in `files`.
pub(crate) fn solve_rules(
    pool: Option<&rayon::ThreadPool>,
    model: &ProgramModel,
    files: &[RawFile<'_>],
    library_models: &LibraryModelCatalog,
    lost: LostTaint,
    limits: &TaintLimits<'_>,
) -> Vec<InterprocOutput> {
    let cfg_map = cfgs_by_function(model, files.iter().map(|&(file, cfgs, _)| (file, cfgs)));
    let raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = files
        .iter()
        .map(|&(file, _, specs)| (file, specs))
        .collect();
    let rule_ids: BTreeSet<RuleId> = files
        .iter()
        .flat_map(|(_, _, specs)| specs.iter().map(|s| s.rule_id))
        .collect();
    let solve = match lost {
        LostTaint::FoundBySolve => solve_taint_rule,
        LostTaint::FoundByCaller => solve_taint_flows,
    };
    solve_each(pool, rule_ids.into_iter().collect(), |rule_id| {
        without_summaries(solve(
            model,
            &cfg_map,
            &raw_specs_by_file,
            rule_id,
            library_models,
            limits,
        ))
    })
}

/// [`solve_rules`] for C and C++, whose matches are bound while the syntax tree is there.
pub(crate) fn solve_bound_rules(
    pool: Option<&rayon::ThreadPool>,
    model: &ProgramModel,
    files: &[BoundFile<'_>],
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits<'_>,
) -> Vec<InterprocOutput> {
    let cfg_map = cfgs_by_function(model, files.iter().map(|&(file, cfgs, ..)| (file, cfgs)));
    let mut bound_by_rule: BTreeMap<RuleId, BTreeMap<FuncId, &BoundTaintSpecs>> = BTreeMap::new();
    for &(file, _, specs, rule_ids) in files {
        for &rule_id in rule_ids {
            bound_by_rule.entry(rule_id).or_default();
        }
        for (&(callable, rule_id), bound) in &specs.bound {
            if let Some(func) = model.func_id(file, callable) {
                bound_by_rule
                    .entry(rule_id)
                    .or_default()
                    .insert(func, bound);
            }
        }
    }
    let raw_specs = BTreeMap::new();
    solve_each(
        pool,
        bound_by_rule.into_iter().collect(),
        |(rule_id, bound)| {
            without_summaries(solve_taint_rule_with_bound_specs(
                model,
                &cfg_map,
                &bound,
                &raw_specs,
                rule_id,
                library_models,
                limits,
            ))
        },
    )
}

/// Frees the summaries of a solved rule. They can take as much memory as all CFGs, and
/// nothing reads them once the findings are there.
fn without_summaries(mut output: InterprocOutput) -> InterprocOutput {
    output.summaries = BTreeMap::new();
    output
}

pub(crate) fn cfgs_by_function<'a>(
    model: &ProgramModel,
    files: impl Iterator<Item = (FileId, &'a FileCfgs)>,
) -> BTreeMap<FuncId, &'a FunctionCfg> {
    files
        .flat_map(|(file, cfgs)| cfgs.cfgs.iter().map(move |cfg| (file, cfg)))
        .filter_map(|(file, cfg)| Some((model.func_id(file, cfg.callable)?, cfg)))
        .collect()
}
