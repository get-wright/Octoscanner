//! Finds the sites where tainted data leaves the analyzed code, so the loss is reported.
//!
//! The summary solver only visits functions on a source-to-sink flow. A value can also be lost
//! off every such flow (an unresolved call may be the only route to a sink), so this pass visits
//! every function a source can reach. It tracks only whether each variable is tainted, with no
//! field paths or traces, which keeps it cheap enough to run over all of them.
//!
//! All results are precision-tier gaps: they never change a finding or the default exit code.

use crate::bind::BoundTaintSpecs;
use crate::call::{
    Actuals, Binding, CallValues, Input, LibraryCalls, WrittenBuffer, extract_buffer_lval,
    filled_receiver,
};
use crate::env::{Change, Env, Value};
use crate::groups::call_groups;
use crate::inner::{InnerRuns, State, Step, captures_of};
use crate::interproc::{compute_tarjan_sccs_subset, stopped_site as timeout_site};
use crate::solver::{Stop, TaintLimits};
use octo_core::{
    ByteSpan, CallInstr, CallResolution, CallSiteKey, CallTarget, CallableId, FileId, FuncId,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteClass, IncompleteCode,
    IncompleteSiteKey, LibraryModel, Lval, ParamRef, Place, ProgramModel, Rval, RvalKind, SelfArg,
    SymbolId, Terminator, VarBase, Vocab,
};
use rustc_hash::{FxHashMap, FxHasher};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::ops::ControlFlow;

/// Where a value's taint can come from, relative to one function: bit 0 is a rule source, the
/// rest of the lower half are declared parameters and the upper half captured variables. Those
/// past the last bit of a half share it.
type Origins = u128;

const SOURCE: Origins = 1;

fn param_bit(param: ParamRef) -> Origins {
    match param {
        ParamRef::Declared(idx) => 1 << (idx.min(62) + 1),
        ParamRef::Captured(idx) => 1 << (idx.min(63) + 64),
    }
}

/// Rewrites a callee's `origins` into the caller's, given the origins of each actual argument.
fn substitute(origins: Origins, actuals: &Actuals<Origins>) -> Origins {
    let declared = (0..).map(ParamRef::Declared).zip(&actuals.declared);
    let captured = (0..).map(ParamRef::Captured).zip(&actuals.captured);
    declared
        .chain(captured)
        .filter(|&(param, _)| origins & param_bit(param) != 0)
        .fold(origins & SOURCE, |acc, (_, &actual)| acc | actual)
}

/// What a caller observes of a function.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Effects {
    ret: Origins,
    /// Per parameter, what the function stores into the caller's argument.
    writes: BTreeMap<ParamRef, Origins>,
    /// As [`FunctionSummary::captures_written_through`](crate::interproc::FunctionSummary).
    captures_written_through: BTreeSet<ParamRef>,
    /// As [`FunctionSummary::written_deeper`](crate::interproc::FunctionSummary).
    written_deeper: BTreeSet<ParamRef>,
}

type Gaps = BTreeMap<(FileId, ByteSpan, IncompleteCode), Origins>;

/// The origins reaching each lossy site and each callee parameter of one function.
#[derive(Default)]
struct Facts {
    gaps: Gaps,
    flows: BTreeMap<(FuncId, ParamRef), Origins>,
}

/// A function's identity across revisions, where [`FuncId`]s are renumbered.
type FuncKey = (FileId, CallableId);

fn key_of(model: &ProgramModel, fid: FuncId) -> FuncKey {
    let meta = model.func(fid);
    (meta.file, meta.callable)
}

/// What one visit of a function found, and what outside its file that depended on.
#[derive(Clone, Debug)]
struct FuncMemo {
    links: u64,
    effects: Effects,
    gaps: Gaps,
    flows: BTreeMap<(FuncKey, ParamRef), Origins>,
}

/// What the pass keeps between revisions, so that an edit revisits only what it can change.
#[derive(Clone, Debug, Default)]
pub(crate) struct LostTaintMemo {
    funcs: BTreeMap<FuncKey, FuncMemo>,
}

/// Fingerprints how the calls of `fid` resolve and what their targets' parameters are: all that
/// its analysis reads from other files, apart from what those targets pass on.
fn links_of(model: &ProgramModel, fid: FuncId) -> u64 {
    let (file, callable) = key_of(model, fid);
    let lo = CallSiteKey::new(file, callable, IlNodeId(0));
    let hi = CallSiteKey::new(file, callable, IlNodeId(u32::MAX));
    let mut hash = FxHasher::default();
    for (key, site) in model.call_graph.sites.range(lo..=hi) {
        key.instr.0.hash(&mut hash);
        site.self_args.hash(&mut hash);
        std::mem::discriminant(&site.resolution).hash(&mut hash);
        if let CallResolution::Overridden { code, .. } = &site.resolution {
            code.hash(&mut hash);
        }
        match &site.resolution {
            CallResolution::Unresolved(code) => code.hash(&mut hash),
            CallResolution::Resolved(targets)
            | CallResolution::PolymorphicMayTaint(targets)
            | CallResolution::FireAndForget(targets)
            | CallResolution::Overridden { targets, .. }
            | CallResolution::Guessed { targets, .. } => {
                site.resolution.may_be_external().hash(&mut hash);
                for &target in targets {
                    let meta = model.func(target);
                    key_of(model, target).hash(&mut hash);
                    meta.param_count.hash(&mut hash);
                    meta.param_names.hash(&mut hash);
                }
            }
        }
    }
    hash.finish()
}

type OriginEnv = Env<Origins>;

impl Value for Origins {
    fn is_clean(&self) -> bool {
        *self == 0
    }

    fn depth(&self) -> usize {
        0
    }
}

impl State for OriginEnv {
    type Value = Origins;

    fn value(&self, var: VarBase) -> Origins {
        Env::value(self, var)
    }

    fn gained(&self, var: VarBase, before: &Origins) -> bool {
        self.value(var) & !before != 0
    }

    fn is_tainted(value: &Origins) -> bool {
        *value != 0
    }

    fn add(&mut self, to: VarBase, from: VarBase) {
        let added = self.value(from);
        self.update(to, |known| *known |= added);
    }
}

/// The lost-taint pass of one rule. It can be fed the CFGs of its scope in several visits, which
/// lets a caller drop each batch: only what a function passes on is kept.
pub struct LostTaintPass<'a> {
    model: &'a ProgramModel,
    library_models: &'a Vocab,
    scope: BTreeSet<FuncId>,
    limits: TaintLimits<'a>,
    effects: FxHashMap<FuncId, Effects>,
    facts: BTreeMap<FuncId, Facts>,
    /// The functions still to visit.
    pending: BTreeSet<FuncId>,
    /// What a previous revision left, for a pass that only revisits what changed.
    previous: Option<Previous>,
    /// [`links_of`] the functions a resumed pass has checked, to be kept without hashing again.
    links: FxHashMap<FuncId, u64>,
    /// The first function left unvisited because the deadline passed or the scan was cancelled.
    stopped: Option<FuncId>,
}

struct Previous {
    effects: FxHashMap<FuncId, Effects>,
    callers: FxHashMap<FuncId, Vec<FuncId>>,
    /// The call cycle each function of the scope is part of, which is revisited as a whole.
    cycle_of: FxHashMap<FuncId, usize>,
    cycles: Vec<Vec<FuncId>>,
}

impl Previous {
    fn queue(&self, fid: FuncId, pending: &mut BTreeSet<FuncId>) {
        if let Some(&cycle) = self.cycle_of.get(&fid) {
            pending.extend(self.cycles[cycle].iter().copied());
        }
    }
}

impl<'a> LostTaintPass<'a> {
    /// A pass that has every function of `scope` to visit. `scope` is the rule's
    /// [`compute_lost_scope`](crate::compute_lost_scope).
    pub fn new(
        model: &'a ProgramModel,
        library_models: &'a Vocab,
        scope: BTreeSet<FuncId>,
        limits: TaintLimits<'a>,
    ) -> Self {
        Self {
            model,
            library_models,
            pending: scope.clone(),
            scope,
            limits,
            effects: FxHashMap::default(),
            facts: BTreeMap::new(),
            previous: None,
            links: FxHashMap::default(),
            stopped: None,
        }
    }

    /// A pass that takes from `memo` what it knows about the functions an edit to `dirty_files`
    /// cannot have changed.
    pub(crate) fn resume(
        model: &'a ProgramModel,
        library_models: &'a Vocab,
        scope: BTreeSet<FuncId>,
        limits: TaintLimits<'a>,
        memo: &mut LostTaintMemo,
        dirty_files: &BTreeSet<FileId>,
    ) -> Self {
        let mut pass = Self::new(model, library_models, scope, limits);
        let cycles = compute_tarjan_sccs_subset(model, Some(&pass.scope));
        let mut previous = Previous {
            effects: FxHashMap::default(),
            callers: FxHashMap::default(),
            cycle_of: FxHashMap::default(),
            cycles,
        };
        for (idx, cycle) in previous.cycles.iter().enumerate() {
            for &fid in cycle {
                previous.cycle_of.insert(fid, idx);
            }
        }
        pass.pending.clear();
        let mut funcs = std::mem::take(&mut memo.funcs);
        for &fid in &pass.scope {
            for &callee in model.call_graph.callees_of(fid) {
                previous.callers.entry(callee).or_default().push(fid);
            }
            let (file, callable) = key_of(model, fid);
            let Some(kept) = funcs.remove(&(file, callable)) else {
                previous.queue(fid, &mut pass.pending);
                continue;
            };
            previous.effects.insert(fid, kept.effects.clone());
            let links = links_of(model, fid);
            pass.links.insert(fid, links);
            if dirty_files.contains(&file) || kept.links != links {
                previous.queue(fid, &mut pass.pending);
                continue;
            }
            pass.effects.insert(fid, kept.effects);
            let flows = kept
                .flows
                .into_iter()
                .filter_map(|(((file, callable), param), origins)| {
                    Some(((model.func_id(file, callable)?, param), origins))
                })
                .collect();
            let gaps = kept.gaps;
            pass.facts.insert(fid, Facts { gaps, flows });
        }
        pass.previous = Some(previous);
        pass
    }

    /// The functions this pass is about.
    pub fn scope(&self) -> &BTreeSet<FuncId> {
        &self.scope
    }

    /// The files of `batch` that hold a function still to visit. A visit can queue more, in the
    /// same batch or a later one.
    pub fn files_to_visit(&self, batch: &[FileId]) -> BTreeSet<FileId> {
        if self.stopped.is_some() {
            return BTreeSet::new();
        }
        self.pending
            .iter()
            .map(|&fid| self.model.func(fid).file)
            .filter(|file| batch.contains(file))
            .collect()
    }

    /// Gives up on what is queued in `files`, whose CFGs could not be had.
    pub fn skip(&mut self, files: &BTreeSet<FileId>) {
        let model = self.model;
        self.pending
            .retain(|&fid| !files.contains(&model.func(fid).file));
    }

    /// Analyzes the queued functions of `cfgs`. Their callees in scope must be in `cfgs` too or
    /// have been visited before, as
    /// [`callee_first_file_batches`](crate::callee_first_file_batches) arranges.
    pub fn visit(
        &mut self,
        cfgs: &BTreeMap<FuncId, &FunctionCfg>,
        bound: &BTreeMap<FuncId, &BoundTaintSpecs>,
    ) {
        let empty = BoundTaintSpecs::default();
        let model = self.model;
        let present: BTreeSet<FuncId> = cfgs
            .keys()
            .copied()
            .filter(|fid| self.scope.contains(fid))
            .collect();

        for scc in compute_tarjan_sccs_subset(model, Some(&present)) {
            if !scc.iter().any(|fid| self.pending.contains(fid)) {
                continue;
            }
            // A cycle starts over, or taint it passes around would outlive an edit.
            for fid in &scc {
                self.effects.remove(fid);
            }
            let is_cyclic = crate::interproc::is_cyclic(model, &scc);
            loop {
                let mut changed = false;
                for &fid in &scc {
                    let Some(&cfg) = cfgs.get(&fid) else {
                        continue;
                    };
                    if self.stopped.is_some() || self.limits.should_stop() {
                        self.stopped.get_or_insert(fid);
                        return;
                    }
                    let specs = bound.get(&fid).copied().unwrap_or(&empty);
                    let library = LibraryCalls {
                        vocab: self.library_models,
                        model,
                        cfg,
                    };
                    let mut function = Function {
                        model,
                        library: &library,
                        limits: &self.limits,
                        func: fid,
                        cfg,
                        cfgs,
                        specs,
                        is_module: model.func(fid).is_module,
                        callees: &self.effects,
                        effects: Effects::default(),
                        facts: Facts::default(),
                    };
                    match function.run() {
                        ControlFlow::Continue(()) => {}
                        ControlFlow::Break(Stop::Scan) => {
                            self.stopped = Some(fid);
                            return;
                        }
                        ControlFlow::Break(Stop::Memory) => {
                            let code = IncompleteCode::FunctionMemoryBudgetExceeded;
                            let place = (cfg.origin.file, cfg.origin.range, code);
                            function.facts.gaps.insert(place, SOURCE);
                        }
                    }
                    let Function {
                        effects: found,
                        facts: fact,
                        ..
                    } = function;
                    self.facts.insert(fid, fact);
                    let entry = self.effects.entry(fid).or_default();
                    changed |= found.ret & !entry.ret != 0;
                    entry.ret |= found.ret;
                    for (param, origins) in found.writes {
                        let slot = entry.writes.entry(param).or_default();
                        changed |= origins & !*slot != 0;
                        *slot |= origins;
                    }
                    for param in found.captures_written_through {
                        changed |= entry.captures_written_through.insert(param);
                    }
                    for param in found.written_deeper {
                        changed |= entry.written_deeper.insert(param);
                    }
                }
                if !is_cyclic || !changed {
                    break;
                }
            }
            for fid in &scc {
                if cfgs.contains_key(fid) {
                    self.pending.remove(fid);
                }
            }
            let Some(previous) = &self.previous else {
                continue;
            };
            for &fid in &scc {
                if previous.effects.get(&fid) == self.effects.get(&fid) {
                    continue;
                }
                for &caller in previous.callers.get(&fid).into_iter().flatten() {
                    if !scc.contains(&caller) {
                        previous.queue(caller, &mut self.pending);
                    }
                }
            }
        }
    }

    /// [`finish`](Self::finish), leaving what was found in `memo` for the next revision. A
    /// stopped pass leaves it empty.
    pub(crate) fn finish_into(mut self, memo: &mut LostTaintMemo) -> Vec<IncompleteSiteKey> {
        let out = self.gaps();
        memo.funcs.clear();
        if self.stopped.is_none() && !self.limits.should_stop() {
            let model = self.model;
            memo.funcs = std::mem::take(&mut self.facts)
                .into_iter()
                .filter(|(fid, _)| !self.pending.contains(fid))
                .map(|(fid, facts)| {
                    let entry = FuncMemo {
                        links: self
                            .links
                            .get(&fid)
                            .copied()
                            .unwrap_or_else(|| links_of(model, fid)),
                        effects: self.effects.remove(&fid).unwrap_or_default(),
                        gaps: facts.gaps,
                        flows: facts
                            .flows
                            .into_iter()
                            .map(|((callee, param), origins)| {
                                ((key_of(model, callee), param), origins)
                            })
                            .collect(),
                    };
                    (key_of(model, fid), entry)
                })
                .collect();
        }
        out
    }

    /// Returns the lossy sites that a tainted value reaches, each once and with no rule. A pass
    /// the deadline stopped also returns the timeout; what a cancelled one returns must be
    /// discarded.
    pub fn finish(self) -> Vec<IncompleteSiteKey> {
        self.gaps()
    }

    fn gaps(&self) -> Vec<IncompleteSiteKey> {
        let facts = &self.facts;
        // A parameter is tainted when any caller passes it a source or one of its tainted
        // parameters.
        let mut tainted: FxHashMap<FuncId, Origins> = FxHashMap::default();
        let mut queue: VecDeque<FuncId> = facts.keys().copied().collect();
        while let Some(fid) = queue.pop_front() {
            let live = SOURCE | tainted.get(&fid).copied().unwrap_or(0);
            let Some(fact) = facts.get(&fid) else {
                continue;
            };
            for (&(callee, param), &origins) in &fact.flows {
                if origins & live == 0 {
                    continue;
                }
                let slot = tainted.entry(callee).or_default();
                if *slot & param_bit(param) == 0 {
                    *slot |= param_bit(param);
                    queue.push_back(callee);
                }
            }
        }

        let mut out = BTreeSet::new();
        for (fid, fact) in facts {
            let live = SOURCE | tainted.get(fid).copied().unwrap_or(0);
            for (&(file, span, code), &origins) in &fact.gaps {
                if origins & live != 0 {
                    out.insert(IncompleteSiteKey::new(file, span, code, None));
                }
            }
        }
        if let Some(fid) = self.stopped {
            out.extend(timeout_site(self.model, &[fid], &self.limits));
        }
        out.into_iter().collect()
    }
}

/// Groups the files that define functions of `scope` into batches of at least `min_files` (the
/// last may be smaller), ordered so that a function's callees are in its file's batch or an
/// earlier one. Files that call each other share a batch.
pub fn callee_first_file_batches(
    model: &ProgramModel,
    scope: &BTreeSet<FuncId>,
    min_files: usize,
) -> Vec<Vec<FileId>> {
    let files: Vec<FileId> = scope
        .iter()
        .map(|&fid| model.func(fid).file)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let index = |file: FileId| files.binary_search(&file).ok();
    let mut calls: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); files.len()];
    for &fid in scope {
        let Some(from) = index(model.func(fid).file) else {
            continue;
        };
        for &callee in model.call_graph.callees_of(fid) {
            if scope.contains(&callee)
                && let Some(to) = index(model.func(callee).file)
                && to != from
            {
                calls[from].insert(to);
            }
        }
    }

    let calls: Vec<Vec<usize>> = calls.into_iter().map(|c| c.into_iter().collect()).collect();
    let callee = |file: usize, at: usize| calls[file].get(at).copied();
    let mut batches = Vec::new();
    let mut batch: Vec<FileId> = Vec::new();
    for group in call_groups(files.len(), 0..files.len(), callee) {
        batch.extend(group.into_iter().map(|at| files[at]));
        if batch.len() >= min_files {
            batches.push(std::mem::take(&mut batch));
        }
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

struct Function<'a> {
    model: &'a ProgramModel,
    library: &'a LibraryCalls<'a>,
    limits: &'a TaintLimits<'a>,
    func: FuncId,
    cfg: &'a FunctionCfg,
    cfgs: &'a BTreeMap<FuncId, &'a FunctionCfg>,
    specs: &'a BoundTaintSpecs,
    is_module: bool,
    callees: &'a FxHashMap<FuncId, Effects>,
    effects: Effects,
    facts: Facts,
}

impl Function<'_> {
    /// Breaks when the solve of the function has to end.
    fn run(&mut self) -> ControlFlow<Stop> {
        let cfg = self.cfg;
        let mut entry = OriginEnv::default();
        for (param, symbol) in cfg.all_params() {
            if cfg.written_deeper.contains(&symbol) {
                self.effects.written_deeper.insert(param);
            }
            let source = match param {
                ParamRef::Declared(idx)
                    if self.specs.param_sources.contains_key(&(idx as usize)) =>
                {
                    SOURCE
                }
                _ => 0,
            };
            let var = VarBase::Local(symbol);
            entry.set(var, param_bit(param) | source);
            if let Some(&span) = cfg.unfollowed.get(&var) {
                self.unsupported(cfg.file, span, param_bit(param));
            }
        }
        let runs = InnerRuns::new(self.model, self.cfgs, self.func, cfg, |_, _| true);

        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); cfg.blocks.len()];
        for &(from, to, _) in &cfg.edges {
            succs[from.0 as usize].push(to.0 as usize);
        }
        let mut in_envs: Vec<Option<OriginEnv>> = vec![None; cfg.blocks.len()];
        in_envs[cfg.entry.0 as usize] = Some(entry);
        let mut queued = vec![false; cfg.blocks.len()];
        let mut queue = VecDeque::from([cfg.entry.0 as usize]);

        // Origins only grow and there are finitely many, so this reaches a fixpoint.
        while let Some(block_idx) = queue.pop_front() {
            queued[block_idx] = false;
            let Some(mut env) = in_envs[block_idx].clone() else {
                continue;
            };
            let block = &cfg.blocks[block_idx];
            for instr in &block.instrs {
                let step = runs.step(instr, &mut env, self.limits, |instr, env| {
                    self.instr(instr, env);
                    ControlFlow::Continue(())
                })?;
                if step == Step::GaveUp {
                    self.unsupported(instr.origin.file, instr.origin.range, SOURCE);
                }
            }
            match &block.terminator {
                Terminator::Return(Some(value)) => self.effects.ret |= self.eval(value, &env),
                // Exception handlers do not receive the thrown value.
                Terminator::Throw(Some(value))
                    if !self.specs.term_sinks.contains_key(&block.id) =>
                {
                    let origins = self.eval(value, &env);
                    self.unsupported(value.origin.file, value.origin.range, origins);
                }
                _ => {}
            }
            for &succ in &succs[block_idx] {
                let changed = match &mut in_envs[succ] {
                    None => {
                        in_envs[succ] = Some(env.clone());
                        true
                    }
                    Some(existing) => {
                        let change = existing.join(&env, 0, |known, added| {
                            let gains = Change::taint_if(added & !known != 0);
                            (known | added, gains)
                        });
                        change == Change::Taint
                    }
                };
                if changed && !queued[succ] {
                    queued[succ] = true;
                    queue.push_back(succ);
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn gap(&mut self, file: FileId, span: ByteSpan, code: IncompleteCode, origins: Origins) {
        if origins != 0 {
            let code = if code.class() == IncompleteClass::PrecisionTierGap {
                code
            } else {
                IncompleteCode::UnsupportedLanguageConstruct
            };
            *self.facts.gaps.entry((file, span, code)).or_default() |= origins;
        }
    }

    fn unsupported(&mut self, file: FileId, span: ByteSpan, origins: Origins) {
        let code = IncompleteCode::UnsupportedLanguageConstruct;
        self.gap(file, span, code, origins);
    }

    fn eval(&self, value: &Rval, env: &OriginEnv) -> Origins {
        let span = value.origin.range;
        if self.specs.is_rval_sanitized(value, span) || self.specs.is_in_nonexact_sanitizer(span) {
            return 0;
        }
        let origins = match &value.kind {
            RvalKind::Var(_) if self.specs.is_base_cleared(value, span) => 0,
            RvalKind::Var(lval) => env.value(lval.base),
            RvalKind::Literal => 0,
            RvalKind::Unary(inner) => self.eval(inner, env),
            RvalKind::Binary(left, right) => self.eval(left, env) | self.eval(right, env),
            RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
                items.iter().fold(0, |acc, item| acc | self.eval(item, env))
            }
        };
        let is_source = self.specs.sources_for_rval(value, span).is_some()
            || self.specs.enclosing_nonexact_source(span).is_some();
        origins | if is_source { SOURCE } else { 0 }
    }

    /// The origins that captured variable `symbol` has when the function is called.
    fn own_bits(&self, symbol: SymbolId) -> Origins {
        let params = self.cfg.all_params();
        params
            .filter(|&(_, param)| param == symbol)
            .fold(0, |acc, (param, _)| acc | param_bit(param))
    }

    /// Sets `dst` to a value with `origins`.
    fn assign(&mut self, instr: &IlInstr, dst: &Lval, origins: Origins, env: &mut OriginEnv) {
        if !dst.offsets.is_empty() {
            self.store(instr, dst.base, origins, env);
            return;
        }
        if let VarBase::Local(symbol) = dst.base
            && self.cfg.nesting.shared.contains(&symbol)
        {
            // What this function put there is replaced, but another may have run in between.
            let replaced = env.value(dst.base);
            let own = self.own_bits(symbol);
            self.unsupported(
                dst.origin.file,
                dst.origin.range,
                replaced & !origins & !own,
            );
        }
        env.set(dst.base, origins);
        if origins == 0 {
            return;
        }
        // A plain reassignment of a parameter stays local unless it writes through a pointer.
        let writes_through = matches!(dst.base,
            VarBase::Local(symbol) if self.cfg.written_through.contains(&symbol));
        self.record_write(dst.base, origins, writes_through);
        self.escape(instr, dst.base, origins);
    }

    /// Adds `origins` to what `base` holds: a field, element or out-parameter write.
    fn store(&mut self, instr: &IlInstr, base: VarBase, origins: Origins, env: &mut OriginEnv) {
        if origins == 0 || matches!(base, VarBase::Temp(_)) {
            return;
        }
        env.update(base, |held| *held |= origins);
        if let VarBase::Local(symbol) = base
            && let Some(&span) = self.cfg.nesting.parted.get(&symbol)
            && instr.origin.range.start >= span.start
        {
            self.unsupported(self.cfg.file, span, origins);
        }
        self.record_write(base, origins, true);
        self.escape(instr, base, origins);
    }

    /// Stores what `model` says the call stores in its receiver, and writes what the arguments
    /// hold into those that it says the call writes them into.
    fn fill_modeled(
        &mut self,
        instr: &IlInstr,
        model: &LibraryModel,
        call: &CallInstr,
        values: &CallValues<'_, Origins>,
        env: &mut OriginEnv,
    ) {
        if let Some(lval) = filled_receiver(model, call) {
            let flows = model.flows_to(Place::Receiver);
            let stored = flows.flat_map(|flow| values.at(model, flow.from));
            let stored = stored.fold(0, |acc, &o| acc | o);
            self.store(instr, lval.base, stored, env);
        }
        for (from, buffer) in self.library.written_arguments(instr.id, model, call) {
            let given = from.iter().flat_map(|&from| values.at(model, from));
            let given = given.fold(0, |acc, &o| acc | o);
            self.fill(instr, &buffer, given, env);
        }
    }

    /// Writes a value with `origins` to `buffer`.
    fn fill(
        &mut self,
        instr: &IlInstr,
        buffer: &WrittenBuffer,
        origins: Origins,
        env: &mut OriginEnv,
    ) {
        if buffer.replaced && buffer.lval.offsets.is_empty() {
            env.set(buffer.lval.base, 0);
        }
        self.store(instr, buffer.lval.base, origins, env);
    }

    /// Notes a write that the caller may see. Without `writes_through` it replaces the variable,
    /// which only shows if that is a captured one.
    fn record_write(&mut self, base: VarBase, origins: Origins, writes_through: bool) {
        let Some(param) = self.cfg.param_of(base) else {
            return;
        };
        match param {
            ParamRef::Declared(_) if !writes_through => return,
            ParamRef::Captured(_) if writes_through => {
                self.effects.captures_written_through.insert(param);
            }
            _ => {}
        }
        *self.effects.writes.entry(param).or_default() |= origins;
    }

    /// Reports taint stored where no flow is followed: a global written by a function, or a
    /// variable that another callable captures.
    fn escape(&mut self, instr: &IlInstr, base: VarBase, origins: Origins) {
        let cfg = self.cfg;
        if matches!(base, VarBase::Global(_)) && !self.is_module {
            self.unsupported(instr.origin.file, instr.origin.range, origins);
        } else if let Some(&span) = cfg.unfollowed.get(&base) {
            self.unsupported(cfg.file, span, origins);
        }
    }

    fn instr(&mut self, instr: &IlInstr, env: &mut OriginEnv) {
        let sanitized = self.specs.sanitizers.contains(&instr.id);
        let source = if self.specs.sources.contains_key(&instr.id) {
            SOURCE
        } else {
            0
        };
        match &instr.kind {
            IlInstrKind::Assign { dst, src } => {
                let origins = if sanitized {
                    0
                } else {
                    self.eval(src, env) | source
                };
                self.assign(instr, dst, origins, env);
            }
            IlInstrKind::Opaque { inputs, dst, code } => {
                let origins = if sanitized {
                    0
                } else {
                    inputs
                        .iter()
                        .fold(0, |acc, input| acc | self.eval(input, env))
                };
                self.gap(instr.origin.file, instr.origin.range, *code, origins);
                if let Some(dst) = dst {
                    self.assign(instr, dst, origins, env);
                }
            }
            IlInstrKind::Call(call) => {
                let receiver = call.receiver.as_ref().map(|value| self.eval(value, env));
                let args: Vec<Origins> = call.args.iter().map(|a| self.eval(a, env)).collect();
                let kwargs: Vec<Origins> = call
                    .kwargs
                    .iter()
                    .map(|(_, value)| self.eval(value, env))
                    .collect();
                let model = self.library.model(instr.id, call);
                let result_model = self.library.result_model(instr.id, call, model);
                for (number, place) in self.library.exposed_places(instr.id, call) {
                    let others = args.iter().enumerate();
                    let others = others.filter(|(idx, _)| *idx != number);
                    let given = others.fold(receiver.unwrap_or(0), |acc, (_, o)| acc | o);
                    if given != 0 {
                        let held = env.value(place.base);
                        self.assign(instr, &place, held | given, env);
                    }
                }
                // What a user's entry says is written is written also by a call that a rule names
                // as a sanitizer or as a source.
                if (sanitized || source != 0)
                    && let Some(model) = self.library.described(instr.id, call)
                {
                    let values = CallValues {
                        call,
                        receiver: receiver.as_ref(),
                        args: &args,
                        kwargs: &kwargs,
                    };
                    self.fill_modeled(instr, model, call, &values, env);
                }
                let result = if sanitized {
                    0
                } else if source != 0 {
                    for buffer in self.library.filled_by_source(instr.id, call) {
                        self.fill(instr, &buffer, SOURCE, env);
                    }
                    SOURCE
                } else {
                    let key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr.id);
                    let site = self.model.call_graph.site(&key);
                    let targets = site.map_or(&[][..], |s| s.resolution.targets());
                    let args_in = args.iter().chain(&kwargs).fold(0, |acc, &o| acc | o);
                    let inputs = args_in | receiver.unwrap_or(0);
                    let is_covered = || {
                        self.specs
                            .covers_call(instr.id, instr.origin.file, instr.origin.range)
                    };
                    let mut result = 0;
                    if let Some(site) = site
                        && !targets.is_empty()
                    {
                        let unpacked = call.unpacks_arguments();
                        let passed = |input: &Input| match *input {
                            Input::Receiver => receiver.unwrap_or(0),
                            Input::Arg(i) => args.get(i).copied().unwrap_or(0),
                            Input::Kwarg(i) => kwargs.get(i).copied().unwrap_or(0),
                        };
                        let mut written_out = 0;
                        for (target, self_arg) in site.bound_targets() {
                            let meta = self.model.func(target);
                            let captures = captures_of(self.model, self.cfgs, self.func, target);
                            let binding = Binding::new(
                                call,
                                site,
                                self_arg,
                                &meta.param_names,
                                captures,
                                (self.cfg, instr.id),
                            );
                            let declared: Vec<Origins> = binding
                                .params
                                .iter()
                                .map(|inputs| inputs.iter().fold(0, |acc, i| acc | passed(i)))
                                .collect();
                            // Variadic, `**` and unpacked arguments match no parameter.
                            let mut unbound =
                                binding.unmatched.iter().fold(0, |acc, i| acc | passed(i));
                            let first_unbound = if unpacked {
                                usize::from(self_arg != SelfArg::None)
                            } else {
                                meta.param_count
                            };
                            unbound = declared
                                .iter()
                                .skip(first_unbound)
                                .fold(unbound, |acc, &o| acc | o);
                            self.unsupported(instr.origin.file, instr.origin.range, unbound);

                            let captured = captures
                                .iter()
                                .map(|var| env.value(VarBase::Local(var.symbol)));
                            let actuals = Actuals {
                                declared,
                                captured: captured.collect(),
                            };
                            let passed = (0..).map(ParamRef::Declared).zip(&actuals.declared);
                            let passed = passed.take(meta.param_count);
                            let captured = (0..).map(ParamRef::Captured).zip(&actuals.captured);
                            for (param, &origins) in passed.chain(captured) {
                                if origins != 0 {
                                    let flow = self.facts.flows.entry((target, param));
                                    *flow.or_default() |= origins;
                                }
                            }
                            if site.resolution.is_overridden() {
                                continue;
                            }
                            let callees = self.callees;
                            let Some(callee) = callees.get(&target) else {
                                continue;
                            };
                            if binding.returns {
                                result |= substitute(callee.ret, &actuals);
                            }
                            for &param in &callee.written_deeper {
                                for place in binding.written_to(call, param, extract_buffer_lval) {
                                    let own = self.cfg.param_of(place.base);
                                    self.effects.written_deeper.extend(own);
                                }
                            }
                            for (&param, &written) in &callee.writes {
                                let origins = substitute(written, &actuals);
                                if binding.constructs && param == ParamRef::Declared(0) {
                                    result |= origins;
                                    continue;
                                }
                                let deeper = callee.written_deeper.contains(&param).then(|| {
                                    binding.written_behind(call, param, extract_buffer_lval)
                                });
                                let mut places = binding
                                    .written_to(call, param, extract_buffer_lval)
                                    .chain(deeper.into_iter().flatten())
                                    .peekable();
                                if places.peek().is_none()
                                    && matches!(call.callee, CallTarget::Inner { .. })
                                {
                                    // Whatever runs it passes the arguments.
                                    let at = instr.origin;
                                    self.unsupported(at.file, at.range, origins);
                                }
                                for lval in places {
                                    written_out |= origins;
                                    if origins != 0
                                        && matches!(param, ParamRef::Captured(_))
                                        && !callee.captures_written_through.contains(&param)
                                    {
                                        env.update(lval.base, |held| *held |= origins);
                                        self.record_write(lval.base, origins, false);
                                        self.escape(instr, lval.base, origins);
                                    } else {
                                        self.store(instr, lval.base, origins, env);
                                    }
                                }
                            }
                        }
                        // The body comes from a guess: say so where it ends a flow.
                        if matches!(
                            site.resolution,
                            CallResolution::Guessed { certain: true, .. }
                        ) && !is_covered()
                        {
                            self.gap(
                                instr.origin.file,
                                instr.origin.range,
                                IncompleteCode::UnsupportedLanguageConstruct,
                                inputs & !(result | written_out),
                            );
                        }
                    }
                    if let Some(&var) = self.cfg.nesting.called.get(&instr.id) {
                        result |= env.value(VarBase::Local(var));
                    }
                    let may_be_external = site.is_some_and(|s| s.resolution.may_be_external());
                    let overridden = site.is_some_and(|s| s.resolution.is_overridden());
                    if !targets.is_empty() && !may_be_external && !overridden {
                        result
                    } else {
                        // A call the index could not resolve may hide a sink. `Resolved`
                        // without targets is a builtin or a class with no constructor.
                        let unresolved = match site.map(|s| &s.resolution) {
                            Some(
                                CallResolution::Unresolved(code)
                                | CallResolution::Overridden { code, .. },
                            ) => Some(*code),
                            Some(_) if !may_be_external => None,
                            _ => Some(IncompleteCode::UnsupportedLanguageConstruct),
                        };
                        // It may mean a function of the project that is not followed, whatever a
                        // model says about the library function of that name.
                        let is_unfit = may_be_external && targets.is_empty();
                        // A method of a string literal (`", ".join(x)`) is a builtin.
                        let on_literal = matches!(&call.callee,
                            CallTarget::Direct { name, .. } if !name.contains('.'))
                            && matches!(
                                call.receiver.as_ref().map(|value| &value.kind),
                                Some(RvalKind::Literal | RvalKind::Format(_))
                            );
                        if let Some(code) = unresolved
                            && !on_literal
                            && (result_model.is_none_or(|model| !model.explains(self.cfg, call))
                                || is_unfit)
                            && !is_covered()
                        {
                            self.gap(instr.origin.file, instr.origin.range, code, inputs);
                        }
                        let values = CallValues {
                            call,
                            receiver: receiver.as_ref(),
                            args: &args,
                            kwargs: &kwargs,
                        };
                        let given_at =
                            |model, place| values.at(model, place).fold(0, |acc, &o| acc | o);
                        if let Some(model) = model {
                            self.fill_modeled(instr, model, call, &values, env);
                        }
                        match (result_model, &call.callee) {
                            (Some(model), _) => model
                                .flows_to(Place::Result)
                                .fold(result, |acc, flow| acc | given_at(model, flow.from)),
                            (None, CallTarget::Dynamic(callee)) => {
                                result | inputs | self.eval(callee, env)
                            }
                            (None, _) => result | inputs,
                        }
                    }
                };
                if let Some(dst) = &call.dst {
                    self.assign(instr, dst, result, env);
                }
            }
        }
    }
}
