//! When an inner function that may run at any time is applied again.
//!
//! Its creation is lowered as a call, which applies what it does to the variables it captures as
//! they are then. Until the function around it ends it may run again, after any instruction that
//! changes one of them. Shared by the solver and the lost-taint pass.

use crate::solver::{FunctionLimits, Stop};
use octo_core::{
    CallSiteKey, CallTarget, CapturedVar, FuncId, FunctionCfg, IlInstr, IlInstrKind, IlNodeId,
    ParamRef, ProgramModel, RvalKind, VarBase,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::ControlFlow;
use std::rc::Rc;

/// How often one inner function is applied after one instruction. Each time has to add taint to a
/// variable it captures, which normally ends after one round for each function sharing it.
const MAX_RUNS: u32 = 16;

/// The captured variables of `target`, if they can be variables of `caller`: both are in one file.
pub(crate) fn captures_of<'a>(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &'a FunctionCfg>,
    caller: FuncId,
    target: FuncId,
) -> &'a [CapturedVar] {
    match cfgs.get(&target) {
        Some(cfg) if model.func(target).file == model.func(caller).file => &cfg.nesting.captures,
        _ => &[],
    }
}

/// How [`InnerRuns::step`] ended.
#[must_use]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Step {
    /// Nothing changes any more.
    Settled,
    /// An inner function was applied [`MAX_RUNS`] times, and may still add taint.
    GaveUp,
    /// The solve of the function has to end here.
    Stopped(Stop),
}

struct Creation<'a> {
    instr: &'a IlInstr,
    captures: BTreeSet<VarBase>,
    /// The variables the function's value is copied to. It holds what the function may return.
    copies: Vec<VarBase>,
}

/// The inner functions a function creates that may run at any time.
#[derive(Default)]
pub(crate) struct InnerRuns<'a> {
    creations: Vec<Creation<'a>>,
    /// For the instructions that can change a captured variable: which creations came before.
    after: FxHashMap<IlNodeId, Rc<Vec<usize>>>,
}

/// The state of a function between two instructions.
pub(crate) trait State {
    type Value;

    fn value(&self, var: VarBase) -> Self::Value;
    /// Whether `var` has taint that `before` did not have.
    fn gained(&self, var: VarBase, before: &Self::Value) -> bool;
    fn is_tainted(value: &Self::Value) -> bool;
    /// Adds the taint of `from` to `to`.
    fn add(&mut self, to: VarBase, from: VarBase);
}

impl<'a> InnerRuns<'a> {
    /// `is_relevant` says whether a captured variable plays any part in what the function does.
    pub(crate) fn new(
        model: &ProgramModel,
        cfgs: &BTreeMap<FuncId, &'a FunctionCfg>,
        func: FuncId,
        cfg: &'a FunctionCfg,
        is_relevant: impl Fn(FuncId, ParamRef) -> bool,
    ) -> Self {
        let mut creations = Vec::new();
        let mut places = Vec::new();
        if cfg.nesting.runs.is_empty() {
            return Self::default();
        }
        let targets_of = |instr: &IlInstr| {
            let key = CallSiteKey::new(cfg.file, cfg.callable, instr.id);
            let site = model.call_graph.site(&key);
            site.map_or(&[][..], |site| site.resolution.targets())
        };
        for (block, bb) in cfg.blocks.iter().enumerate() {
            for (at, instr) in bb.instrs.iter().enumerate() {
                let IlInstrKind::Call(call) = &instr.kind else {
                    continue;
                };
                let (CallTarget::Inner { .. }, &[target]) = (&call.callee, targets_of(instr))
                else {
                    continue;
                };
                let captures: BTreeSet<VarBase> = (0..)
                    .map(ParamRef::Captured)
                    .zip(captures_of(model, cfgs, func, target))
                    .filter(|&(param, _)| is_relevant(target, param))
                    .map(|(_, var)| VarBase::Local(var.symbol))
                    .collect();
                if !captures.is_empty() {
                    places.push((block, at));
                    creations.push(Creation {
                        instr,
                        captures,
                        copies: call
                            .dst
                            .iter()
                            .flat_map(|dst| copies(cfg, dst.base))
                            .collect(),
                    });
                }
            }
        }
        if creations.is_empty() {
            return Self::default();
        }

        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); cfg.blocks.len()];
        for &(from, to, _) in &cfg.edges {
            succs[from.0 as usize].push(to.0 as usize);
        }
        // The creations that may come before each block.
        let mut before: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); cfg.blocks.len()];
        for (creation, &(block, _)) in places.iter().enumerate() {
            let mut pending = succs[block].clone();
            while let Some(next) = pending.pop() {
                if before[next].insert(creation) {
                    pending.extend(&succs[next]);
                }
            }
        }
        let captured: BTreeSet<VarBase> = creations
            .iter()
            .flat_map(|creation| &creation.captures)
            .copied()
            .collect();
        let mut after = FxHashMap::default();
        for (block, (bb, mut live)) in cfg.blocks.iter().zip(before).enumerate() {
            let mut shared: Option<Rc<Vec<usize>>> = None;
            for (at, instr) in bb.instrs.iter().enumerate() {
                if let Ok(creation) = places.binary_search(&(block, at)) {
                    live.insert(creation);
                    shared = None;
                }
                if live.is_empty() {
                    continue;
                }
                let mut may_change = false;
                for_each_written(instr, &mut |base| may_change |= captured.contains(&base));
                for &target in targets_of(instr) {
                    for var in captures_of(model, cfgs, func, target) {
                        let original = cfg.nesting.copied.get(&var.symbol).map(|place| place.base);
                        let mut written = [VarBase::Local(var.symbol)].into_iter().chain(original);
                        may_change |= written.any(|base| captured.contains(&base));
                    }
                }
                if may_change {
                    let live =
                        shared.get_or_insert_with(|| Rc::new(live.iter().copied().collect()));
                    after.insert(instr.id, Rc::clone(live));
                }
            }
        }
        Self { creations, after }
    }

    /// Runs `transfer` for `instr`, and again for every inner function that may see a change by
    /// it.
    pub(crate) fn step<S: State>(
        &self,
        instr: &'a IlInstr,
        state: &mut S,
        limits: &FunctionLimits<'_>,
        mut transfer: impl FnMut(&'a IlInstr, &mut S),
    ) -> Step {
        if let ControlFlow::Break(stop) = limits.check() {
            return Step::Stopped(stop);
        }
        if let IlInstrKind::Call(call) = &instr.kind
            && matches!(call.callee, CallTarget::Inner { .. })
            && call.dst.is_none()
        {
            // The call before it has already run this function with the values at the time.
            return Step::Settled;
        }
        let Some(live) = self.after.get(&instr.id) else {
            transfer(instr, state);
            return Step::Settled;
        };
        let watched: BTreeSet<VarBase> = live
            .iter()
            .flat_map(|&creation| &self.creations[creation].captures)
            .copied()
            .collect();
        let values = |state: &S| -> Vec<(VarBase, S::Value)> {
            watched.iter().map(|&var| (var, state.value(var))).collect()
        };
        let overwritten = instr.dst().map(|dst| dst.base);

        let before = values(state);
        transfer(instr, state);
        let mut changed: Vec<VarBase> = before
            .iter()
            .filter(|(var, before)| {
                // An inner function that tainted the variable may do so again.
                let is_replaced = overwritten == Some(*var) && S::is_tainted(before);
                is_replaced || state.gained(*var, before)
            })
            .map(|&(var, _)| var)
            .collect();
        let mut runs: BTreeMap<usize, u32> = BTreeMap::new();
        let mut pending: VecDeque<usize> = VecDeque::new();
        let mut result = Step::Settled;
        loop {
            for &creation in live.iter() {
                let captures = &self.creations[creation].captures;
                if changed.iter().any(|var| captures.contains(var)) && !pending.contains(&creation)
                {
                    pending.push_back(creation);
                }
            }
            let Some(next) = pending.pop_front() else {
                return result;
            };
            if let ControlFlow::Break(stop) = limits.check() {
                return Step::Stopped(stop);
            }
            changed.clear();
            let count = runs.entry(next).or_default();
            *count += 1;
            if *count > MAX_RUNS {
                result = Step::GaveUp;
                continue;
            }
            let creation = &self.creations[next];
            let before = values(state);
            transfer(creation.instr, state);
            if let IlInstrKind::Call(call) = &creation.instr.kind
                && let Some(dst) = &call.dst
            {
                for &copy in &creation.copies {
                    state.add(copy, dst.base);
                }
            }
            let gained = before.iter().filter(|(var, old)| state.gained(*var, old));
            changed.extend(gained.map(|&(var, _)| var));
        }
    }
}

/// The variables that `value` is assigned to.
fn copies(cfg: &FunctionCfg, value: VarBase) -> impl Iterator<Item = VarBase> {
    let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
    instrs.filter_map(move |instr| match &instr.kind {
        IlInstrKind::Assign { dst, src } if dst.offsets.is_empty() => match &src.kind {
            RvalKind::Var(lval) if lval.base == value => Some(dst.base),
            _ => None,
        },
        _ => None,
    })
}

/// Calls `visit` with every variable that `instr` itself may change: what it assigns, and what it
/// passes to a call, which may write to it.
fn for_each_written(instr: &IlInstr, visit: &mut impl FnMut(VarBase)) {
    if let IlInstrKind::Call(call) = &instr.kind {
        let kwargs = call.kwargs.iter().map(|(_, value)| value);
        for rv in call.receiver.iter().chain(&call.args).chain(kwargs) {
            rv.for_each_var(&mut |_, lval| visit(lval.base));
        }
    }
    if let Some(dst) = instr.dst() {
        visit(dst.base);
    }
}
