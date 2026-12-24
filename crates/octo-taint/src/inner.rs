//! When an inner function that may run at any time is applied again.
//!
//! Its creation is lowered as a call, which applies what it does to the variables it captures as
//! they are then. Until the function around it ends it may run again, after any instruction that
//! changes one of them. Shared by the solver and the lost-taint pass.

use octo_core::{
    CallInstr, CallSiteKey, CallTarget, CapturedVar, FuncId, FunctionCfg, IlInstr, IlInstrKind,
    IlNodeId, ProgramModel, Rval, RvalKind, VarBase,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

/// How often one inner function is applied after one instruction. Each time has to add taint to a
/// variable it captures, which normally ends after one round for each function sharing it.
const MAX_RUNS: u32 = 16;

/// The captured variables of a call's target, which act as parameters after the declared ones.
#[derive(Copy, Clone, Default)]
pub(crate) struct Captures<'a> {
    first: usize,
    vars: &'a [CapturedVar],
}

impl<'a> Captures<'a> {
    /// Those of `target`, if they can be variables of `caller`: both are in one file.
    pub(crate) fn of(
        model: &ProgramModel,
        cfgs: &BTreeMap<FuncId, &'a FunctionCfg>,
        caller: FuncId,
        target: FuncId,
    ) -> Self {
        match cfgs.get(&target) {
            Some(cfg) if model.func(target).file == model.func(caller).file => Self {
                first: cfg.params.len(),
                vars: &cfg.nesting.captures,
            },
            _ => Self::default(),
        }
    }

    pub(crate) fn is_empty(self) -> bool {
        self.vars.is_empty()
    }

    /// The parameter index of the first one.
    pub(crate) fn first(self) -> usize {
        self.first
    }

    pub(crate) fn vars(self) -> impl Iterator<Item = VarBase> + use<'a> {
        self.vars.iter().map(|var| VarBase::Local(var.symbol))
    }

    /// The one with parameter index `idx`.
    pub(crate) fn get(self, idx: usize) -> Option<&'a CapturedVar> {
        self.vars.get(idx.checked_sub(self.first)?)
    }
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
    /// `is_relevant` says whether a captured variable, by its parameter index, plays any part in
    /// what the function does.
    pub(crate) fn new(
        model: &ProgramModel,
        cfgs: &BTreeMap<FuncId, &'a FunctionCfg>,
        func: FuncId,
        cfg: &'a FunctionCfg,
        is_relevant: impl Fn(FuncId, usize) -> bool,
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
                let captures = Captures::of(model, cfgs, func, target);
                let captures: BTreeSet<VarBase> = (captures.first()..)
                    .zip(captures.vars())
                    .filter(|&(idx, _)| is_relevant(target, idx))
                    .map(|(_, var)| var)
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
                    let mut vars = Captures::of(model, cfgs, func, target).vars();
                    may_change |= vars.any(|var| captured.contains(&var));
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
    /// it. Returns `false` if it had to stop before nothing changed any more.
    pub(crate) fn step<S: State>(
        &self,
        instr: &'a IlInstr,
        state: &mut S,
        mut transfer: impl FnMut(&'a IlInstr, &mut S),
    ) -> bool {
        if let IlInstrKind::Call(call) = &instr.kind
            && matches!(call.callee, CallTarget::Inner { .. })
            && call.dst.is_none()
        {
            // The call before it has already run this function with the values at the time.
            return true;
        }
        let Some(live) = self.after.get(&instr.id) else {
            transfer(instr, state);
            return true;
        };
        let watched: BTreeSet<VarBase> = live
            .iter()
            .flat_map(|&creation| &self.creations[creation].captures)
            .copied()
            .collect();
        let values = |state: &S| -> Vec<(VarBase, S::Value)> {
            watched.iter().map(|&var| (var, state.value(var))).collect()
        };
        let overwritten = match &instr.kind {
            IlInstrKind::Assign { dst, .. } => Some(dst),
            IlInstrKind::Call(call) => call.dst.as_ref(),
            IlInstrKind::Opaque { dst, .. } => dst.as_ref(),
        };
        let overwritten = overwritten.map(|dst| dst.base);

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
        let mut settled = true;
        loop {
            for &creation in live.iter() {
                let captures = &self.creations[creation].captures;
                if changed.iter().any(|var| captures.contains(var)) && !pending.contains(&creation)
                {
                    pending.push_back(creation);
                }
            }
            let Some(next) = pending.pop_front() else {
                return settled;
            };
            changed.clear();
            let count = runs.entry(next).or_default();
            *count += 1;
            if *count > MAX_RUNS {
                settled = false;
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
    fn passed(rv: &Rval, visit: &mut impl FnMut(VarBase)) {
        match &rv.kind {
            RvalKind::Var(lval) => visit(lval.base),
            RvalKind::Literal => {}
            RvalKind::Unary(inner) => passed(inner, visit),
            RvalKind::Binary(left, right) => {
                passed(left, visit);
                passed(right, visit);
            }
            RvalKind::Container(items) | RvalKind::Format(items) => {
                items.iter().for_each(|item| passed(item, visit));
            }
        }
    }
    let dst = match &instr.kind {
        IlInstrKind::Assign { dst, .. } => Some(dst),
        IlInstrKind::Opaque { dst, .. } => dst.as_ref(),
        IlInstrKind::Call(call) => {
            let CallInstr {
                receiver,
                args,
                kwargs,
                ..
            } = &**call;
            let kwargs = kwargs.iter().map(|(_, value)| value);
            for rv in receiver.iter().chain(args).chain(kwargs) {
                passed(rv, visit);
            }
            call.dst.as_ref()
        }
    };
    if let Some(dst) = dst {
        visit(dst.base);
    }
}
