//! Links the inner functions of a file to the functions around them: when each may run, and which
//! variables it captures. See `docs/research/captured-variables.md`.
//!
//! Lowering only says where an inner function is created ([`CallTarget::Inner`]) and gives a
//! variable the same symbol in every function that uses it. A capture by value is a copy that the
//! function around it makes into a variable of its own.

use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, CallInstr, CallResolution, CallSiteKey, CallSiteMeta,
    CallTarget, CallableId, CapturedVar, FileId, FileSymbols, FuncId, FunctionCfg, IlInstr,
    IlInstrKind, IlNodeId, Lval, NormalizedAst, OriginSpan, Rval, RvalKind, ScopeId, SelfArg,
    SymbolId, Terminator, VarBase,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

/// A variable or temporary, with the function a temporary belongs to.
type Place = (usize, VarBase);

fn place(cfg: usize, base: VarBase) -> Place {
    match base {
        VarBase::Temp(_) => (cfg, base),
        VarBase::Local(_) | VarBase::Global(_) => (usize::MAX, base),
    }
}

/// The inner functions a variable may hold.
#[derive(Default)]
struct Held {
    funcs: BTreeSet<usize>,
    /// Whether it may hold something else as well.
    unknown: bool,
}

/// Fills [`FunctionCfg::nesting`], and returns what [`add_left_behind`] has to add.
pub(crate) fn link_inner_functions(
    cfgs: &mut [FunctionCfg],
    ast: &NormalizedAst,
    symbols: &FileSymbols,
) -> BTreeMap<CallableId, LeftBehind> {
    let by_node: FxHashMap<AstNodeId, usize> = cfgs
        .iter()
        .enumerate()
        .filter_map(|(idx, cfg)| Some((cfg.origin_ast?, idx)))
        .collect();
    // Where each inner function is created: `(creator, instruction, function)`.
    let mut created: Vec<(usize, IlNodeId, usize)> = Vec::new();
    let mut held: FxHashMap<Place, Held> = FxHashMap::default();
    let mut escaped: BTreeSet<usize> = BTreeSet::new();
    for (creator, instr) in instrs(cfgs) {
        if let IlInstrKind::Call(call) = &instr.kind
            && let CallTarget::Inner { func, escapes } = call.callee
            && let Some(&func) = by_node.get(&func)
        {
            created.push((creator, instr.id, func));
            if escapes {
                escaped.insert(func);
            }
            if let Some(dst) = &call.dst {
                let holder = held.entry(place(creator, dst.base)).or_default();
                holder.funcs.insert(func);
            }
        }
    }
    if created.is_empty() {
        find_called_vars(cfgs, symbols);
        return BTreeMap::new();
    }
    let inner: BTreeSet<usize> = created.iter().map(|&(_, _, func)| func).collect();

    find_holders(cfgs, &mut held);

    // Variables that stand for something else: `*p = f` and, for a C++ reference, `r = f`.
    let aliases: BTreeSet<SymbolId> = cfgs
        .iter()
        .flat_map(|cfg| cfg.written_through.iter().copied())
        .collect();
    let is_stored = |dst: &Lval| match dst.base {
        VarBase::Local(symbol) => !dst.offsets.is_empty() || aliases.contains(&symbol),
        VarBase::Temp(_) => !dst.offsets.is_empty(),
        VarBase::Global(_) => true,
    };

    // Any use of a function's value but calling it lets it escape.
    let mut calls: Vec<(usize, IlNodeId, BTreeSet<usize>)> = Vec::new();
    let mut also_escaped: BTreeSet<usize> = BTreeSet::new();
    for (idx, cfg) in cfgs.iter().enumerate() {
        let mut escape = |rv: &Rval| {
            rv.for_each_var(&mut |_, lval| {
                if let Some(holder) = held.get(&place(idx, lval.base)) {
                    escaped.extend(&holder.funcs);
                }
            });
        };
        for block in &cfg.blocks {
            for instr in &block.instrs {
                match &instr.kind {
                    IlInstrKind::Assign { dst, src } => {
                        let is_held =
                            plain_var(src).is_some_and(|base| held.contains_key(&place(idx, base)));
                        if !is_held || is_stored(dst) {
                            escape(src);
                        }
                    }
                    IlInstrKind::Call(call) => {
                        let kwargs = call.kwargs.iter().map(|(_, value)| value);
                        let passed = call.receiver.iter().chain(&call.args).chain(kwargs);
                        passed.for_each(&mut escape);
                        let holder = called_var(call, symbols)
                            .and_then(|base| held.get(&place(idx, base)))
                            .filter(|holder| !holder.funcs.is_empty());
                        match (holder, &call.callee) {
                            (Some(holder), _) => {
                                calls.push((idx, instr.id, holder.funcs.clone()));
                                if holder.unknown || runs_later(ast, instr) {
                                    also_escaped.extend(&holder.funcs);
                                }
                            }
                            (None, CallTarget::Dynamic(callee)) => escape(callee),
                            (None, _) => {}
                        }
                    }
                    IlInstrKind::Opaque { inputs, .. } => inputs.iter().for_each(&mut escape),
                }
            }
            match &block.terminator {
                Terminator::Branch { cond: rv, .. }
                | Terminator::Return(Some(rv))
                | Terminator::Throw(Some(rv)) => escape(rv),
                _ => {}
            }
        }
    }

    escaped.extend(also_escaped);

    let mut uses: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &(creator, _, func) in &created {
        uses.entry(creator).or_default().insert(func);
    }
    for (caller, _, funcs) in &calls {
        uses.entry(*caller).or_default().extend(funcs);
    }
    find_called_vars(cfgs, symbols);
    let around = enclosing_functions(symbols);
    find_captures(cfgs, symbols, &around, &inner, &uses);

    // A call may be outside the function that a captured variable belongs to, which has run by
    // then. The function called sees what the variable was, so it runs where it is created.
    let mut outliving: BTreeSet<(usize, IlNodeId)> = BTreeSet::new();
    for (caller, instr, funcs) in &calls {
        for &func in funcs {
            let mut captures = cfgs[func].nesting.captures.iter();
            if captures.any(|var| !sees(&around, symbols, &cfgs[*caller], var.symbol)) {
                escaped.insert(func);
                outliving.insert((*caller, *instr));
            }
        }
    }

    // A function that no running function calls may be run by something that is not seen.
    let mut runs: Vec<bool> = (0..cfgs.len())
        .map(|idx| !inner.contains(&idx) || escaped.contains(&idx))
        .collect();
    let mut pending: Vec<usize> = (0..cfgs.len()).filter(|&idx| runs[idx]).collect();
    let mut called_by: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (caller, _, funcs) in &calls {
        called_by.entry(*caller).or_default().extend(funcs);
    }
    let mut rest = inner.iter();
    loop {
        while let Some(caller) = pending.pop() {
            for &func in called_by.get(&caller).into_iter().flatten() {
                if !std::mem::replace(&mut runs[func], true) {
                    pending.push(func);
                }
            }
        }
        // Outer functions come before the ones inside them.
        let Some(&func) = rest.find(|&&func| !runs[func]) else {
            break;
        };
        runs[func] = true;
        escaped.insert(func);
        pending.push(func);
    }

    let mut seen_by: BTreeMap<SymbolId, BTreeSet<usize>> = BTreeMap::new();
    for &func in &escaped {
        for var in &cfgs[func].nesting.captures {
            seen_by.entry(var.symbol).or_default().insert(func);
        }
    }
    for &func in &inner {
        let is_other = |other: &usize| {
            let mut own = created.iter().filter(|(creator, ..)| *creator == func);
            *other != func && own.all(|(_, _, created)| created != other)
        };
        let vars = cfgs[func].nesting.captures.iter().map(|var| var.symbol);
        let shared = vars.filter(|var| {
            let others = seen_by.get(var).into_iter().flatten();
            others.into_iter().any(is_other)
        });
        cfgs[func].nesting.shared = shared.collect();
    }

    for &(creator, instr, func) in &created {
        if escaped.contains(&func) {
            let callable = cfgs[func].callable;
            cfgs[creator].nesting.runs.insert(instr, vec![callable]);
        }
    }
    for (caller, instr, funcs) in calls {
        let callables = funcs.iter().map(|&func| cfgs[func].callable).collect();
        let nesting = &mut cfgs[caller].nesting;
        nesting.runs.insert(instr, callables);
        if !outliving.contains(&(caller, instr)) {
            nesting.called.remove(&instr);
        }
    }
    find_left_behind(cfgs, symbols, &created, &escaped, &uses)
}

/// The inner functions that may still run when a function has returned, each with the variables it
/// captures from outside that function.
pub(crate) type LeftBehind = BTreeMap<usize, BTreeSet<SymbolId>>;

/// What the call or creation of each inner function leaves behind that its caller has to know of.
///
/// An inner function that may run at any time is applied again whenever a variable it captures
/// changes, and so are those it creates. That covers them, unless it assigns such a variable
/// first: what it created in an earlier run sees the value before the assignment.
fn find_left_behind(
    cfgs: &[FunctionCfg],
    symbols: &FileSymbols,
    created: &[(usize, IlNodeId, usize)],
    escaped: &BTreeSet<usize>,
    uses: &BTreeMap<usize, BTreeSet<usize>>,
) -> BTreeMap<CallableId, LeftBehind> {
    let inner: BTreeSet<usize> = created.iter().map(|&(_, _, func)| func).collect();
    let mut left: BTreeMap<usize, LeftBehind> = BTreeMap::new();
    let mut assigned: BTreeMap<usize, BTreeSet<SymbolId>> = BTreeMap::new();
    let outside = |func: usize, vars: BTreeSet<SymbolId>| -> BTreeSet<SymbolId> {
        let mut vars = vars;
        vars.retain(|&var| owner(symbols, var) != Some(cfgs[func].callable));
        vars
    };
    for &func in &inner {
        let vars = cfgs[func].blocks.iter().flat_map(|block| &block.instrs);
        let vars = vars.filter_map(|instr| match instr.dst()? {
            Lval {
                base: VarBase::Local(var),
                offsets,
                ..
            } if offsets.is_empty() => Some(*var),
            _ => None,
        });
        assigned.insert(func, outside(func, vars.collect()));
    }
    for &(creator, _, func) in created {
        if inner.contains(&creator) && escaped.contains(&func) {
            let vars = cfgs[func].nesting.captures.iter().map(|var| var.symbol);
            let vars = outside(creator, vars.collect());
            if !vars.is_empty() {
                left.entry(creator).or_default().insert(func, vars);
            }
        }
    }
    loop {
        let mut changed = false;
        for &func in &inner {
            for used in uses.get(&func).into_iter().flatten() {
                for (other, vars) in left.get(used).cloned().unwrap_or_default() {
                    let vars = outside(func, vars);
                    if !vars.is_empty() {
                        let known = left.entry(func).or_default().entry(other).or_default();
                        let count = known.len();
                        known.extend(vars);
                        changed |= known.len() != count;
                    }
                }
                let vars = outside(func, assigned[used].clone());
                let known = assigned.entry(func).or_default();
                let count = known.len();
                known.extend(vars);
                changed |= known.len() != count;
            }
        }
        if !changed {
            break;
        }
    }
    let left = left.into_iter().map(|(func, mut others)| {
        if escaped.contains(&func) {
            others.retain(|_, vars| !vars.is_disjoint(&assigned[&func]));
        }
        (cfgs[func].callable, others)
    });
    left.collect()
}

/// Adds a creation of each function in `left` after the calls and creations that leave it behind.
/// It has no result, which says that the function exists from there on but does not run there.
pub(crate) fn add_left_behind(cfgs: &mut [FunctionCfg], left: &BTreeMap<CallableId, LeftBehind>) {
    let functions: Vec<_> = cfgs
        .iter()
        .map(|cfg| (cfg.callable, cfg.origin, cfg.origin_ast))
        .collect();
    for cfg in cfgs {
        let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
        let mut next = instrs.map(|instr| instr.id.0 + 1).max().unwrap_or(0);
        let runs = &mut cfg.nesting.runs;
        for block in &mut cfg.blocks {
            let mut at = 0;
            while at < block.instrs.len() {
                let targets = runs.get(&block.instrs[at].id).into_iter().flatten();
                let others = targets.filter_map(|target| left.get(target));
                let others: BTreeSet<usize> =
                    others.flat_map(|others| others.keys()).copied().collect();
                at += 1;
                for other in others {
                    let (callable, origin, Some(node)) = functions[other] else {
                        continue;
                    };
                    let id = IlNodeId(next);
                    next += 1;
                    let call = CallInstr {
                        dst: None,
                        callee: CallTarget::Inner {
                            func: node,
                            escapes: true,
                        },
                        receiver: None,
                        args: Vec::new(),
                        kwargs: Vec::new(),
                    };
                    let creation = IlInstr {
                        id,
                        origin_ast: None,
                        origin,
                        is_statement_step: false,
                        is_synthetic: true,
                        kind: IlInstrKind::Call(Box::new(call)),
                    };
                    block.instrs.insert(at, creation);
                    runs.insert(id, vec![callable]);
                    at += 1;
                }
            }
        }
    }
}

/// Fills [`Nesting::called`](octo_core::Nesting::called) for every call.
fn find_called_vars(cfgs: &mut [FunctionCfg], symbols: &FileSymbols) {
    for cfg in cfgs {
        let calls = cfg.blocks.iter().flat_map(|block| &block.instrs);
        let called = calls.filter_map(|instr| match &instr.kind {
            IlInstrKind::Call(call) => {
                let CallTarget::Direct { origin_ast, .. } = &call.callee else {
                    return None;
                };
                let symbol = symbols.symbol_for_node((*origin_ast)?)?;
                (!symbols.symbol(symbol).is_global).then_some((instr.id, symbol))
            }
            _ => None,
        });
        cfg.nesting.called = called.collect();
    }
}

/// Adds to `held` the variables that a function's value is copied to.
fn find_holders(cfgs: &[FunctionCfg], held: &mut FxHashMap<Place, Held>) {
    loop {
        let mut copies: Vec<(Place, BTreeSet<usize>)> = Vec::new();
        for (idx, instr) in instrs(cfgs) {
            if let IlInstrKind::Assign { dst, src } = &instr.kind
                && dst.offsets.is_empty()
                && let Some(from) = plain_var(src)
                && let Some(source) = held.get(&place(idx, from))
            {
                let to = place(idx, dst.base);
                let known = held.get(&to).map(|holder| &holder.funcs);
                if known.is_none_or(|known| !known.is_superset(&source.funcs)) {
                    copies.push((to, source.funcs.clone()));
                }
            }
        }
        if copies.is_empty() {
            break;
        }
        for (to, funcs) in copies {
            held.entry(to).or_default().funcs.extend(funcs);
        }
    }

    let mut unknown: Vec<Place> = Vec::new();
    for (idx, cfg) in cfgs.iter().enumerate() {
        unknown.extend(cfg.params.iter().map(|&p| place(idx, VarBase::Local(p))));
        for instr in cfg.blocks.iter().flat_map(|block| &block.instrs) {
            let Some(dst) = instr.dst() else {
                continue;
            };
            let is_known = dst.offsets.is_empty()
                && match &instr.kind {
                    // Such as `None` before the function is assigned.
                    IlInstrKind::Assign { src, .. } => {
                        matches!(src.kind, RvalKind::Literal)
                            || plain_var(src)
                                .is_some_and(|base| held.contains_key(&place(idx, base)))
                    }
                    IlInstrKind::Call(call) => matches!(call.callee, CallTarget::Inner { .. }),
                    IlInstrKind::Opaque { .. } => false,
                };
            if !is_known {
                unknown.push(place(idx, dst.base));
            }
        }
    }
    for at in unknown {
        if let Some(holder) = held.get_mut(&at) {
            holder.unknown = true;
        }
    }
}

/// Fills [`Nesting::captures`](octo_core::Nesting::captures) of the `inner` functions. `uses` are
/// the inner functions that each function creates or calls: what these capture from further
/// outside, it captures as well.
fn find_captures(
    cfgs: &mut [FunctionCfg],
    symbols: &FileSymbols,
    around: &BTreeMap<CallableId, BTreeSet<CallableId>>,
    inner: &BTreeSet<usize>,
    uses: &BTreeMap<usize, BTreeSet<usize>>,
) {
    let mut captures: BTreeMap<usize, BTreeMap<SymbolId, OriginSpan>> = BTreeMap::new();
    for &idx in inner {
        let cfg = &cfgs[idx];
        let found = captures.entry(idx).or_default();
        let mut visit = |base: VarBase, origin: OriginSpan| {
            if let VarBase::Local(symbol) = base
                && owner(symbols, symbol).is_some_and(|callable| callable != cfg.callable)
            {
                let first = found.entry(symbol).or_insert(origin);
                if origin.range.start < first.range.start {
                    *first = origin;
                }
            }
        };
        cfg.for_each_read(|_, lval| visit(lval.base, lval.origin));
        for instr in cfg.blocks.iter().flat_map(|block| &block.instrs) {
            if let Some(dst) = instr.dst() {
                visit(dst.base, dst.origin);
            }
            if let Some(&symbol) = cfg.nesting.called.get(&instr.id) {
                visit(VarBase::Local(symbol), instr.origin);
            }
            let names = [&cfg.second_names, &cfg.pointees].map(|names| names.get(&instr.id));
            for (&first, others) in names.into_iter().flatten().flatten() {
                for &name in others.iter().chain([&first]) {
                    visit(name, instr.origin);
                }
            }
        }
    }
    loop {
        let mut changed = false;
        for &idx in inner {
            let mut found = captures.remove(&idx).unwrap_or_default();
            for func in uses.get(&idx).into_iter().flatten() {
                for (&symbol, &origin) in captures.get(func).into_iter().flatten() {
                    if owner(symbols, symbol) != Some(cfgs[idx].callable)
                        && sees(around, symbols, &cfgs[idx], symbol)
                    {
                        changed |= !found.contains_key(&symbol);
                        found.entry(symbol).or_insert(origin);
                    }
                }
            }
            captures.insert(idx, found);
        }
        if !changed {
            break;
        }
    }
    for (idx, found) in captures {
        let vars = found.into_iter().map(|(symbol, origin)| CapturedVar {
            symbol,
            name: symbols.symbol(symbol).name.clone(),
            origin,
        });
        cfgs[idx].nesting.captures = vars.collect();
    }
}

/// The functions around each function of the file.
fn enclosing_functions(symbols: &FileSymbols) -> BTreeMap<CallableId, BTreeSet<CallableId>> {
    let mut around = BTreeMap::new();
    for scope in &symbols.scopes {
        let Some(callable) = scope.callable else {
            continue;
        };
        let parent = |id: ScopeId| symbols.scopes[id.0 as usize].parent;
        let scopes = std::iter::successors(scope.parent, |&id| parent(id));
        let outer = scopes.filter_map(|id| symbols.scopes[id.0 as usize].callable);
        around.insert(callable, outer.collect());
    }
    around
}

/// Whether `symbol` is a variable of `cfg` or of a function around it.
fn sees(
    around: &BTreeMap<CallableId, BTreeSet<CallableId>>,
    symbols: &FileSymbols,
    cfg: &FunctionCfg,
    symbol: SymbolId,
) -> bool {
    owner(symbols, symbol).is_some_and(|owner| {
        let around = around.get(&cfg.callable);
        owner == cfg.callable || around.is_some_and(|around| around.contains(&owner))
    })
}

/// The function that `symbol` is a variable of.
pub(crate) fn owner(symbols: &FileSymbols, symbol: SymbolId) -> Option<CallableId> {
    let mut scope = Some(symbols.symbol(symbol).scope);
    while let Some(id) = scope {
        let info = &symbols.scopes[id.0 as usize];
        if info.callable.is_some() {
            return info.callable;
        }
        scope = info.parent;
    }
    None
}

fn instrs(cfgs: &[FunctionCfg]) -> impl Iterator<Item = (usize, &IlInstr)> {
    cfgs.iter().enumerate().flat_map(|(idx, cfg)| {
        let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
        instrs.map(move |instr| (idx, instr))
    })
}

/// The variable whose whole value `rv` is.
fn plain_var(rv: &Rval) -> Option<VarBase> {
    match &rv.kind {
        RvalKind::Var(lval) if lval.offsets.is_empty() => Some(lval.base),
        _ => None,
    }
}

/// The variable that holds the function `call` runs.
fn called_var(call: &CallInstr, symbols: &FileSymbols) -> Option<VarBase> {
    match &call.callee {
        CallTarget::Dynamic(callee) => plain_var(callee),
        CallTarget::Direct { origin_ast, .. } => {
            let symbol = symbols.symbol_for_node((*origin_ast)?)?;
            Some(match symbols.symbol(symbol).is_global {
                true => VarBase::Global(symbol),
                false => VarBase::Local(symbol),
            })
        }
        CallTarget::Inner { .. } => None,
    }
}

/// Whether the call runs at some later time than where it is lowered (`go f()`, `defer f()`).
fn runs_later(ast: &NormalizedAst, instr: &IlInstr) -> bool {
    let parent = instr.origin_ast.and_then(|call| ast.node(call).parent);
    parent.is_some_and(|parent| {
        let node = ast.node(parent);
        node.kind == AstNodeKind::Defer || node.detail == AstNodeDetail::Spawn
    })
}

/// A call that runs functions defined inside the caller or around it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InnerCall {
    pub instr: IlNodeId,
    pub targets: Vec<CallableId>,
    /// Whether nothing waits for the result (`go f()`).
    pub is_spawned: bool,
    pub origin: OriginSpan,
}

/// The calls of `cfg` that [`Nesting::runs`](octo_core::Nesting::runs) resolves.
pub(crate) fn inner_calls(cfg: &FunctionCfg, ast: &NormalizedAst) -> Vec<InnerCall> {
    if cfg.nesting.runs.is_empty() {
        return Vec::new();
    }
    let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
    let calls = instrs.filter_map(|instr| {
        let targets = cfg.nesting.runs.get(&instr.id)?.clone();
        let parent = instr.origin_ast.and_then(|call| ast.node(call).parent);
        Some(InnerCall {
            instr: instr.id,
            targets,
            is_spawned: parent.is_some_and(|p| ast.node(p).detail == AstNodeDetail::Spawn),
            origin: instr.origin,
        })
    });
    calls.collect()
}

/// The call-graph sites of `calls`, which the function `callable` of `file` makes.
pub(crate) fn inner_call_sites(
    local_to_func: &BTreeMap<(FileId, CallableId), FuncId>,
    (file, callable): (FileId, CallableId),
    calls: &[InnerCall],
) -> impl Iterator<Item = (CallSiteKey, CallSiteMeta)> {
    let caller = local_to_func.get(&(file, callable)).copied();
    let calls = caller
        .into_iter()
        .flat_map(|caller| calls.iter().map(move |call| (caller, call)));
    calls.map(move |(caller, call)| {
        let targets = call.targets.iter();
        let targets: Vec<FuncId> = targets
            .filter_map(|&target| local_to_func.get(&(file, target)).copied())
            .collect();
        let resolution = match targets.len() {
            _ if call.is_spawned => CallResolution::FireAndForget(targets),
            0 | 1 => CallResolution::Resolved(targets),
            _ => CallResolution::PolymorphicMayTaint(targets),
        };
        let meta = CallSiteMeta {
            caller,
            resolution,
            self_args: SelfArg::None.into(),
        };
        (CallSiteKey::new(file, callable, call.instr), meta)
    })
}
