//! Facts derived from a file's finished CFGs that taint analysis needs: the bases of
//! field/subscript/dereference reads, and the variables one callable reads from another.
//!
//! Lowering collapses `a.b["c"]` into one [`Lval`](octo_core::Lval) over `a`, so without this
//! table a source or sanitizer matching `a` or `a.b` would have no IL node to bind to.

use octo_core::{
    AstNodeId, AstNodeKind, ByteSpan, CallTarget, FileSymbols, FunctionCfg, IlInstrKind, Lval,
    NormalizedAst, Rval, RvalKind, SymbolId, Terminator, VarBase,
};
use std::collections::{BTreeMap, BTreeSet};

/// The symbol written through when assigning to `target` lowered as `dst` (`*p = v`).
pub(crate) fn written_through(
    ast: &NormalizedAst,
    target: AstNodeId,
    dst: &Lval,
) -> Option<SymbolId> {
    let is_deref =
        ast.node(target).kind == AstNodeKind::UnaryOp && ast.op_text(target).trim() == "*";
    match dst.base {
        VarBase::Local(sym) if is_deref && dst.offsets.is_empty() => Some(sym),
        _ => None,
    }
}

/// Fills [`FunctionCfg::param_spans`], [`FunctionCfg::captured`] and, for every chain read by
/// `cfgs`, [`FunctionCfg::chain_bases`].
pub(crate) fn record_cfg_facts(
    cfgs: &mut [FunctionCfg],
    ast: &NormalizedAst,
    symbols: &FileSymbols,
) {
    record_captures(cfgs);
    for cfg in cfgs {
        cfg.param_spans = cfg
            .params
            .iter()
            .map(|&param| symbols.symbol(param).def_span)
            .collect();
        let mut reads: Vec<AstNodeId> = Vec::new();
        for_each_read(cfg, |rv, _| reads.extend(rv.origin_ast));
        for mut node in reads {
            while let Some(base) = chain_base(ast, node) {
                if cfg
                    .chain_bases
                    .insert(node, (base, ast.node(base).span))
                    .is_some()
                {
                    break;
                }
                node = base;
            }
        }
    }
}

/// Fills [`FunctionCfg::captured`]: a variable read by a callable that never defines it belongs
/// to whichever other callable does, and taint does not follow it across.
fn record_captures(cfgs: &mut [FunctionCfg]) {
    if cfgs.len() < 2 {
        return;
    }
    let defined: Vec<BTreeSet<VarBase>> = cfgs.iter().map(definitions).collect();
    let mut owners: BTreeMap<VarBase, Vec<usize>> = BTreeMap::new();
    for (idx, vars) in defined.iter().enumerate() {
        for &var in vars {
            owners.entry(var).or_default().push(idx);
        }
    }
    let mut captured: Vec<(usize, VarBase, ByteSpan)> = Vec::new();
    for (reader, cfg) in cfgs.iter().enumerate() {
        for_each_read(cfg, |rv, lval| {
            if !defined[reader].contains(&lval.base) {
                for &owner in owners.get(&lval.base).into_iter().flatten() {
                    captured.push((owner, lval.base, rv.origin.range));
                }
            }
        });
    }
    for (owner, var, span) in captured {
        cfgs[owner].captured.entry(var).or_insert(span);
    }
}

/// The non-temporary variables `cfg` takes as parameters or assigns as a whole.
fn definitions(cfg: &FunctionCfg) -> BTreeSet<VarBase> {
    let mut out: BTreeSet<VarBase> = cfg.params.iter().map(|&p| VarBase::Local(p)).collect();
    for instr in cfg.blocks.iter().flat_map(|bb| &bb.instrs) {
        let dst = match &instr.kind {
            IlInstrKind::Assign { dst, .. } => Some(dst),
            IlInstrKind::Call(call) => call.dst.as_ref(),
            IlInstrKind::Opaque { dst, .. } => dst.as_ref(),
        };
        if let Some(dst) = dst
            && dst.offsets.is_empty()
            && !matches!(dst.base, VarBase::Temp(_))
        {
            out.insert(dst.base);
        }
    }
    out
}

/// Calls `visit` with every variable read in `cfg`.
fn for_each_read(cfg: &FunctionCfg, mut visit: impl FnMut(&Rval, &Lval)) {
    fn walk(rv: &Rval, visit: &mut impl FnMut(&Rval, &Lval)) {
        match &rv.kind {
            RvalKind::Var(lval) => visit(rv, lval),
            RvalKind::Literal => {}
            RvalKind::Unary(inner) => walk(inner, visit),
            RvalKind::Binary(l, r) => {
                walk(l, visit);
                walk(r, visit);
            }
            RvalKind::Container(items) | RvalKind::Format(items) => {
                items.iter().for_each(|item| walk(item, visit));
            }
        }
    }
    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            match &instr.kind {
                IlInstrKind::Assign { src, .. } => walk(src, &mut visit),
                IlInstrKind::Call(call) => {
                    if let CallTarget::Dynamic(rv) = &call.callee {
                        walk(rv, &mut visit);
                    }
                    let kwargs = call.kwargs.iter().map(|(_, v)| v);
                    for rv in call.receiver.iter().chain(&call.args).chain(kwargs) {
                        walk(rv, &mut visit);
                    }
                }
                IlInstrKind::Opaque { inputs, .. } => {
                    inputs.iter().for_each(|rv| walk(rv, &mut visit));
                }
            }
        }
        match &bb.terminator {
            Terminator::Branch { cond: rv, .. }
            | Terminator::Return(Some(rv))
            | Terminator::Throw(Some(rv)) => walk(rv, &mut visit),
            _ => {}
        }
    }
}

/// The expression `node` reads through, when `node` is a field, subscript or dereference.
fn chain_base(ast: &NormalizedAst, node: AstNodeId) -> Option<AstNodeId> {
    let first = || ast.child_ids(node).first().copied();
    match ast.nodes.get(node.0 as usize)?.kind {
        AstNodeKind::Attribute if ast.op_text(node).trim() != "::" => first(),
        AstNodeKind::Subscript => first(),
        AstNodeKind::UnaryOp if ast.op_text(node).trim() == "*" => first(),
        _ => None,
    }
}
