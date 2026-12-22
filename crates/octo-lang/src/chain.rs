//! Records the base expressions of field/subscript/dereference reads.
//!
//! Lowering collapses `a.b["c"]` into one [`Lval`](octo_core::Lval) over `a`, so without this
//! table a source or sanitizer matching `a` or `a.b` would have no IL node to bind to.

use octo_core::{
    AstNodeId, AstNodeKind, CallTarget, FunctionCfg, IlInstrKind, Lval, NormalizedAst, Rval,
    RvalKind, SymbolId, Terminator, VarBase,
};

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

/// Fills [`FunctionCfg::chain_bases`] for every chain read by `cfgs`.
pub(crate) fn record_chain_bases(cfgs: &mut [FunctionCfg], ast: &NormalizedAst) {
    for cfg in cfgs {
        let mut reads: Vec<AstNodeId> = Vec::new();
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                match &instr.kind {
                    IlInstrKind::Assign { src, .. } => collect(src, &mut reads),
                    IlInstrKind::Call(call) => {
                        if let CallTarget::Dynamic(rv) = &call.callee {
                            collect(rv, &mut reads);
                        }
                        let kwargs = call.kwargs.iter().map(|(_, v)| v);
                        for rv in call.receiver.iter().chain(&call.args).chain(kwargs) {
                            collect(rv, &mut reads);
                        }
                    }
                    IlInstrKind::Opaque { inputs, .. } => {
                        inputs.iter().for_each(|rv| collect(rv, &mut reads));
                    }
                }
            }
            match &bb.terminator {
                Terminator::Branch { cond: rv, .. }
                | Terminator::Return(Some(rv))
                | Terminator::Throw(Some(rv)) => collect(rv, &mut reads),
                _ => {}
            }
        }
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

/// Collects the AST nodes of every variable read inside `rv`.
fn collect(rv: &Rval, out: &mut Vec<AstNodeId>) {
    match &rv.kind {
        RvalKind::Var(_) => out.extend(rv.origin_ast),
        RvalKind::Literal => {}
        RvalKind::Unary(inner) => collect(inner, out),
        RvalKind::Binary(l, r) => {
            collect(l, out);
            collect(r, out);
        }
        RvalKind::Container(items) | RvalKind::Format(items) => {
            items.iter().for_each(|item| collect(item, out));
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
