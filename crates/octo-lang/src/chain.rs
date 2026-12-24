//! Facts derived from a file's finished CFGs that taint analysis needs: the bases of
//! field/subscript/dereference reads, and the variables one callable reads from another.
//!
//! Lowering collapses `a.b["c"]` into one [`Lval`](octo_core::Lval) over `a`, so without this
//! table a source or sanitizer matching `a` or `a.b` would have no IL node to bind to.

use crate::c_index::is_known_c_stdlib_fn;
use crate::cpp_cfg::is_fn_proto;
use crate::nesting::{add_left_behind, link_inner_functions};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ContainerKind, FileSymbols, FunctionCfg,
    IlInstrKind, IlNodeId, IncompleteCode, LanguageId, Lval, NormalizedAst, PassedByName, Rval,
    RvalKind, SymbolId, VarBase, WholeArgs,
};
use rustc_hash::{FxHashMap, FxHashSet};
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

/// Fills [`FunctionCfg::param_spans`], [`FunctionCfg::nesting`], [`FunctionCfg::unfollowed`],
/// [`FunctionCfg::whole_args`] and, for every chain read by `cfgs`,
/// [`FunctionCfg::chain_bases`]. Adds to the instructions what calls leave behind
/// ([`add_left_behind`]).
pub(crate) fn record_cfg_facts(
    cfgs: &mut [FunctionCfg],
    ast: &NormalizedAst,
    symbols: &FileSymbols,
) {
    let left_behind = link_inner_functions(cfgs, ast, symbols);
    add_left_behind(cfgs, &left_behind);
    record_unfollowed(cfgs);
    for cfg in cfgs {
        cfg.param_spans = cfg
            .params
            .iter()
            .map(|&param| symbols.symbol(param).def_span)
            .collect();
        cfg.whole_args = whole_args(cfg, ast, symbols);
        let mut reads: Vec<AstNodeId> = Vec::new();
        cfg.for_each_read(|rv, _| reads.extend(rv.origin_ast));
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

/// What [`FunctionCfg::whole_args`] holds.
///
/// An array names its whole value. A pointer does until something that may run before the call can
/// have moved it: a second definition, one from a value that may itself be a moved pointer, taking
/// its address, or passing it to something that is not known to take it by value (a C++ reference
/// or a macro). A global can move in any function, and a field through any pointer to its object,
/// so they never do. This goes by the names in the syntax tree, because code that is not lowered
/// can move a pointer too.
fn whole_args(cfg: &FunctionCfg, ast: &NormalizedAst, symbols: &FileSymbols) -> WholeArgs {
    let mut whole = WholeArgs::default();
    let Some(root) = cfg.origin_ast else {
        return whole;
    };
    if !matches!(ast.language, LanguageId::C | LanguageId::Cpp) {
        return whole;
    }
    let params = cfg.params.iter().map(|&p| symbols.symbol(p).name.as_str());
    let mut defined: FxHashSet<&str> = params.collect();
    let mut arrays: FxHashSet<&str> = FxHashSet::default();
    // Where each name may first have moved.
    let mut moved: FxHashMap<&str, u32> = FxHashMap::default();
    // Where the calls to what may be a library function could move something. In C++ only the call
    // graph tells, which knows the calls of this function that are lowered.
    let mut by_name: FxHashMap<AstNodeId, u32> = FxHashMap::default();
    let is_cpp = ast.language == LanguageId::Cpp;
    let lowered: FxHashSet<AstNodeId> = match is_cpp {
        true => calls_of(cfg).map(|(node, ..)| node).collect(),
        false => FxHashSet::default(),
    };
    let mut has_goto = false;
    // Each node with the start of the outermost loop around it, whose body runs again.
    let mut pending = vec![(root, None)];
    while let Some((id, outer_loop)) = pending.pop() {
        let node = ast.node(id);
        let kids = ast.child_ids(id);
        let in_loop = outer_loop.or((node.kind == AstNodeKind::Loop).then_some(node.span.start));
        // In reverse, so that definitions are met in the order of the source.
        pending.extend(kids.iter().rev().map(|&kid| (kid, in_loop)));
        let from = in_loop.unwrap_or(node.span.end);
        let mut moves = |place: AstNodeId| {
            if let Some(name) = declared_name(ast, place) {
                moved
                    .entry(name)
                    .and_modify(|at| *at = from.min(*at))
                    .or_insert(from);
            }
        };
        match (node.kind, kids) {
            (AstNodeKind::Assign, &[target, value, ..]) => {
                if let Some(name) = declared_name(ast, target)
                    && (!defined.insert(name) || !is_new_value(ast, value))
                {
                    moves(target);
                }
                // `T &r = p` lets `r` move `p`.
                if ast.node_text(target).contains('&') {
                    subtree(ast, value).into_iter().for_each(moves);
                }
            }
            // `T r(p)` may keep a reference to `p`. For a built-in `T` it parses as a prototype.
            (AstNodeKind::AmbiguousDeclOrCtor, _) => {
                subtree(ast, id).into_iter().for_each(moves);
            }
            (AstNodeKind::Declaration, items) if items.iter().any(|&i| is_fn_proto(ast, i)) => {
                subtree(ast, id).into_iter().for_each(moves);
            }
            (AstNodeKind::AugAssign, &[target, ..]) => moves(target),
            (AstNodeKind::UnaryOp, &[operand, ..]) if ast.op_text(id).trim() == "&" => {
                moves(operand);
            }
            (AstNodeKind::Call, &[callee, ref args @ ..]) => {
                let callee = ast.node_text(callee);
                if is_known_c_stdlib_fn(callee) && (!is_cpp || lowered.contains(&id)) {
                    by_name.insert(id, from);
                } else {
                    args.iter().copied().for_each(moves);
                }
            }
            (AstNodeKind::Container, &[name, ..])
                if node.detail == AstNodeDetail::Container(ContainerKind::DeclArray) =>
            {
                arrays.extend(declared_name(ast, name));
            }
            (AstNodeKind::Goto, _) => has_goto = true,
            _ => {}
        }
    }
    // An array parameter is a pointer, and so may be another variable of the same name.
    let is_array = |name: &str| arrays.contains(name) && !defined.contains(name);
    let span = ast.node(root).span;
    cfg.for_each_read(|rv, lval| {
        let (VarBase::Local(var), Some(arg)) = (lval.base, rv.origin_ast) else {
            return;
        };
        let node = ast.node(arg);
        let is_arg = node.kind == AstNodeKind::Identifier
            && node.parent.is_some_and(|call| {
                ast.node(call).kind == AstNodeKind::Call && ast.child_ids(call)[0] != arg
            });
        let info = symbols.symbol(var);
        let name = info.name.as_str();
        // A closure sees only its own part of what happens to a variable it captures.
        let is_own = span.start <= info.def_span.start && info.def_span.end <= span.end;
        let has_moved = moved
            .get(name)
            .is_some_and(|&from| has_goto || from <= node.span.start);
        if is_arg && is_own && lval.offsets.is_empty() && (is_array(name) || !has_moved) {
            whole.starts.insert(arg, node.span.start);
        }
    });
    if !is_cpp || whole.starts.is_empty() {
        return whole;
    }
    for (node, call, args) in calls_of(cfg) {
        let Some(&from) = by_name.get(&node) else {
            continue;
        };
        let from = if has_goto { 0 } else { from };
        for arg in args {
            if let RvalKind::Var(lval) = &arg.kind
                && let VarBase::Local(var) = lval.base
                && !is_array(&symbols.symbol(var).name)
            {
                whole.passed.push(PassedByName { call, var, from });
            }
        }
    }
    whole
}

/// The calls that `cfg` makes, each with its node and arguments.
fn calls_of(cfg: &FunctionCfg) -> impl Iterator<Item = (AstNodeId, IlNodeId, &[Rval])> {
    let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
    instrs.filter_map(|instr| match &instr.kind {
        IlInstrKind::Call(call) => Some((instr.origin_ast?, instr.id, call.args.as_slice())),
        _ => None,
    })
}

/// What [`FuncMeta::never_writes`](octo_core::FuncMeta::never_writes) holds for the function `cfg`.
/// Any other use of a name may write: a call, a macro that is not known, an assignment.
pub(crate) fn never_writes(ast: &NormalizedAst, cfg: &FunctionCfg) -> bool {
    let parts = cfg.origin_ast.map_or(&[][..], |def| ast.child_ids(def));
    let is_block = |&&part: &&AstNodeId| ast.node(part).kind == AstNodeKind::Block;
    let mut bodies = parts.iter().filter(is_block);
    let (Some(&body), None) = (bodies.next(), bodies.next()) else {
        return false;
    };
    // Most bodies show at once that they may write.
    let mut pending = vec![body];
    while let Some(id) = pending.pop() {
        let may_write = match ast.node(id).kind {
            AstNodeKind::Opaque(_) | AstNodeKind::PreprocDirective => true,
            AstNodeKind::Identifier => !is_only_compared(ast, id),
            _ => false,
        };
        if may_write {
            return false;
        }
        pending.extend(ast.child_ids(id));
    }
    true
}

/// Whether `id`, or what is read through it or with it, is only an operand of a comparison or a condition.
fn is_only_compared(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let Some(parent) = ast.node(id).parent else {
        return false;
    };
    // `!p[0]--` parses as `(!p[0])--`.
    let is_updated = || {
        let outer = ast.node(parent).parent;
        outer.is_some_and(|outer| ast.node(outer).kind == AstNodeKind::AugAssign)
    };
    match (ast.node(parent).kind, ast.op_text(parent).trim()) {
        (AstNodeKind::Subscript | AstNodeKind::Attribute, _) | (AstNodeKind::UnaryOp, "*") => {
            is_only_compared(ast, parent)
        }
        (AstNodeKind::UnaryOp, "!")
        | (AstNodeKind::BinaryOp, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||") => {
            !is_updated()
        }
        _ => false,
    }
}

/// `id` and everything below it.
pub(crate) fn subtree(ast: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    let mut found = vec![id];
    let mut next = 0;
    while let Some(&id) = found.get(next) {
        found.extend(ast.child_ids(id));
        next += 1;
    }
    found
}

/// The value of every name in the statement `id`, which is not followed. They stand for the
/// statement as a whole, so a sink or a sanitizer in it does not apply to them.
pub(crate) fn names_in(
    ast: &NormalizedAst,
    id: AstNodeId,
    mut lower: impl FnMut(AstNodeId) -> Rval,
) -> Vec<Rval> {
    let names = subtree(ast, id).into_iter();
    let names = names.filter(|&id| ast.node(id).kind == AstNodeKind::Identifier);
    let values = names.map(|name| Rval::new(None, ast.origin_span(id), lower(name).kind));
    values.collect()
}

/// An instruction that says that no flow is followed from `index`, which an element of something is
/// read or written with. Only a function that [returns what is not
/// followed](octo_core::Nesting::returns_unfollowed) needs it.
pub(crate) fn unfollowed_index(returns_unfollowed: bool, index: Rval) -> Option<IlInstrKind> {
    let is_known = matches!(index.kind, RvalKind::Literal);
    (returns_unfollowed && !is_known).then(|| IlInstrKind::Opaque {
        code: IncompleteCode::UnsupportedLanguageConstruct,
        inputs: vec![index],
        dst: None,
    })
}

/// The variable that `p` or the declarator `*p` names. An array is not returned, as it is never
/// assigned and cannot be moved.
pub(crate) fn declared_name(ast: &NormalizedAst, mut target: AstNodeId) -> Option<&str> {
    use ContainerKind::{DeclParen, DeclPointer};
    while matches!(
        ast.node(target).detail,
        AstNodeDetail::Container(DeclParen | DeclPointer)
    ) {
        let mut kids = ast.child_ids(target).iter();
        target = *kids.find(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)?;
    }
    (ast.node(target).kind == AstNodeKind::Identifier).then(|| ast.node_text(target))
}

/// Whether `value` is taken to point at the start of a value. A copy of another pointer may not,
/// if that one has moved. A call may return such a pointer too, but usually returns what it
/// allocates.
fn is_new_value(ast: &NormalizedAst, value: AstNodeId) -> bool {
    match ast.node(value).kind {
        AstNodeKind::Cast => match ast.child_ids(value).last() {
            Some(&inner) => is_new_value(ast, inner),
            None => false,
        },
        AstNodeKind::Call | AstNodeKind::Literal => true,
        _ => false,
    }
}

/// Fills [`FunctionCfg::unfollowed`]: a variable read by a callable that never defines it belongs
/// to whichever other callable does, and taint does not follow it across unless it is one of
/// [`Nesting::captures`](octo_core::Nesting::captures).
fn record_unfollowed(cfgs: &mut [FunctionCfg]) {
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
    let mut unfollowed: Vec<(usize, VarBase, ByteSpan)> = Vec::new();
    for (reader, cfg) in cfgs.iter().enumerate() {
        let captures = &cfg.nesting.captures;
        cfg.for_each_read(|rv, lval| {
            let is_followed = captures
                .iter()
                .any(|var| VarBase::Local(var.symbol) == lval.base);
            if !is_followed && !defined[reader].contains(&lval.base) {
                for &owner in owners.get(&lval.base).into_iter().flatten() {
                    unfollowed.push((owner, lval.base, rv.origin.range));
                }
            }
        });
    }
    for (owner, var, span) in unfollowed {
        cfgs[owner].unfollowed.entry(var).or_insert(span);
    }
}

/// The non-temporary variables `cfg` takes as parameters or assigns as a whole.
fn definitions(cfg: &FunctionCfg) -> BTreeSet<VarBase> {
    let mut out: BTreeSet<VarBase> = cfg.params.iter().map(|&p| VarBase::Local(p)).collect();
    for instr in cfg.blocks.iter().flat_map(|bb| &bb.instrs) {
        if let Some(dst) = instr.dst()
            && dst.offsets.is_empty()
            && !matches!(dst.base, VarBase::Temp(_))
        {
            out.insert(dst.base);
        }
    }
    out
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
