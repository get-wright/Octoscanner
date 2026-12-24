//! Facts derived from a file's finished CFGs that taint analysis needs: the bases of
//! field/subscript/dereference reads, and the variables one callable reads from another.
//!
//! Lowering collapses `a.b["c"]` into one [`Lval`](octo_core::Lval) over `a`, so without this
//! table a source or sanitizer matching `a` or `a.b` would have no IL node to bind to.

use crate::c_index::is_known_c_stdlib_fn;
use crate::cpp_cfg::is_fn_proto;
use crate::cpp_index::is_builtin_type_word;
use crate::nesting::{add_left_behind, link_inner_functions};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ContainerKind, FileSymbols, FunctionCfg,
    IlInstrKind, IncompleteCode, LanguageId, Lval, NormalizedAst, Rval, RvalKind, SymbolId,
    VarBase,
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

/// What `*p = v` replaces, by how `p` is declared.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Pointee {
    /// One character or element, as `p` is an array or points to characters. The others stay.
    Element,
    /// Everything that `p` points to.
    Whole,
}

/// The variables whose declaration tells what they point to.
#[derive(Default)]
pub(crate) struct Pointees(FxHashMap<SymbolId, Pointee>);

impl Pointees {
    /// Adds the variable `sym`, which is declared at `name`.
    pub(crate) fn declare(&mut self, ast: &NormalizedAst, sym: SymbolId, name: AstNodeId) {
        let pointee = declared_pointee(ast, name);
        self.0.extend(pointee.map(|pointee| (sym, pointee)));
    }

    /// What `place` points to, if it is such a variable.
    pub(crate) fn of(&self, place: &Lval) -> Option<Pointee> {
        match place.base {
            VarBase::Local(sym) | VarBase::Global(sym) if place.offsets.is_empty() => {
                self.0.get(&sym).copied()
            }
            _ => None,
        }
    }
}

/// What the variable that is declared at `name` points to, if its declaration tells.
fn declared_pointee(ast: &NormalizedAst, name: AstNodeId) -> Option<Pointee> {
    let mut levels = 0;
    let mut at = name;
    while let Some(around) = ast.node(at).parent {
        let node = ast.node(around);
        match node.detail {
            AstNodeDetail::Container(ContainerKind::DeclArray) => return Some(Pointee::Element),
            AstNodeDetail::Container(ContainerKind::DeclPointer) => {
                levels += usize::from(ast.node_text(around).starts_with('*'));
            }
            AstNodeDetail::Container(ContainerKind::DeclParen) => {}
            _ if node.kind == AstNodeKind::Assign => {}
            _ if matches!(node.kind, AstNodeKind::Declaration | AstNodeKind::Parameter) => {
                let mut kids = ast.child_ids(around).iter();
                let ty = kids.find(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)?;
                if ast.node(*ty).kind != AstNodeKind::Identifier {
                    return None;
                }
                let mut words = ast.node_text(*ty).split_whitespace();
                return match levels {
                    0 => None,
                    1 if words.any(is_character_type) => Some(Pointee::Element),
                    1 if !words.all(is_builtin_type_word) => None,
                    _ => Some(Pointee::Whole),
                };
            }
            _ => return None,
        }
        at = around;
    }
    None
}

/// Whether `word` names a type that is as large as one character.
fn is_character_type(word: &str) -> bool {
    matches!(
        word,
        "char" | "wchar_t" | "char8_t" | "char16_t" | "char32_t" | "uint8_t" | "int8_t"
    )
}

/// The pointer `p` that is assigned through in `*p = value`, `*p++ = value` or
/// `*(p + n) = value`, when this leaves the rest of what `p` points to as it is. `pointee_of` says
/// what the declaration of a variable tells.
pub(crate) fn partly_written(
    ast: &NormalizedAst,
    target: AstNodeId,
    value: AstNodeId,
    mut pointee_of: impl FnMut(AstNodeId) -> Option<Pointee>,
) -> Option<AstNodeId> {
    let is_deref =
        ast.node(target).kind == AstNodeKind::UnaryOp && ast.op_text(target).trim() == "*";
    let place = without_casts(ast, *ast.child_ids(target).first().filter(|_| is_deref)?);
    let mut pointer = place;
    loop {
        pointer = match (ast.node(pointer).kind, ast.child_ids(pointer)) {
            (AstNodeKind::AugAssign, &[moved, ..]) => moved,
            // `n + p` is `p + n`.
            (AstNodeKind::BinaryOp, &[n, p])
                if pointee_of(p).is_some() && pointee_of(n).is_none() =>
            {
                p
            }
            (AstNodeKind::BinaryOp, &[p, _]) => p,
            _ => break,
        };
        pointer = without_casts(ast, pointer);
    }
    let is_part = pointer != place
        || match pointee_of(place) {
            Some(pointee) => pointee == Pointee::Element,
            None => is_character_literal(ast, without_casts(ast, value)),
        };
    is_part.then_some(pointer)
}

/// What `place` holds after `value` was added to it by the assignment `id`.
pub(crate) fn joined(ast: &NormalizedAst, id: AstNodeId, place: &Lval, value: Rval) -> Rval {
    let target = ast.child_ids(id).first().copied();
    let old = Rval::new(target, place.origin, RvalKind::Var(place.clone()));
    let both = RvalKind::Binary(Box::new(old), Box::new(value));
    Rval::new(Some(id), ast.origin_span(id), both)
}

fn without_casts(ast: &NormalizedAst, mut id: AstNodeId) -> AstNodeId {
    while ast.node(id).kind == AstNodeKind::Cast
        && let Some(&value) = ast.child_ids(id).last()
    {
        id = value;
    }
    id
}

fn is_character_literal(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let text = ast.node_text(id);
    ast.node(id).kind == AstNodeKind::Literal
        && text
            .trim_start_matches(['L', 'u', 'U', '8'])
            .starts_with('\'')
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
fn whole_args(
    cfg: &FunctionCfg,
    ast: &NormalizedAst,
    symbols: &FileSymbols,
) -> FxHashSet<AstNodeId> {
    let mut whole = FxHashSet::default();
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
                if !is_known_c_stdlib_fn(callee.strip_prefix("std::").unwrap_or(callee)) {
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
        // An array parameter is a pointer, and so may be another variable of the same name.
        let is_array = arrays.contains(name) && !defined.contains(name);
        let has_moved = moved
            .get(name)
            .is_some_and(|&from| has_goto || from <= node.span.start);
        if is_arg && is_own && lval.offsets.is_empty() && (is_array || !has_moved) {
            whole.insert(arg);
        }
    });
    whole
}

/// What is declared in `scope`, with what is in an `extern "C"`, as this opens no scope.
pub(crate) fn scope_items(ast: &NormalizedAst, scope: AstNodeId) -> Vec<AstNodeId> {
    let mut items = Vec::new();
    for &item in ast.child_ids(scope) {
        let node = ast.node(item);
        let is_linkage = node.detail == AstNodeDetail::Container(ContainerKind::Other)
            && ast.node_text(item).starts_with("extern");
        if !is_linkage {
            items.push(item);
            continue;
        }
        // `extern "C" { ... }`, or one declaration without the braces.
        let block = ast.child_ids(item).last().copied();
        let block = block.filter(|&block| ast.node_text(block).starts_with('{'));
        items.extend(scope_items(ast, block.unwrap_or(item)));
    }
    items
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
    (returns_unfollowed && !is_known).then(|| not_followed(index))
}

/// An instruction that says that `value` goes somewhere where it is not followed.
pub(crate) fn not_followed(value: Rval) -> IlInstrKind {
    IlInstrKind::Opaque {
        code: IncompleteCode::UnsupportedLanguageConstruct,
        inputs: vec![value],
        dst: None,
    }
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
