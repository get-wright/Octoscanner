//! Facts derived from a file's finished CFGs that taint analysis needs: the bases of
//! field/subscript/dereference reads, and the variables one callable reads from another.
//!
//! Lowering collapses `a.b["c"]` into one [`Lval`](octo_core::Lval) over `a`, so without this
//! table a source or sanitizer matching `a` or `a.b` would have no IL node to bind to.

use crate::c_family::is_unary;
use crate::c_index::is_known_c_stdlib_fn;
use crate::cpp_cfg::{is_fn_proto, is_reference_declarator};
use crate::cpp_names::{library_name, written_name};
use crate::nesting::{add_left_behind, link_inner_functions};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ContainerKind, FileSymbols, FunctionCfg,
    IlInstrKind, IncompleteCode, LanguageId, Lval, NormalizedAst, Rval, RvalKind, SymbolId,
    VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// The symbol written through when assigning to `target` lowered as `dst` (`*p = v`).
pub(crate) fn written_through(
    ast: &NormalizedAst,
    target: AstNodeId,
    dst: &Lval,
) -> Option<SymbolId> {
    let is_deref = is_unary(ast, target, "*");
    match dst.base {
        VarBase::Local(sym) if is_deref && dst.offsets.is_empty() => Some(sym),
        _ => None,
    }
}

/// The elements on the way to the place `id` with their indexes, the innermost first: `a[i]` and
/// `a[i].b[j]` of the latter.
pub(crate) fn indexes_on_the_way(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> Vec<(AstNodeId, AstNodeId)> {
    let path = std::iter::successors(Some(id), |&node| chain_base(ast, node));
    let elements = path.filter(|&node| ast.node(node).kind == AstNodeKind::Subscript);
    let mut found: Vec<_> = elements
        .filter_map(|element| Some((element, *ast.child_ids(element).get(1)?)))
        .collect();
    found.reverse();
    found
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
    let may_move = names_that_may_move_a_pointer(ast);
    for cfg in cfgs {
        cfg.param_spans = cfg
            .params
            .iter()
            .map(|&param| symbols.symbol(param).def_span)
            .collect();
        cfg.whole_args = whole_args(cfg, ast, symbols, &may_move);
        let mut reads: Vec<AstNodeId> = Vec::new();
        cfg.for_each_read(|rv, _| reads.extend(rv.origin_ast));
        for mut node in reads {
            while let Some(base) = chain_base(ast, node) {
                // Seen before, or a Go pointer that leads to the address it holds.
                let Entry::Vacant(entry) = cfg.chain_bases.entry(node) else {
                    break;
                };
                entry.insert((base, ast.node(base).span));
                node = base;
            }
        }
    }
}

/// The names that may move a pointer they get: those that some declaration in the file, or in a
/// header of it, gives a parameter that is a reference to something that may change. It is a
/// function, or a pointer to one.
fn names_that_may_move_a_pointer(ast: &NormalizedAst) -> FxHashSet<&str> {
    let mut names = FxHashSet::default();
    if ast.language != LanguageId::Cpp {
        return names;
    }
    let is_const = |part: &str| {
        part.split(|c: char| !c.is_alphanumeric())
            .any(|word| word == "const")
    };
    let may_change = |param: &AstNodeId| {
        if !is_reference_declarator(ast, *param) {
            return false;
        }
        let mut depth = 0u32;
        let outside_templates = |c: &char| {
            depth += u32::from(*c == '<');
            let is_outside = depth == 0;
            depth = depth.saturating_sub(u32::from(*c == '>'));
            is_outside
        };
        let text: String = ast
            .node_text(*param)
            .chars()
            .filter(outside_templates)
            .collect();
        // `const T &`, or `T *const &` for a pointer: the reference cannot change what it gets.
        let referred = text.split('&').next().unwrap_or_default();
        !is_const(referred.rsplit('*').next().unwrap_or_default())
    };
    for id in subtree(ast, ast.root) {
        if ast.node(id).detail != AstNodeDetail::Container(ContainerKind::DeclFn) {
            continue;
        }
        let kids = ast.child_ids(id);
        let params = kids
            .iter()
            .find(|&&kid| ast.node(kid).kind == AstNodeKind::Parameters);
        if let Some(&params) = params
            && ast.child_ids(params).iter().any(may_change)
            && let Some(name) = kids.first().and_then(|&name| declared_name(ast, name))
        {
            names.insert(name);
        }
    }
    names
}

/// What [`FunctionCfg::whole_args`] holds.
///
/// In Python and Go, see [`variable_args`]. The rest is about C and C++.
///
/// An array names its whole value. A pointer does until something that may run before the call can
/// have moved it: a second definition, one from a value that may itself be a moved pointer, taking
/// its address, or passing it to something that is not known to take it by value (a C++ reference
/// or a macro). A global can move in any function, and a field through any pointer to its object,
/// so they never do. This goes by the names in the syntax tree, because code that is not lowered
/// can move a pointer too.
///
/// An argument of a library function that is known only by its meaning, and not as it is written,
/// is none of them. Such a function may add taint but never removes any, because a header that was
/// not found may declare an overload of the project's own, which writes something else.
fn whole_args(
    cfg: &FunctionCfg,
    ast: &NormalizedAst,
    symbols: &FileSymbols,
    may_move: &FxHashSet<&str>,
) -> FxHashSet<AstNodeId> {
    if !matches!(ast.language, LanguageId::C | LanguageId::Cpp) {
        return variable_args(cfg, ast);
    }
    let mut whole = FxHashSet::default();
    let Some(root) = cfg.origin_ast else {
        return whole;
    };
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
                // A library function takes its pointers by value. Another function of its name,
                // or a variable, may not; `std::` never names one of those.
                let is_other = may_move.contains(callee.trim_start_matches("::"));
                if is_other || !is_known_c_stdlib_fn(callee) {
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
                let callee = ast.child_ids(call).first();
                ast.node(call).kind == AstNodeKind::Call
                    && callee.is_some_and(|&callee| {
                        callee != arg && library_name(ast, callee) == written_name(ast, callee)
                    })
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

/// The arguments of the calls that have a full name, which only those do that a user can describe
/// (a method gets its name when its receiver is resolved, which asks for them again),
/// that are written as a variable, or in Go as its address (`&x`), and whose call surely runs
/// before what follows it.
pub(crate) fn variable_args(cfg: &FunctionCfg, ast: &NormalizedAst) -> FxHashSet<AstNodeId> {
    let is_variable = |id| ast.node(id).kind == AstNodeKind::Identifier;
    // In `b[1:]`, what is passed names `b` and is not the whole of it.
    let is_argument = |id| {
        let mut parent = ast.node(id).parent;
        if let Some(keyword) = parent.filter(|&at| ast.node(at).kind == AstNodeKind::KeywordArg) {
            parent = ast.node(keyword).parent;
        }
        parent.is_some_and(|call| {
            let kind = ast.node(call).kind;
            let is_call = matches!(kind, AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast);
            is_call && surely_runs(ast, call)
        })
    };
    let is_address = |id| {
        let operand = ast.child_ids(id).first();
        ast.node(id).kind == AstNodeKind::UnaryOp
            && ast.op_text(id) == "&"
            && operand.is_some_and(|&operand| is_variable(operand))
    };
    let instrs = cfg.blocks.iter().flat_map(|block| &block.instrs);
    let calls = instrs.filter_map(|instr| match &instr.kind {
        IlInstrKind::Call(call) if cfg.full_name(call).is_some() => Some(call),
        _ => None,
    });
    let passed = calls.flat_map(|call| {
        let keywords = call.kwargs.iter().map(|(_, value)| value);
        call.args.iter().chain(keywords)
    });
    let nodes = passed.filter_map(|value| value.origin_ast);
    let whole = nodes.filter(|&id| is_argument(id) && (is_variable(id) || is_address(id)));
    whole.collect()
}

/// Whether the call `id` surely runs before what follows it: it is a statement, or what an
/// assignment or `return` gets, maybe awaited, and no `with`, whose manager may swallow an
/// exception, or construct that is not modeled, such as `match`, is around. A condition, a
/// comprehension, a lambda, `go`, `defer` and every other place count as not sure.
fn surely_runs(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let mut above = std::iter::successors(ast.node(id).parent, |&at| ast.node(at).parent);
    let is_statement = |kind| {
        matches!(
            kind,
            AstNodeKind::Assign
                | AstNodeKind::AugAssign
                | AstNodeKind::ExprStmt
                | AstNodeKind::Return
        )
    };
    // `return a, f()` and `x = await f()` have a node between the call and the statement.
    let statement = above.find(|&at| {
        let node = ast.node(at);
        let is_between = node.kind == AstNodeKind::Await
            || node.detail == AstNodeDetail::Container(ContainerKind::Tuple);
        !is_between
    });
    statement.is_some_and(|at| is_statement(ast.node(at).kind))
        && !above.any(|at| {
            let kind = ast.node(at).kind;
            matches!(kind, AstNodeKind::With | AstNodeKind::Opaque(_))
        })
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

/// Whether at most one of the values that a call passes is not written as a literal. What stands
/// for `*xs`, `xs...` or the results of `f(g())` is written nowhere, so it counts beside what it
/// comes with. A written list, dict or struct counts as the values written in it.
pub(crate) fn passes_one_value_at_most(
    ast: &NormalizedAst,
    args: &[Rval],
    kwargs: &[(String, Rval)],
) -> bool {
    let values = args.iter().chain(kwargs.iter().map(|(_, value)| value));
    let written = values.map(|value| {
        let node = value.origin_ast;
        node.map_or(1, |node| written_values(ast, node))
    });
    written.sum::<usize>() <= 1
}

/// How many values that are no literal are written at `node`.
fn written_values(ast: &NormalizedAst, node: AstNodeId) -> usize {
    let kids = ast.child_ids(node);
    let sum = |kids: &[AstNodeId]| kids.iter().map(|&kid| written_values(ast, kid)).sum();
    // The braces of a composite literal of Go, not those of a dict of Python.
    let braces = |node: AstNodeId| {
        ast.node(node).detail == AstNodeDetail::Container(ContainerKind::List)
            && ast.node_text(node).starts_with('{')
    };
    let container = match ast.node(node).detail {
        AstNodeDetail::Container(container) => container,
        _ if ast.node(node).kind == AstNodeKind::UnaryOp && ast.op_text(node) == "&" => {
            return sum(kids);
        }
        // The name of a field is no value.
        _ => {
            let is_literal = ast.node(node).kind == AstNodeKind::Literal;
            return usize::from(!is_literal && ast.node(node).is_value);
        }
    };
    match (container, kids) {
        // A composite literal of Go is its type and the values in braces.
        (ContainerKind::List, &[_, body]) if !braces(node) && braces(body) => sum(&[body]),
        (ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set, _)
        | (ContainerKind::Dict | ContainerKind::Pair, _)
        | (ContainerKind::ListSplat | ContainerKind::DictSplat, _) => sum(kids),
        _ => 1,
    }
}
