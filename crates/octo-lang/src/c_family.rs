//! What the lowering of C and of C++ to IL decides in the same way: which part of its target a write
//! through a pointer replaces, and what a file declares.

use crate::chain::subtree;
use crate::cpp_index::is_builtin_type_word;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, Lval, NormalizedAst, Rval, RvalKind,
    SymbolId, VarBase,
};
use rustc_hash::FxHashMap;

/// What the declaration of a variable `p` tells about `*p = v`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Pointee {
    /// It replaces one character or element, as `p` is an array or points to characters.
    Element,
    /// It replaces everything that `p` points to.
    Whole,
    /// `p` is a number.
    Nothing,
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

    /// What the declaration of `place` tells, if it is a variable.
    pub(crate) fn of(&self, place: &Lval) -> Option<Pointee> {
        match place.base {
            VarBase::Local(sym) | VarBase::Global(sym) if place.offsets.is_empty() => {
                self.0.get(&sym).copied()
            }
            _ => None,
        }
    }
}

/// What the declaration at `name` tells. `None` for a type that is not known, such as a `typedef`.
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
                let ty = ast.node_text(*ty);
                let is_known = || ty.split_whitespace().all(is_builtin_type_word);
                return match levels {
                    0 => is_known().then_some(Pointee::Nothing),
                    1 if names_character(ty) => Some(Pointee::Element),
                    1 if !is_known() => None,
                    _ => Some(Pointee::Whole),
                };
            }
            _ => return None,
        }
        at = around;
    }
    None
}

/// Whether the type `ty` is made with the name of a type that is as large as one character.
fn names_character(ty: &str) -> bool {
    ty.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|word| {
            matches!(
                word,
                "char" | "wchar_t" | "char8_t" | "char16_t" | "char32_t" | "uint8_t" | "int8_t"
            )
        })
}

/// The pointer `p` of `*p = value`, `*p++ = value` or `*(p + n) = value`, if the write leaves the
/// rest of what `p` points to as it is. `pointee_of` gives what the declaration of a variable
/// tells. If it tells nothing, a `value` like `'x'` shows that `p` points to characters.
pub(crate) fn partly_written(
    ast: &NormalizedAst,
    target: AstNodeId,
    value: AstNodeId,
    mut pointee_of: impl FnMut(AstNodeId) -> Option<Pointee>,
) -> Option<AstNodeId> {
    if !is_unary(ast, target, "*") {
        return None;
    }
    let &written = ast.child_ids(target).first()?;
    let place = without_casts(ast, written);
    // What `&p` and `*p` point to is not what `p` points to.
    let mut pointee_of = |id| match ast.node(id).kind {
        AstNodeKind::UnaryOp if is_unary(ast, id, "&") => Some(Pointee::Whole),
        AstNodeKind::UnaryOp => None,
        _ => pointee_of(id),
    };
    let mut pointer = place;
    loop {
        pointer = match (ast.node(pointer).kind, ast.child_ids(pointer)) {
            (AstNodeKind::AugAssign, &[moved, ..]) => moved,
            (AstNodeKind::BinaryOp, &[a, b]) => match (pointee_of(a), pointee_of(b)) {
                // `n + p` is `p + n`.
                (Some(Pointee::Nothing), _) => b,
                (None, Some(Pointee::Element | Pointee::Whole)) => b,
                _ => a,
            },
            _ => break,
        };
        pointer = without_casts(ast, pointer);
    }
    let is_part = pointer != place
        || is_cast_to_characters(ast, written)
        || match pointee_of(place) {
            Some(pointee) => pointee == Pointee::Element,
            None => is_character_literal(ast, without_casts(ast, value)),
        };
    is_part.then_some(pointer)
}

/// The old value of `place` joined with `value`, which the assignment `id` puts there.
pub(crate) fn joined(ast: &NormalizedAst, id: AstNodeId, place: &Lval, value: Rval) -> Rval {
    let target = ast.child_ids(id).first().copied();
    let old = Rval::new(target, place.origin, RvalKind::Var(place.clone()));
    let both = RvalKind::Binary(Box::new(old), Box::new(value));
    Rval::new(Some(id), ast.origin_span(id), both)
}

/// Whether `id` is `a && b` or `a || b`, where `b` may not run.
pub(crate) fn is_short_circuit(ast: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(ast.op_text(id).trim(), "&&" | "||" | "and" | "or")
}

/// Whether the expression `id` replaces the value of a variable. A call only adds to one.
pub(crate) fn assigns(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let is_assignment = |id| ast.node(id).kind == AstNodeKind::Assign;
    subtree(ast, id).into_iter().any(is_assignment)
}

/// Whether `id` is `op x`.
pub(crate) fn is_unary(ast: &NormalizedAst, id: AstNodeId, op: &str) -> bool {
    ast.node(id).kind == AstNodeKind::UnaryOp && ast.op_text(id).trim() == op
}

pub(crate) fn without_casts(ast: &NormalizedAst, mut id: AstNodeId) -> AstNodeId {
    while ast.node(id).kind == AstNodeKind::Cast
        && let Some(&value) = ast.child_ids(id).last()
    {
        id = value;
    }
    id
}

/// Whether `id` is like `(char *)x`.
pub(crate) fn is_cast_to_characters(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let ty = ast.child_ids(id).first().map(|&ty| ast.node_text(ty));
    ast.node(id).kind == AstNodeKind::Cast
        && ty.is_some_and(|ty| names_character(ty) && ty.matches('*').count() == 1)
}

fn is_character_literal(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let text = ast.node_text(id);
    ast.node(id).kind == AstNodeKind::Literal
        && text
            .trim_start_matches(['L', 'u', 'U', '8'])
            .starts_with('\'')
}

/// The declarations in `scope`. Those in an `extern "C"` count as part of it, as it opens no scope.
pub(crate) fn scope_items(ast: &NormalizedAst, scope: AstNodeId) -> Vec<AstNodeId> {
    let mut items = Vec::new();
    for &item in ast.child_ids(scope) {
        let node = ast.node(item);
        // `extern template class S<int>;` has nothing in it to analyse.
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
