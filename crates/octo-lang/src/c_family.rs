//! What the lowering of C and of C++ to IL decides in the same way: which part of its target a write
//! through a pointer replaces, and what a file declares.

use crate::chain::subtree;
use crate::cpp_index::is_number_type_word;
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

/// The variables of a file whose declaration tells what they point to.
pub(crate) struct Pointees<'a> {
    ast: &'a NormalizedAst,
    /// What the names of `typedef` and `using` stand for.
    types: FxHashMap<&'a str, Declared<'a>>,
    variables: FxHashMap<SymbolId, Pointee>,
}

impl<'a> Pointees<'a> {
    pub(crate) fn new(ast: &'a NormalizedAst) -> Self {
        let mut pointees = Self {
            ast,
            types: FxHashMap::default(),
            variables: FxHashMap::default(),
        };
        for id in (0..ast.nodes.len()).map(|id| AstNodeId(id as u32)) {
            if is_typedef(ast, id) {
                for &declarator in ast.child_ids(id).iter().skip(1) {
                    let mut names = subtree(ast, declarator).into_iter();
                    let name = names.find(|&id| ast.node(id).kind == AstNodeKind::Identifier);
                    if let Some(name) = name {
                        pointees.name_type(name, declared(ast, name));
                    }
                }
            } else if let Some((name, ty)) = using_type(ast, id) {
                pointees.name_type(name, Some(ty));
            }
        }
        pointees
    }

    fn name_type(&mut self, name: AstNodeId, ty: Option<Declared<'a>>) {
        let ty = ty.map(|ty| self.without_typedef(ty));
        self.types
            .extend(ty.map(|ty| (self.ast.node_text(name), ty)));
    }

    fn without_typedef(&self, declared: Declared<'a>) -> Declared<'a> {
        match self.types.get(declared.ty) {
            Some(named) => Declared {
                levels: declared.levels + named.levels,
                is_array: declared.is_array || named.is_array,
                ty: named.ty,
            },
            None => declared,
        }
    }

    /// Adds the variable `sym`, which is declared at `name`.
    pub(crate) fn declare(&mut self, sym: SymbolId, name: AstNodeId) {
        let declared = declared(self.ast, name).map(|declared| self.without_typedef(declared));
        let pointee = declared.and_then(Declared::pointee);
        self.variables.extend(pointee.map(|pointee| (sym, pointee)));
    }

    /// What the declaration of `place` tells, if it is a variable.
    pub(crate) fn of(&self, place: &Lval) -> Option<Pointee> {
        match place.base {
            VarBase::Local(sym) | VarBase::Global(sym) if place.offsets.is_empty() => {
                self.variables.get(&sym).copied()
            }
            _ => None,
        }
    }
}

/// The declared type `ty **`, with as many `*` as `levels`, or an array of it.
#[derive(Copy, Clone)]
struct Declared<'a> {
    ty: &'a str,
    levels: usize,
    is_array: bool,
}

impl Declared<'_> {
    /// `None` for a type that is not known.
    fn pointee(self) -> Option<Pointee> {
        let is_known = self.ty.split_whitespace().all(is_number_type_word);
        match self.levels {
            _ if self.is_array => Some(Pointee::Element),
            0 => is_known.then_some(Pointee::Nothing),
            1 if names_character(self.ty) => Some(Pointee::Element),
            1 if !is_known => None,
            _ => Some(Pointee::Whole),
        }
    }
}

/// The type of the variable or `typedef` that is declared at `name`, if it is a name.
fn declared(ast: &NormalizedAst, name: AstNodeId) -> Option<Declared<'_>> {
    let mut levels = 0;
    let mut is_array = false;
    let mut at = name;
    while let Some(around) = ast.node(at).parent {
        let node = ast.node(around);
        match node.detail {
            AstNodeDetail::Container(ContainerKind::DeclArray) => is_array = true,
            AstNodeDetail::Container(ContainerKind::DeclPointer) => {
                levels += usize::from(ast.node_text(around).starts_with('*'));
            }
            AstNodeDetail::Container(ContainerKind::DeclParen) => {}
            _ if node.kind == AstNodeKind::Assign => {}
            _ if matches!(node.kind, AstNodeKind::Declaration | AstNodeKind::Parameter)
                || is_typedef(ast, around) =>
            {
                let mut kids = ast.child_ids(around).iter();
                let &ty = kids.find(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)?;
                let is_name = ast.node(ty).kind == AstNodeKind::Identifier;
                return is_name.then(|| Declared {
                    ty: ast.node_text(ty),
                    levels,
                    is_array,
                });
            }
            _ => return None,
        }
        at = around;
    }
    None
}

fn is_typedef(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ast.node_text(id).starts_with("typedef")
}

/// The name and the type of `using name = type;`, if the type is a name and `*`.
fn using_type(ast: &NormalizedAst, id: AstNodeId) -> Option<(AstNodeId, Declared<'_>)> {
    let is_using = ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ast.node_text(id).starts_with("using");
    let (&[name, ty], true) = (ast.child_ids(id), is_using) else {
        return None;
    };
    let ty = ast.node_text(ty);
    let name_part = ty.trim_end_matches(['*', ' ']);
    let declared = Declared {
        ty: name_part,
        levels: ty[name_part.len()..].matches('*').count(),
        is_array: false,
    };
    (!name_part.contains(['*', '&', '(', '[', '<'])).then_some((name, declared))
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
/// rest of what `p` points to as it is. `None` also if `p` cannot be told from `n`: then the target
/// is no place that can be followed. `pointee_of` gives what the declaration of a variable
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
    let mut pointer = place;
    loop {
        pointer = match (ast.node(pointer).kind, ast.child_ids(pointer)) {
            (AstNodeKind::AugAssign, &[moved, ..]) => moved,
            (AstNodeKind::BinaryOp, &[_, _]) => pointer_operand(ast, pointer, &mut pointee_of)?.0,
            _ => break,
        };
        pointer = without_casts(ast, pointer);
    }
    let is_part = pointer != place
        || is_cast_to_characters(ast, written)
        || match expr_pointee(ast, place, &mut pointee_of) {
            Some(pointee) => pointee == Pointee::Element,
            None => is_character_literal(ast, without_casts(ast, value)),
        };
    is_part.then_some(pointer)
}

/// The operand of `operation` that points where the whole does, and what the whole points to. `None`
/// if either of `a + b` may be the pointer, for all that is known.
fn pointer_operand(
    ast: &NormalizedAst,
    operation: AstNodeId,
    pointee_of: &mut impl FnMut(AstNodeId) -> Option<Pointee>,
) -> Option<(AstNodeId, Option<Pointee>)> {
    use Pointee::{Element, Nothing, Whole};
    let &[a, b] = ast.child_ids(operation) else {
        return None;
    };
    let op = ast.op_text(operation).trim();
    let left = expr_pointee(ast, a, pointee_of);
    let right = expr_pointee(ast, b, pointee_of);
    match (left, right) {
        // The distance of two pointers.
        (_, Some(Element | Whole)) if op == "-" => Some((a, Some(Nothing))),
        // `n + p` is `p + n`.
        (Some(Nothing), None) | (None | Some(Nothing), Some(Element | Whole)) if op == "+" => {
            Some((b, right))
        }
        (None, None) if op == "+" => None,
        _ => Some((a, left)),
    }
}

/// What the expression `id` points to. `pointee_of` tells it for a variable.
fn expr_pointee(
    ast: &NormalizedAst,
    id: AstNodeId,
    pointee_of: &mut impl FnMut(AstNodeId) -> Option<Pointee>,
) -> Option<Pointee> {
    match (ast.node(id).kind, ast.child_ids(id)) {
        (AstNodeKind::Identifier, _) => pointee_of(id),
        (AstNodeKind::Literal, _) => Some(Pointee::Nothing),
        (AstNodeKind::Cast, &[ty, ..]) if ast.node_text(ty).contains('*') => Some(Pointee::Whole),
        (AstNodeKind::Cast, &[.., value]) => expr_pointee(ast, value, pointee_of),
        (AstNodeKind::BinaryOp, _) => pointer_operand(ast, id, pointee_of)?.1,
        // What `*p` points to is not what `p` points to.
        (AstNodeKind::UnaryOp, _) if is_unary(ast, id, "&") => Some(Pointee::Whole),
        _ => None,
    }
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
