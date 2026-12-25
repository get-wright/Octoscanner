//! What the lowering of C and of C++ to IL decides in the same way: which part of its target a write
//! through a pointer replaces, and what a file declares.

use crate::chain::subtree;
use crate::cpp_cfg::extract_declarator_ident;
use crate::cpp_index::is_number_type_word;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, IncompleteCode, Lval, LvalOffset,
    NormalizedAst, Rval, RvalKind, SymbolId, VarBase,
};
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

/// What the declaration of a variable or field `p` tells about `*p = v`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Pointee {
    /// It replaces one character or element, as `p` is an array or points to characters.
    Element,
    /// It replaces everything that `p` points to.
    Whole,
    /// `p` is a pointer, but to a type that is not known.
    Unknown,
    /// `p` is a number.
    Nothing,
}

/// The variables and fields of a file whose declaration tells what they point to. The name of a
/// field or type that is declared in different ways tells nothing.
pub(crate) struct Pointees<'a> {
    ast: &'a NormalizedAst,
    /// What the names of `typedef` and `using` stand for.
    types: FxHashMap<&'a str, Option<Declared<'a>>>,
    fields: FxHashMap<&'a str, Option<Pointee>>,
    variables: FxHashMap<SymbolId, Pointee>,
}

impl<'a> Pointees<'a> {
    pub(crate) fn new(ast: &'a NormalizedAst) -> Self {
        let mut pointees = Self {
            ast,
            types: FxHashMap::default(),
            fields: FxHashMap::default(),
            variables: FxHashMap::default(),
        };
        for id in (0..ast.nodes.len()).map(|id| AstNodeId(id as u32)) {
            if is_typedef(ast, id) {
                for name in declared_names(ast, id) {
                    let ty = pointees.declared(name);
                    add(&mut pointees.types, ast.node_text(name), ty);
                }
            } else if is_field(ast, id) {
                for name in declared_names(ast, id) {
                    let pointee = pointees.declared(name).and_then(Declared::pointee);
                    add(&mut pointees.fields, ast.node_text(name), pointee);
                }
            } else if let Some((name, ty)) = using_type(ast, id) {
                let ty = pointees.without_typedef(ty);
                add(&mut pointees.types, ast.node_text(name), Some(ty));
            }
        }
        pointees
    }

    /// Adds the variable `sym`, which is declared at `name`.
    pub(crate) fn declare(&mut self, sym: SymbolId, name: AstNodeId) {
        let pointee = self.declared(name).and_then(Declared::pointee);
        self.variables.extend(pointee.map(|pointee| (sym, pointee)));
    }

    /// What the declaration of `place` tells, if it is a variable or a field.
    pub(crate) fn of(&self, place: &Lval) -> Option<Pointee> {
        match (place.offsets.last(), place.base) {
            (Some(LvalOffset::Field(name)), _) => *self.fields.get(name.as_str())?,
            (None, VarBase::Local(sym) | VarBase::Global(sym)) => self.variables.get(&sym).copied(),
            _ => None,
        }
    }

    fn declared(&self, name: AstNodeId) -> Option<Declared<'a>> {
        declared(self.ast, name).map(|declared| self.without_typedef(declared))
    }

    fn without_typedef(&self, declared: Declared<'a>) -> Declared<'a> {
        match declared.ty.and_then(|ty| self.types.get(ty)) {
            Some(Some(named)) => Declared {
                levels: declared.levels + named.levels,
                is_array: declared.is_array || named.is_array,
                ty: named.ty,
            },
            _ => declared,
        }
    }
}

/// Adds what `name` stands for, or that this is not known if it already stands for something else.
fn add<'a, T: PartialEq>(names: &mut FxHashMap<&'a str, Option<T>>, name: &'a str, it: Option<T>) {
    match names.entry(name) {
        Entry::Vacant(new) => {
            new.insert(it);
        }
        Entry::Occupied(mut known) => {
            if *known.get() != it {
                known.insert(None);
            }
        }
    }
}

/// The declared type `ty **`, with as many `*` as `levels`, or an array of it.
#[derive(Copy, Clone, PartialEq)]
struct Declared<'a> {
    /// `None` for `struct S` and the like.
    ty: Option<&'a str>,
    levels: usize,
    is_array: bool,
}

impl Declared<'_> {
    fn pointee(self) -> Option<Pointee> {
        let is_number = self.ty.is_some_and(is_number_type);
        match self.levels {
            _ if self.is_array => Some(Pointee::Element),
            0 => is_number.then_some(Pointee::Nothing),
            1 if self.ty.is_some_and(names_character) => Some(Pointee::Element),
            1 if !is_number => Some(Pointee::Unknown),
            _ => Some(Pointee::Whole),
        }
    }
}

/// The names that the declaration `id` declares.
pub(crate) fn declared_names(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> impl Iterator<Item = AstNodeId> {
    let declarators = declaration_parts(ast, id).skip(1);
    declarators.filter_map(|declarator| extract_declarator_ident(ast, declarator, false))
}

/// The type of the variable, field or `typedef` that is declared at `name`.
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
            _ if is_declaration(ast, around) => {
                let ty = declaration_parts(ast, around).next()?;
                let is_name = ast.node(ty).kind == AstNodeKind::Identifier;
                return Some(Declared {
                    ty: is_name.then(|| ast.node_text(ty)),
                    levels,
                    is_array,
                });
            }
            _ if has_attribute(ast, around) => {}
            _ => return None,
        }
        at = around;
    }
    None
}

pub(crate) fn is_declaration(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::{AmbiguousDeclOrCtor, Declaration, Parameter};
    matches!(
        ast.node(id).kind,
        Declaration | AmbiguousDeclOrCtor | Parameter
    ) || is_field(ast, id)
        || is_typedef(ast, id)
}

fn is_field(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::StructField)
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
        ty: Some(name_part),
        levels: ty[name_part.len()..].matches('*').count(),
        is_array: false,
    };
    (!name_part.contains(['*', '&', '(', '[', '<'])).then_some((name, declared))
}

fn is_number_type(ty: &str) -> bool {
    ty.split_whitespace().all(is_number_type_word)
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
/// or field tells. If it tells nothing, a `value` like `'x'` shows that `p` points to characters.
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
            Some(Pointee::Element) => true,
            Some(Pointee::Whole | Pointee::Nothing) => false,
            Some(Pointee::Unknown) | None => is_character_literal(ast, without_casts(ast, value)),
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
    use Pointee::{Element, Nothing, Unknown, Whole};
    let &[a, b] = ast.child_ids(operation) else {
        return None;
    };
    let op = ast.op_text(operation).trim();
    if !matches!(op, "+" | "-" | "&" | "|" | "^") {
        return Some((a, Some(Nothing)));
    }
    let left = expr_pointee(ast, a, pointee_of);
    let right = expr_pointee(ast, b, pointee_of);
    match (left, right) {
        // The distance of two pointers.
        (_, Some(Element | Whole | Unknown)) if op == "-" => Some((a, Some(Nothing))),
        // `n + p` is `p + n`.
        (Some(Nothing), None | Some(Element | Whole | Unknown)) if op != "-" => Some((b, right)),
        (None, Some(Element | Whole | Unknown)) => Some((b, right)),
        (None, None) if op == "+" => None,
        _ => Some((a, left)),
    }
}

/// What the expression `id` points to. `pointee_of` tells it for a variable or field.
fn expr_pointee(
    ast: &NormalizedAst,
    id: AstNodeId,
    pointee_of: &mut impl FnMut(AstNodeId) -> Option<Pointee>,
) -> Option<Pointee> {
    match (ast.node(id).kind, ast.child_ids(id)) {
        (AstNodeKind::Identifier | AstNodeKind::Attribute, _) => pointee_of(id),
        (AstNodeKind::Literal, _) if ast.node_text(id).ends_with('"') => Some(Pointee::Element),
        (AstNodeKind::Literal, _) => Some(Pointee::Nothing),
        (AstNodeKind::Cast, &[ty, ..]) if ast.node_text(ty).contains('*') => Some(Pointee::Whole),
        (AstNodeKind::Cast, &[ty, ..]) if is_number_type(ast.node_text(ty)) => {
            Some(Pointee::Nothing)
        }
        (AstNodeKind::Cast, &[.., value]) => expr_pointee(ast, value, pointee_of),
        (AstNodeKind::BinaryOp, _) => pointer_operand(ast, id, pointee_of)?.1,
        (AstNodeKind::UnaryOp, _) => match ast.op_text(id).trim() {
            "&" => Some(Pointee::Whole),
            // What `*p` points to is not what `p` points to.
            "*" => None,
            _ => Some(Pointee::Nothing),
        },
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

/// How a condition in which something is assigned is decided by its operands.
#[derive(PartialEq)]
pub(crate) enum Condition {
    And(AstNodeId, AstNodeId),
    Or(AstNodeId, AstNodeId),
    Not(AstNodeId),
    /// By its value. Also if nothing is assigned: then it does not matter which operand ran.
    Value,
}

impl Condition {
    pub(crate) fn of(ast: &NormalizedAst, id: AstNodeId) -> Self {
        match (ast.op_text(id).trim(), ast.child_ids(id)) {
            _ if !assigns(ast, id) => Self::Value,
            ("&&" | "and", &[a, b]) => Self::And(a, b),
            ("||" | "or", &[a, b]) => Self::Or(a, b),
            ("!" | "not", &[a]) => Self::Not(a),
            _ => Self::Value,
        }
    }
}

/// The condition of `cond ? a : b`, `a ?: b`, `a && b` or `a || b`, and the operands that run if it
/// holds and if it does not. Without an operand, the condition is the value.
pub(crate) fn alternatives(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> Option<(AstNodeId, [Option<AstNodeId>; 2])> {
    let is_conditional = ast.node(id).kind == AstNodeKind::Conditional;
    match (ast.op_text(id).trim(), ast.child_ids(id)) {
        (_, &[cond, a, b]) if is_conditional => Some((cond, [Some(a), Some(b)])),
        (_, &[a, b]) if is_conditional => Some((a, [None, Some(b)])),
        ("&&" | "and", &[a, b]) => Some((a, [Some(b), None])),
        ("||" | "or", &[a, b]) => Some((a, [None, Some(b)])),
        _ => None,
    }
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

/// Whether `id` is `extern "C" ...`, or `extern template class S<int>;`, which has nothing in it to
/// analyse.
pub(crate) fn is_linkage_spec(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ast.node_text(id).starts_with("extern")
}

/// The type and the declarators of a declaration, without qualifiers, attributes and syntax errors.
pub(crate) fn declaration_parts(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> impl Iterator<Item = AstNodeId> {
    let kids = ast.child_ids(id).iter().copied();
    kids.filter(|&kid| {
        !matches!(
            ast.node(kid).kind,
            AstNodeKind::Operator | AstNodeKind::Opaque(IncompleteCode::SyntaxParseError)
        ) && !is_attribute(ast, kid)
    })
}

/// Whether `id` is `__attribute__((x))`, `__declspec(x)` or `[[x]]`.
fn is_attribute(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let text = ast.node_text(id);
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ["__attribute", "__declspec", "[["]
            .iter()
            .any(|start| text.starts_with(start))
}

/// Whether `id` is a declarator with attributes, `x [[unused]]`.
pub(crate) fn has_attribute(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let mut kids = ast.child_ids(id).iter();
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && kids.any(|&kid| is_attribute(ast, kid))
}

/// The parameters in the list `list`, each at the place that its argument has in a call. `None` stands
/// for one that was not understood.
pub(crate) fn declared_params(ast: &NormalizedAst, list: AstNodeId) -> Vec<Option<AstNodeId>> {
    let span = ast.node(list).span;
    let between = |start: u32, end: u32| ast.text.get(start as usize..end as usize).unwrap_or("");
    let mut places = vec![None];
    let mut rest = span.start + 1;
    for &kid in ast.child_ids(list) {
        let node = ast.node(kid);
        // An old-style definition only lists names.
        if matches!(node.kind, AstNodeKind::Parameter | AstNodeKind::Identifier) {
            let commas = outer_commas(between(rest, node.span.start));
            places.resize(places.len() + commas, None);
            places.pop();
            places.push(Some(kid));
            rest = node.span.end;
        }
    }
    let after = between(rest, span.end);
    places.resize(places.len() + outer_commas(after), None);
    // `f()`, `f(void)` and `f(int n, ...)`.
    let last = match places.last() {
        Some(&Some(param)) => ast.node_text(param),
        _ => after.trim_matches(|c: char| c.is_whitespace() || ",)".contains(c)),
    };
    if matches!(last.trim(), "" | "void" | "...") {
        places.pop();
    }
    places
}

/// How many commas in `text` are not in parentheses.
fn outer_commas(text: &str) -> usize {
    let mut depth = 0i32;
    let is_outer = |c: &char| {
        depth += i32::from(matches!(c, '(' | '[' | '{')) - i32::from(matches!(c, ')' | ']' | '}'));
        *c == ',' && depth == 0
    };
    text.chars().filter(is_outer).count()
}

/// The declarations in `scope`. Those in an `extern "C"` count as part of it, as it opens no scope.
pub(crate) fn scope_items(ast: &NormalizedAst, scope: AstNodeId) -> Vec<AstNodeId> {
    let mut items = Vec::new();
    for &item in ast.child_ids(scope) {
        if !is_linkage_spec(ast, item) {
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
