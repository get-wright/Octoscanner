//! Matching rules shared by the naive and optimized matchers, so both decide them the same way.
//!
//! [`align`] says how the children of a pattern node line up with the children of a source node;
//! each matcher only has to execute the resulting [`Step`]s.

use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, HoleKind,
    LanguageId, LiteralKind, NormalizedAst, ParsedPattern, PatternHole, PatternHoleKind,
    literal_matches, string_literal_parts,
};
use std::borrow::Cow;

/// Whether the literal at `pat_id` matches the literal at `src_id`.
pub(crate) fn literal_nodes_match(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    // A static segment inside an f-string is bare text, not a quoted literal.
    if pattern
        .node(pat_id)
        .parent
        .is_some_and(|p| pattern.node(p).kind == AstNodeKind::FormatString)
    {
        return pattern.node_text(pat_id) == source.node_text(src_id);
    }
    literal_matches(
        source.language,
        pattern.node_text(pat_id),
        source.node_text(src_id),
    )
}

/// Whether the pattern node is `f"..."`: any f-string, including interpolated ones, which are
/// `FormatString` nodes rather than literals.
pub(crate) fn is_fstring_wildcard(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    pattern.language == LanguageId::Python
        && pattern.node(id).kind == AstNodeKind::Literal
        && string_literal_parts(pattern.language, pattern.node_text(id)).is_some_and(|parts| {
            matches!(parts.as_slice(), [p] if p.body == "..." && p.prefix.contains(['f', 'F']))
        })
}

/// Returns the first `"=~/regex/"` string in a parsed pattern. Regex operators are outside the
/// supported profile and must not be matched as ordinary text.
pub(crate) fn find_regex_string(pattern: &NormalizedAst) -> Option<&str> {
    let ids = (0..pattern.nodes.len()).map(|i| AstNodeId(i as u32));
    ids.filter(|&id| pattern.node(id).kind == AstNodeKind::Literal)
        .map(|id| pattern.node_text(id))
        .find(|text| {
            match string_literal_parts(pattern.language, text) {
                Some(parts) => parts.iter().any(|p| is_regex(&p.body)),
                // A static f-string segment is bare text.
                None => is_regex(text),
            }
        })
}

fn is_regex(body: &str) -> bool {
    body.strip_prefix("=~/")
        .and_then(|rest| rest.rsplit_once('/'))
        .is_some_and(|(_, flags)| flags.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Which pattern children act as `...` inside a sequence.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Gap {
    Arguments,
    Parameters,
    /// Static segments of an f-string.
    Segments,
    /// Elements of a list, tuple, set, dict or composite literal.
    Elements,
}

pub(crate) fn is_gap(pattern: &NormalizedAst, id: AstNodeId, gap: Gap) -> bool {
    let node = pattern.node(id);
    match gap {
        Gap::Arguments => matches!(
            node.kind,
            AstNodeKind::Hole {
                kind: HoleKind::ArgumentEllipsis,
                ..
            }
        ),
        Gap::Parameters => matches!(
            node.kind,
            AstNodeKind::Hole {
                kind: HoleKind::ParameterEllipsis,
                ..
            }
        ),
        Gap::Segments => node.kind == AstNodeKind::Literal && pattern.node_text(id) == "...",
        Gap::Elements => {
            // Go wraps each composite-literal element in a one-child list.
            let id = match pattern.child_ids(id) {
                [only] if node.detail == AstNodeDetail::Container(ContainerKind::List) => *only,
                _ => id,
            };
            matches!(
                pattern.node(id).kind,
                AstNodeKind::Hole {
                    kind: HoleKind::Ellipsis
                        | HoleKind::StatementEllipsis
                        | HoleKind::ArgumentEllipsis
                        | HoleKind::ParameterEllipsis,
                    ..
                }
            )
        }
    }
}

/// Turns every `"$NAME"` literal of a freshly parsed pattern into a hole that binds the content
/// of a string to `$NAME`.
pub(crate) fn lift_string_metavariables(pattern: &mut ParsedPattern) {
    for index in 0..pattern.ast.nodes.len() {
        let id = AstNodeId(index as u32);
        let node = *pattern.ast.node(id);
        let segment = node
            .parent
            .is_some_and(|p| pattern.ast.node(p).kind == AstNodeKind::FormatString);
        if node.detail != AstNodeDetail::Literal(LiteralKind::String)
            || node.kind != AstNodeKind::Literal
            || segment
        {
            continue;
        }
        let Some(name) = string_literal_parts(pattern.language, pattern.ast.node_text(id))
            .and_then(|parts| match parts.as_slice() {
                [part] if is_metavariable(&part.body) => Some(part.body.to_string()),
                _ => None,
            })
        else {
            continue;
        };
        let hole = pattern.holes.len() as u32;
        let span: ByteSpan = node.span;
        pattern.holes.push(PatternHole {
            id: hole,
            kind: PatternHoleKind::Metavariable { name: name.clone() },
            original_span: span,
            rewritten_span: span,
        });
        pattern.ast.nodes[index].kind = AstNodeKind::Hole {
            kind: HoleKind::StringContent,
            index: hole,
        };
        if !pattern.bound_metavars.contains(&name) {
            pattern.bound_metavars.push(name);
        }
    }
}

fn is_metavariable(text: &str) -> bool {
    text.strip_prefix('$').is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_uppercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
}

/// The `"..."` literal, with the pattern's own prefix, that a [`HoleKind::StringContent`] hole
/// must match.
pub(crate) fn content_wildcard(pattern: &NormalizedAst, id: AstNodeId) -> String {
    let prefix = string_literal_parts(pattern.language, pattern.node_text(id))
        .map_or("", |parts| parts[0].prefix);
    format!("{prefix}\"...\"")
}

/// Whether a `"$NAME"` hole at `pat_id` accepts the source node.
pub(crate) fn string_content_matches(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    let node = source.node(src_id);
    node.kind == AstNodeKind::Literal
        && node.detail == AstNodeDetail::Literal(LiteralKind::String)
        && !node
            .parent
            .is_some_and(|p| source.node(p).kind == AstNodeKind::FormatString)
        && literal_matches(
            source.language,
            &content_wildcard(pattern, pat_id),
            source.node_text(src_id),
        )
}

/// Set on a bound node ID when the metavariable holds the string's content, not the expression.
/// Arenas are bounded far below `2^31` nodes.
const CONTENT_BIT: u32 = 1 << 31;

pub(crate) fn content_binding(id: AstNodeId) -> AstNodeId {
    AstNodeId(id.0 | CONTENT_BIT)
}

/// The node a binding refers to.
pub(crate) fn bound_node(id: AstNodeId) -> AstNodeId {
    AstNodeId(id.0 & !CONTENT_BIT)
}

/// Compares two bindings when they hold string contents; `None` when both hold expressions.
/// Rules that use one name both ways are rejected at compile time.
pub(crate) fn content_bindings_equal(
    source: &NormalizedAst,
    a: AstNodeId,
    b: AstNodeId,
) -> Option<bool> {
    if (a.0 | b.0) & CONTENT_BIT == 0 {
        return None;
    }
    let content = |id| {
        string_literal_parts(source.language, source.node_text(bound_node(id)))
            .map(|parts| parts.iter().map(|p| p.body.as_ref()).collect::<String>())
    };
    Some(content(a) == content(b))
}

/// One obligation of an aligned node pair.
pub(crate) enum Step<'a> {
    /// A pattern node against a source node.
    Node(AstNodeId, AstNodeId),
    /// The statements of a rule's block against a statement written without braces.
    Body(AstNodeId, AstNodeId),
    /// Every `keyed` pattern takes its own source node; `ordered` then matches the sources left,
    /// in order. `open` allows sources to remain unmatched after `ordered`.
    List {
        keyed: Vec<AstNodeId>,
        ordered: Cow<'a, [AstNodeId]>,
        sources: Cow<'a, [AstNodeId]>,
        gap: Gap,
        open: bool,
    },
}

/// How the children of two nodes of compatible kind correspond.
pub(crate) enum Shape<'a> {
    Mismatch,
    /// One to one, in order.
    Exact,
    Steps(Vec<Step<'a>>),
}

fn ordered<'a>(pattern: &'a [AstNodeId], source: &'a [AstNodeId], gap: Gap) -> Step<'a> {
    Step::List {
        keyed: Vec::new(),
        ordered: Cow::Borrowed(pattern),
        sources: Cow::Borrowed(source),
        gap,
        open: false,
    }
}

/// Whether `{...}`, which stands for any set or dict, can match the source node.
pub(crate) fn is_braces_wildcard(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    pattern.language == LanguageId::Python
        && pattern.node(pat_id).detail == AstNodeDetail::Container(ContainerKind::Set)
        && source.node(src_id).detail == AstNodeDetail::Container(ContainerKind::Dict)
        && pattern
            .child_ids(pat_id)
            .iter()
            .all(|&c| is_gap(pattern, c, Gap::Elements))
}

pub(crate) fn align<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let node = pattern.node(pat_id);
    let pk = pattern.child_ids(pat_id);
    let sk = source.child_ids(src_id);
    match node.kind {
        AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast => {
            align_call(pattern, pat_id, source, src_id)
        }
        AstNodeKind::Parameters => Shape::Steps(vec![ordered(pk, sk, Gap::Parameters)]),
        AstNodeKind::FormatString => Shape::Steps(vec![ordered(pk, sk, Gap::Segments)]),
        // A function declarator: trailing `const`, `override` and `noexcept` are not required.
        AstNodeKind::Container
            if is_c_like(pattern.language)
                && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn) =>
        {
            pairwise(&unqualified(pattern, pk), &unqualified(source, sk))
        }
        AstNodeKind::Container => align_container(pattern, pat_id, sk),
        AstNodeKind::ClassDef => align_class(pattern, pk, source, sk),
        AstNodeKind::Import if pattern.language == LanguageId::Python => {
            align_python_import(pattern, pat_id, source, src_id)
        }
        AstNodeKind::Import if pattern.language == LanguageId::Go => {
            align_go_import(pattern, pat_id, source, src_id)
        }
        AstNodeKind::If => align_if(pattern, pk, source, sk),
        AstNodeKind::Raise => match (pk, sk) {
            // `raise E` also matches `raise E from cause`.
            ([raised], [src_raised, _]) => Shape::Steps(vec![Step::Node(*raised, *src_raised)]),
            _ => Shape::Exact,
        },
        AstNodeKind::Try if pattern.language == LanguageId::Cpp => align_try(pk, sk),
        AstNodeKind::Except if pattern.language == LanguageId::Cpp => align_catch(pattern, pk, sk),
        AstNodeKind::Parameter if is_c_like(pattern.language) => {
            align_c_parameter(pattern, pk, source, sk)
        }
        AstNodeKind::FunctionDef => match pattern.language {
            LanguageId::Python => align_python_function(pk, sk),
            LanguageId::Go => align_go_function(pattern, pk, source, sk),
            LanguageId::C | LanguageId::Cpp => align_c_function(pattern, pk, source, sk),
        },
        AstNodeKind::Lambda if pattern.language == LanguageId::Go => {
            align_go_literal(pattern, pk, sk)
        }
        _ => Shape::Exact,
    }
}

/// Whether a node is a C++ `new` expression, which is lowered like a call.
pub(crate) fn is_new_expression(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Cpp && ast.node(id).kind == AstNodeKind::Call && {
        let text = ast.node_text(id);
        starts_with_keyword(text.strip_prefix("::").unwrap_or(text), "new")
    }
}

/// The type and constructor arguments of a `new` expression: placement arguments are left out
/// and a brace initializer counts as the argument list.
fn new_operands(source: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    let mut operands = source.child_ids(id).to_vec();
    let text = source.node_text(id);
    let after_new = text
        .split_once("new")
        .map_or("", |(_, rest)| rest.trim_start());
    if after_new.starts_with('(') {
        let open = source.node(id).span.start + (text.len() - after_new.len()) as u32;
        let mut depth = 0i32;
        let close = after_new.bytes().position(|b| {
            depth += i32::from(b == b'(') - i32::from(b == b')');
            depth == 0
        });
        if let Some(close) = close {
            let close = open + close as u32;
            let placed = operands
                .iter()
                .take_while(|&&c| source.node(c).span.end <= close)
                .count();
            // `new (Foo)` parenthesizes the type and has no placement.
            if placed < operands.len() {
                operands.drain(..placed);
            }
        }
    }
    if let [_, list] = operands.as_slice()
        && source.node(*list).detail == AstNodeDetail::Container(ContainerKind::List)
    {
        let list = *list;
        operands.pop();
        operands.extend_from_slice(source.child_ids(list));
    }
    operands
}

fn align_call<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let new = is_new_expression(pattern, pat_id);
    if new != is_new_expression(source, src_id) {
        return Shape::Mismatch;
    }
    let Some((&callee, args)) = pattern.child_ids(pat_id).split_first() else {
        return Shape::Mismatch;
    };
    let mut operands = if new {
        Cow::Owned(new_operands(source, src_id))
    } else {
        Cow::Borrowed(source.child_ids(src_id))
    };
    // In `new $T`, an array bound is part of the type.
    if new
        && args.is_empty()
        && is_metavariable_hole(pattern, callee)
        && operands.len() == 2
        && source.node_text(operands[1]).starts_with('[')
    {
        operands.to_mut().pop();
    }
    let Some(&src_callee) = operands.first() else {
        return Shape::Mismatch;
    };
    let mut steps = vec![Step::Node(callee, src_callee)];
    match operands {
        Cow::Borrowed(all) => align_arguments(pattern, args, &all[1..], &mut steps),
        Cow::Owned(all) => steps.push(Step::List {
            keyed: Vec::new(),
            ordered: Cow::Borrowed(args),
            sources: Cow::Owned(all[1..].to_vec()),
            gap: Gap::Arguments,
            open: false,
        }),
    }
    Shape::Steps(steps)
}

/// Keyword arguments match by name wherever they are and the rest keep their order. As the
/// rule's arguments are taken in turn, positionals written before its first keyword argument
/// must take the leading arguments of the call.
fn align_arguments<'a>(
    pattern: &'a NormalizedAst,
    args: &'a [AstNodeId],
    sources: &'a [AstNodeId],
    steps: &mut Vec<Step<'a>>,
) {
    let is_keyword = |&a: &AstNodeId| pattern.node(a).kind == AstNodeKind::KeywordArg;
    if !args.iter().any(is_keyword) {
        steps.push(ordered(args, sources, Gap::Arguments));
        return;
    }
    let leading = args
        .iter()
        .take_while(|a| !is_keyword(a) && !is_gap(pattern, **a, Gap::Arguments))
        .count()
        .min(sources.len());
    steps.extend(
        args.iter()
            .zip(sources)
            .take(leading)
            .map(|(&p, &s)| Step::Node(p, s)),
    );
    let (keyed, positional): (Vec<_>, Vec<_>) =
        args[leading..].iter().copied().partition(is_keyword);
    steps.push(Step::List {
        keyed,
        ordered: Cow::Owned(positional),
        sources: Cow::Borrowed(&sources[leading..]),
        gap: Gap::Arguments,
        open: false,
    });
}

fn align_container<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    sk: &'a [AstNodeId],
) -> Shape<'a> {
    let AstNodeDetail::Container(container) = pattern.node(pat_id).detail else {
        return Shape::Exact;
    };
    let pk = pattern.child_ids(pat_id);
    let is_element_gap = |&c: &AstNodeId| is_gap(pattern, c, Gap::Elements);
    match container {
        ContainerKind::Set | ContainerKind::Dict if pattern.language == LanguageId::Python => {
            unordered(pattern, pk, sk)
        }
        // Go struct fields are written in any order; map entries are not fields.
        ContainerKind::List
            if pattern.language == LanguageId::Go
                && pk.iter().any(|c| !is_element_gap(c))
                && pk
                    .iter()
                    .all(|&c| is_element_gap(&c) || is_struct_field(pattern, c)) =>
        {
            unordered(pattern, pk, sk)
        }
        ContainerKind::List | ContainerKind::Tuple if pk.iter().any(is_element_gap) => {
            Shape::Steps(vec![ordered(pk, sk, Gap::Elements)])
        }
        _ => Shape::Exact,
    }
}

/// Every non-gap element takes its own source element; the gaps absorb what is left.
fn unordered<'a>(pattern: &'a NormalizedAst, pk: &[AstNodeId], sk: &'a [AstNodeId]) -> Shape<'a> {
    let (gaps, keyed): (Vec<_>, Vec<_>) = pk
        .iter()
        .copied()
        .partition(|&c| is_gap(pattern, c, Gap::Elements));
    Shape::Steps(vec![Step::List {
        keyed,
        ordered: Cow::Owned(gaps),
        sources: Cow::Borrowed(sk),
        gap: Gap::Elements,
        open: false,
    }])
}

/// A `name: value` element of a Go composite literal.
fn is_struct_field(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    pattern.node(id).detail == AstNodeDetail::Container(ContainerKind::Pair)
        && pattern.child_ids(id).first().is_some_and(|&key| {
            let name = match pattern.child_ids(key) {
                [only] => *only,
                _ => key,
            };
            matches!(
                pattern.node(name).kind,
                AstNodeKind::Identifier | AstNodeKind::Hole { .. }
            )
        })
}

/// `[name, bases..., body]`: the rule's bases only need to be a prefix of the class's bases.
fn align_class<'a>(
    pattern: &'a NormalizedAst,
    pk: &'a [AstNodeId],
    source: &'a NormalizedAst,
    sk: &'a [AstNodeId],
) -> Shape<'a> {
    if pattern.language != LanguageId::Python {
        return Shape::Exact;
    }
    let ([name, bases @ .., body], [src_name, src_bases @ .., src_body]) = (pk, sk) else {
        return Shape::Exact;
    };
    if pattern.node(*body).kind != AstNodeKind::Block
        || source.node(*src_body).kind != AstNodeKind::Block
    {
        return Shape::Exact;
    }
    Shape::Steps(vec![
        Step::Node(*name, *src_name),
        Step::List {
            keyed: Vec::new(),
            ordered: Cow::Borrowed(bases),
            sources: Cow::Borrowed(src_bases),
            gap: Gap::Arguments,
            open: true,
        },
        Step::Node(*body, *src_body),
    ])
}

/// The node a plain `$X` binds when matched against `src_id`, or `None` where it binds nothing.
pub(crate) fn metavariable_target(source: &NormalizedAst, src_id: AstNodeId) -> Option<AstNodeId> {
    match (source.node(src_id).kind, source.child_ids(src_id)) {
        // `$X` stands for a value, never for a `name=value` argument.
        (AstNodeKind::KeywordArg, _) => None,
        // Nor for the `*` of `from m import *`.
        (AstNodeKind::Import, _) if source.node_text(src_id) == "*" => None,
        // Never the statement wrapper when there is an expression inside.
        (AstNodeKind::ExprStmt, [only]) => Some(*only),
        _ => Some(src_id),
    }
}

fn is_c_like(language: LanguageId) -> bool {
    matches!(language, LanguageId::C | LanguageId::Cpp)
}

/// `[block, handlers...]`: each of the rule's handlers takes one of the statement's, and the
/// statement may have more.
fn align_try<'a>(pk: &[AstNodeId], sk: &'a [AstNodeId]) -> Shape<'a> {
    let (Some((&block, handlers)), Some((&src_block, src_handlers))) =
        (pk.split_first(), sk.split_first())
    else {
        return Shape::Exact;
    };
    Shape::Steps(vec![
        Step::Node(block, src_block),
        Step::List {
            keyed: handlers.to_vec(),
            ordered: Cow::Borrowed(&[]),
            sources: Cow::Borrowed(src_handlers),
            gap: Gap::Arguments,
            open: true,
        },
    ])
}

/// In a rule, `catch (...)` stands for any handler, not only the catch-all one.
fn align_catch<'a>(pattern: &'a NormalizedAst, pk: &[AstNodeId], sk: &[AstNodeId]) -> Shape<'a> {
    match (pk, sk) {
        ([parameters, body], [.., src_body])
            if pattern.child_ids(*parameters).is_empty()
                && pattern.node_text(*parameters).contains("...") =>
        {
            Shape::Steps(vec![Step::Node(*body, *src_body)])
        }
        _ => Shape::Exact,
    }
}

/// The children of a C or C++ node without storage classes, qualifiers and attributes, which a
/// rule neither requires nor excludes.
fn unqualified(ast: &NormalizedAst, ids: &[AstNodeId]) -> Vec<AstNodeId> {
    ids.iter()
        .copied()
        .filter(|&id| {
            let text = ast.node_text(id);
            ast.node(id).kind != AstNodeKind::Operator
                && !text.starts_with("__attribute__")
                && !text.starts_with("[[")
                && !text.starts_with("noexcept")
        })
        .collect()
}

/// The declarator inside any pointer and reference wrappers.
fn inside_pointers(source: &NormalizedAst, mut id: AstNodeId) -> AstNodeId {
    while source.node(id).detail == AstNodeDetail::Container(ContainerKind::DeclPointer) {
        match source.child_ids(id).last() {
            Some(&inner) => id = inner,
            None => break,
        }
    }
    id
}

fn is_metavariable_hole(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(
        pattern.node(id).kind,
        AstNodeKind::Hole {
            kind: HoleKind::Metavariable,
            ..
        }
    )
}

struct IfParts<'a> {
    /// Go's `if x := f(); x` initializer, when present, comes first.
    init: &'a [AstNodeId],
    condition: AstNodeId,
    then: AstNodeId,
    otherwise: &'a [AstNodeId],
}

fn if_parts<'a>(ast: &NormalizedAst, children: &'a [AstNodeId]) -> Option<IfParts<'a>> {
    let kind = |id: AstNodeId| ast.node(id).kind;
    let then = match ast.language {
        // `[condition, then, else?]`, where `then` may be any statement.
        LanguageId::C | LanguageId::Cpp => {
            let otherwise = children
                .last()
                .is_some_and(|&c| kind(c) == AstNodeKind::Else);
            children.len().checked_sub(1 + usize::from(otherwise))?
        }
        _ => children
            .iter()
            .position(|&c| kind(c) == AstNodeKind::Block)?,
    };
    let condition = then.checked_sub(1)?;
    Some(IfParts {
        init: &children[..condition],
        condition: children[condition],
        then: children[then],
        otherwise: &children[then + 1..],
    })
}

/// A rule without an initializer or `else` accepts statements that have them, and its braces
/// accept a single unbraced statement.
fn align_if<'a>(
    pattern: &'a NormalizedAst,
    pk: &'a [AstNodeId],
    source: &'a NormalizedAst,
    sk: &'a [AstNodeId],
) -> Shape<'a> {
    let (Some(rule), Some(code)) = (if_parts(pattern, pk), if_parts(source, sk)) else {
        return Shape::Exact;
    };
    let mut steps = vec![Step::Node(rule.condition, code.condition)];
    if !rule.init.is_empty() {
        let Shape::Steps(init) = pairwise(rule.init, code.init) else {
            return Shape::Mismatch;
        };
        steps.extend(init);
    }
    let is_block = |ast: &NormalizedAst, id| ast.node(id).kind == AstNodeKind::Block;
    steps.push(
        if is_block(pattern, rule.then) && !is_block(source, code.then) {
            Step::Body(rule.then, code.then)
        } else {
            Step::Node(rule.then, code.then)
        },
    );
    // `else: ...` accepts any non-empty chain, `elif`s included.
    let any_else = matches!(rule.otherwise, [only]
    if pattern.node(*only).detail == AstNodeDetail::Clause(ClauseKind::Else)
        && pattern.child_ids(*only).iter().all(|&block| {
            pattern.child_ids(block).iter().all(|&s| is_statement_gap(pattern, s))
        }));
    if any_else && pattern.language == LanguageId::Python {
        if code.otherwise.is_empty() {
            return Shape::Mismatch;
        }
    } else if !rule.otherwise.is_empty() {
        let Shape::Steps(otherwise) = pairwise(rule.otherwise, code.otherwise) else {
            return Shape::Mismatch;
        };
        steps.extend(otherwise);
    }
    Shape::Steps(steps)
}

pub(crate) fn is_statement_gap(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(
        pattern.node(id).kind,
        AstNodeKind::Hole {
            kind: HoleKind::StatementEllipsis,
            ..
        }
    )
}

/// `[name, parameters, return type?, body]`: a rule without a return type accepts any.
fn align_python_function<'a>(pk: &[AstNodeId], sk: &[AstNodeId]) -> Shape<'a> {
    match (pk, sk) {
        ([name, parameters, body], [src_name, src_parameters, _, src_body]) => pairwise(
            &[*name, *parameters, *body],
            &[*src_name, *src_parameters, *src_body],
        ),
        _ => Shape::Exact,
    }
}

struct GoSignature {
    receiver: Option<AstNodeId>,
    name: AstNodeId,
    type_parameters: Option<AstNodeId>,
    parameters: AstNodeId,
    result: Option<AstNodeId>,
    body: AstNodeId,
}

/// `[receiver?, name, type parameters?, parameters, result?, body]`.
fn go_signature(ast: &NormalizedAst, children: &[AstNodeId]) -> Option<GoSignature> {
    let is_parameters = |id: AstNodeId| ast.node(id).kind == AstNodeKind::Parameters;
    let (&body, head) = children.split_last()?;
    if ast.node(body).kind != AstNodeKind::Block {
        return None;
    }
    let (receiver, head) = match head.split_first() {
        Some((&first, rest)) if is_parameters(first) => (Some(first), rest),
        _ => (None, head),
    };
    let (&name, head) = head.split_first()?;
    let (type_parameters, head) = match head.split_first() {
        Some((&first, rest)) if !is_parameters(first) => (Some(first), rest),
        _ => (None, head),
    };
    let (&parameters, result) = head.split_first()?;
    Some(GoSignature {
        receiver,
        name,
        type_parameters,
        parameters,
        result: result.first().copied(),
        body,
    })
}

/// A rule without a result accepts any. Without a receiver it also matches methods, the
/// receiver counting as one more parameter.
fn align_go_function<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (Some(rule), Some(code)) = (go_signature(pattern, pk), go_signature(source, sk)) else {
        return Shape::Exact;
    };
    let mut steps = vec![Step::Node(rule.name, code.name)];
    for (wanted, found) in [
        (rule.receiver, code.receiver),
        (rule.type_parameters, code.type_parameters),
        (rule.result, code.result),
    ] {
        match (wanted, found) {
            (Some(wanted), Some(found)) => steps.push(Step::Node(wanted, found)),
            (Some(_), None) => return Shape::Mismatch,
            (None, _) => {}
        }
    }
    match code.receiver {
        Some(receiver) if rule.receiver.is_none() => steps.push(Step::List {
            keyed: Vec::new(),
            ordered: Cow::Borrowed(pattern.child_ids(rule.parameters)),
            sources: Cow::Owned(
                [receiver, code.parameters]
                    .iter()
                    .flat_map(|&list| source.child_ids(list).iter().copied())
                    .collect(),
            ),
            gap: Gap::Parameters,
            open: false,
        }),
        _ => steps.push(Step::Node(rule.parameters, code.parameters)),
    }
    steps.push(Step::Node(rule.body, code.body));
    Shape::Steps(steps)
}

/// `[parameters, result?, body]` of a func literal: a rule without a result accepts any.
fn align_go_literal<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    sk: &[AstNodeId],
) -> Shape<'a> {
    match (pk, sk) {
        ([parameters, body], [src_parameters, _, src_body])
            if pattern.node(*body).kind == AstNodeKind::Block =>
        {
            pairwise(&[*parameters, *body], &[*src_parameters, *src_body])
        }
        _ => Shape::Exact,
    }
}

struct CSignature {
    return_type: Vec<AstNodeId>,
    declarator: AstNodeId,
    body: AstNodeId,
}

/// `[return type?, declarator, member initializers?, body]`, without qualifiers.
fn c_signature(ast: &NormalizedAst, children: &[AstNodeId]) -> Option<CSignature> {
    let children = unqualified(ast, children);
    let declarator = children.iter().position(|&id| {
        ast.node(inside_pointers(ast, id)).detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    })?;
    let &body = children.last()?;
    Some(CSignature {
        return_type: children[..declarator].to_vec(),
        declarator: children[declarator],
        body,
    })
}

/// A metavariable return type also covers pointer and reference returns, and the missing
/// return type of constructors and destructors.
fn align_c_function<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (Some(rule), Some(code)) = (c_signature(pattern, pk), c_signature(source, sk)) else {
        return Shape::Exact;
    };
    let any_type = matches!(
        rule.return_type.as_slice(),
        [only] if is_metavariable_hole(pattern, *only)
    );
    let declarator = if any_type {
        inside_pointers(source, code.declarator)
    } else {
        code.declarator
    };
    let types = if any_type && code.return_type.is_empty() {
        Shape::Steps(Vec::new())
    } else {
        pairwise(&rule.return_type, &code.return_type)
    };
    let Shape::Steps(mut steps) = types else {
        return Shape::Mismatch;
    };
    steps.push(Step::Node(rule.declarator, declarator));
    steps.push(Step::Node(rule.body, code.body));
    Shape::Steps(steps)
}

/// `$T $X` also declares pointer and reference parameters.
fn align_c_parameter<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let pk = unqualified(pattern, pk);
    let mut sk = unqualified(source, sk);
    if let ([kind, name], [_, declarator]) = (pk.as_slice(), sk.as_mut_slice())
        && is_metavariable_hole(pattern, *kind)
        && is_metavariable_hole(pattern, *name)
    {
        *declarator = inside_pointers(source, *declarator);
    }
    pairwise(&pk, &sk)
}

fn pairwise<'a>(pk: &[AstNodeId], sk: &[AstNodeId]) -> Shape<'a> {
    if pk.len() != sk.len() {
        return Shape::Mismatch;
    }
    Shape::Steps(pk.iter().zip(sk).map(|(&p, &s)| Step::Node(p, s)).collect())
}

/// Whether an `Import` node is a `from M import N` statement.
pub(crate) fn is_from_import(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Python
        && ast.node(id).kind == AstNodeKind::Import
        && starts_with_keyword(ast.node_text(id), "from")
}

fn starts_with_keyword(text: &str, keyword: &str) -> bool {
    text.strip_prefix(keyword)
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// `name as alias`, as opposed to a dotted name.
fn is_aliased(ast: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(ast.child_ids(id), [name, _] if ast.node(*name).kind == AstNodeKind::Import)
}

/// Each rule entry takes one entry of the statement, which may import more. A rule entry
/// without `as` ignores an alias in the code.
fn align_python_import<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let pk = pattern.child_ids(pat_id);
    let sk = source.child_ids(src_id);
    let text = pattern.node_text(pat_id);
    let from = starts_with_keyword(text, "from");
    if from || starts_with_keyword(text, "import") {
        if !starts_with_keyword(
            source.node_text(src_id),
            if from { "from" } else { "import" },
        ) {
            return Shape::Mismatch;
        }
        let mut steps = Vec::new();
        let (mut entries, mut sources) = (pk, sk);
        if from {
            let (Some((&module, names)), Some((&src_module, src_names))) =
                (pk.split_first(), sk.split_first())
            else {
                return Shape::Exact;
            };
            steps.push(Step::Node(module, src_module));
            (entries, sources) = (names, src_names);
        }
        steps.push(Step::List {
            keyed: entries.to_vec(),
            ordered: Cow::Borrowed(&[]),
            sources: Cow::Borrowed(sources),
            gap: Gap::Arguments,
            open: true,
        });
        return Shape::Steps(steps);
    }
    if is_aliased(pattern, pat_id) {
        return Shape::Exact;
    }
    let name = match sk {
        [name, _] if is_aliased(source, src_id) => *name,
        _ => src_id,
    };
    match pk {
        // A lone metavariable stands for the whole dotted name.
        [hole] if is_metavariable_hole(pattern, *hole) => {
            let target = match source.child_ids(name) {
                [only] => *only,
                _ => name,
            };
            Shape::Steps(vec![Step::Node(*hole, target)])
        }
        _ => pairwise(pk, source.child_ids(name)),
    }
}

/// The `import_spec` nodes of a Go import declaration, grouped or not.
fn go_import_specs(ast: &NormalizedAst, declaration: AstNodeId) -> &[AstNodeId] {
    let children = ast.child_ids(declaration);
    match children {
        [group] if ast.node_text(*group).starts_with('(') => ast.child_ids(*group),
        _ => children,
    }
}

/// A rule importing one package matches a declaration that lists it among others, under any
/// name unless the rule gives one.
fn align_go_import<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    if starts_with_keyword(pattern.node_text(pat_id), "import") {
        let [spec] = go_import_specs(pattern, pat_id) else {
            return Shape::Exact;
        };
        if !starts_with_keyword(source.node_text(src_id), "import") {
            return Shape::Mismatch;
        }
        return Shape::Steps(vec![Step::List {
            keyed: vec![*spec],
            ordered: Cow::Borrowed(&[]),
            sources: Cow::Borrowed(go_import_specs(source, src_id)),
            gap: Gap::Arguments,
            open: true,
        }]);
    }
    match (pattern.child_ids(pat_id), source.child_ids(src_id)) {
        ([path], [.., src_path]) => Shape::Steps(vec![Step::Node(*path, *src_path)]),
        _ => Shape::Exact,
    }
}

/// Whether a Python node is an `async def`, `async with` or `async for`.
pub(crate) fn is_async(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Python
        && matches!(
            ast.node(id).kind,
            AstNodeKind::FunctionDef | AstNodeKind::With | AstNodeKind::Loop
        )
        && starts_with_keyword(ast.node_text(id), "async")
}

/// Distinctions between two nodes of one kind that only their source text records. A plain
/// rule form also matches the `async` one, but not the reverse.
pub(crate) fn keywords_allow(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    !is_async(pattern, pat_id) || is_async(source, src_id)
}

/// What else a rule statement may match when it is not the whole source statement, as
/// `(pattern, source)` pairs.
///
/// A bare expression such as `sink($X)` matches inside the value of a simple statement:
/// `r = sink(a)`, `return f(sink(a))`. In C and C++ an assignment also matches the
/// initializer of a declaration.
pub(crate) fn statement_alternatives(
    pattern: &NormalizedAst,
    pat_stmt: AstNodeId,
    source: &NormalizedAst,
    src_stmt: AstNodeId,
) -> Vec<(AstNodeId, AstNodeId)> {
    let node = pattern.node(pat_stmt);
    match (node.kind, pattern.child_ids(pat_stmt)) {
        (AstNodeKind::ExprStmt, [wanted])
            if !matches!(pattern.node(*wanted).kind, AstNodeKind::Hole { .. }) =>
        {
            let kind = pattern.node(*wanted).kind;
            let is_call = |k| matches!(k, AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast);
            let mut pending = statement_values(source, src_stmt);
            let mut out = Vec::new();
            while let Some(id) = pending.pop() {
                let found = source.node(id).kind;
                if matches!(
                    found,
                    AstNodeKind::Lambda
                        | AstNodeKind::Comprehension
                        | AstNodeKind::Conditional
                        | AstNodeKind::Block
                ) {
                    continue;
                }
                if found == kind || (is_call(found) && is_call(kind)) {
                    out.push((*wanted, id));
                }
                pending.extend_from_slice(source.child_ids(id));
            }
            out
        }
        (AstNodeKind::Assign, _)
            if is_c_like(pattern.language)
                && source.node(src_stmt).kind == AstNodeKind::Declaration =>
        {
            source
                .child_ids(src_stmt)
                .iter()
                .filter(|&&c| source.node(c).kind == AstNodeKind::Assign)
                .map(|&c| (pat_stmt, c))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The expressions a simple statement evaluates for their value.
fn statement_values(source: &NormalizedAst, stmt: AstNodeId) -> Vec<AstNodeId> {
    let children = source.child_ids(stmt);
    let assigned = |id: AstNodeId| source.child_ids(id).last().copied();
    match source.node(stmt).kind {
        AstNodeKind::ExprStmt | AstNodeKind::Return | AstNodeKind::Yield => children.to_vec(),
        AstNodeKind::Assign | AstNodeKind::AugAssign => assigned(stmt).into_iter().collect(),
        AstNodeKind::Declaration => children
            .iter()
            .filter(|&&c| source.node(c).kind == AstNodeKind::Assign)
            .filter_map(|&c| assigned(c))
            .collect(),
        _ => Vec::new(),
    }
}
