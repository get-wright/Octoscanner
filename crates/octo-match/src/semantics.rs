//! Matching rules shared by the naive and optimized matchers, so both decide them the same way.
//!
//! [`align`] says how the children of a pattern node line up with the children of a source node;
//! each matcher only has to execute the resulting [`Step`]s.

use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, HoleKind, JumpKind,
    LanguageId, LiteralKind, NormalizedAst, ParsedPattern, PatternHole, PatternHoleKind,
    RawSpecMatch, TaintClauseKind, TypeForm, literal_matches, string_literal_parts,
};
use rustc_hash::FxHashMap;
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
        // `...` in `...(...)` is not recorded as an argument.
        Gap::Arguments => matches!(
            node.kind,
            AstNodeKind::Hole {
                kind: HoleKind::ArgumentEllipsis | HoleKind::Ellipsis,
                ..
            }
        ),
        // A C or C++ list in front of no body records its `...` as an argument ellipsis.
        Gap::Parameters => matches!(
            node.kind,
            AstNodeKind::Hole {
                kind: HoleKind::ParameterEllipsis | HoleKind::ArgumentEllipsis | HoleKind::Ellipsis,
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

/// Whether the node is the text before, between or after the placeholders of an f-string.
pub(crate) fn is_fstring_text(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    let parent = node.parent.map(|p| ast.node(p).kind);
    node.kind == AstNodeKind::Literal && parent == Some(AstNodeKind::FormatString)
}

/// Whether the pattern node is a `$NAME` hole that stands for a text of an f-string.
pub(crate) fn is_text_hole(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    let node = pattern.node(id);
    let is_hole = matches!(
        node.kind,
        AstNodeKind::Hole {
            kind: HoleKind::StringContent,
            ..
        }
    );
    let parent = node.parent.map(|p| pattern.node(p).kind);
    is_hole && parent == Some(AstNodeKind::FormatString)
}

/// How many of `sources` the pattern node at `pat_id` of a sequence takes up, one of which it
/// matches: all the texts in a row for a text of an f-string, else one. Strings written one after
/// another are one string, so `$NAME` stands for any of their texts up to the next placeholder. If
/// the pattern writes another text after it, as in `f"$NAME" f"id {x}"`, it takes one.
pub(crate) fn sources_taken(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    sources: &[AstNodeId],
) -> usize {
    let siblings = pattern.node(pat_id).parent.map(|p| pattern.child_ids(p));
    let mut following = siblings
        .into_iter()
        .flatten()
        .skip_while(|&&id| id != pat_id);
    let is_text = |&id: &AstNodeId| is_fstring_text(pattern, id) || is_text_hole(pattern, id);
    if !is_text_hole(pattern, pat_id) || following.nth(1).is_some_and(is_text) {
        return 1;
    }
    let texts = sources
        .iter()
        .take_while(|&&id| is_fstring_text(source, id));
    texts.count().max(1)
}

/// A name that is refused as a string, as it is in code.
pub(crate) struct Refused {
    pub(crate) name: String,
    /// What the parser calls such a name.
    pub(crate) kind: &'static str,
}

/// Turns every `"$NAME"` literal of a freshly parsed pattern, and every `$NAME` that is a text of
/// an f-string, into a hole that binds the content of a string to `$NAME`. Fails with the first
/// name that Semgrep reads as a metavariable here and that is not supported.
pub(crate) fn lift_string_metavariables(pattern: &mut ParsedPattern) -> Result<(), Refused> {
    for index in 0..pattern.ast.nodes.len() {
        let id = AstNodeId(index as u32);
        let node = *pattern.ast.node(id);
        if node.detail != AstNodeDetail::Literal(LiteralKind::String)
            || node.kind != AstNodeKind::Literal
        {
            continue;
        }
        let text = pattern.ast.node_text(id);
        let body = if is_fstring_text(&pattern.ast, id) {
            Some((text.to_string(), true))
        } else {
            string_literal_parts(pattern.language, text).and_then(|parts| match &*parts {
                [part] => Some((part.body.to_string(), part.prefix.contains(['f', 'F']))),
                _ => None,
            })
        };
        let Some((name, is_fstring)) = body else {
            continue;
        };
        if let Some(kind) = refused_kind(&name, is_fstring) {
            return Err(Refused { name, kind });
        }
        if !is_metavariable(&name) {
            continue;
        }
        let hole = pattern.holes.len() as u32;
        let span: ByteSpan = node.span;
        pattern.holes.push(PatternHole {
            id: hole,
            kind: PatternHoleKind::Metavariable { name: name.clone() },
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
    Ok(())
}

fn is_metavariable(text: &str) -> bool {
    text.strip_prefix('$').is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_uppercase()) && is_name_rest(name)
    })
}

/// `$_` and `$_NAME` match any string in Semgrep. `$...NAME` is plain text there, except in an
/// f-string.
fn refused_kind(text: &str, is_fstring: bool) -> Option<&'static str> {
    if text.strip_prefix("$_").is_some_and(is_name_rest) {
        return Some("anonymous or underscore-prefixed");
    }
    let rest = text.strip_prefix("$...").filter(|_| is_fstring)?;
    let starts = rest.starts_with(|c: char| c.is_ascii_uppercase() || c == '_');
    (starts && is_name_rest(rest)).then_some("ellipsis")
}

fn is_name_rest(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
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
    // A text of an f-string is what `$NAME` in an f-string and `"$NAME"` stand for, but not what
    // `r"$NAME"` or `b"$NAME"` do.
    if is_fstring_text(source, src_id) {
        let written = pattern.node_text(pat_id);
        return !written.starts_with(|c: char| c.is_ascii_alphabetic());
    }
    let node = source.node(src_id);
    node.kind == AstNodeKind::Literal
        && node.detail == AstNodeDetail::Literal(LiteralKind::String)
        && literal_matches(
            source.language,
            &content_wildcard(pattern, pat_id),
            source.node_text(src_id),
        )
}

/// One obligation of an aligned node pair.
pub(crate) enum Step<'a> {
    /// A pattern node against a source node.
    Node(AstNodeId, AstNodeId),
    /// The arguments of a call whose rule names a keyword argument.
    Arguments(&'a [AstNodeId], &'a [AstNodeId]),
    /// The statements of a rule's `case` against those of the code's.
    Statements {
        pattern: &'a [AstNodeId],
        source: &'a [AstNodeId],
        within: AstNodeId,
        exact: bool,
    },
    /// The name of a Go parameter, compared as a plain node.
    Name(AstNodeId, AstNodeId),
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
    /// Each alternative that matches contributes its bindings.
    Any(Vec<Vec<Step<'a>>>),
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

/// The opening bracket of a Python display or comprehension. A generator written as a call's
/// only argument without parentheses of its own counts as a list.
pub(crate) fn comprehension_bracket(ast: &NormalizedAst, id: AstNodeId) -> Option<char> {
    let node = ast.node(id);
    if ast.language != LanguageId::Python
        || node.kind != AstNodeKind::Comprehension
        || node.detail != AstNodeDetail::None
    {
        return None;
    }
    let first = ast.node_text(id).chars().next()?;
    let in_call = node
        .parent
        .is_some_and(|p| ast.node(p).kind == AstNodeKind::Call);
    let before = ast.slice(ByteSpan::new(0, node.span.start)).trim_end();
    Some(
        if first == '(' && in_call && !before.ends_with(['(', ',']) {
            '['
        } else {
            first
        },
    )
}

/// Whether the rule is `[...]` or `{...}`, which also stand for comprehensions.
pub(crate) fn is_container_wildcard(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    pattern.language == LanguageId::Python
        && matches!(
            pattern.node(id).detail,
            AstNodeDetail::Container(ContainerKind::Set | ContainerKind::List)
        )
        && matches!(pattern.child_ids(id), [only] if is_gap(pattern, *only, Gap::Elements))
}

/// Whether `[...]` or `{...}` matches a source node of another kind: `{...}` also stands for
/// any dict and for a set or dict comprehension, `[...]` for a list comprehension.
pub(crate) fn wildcard_container_matches(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    if !is_container_wildcard(pattern, pat_id) {
        return false;
    }
    let bracket = comprehension_bracket(source, src_id);
    if detail_is(pattern, pat_id, ContainerKind::Set) {
        bracket == Some('{') || detail_is(source, src_id, ContainerKind::Dict)
    } else {
        bracket == Some('[')
    }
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
        AstNodeKind::Parameters if pattern.language == LanguageId::Go => {
            Shape::Steps(vec![Step::List {
                keyed: Vec::new(),
                ordered: Cow::Owned(go_parameters(pattern, pat_id)),
                sources: Cow::Owned(go_parameters(source, src_id)),
                gap: Gap::Parameters,
                open: false,
            }])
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
        // The rule's decorators are among the code's, in any order, each one a decorator of its own.
        AstNodeKind::Decorated => match (pk.split_last(), sk.split_last()) {
            (Some((definition, wanted)), Some((found_definition, found))) => Shape::Steps(vec![
                Step::List {
                    keyed: wanted.to_vec(),
                    ordered: Cow::Borrowed(&[]),
                    sources: Cow::Borrowed(found),
                    gap: Gap::Elements,
                    open: true,
                },
                Step::Node(*definition, *found_definition),
            ]),
            _ => Shape::Exact,
        },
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
        // A lambda's parameter list is lowered as a `Lambda` too, and is not one.
        AstNodeKind::Lambda
            if pattern.language == LanguageId::Python
                && is_lambda_itself(pattern, pat_id) != is_lambda_itself(source, src_id) =>
        {
            Shape::Mismatch
        }
        AstNodeKind::Loop if is_c_like(pattern.language) => align_c_loop(pattern, pk, source, sk),
        AstNodeKind::Lambda if pattern.language == LanguageId::Cpp => {
            align_cpp_lambda(pattern, pk, source, sk)
        }
        AstNodeKind::Loop if pattern.language == LanguageId::Go => {
            align_go_loop(pattern, pk, source, sk)
        }
        AstNodeKind::Switch if pattern.language == LanguageId::Go => {
            align_go_switch(pattern, pk, source, sk)
        }
        AstNodeKind::Case if pattern.language == LanguageId::Go => {
            align_go_case(pattern, pat_id, source, src_id)
        }
        AstNodeKind::Switch if is_c_like(pattern.language) => {
            align_c_switch(pattern, pk, source, sk)
        }
        // `:=` does not match `=`.
        AstNodeKind::Assign
            if pattern.language == LanguageId::Go
                && pattern.op_text(pat_id) == ":="
                && source.op_text(src_id) != ":=" =>
        {
            Shape::Mismatch
        }
        AstNodeKind::Assign
            if pattern.language == LanguageId::Go
                && source.node(src_id).detail == AstNodeDetail::VarDecl =>
        {
            let declares = pattern.node(pat_id).detail == AstNodeDetail::VarDecl;
            align_go_definitions(pattern, pk, source, sk, declares)
        }
        AstNodeKind::Declaration if pattern.language == LanguageId::Go => {
            align_go_names(pk, source, sk)
        }
        AstNodeKind::Try if pattern.language == LanguageId::Python => {
            align_python_try(pattern, pk, source, sk)
        }
        AstNodeKind::Except if pattern.language == LanguageId::Python => {
            align_python_except(pattern, pk, source, sk)
        }
        AstNodeKind::With if pattern.language == LanguageId::Python => {
            align_python_with(pattern, pk, source, sk)
        }
        AstNodeKind::Opaque(_) if pattern.language == LanguageId::Python => {
            align_python_match(pattern, pat_id, source, src_id)
        }
        // A rule without `else` accepts a loop that has one.
        AstNodeKind::Loop
            if pattern.language == LanguageId::Python
                && !pk.iter().any(|&c| is_else(pattern, c)) =>
        {
            let kept = sk.len() - usize::from(sk.last().is_some_and(|&c| is_else(source, c)));
            pairwise(pk, &sk[..kept])
        }
        // `$X = v` also matches `x: T = v`, but not the bare annotation `x: T`.
        AstNodeKind::Assign if pattern.language == LanguageId::Python && pk.len() == 2 => {
            let annotation = |ast: &NormalizedAst, id| detail_is(ast, id, ContainerKind::Other);
            match *sk {
                [target, _, value] if !annotation(pattern, pk[1]) => {
                    Shape::Steps(vec![Step::Node(pk[0], target), Step::Node(pk[1], value)])
                }
                [_, written] if !annotation(pattern, pk[1]) && annotation(source, written) => {
                    Shape::Mismatch
                }
                _ => Shape::Exact,
            }
        }
        // `return ...` also matches a bare `return`.
        AstNodeKind::Return if sk.is_empty() && is_only_ellipsis(pattern, pk) => {
            Shape::Steps(Vec::new())
        }
        AstNodeKind::Comprehension
            if comprehension_bracket(pattern, pat_id) != comprehension_bracket(source, src_id) =>
        {
            Shape::Mismatch
        }
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
            if is_c_like(pattern.language) =>
        {
            align_c_declaration(pattern, pat_id, source, src_id)
        }
        AstNodeKind::Assign if is_c_like(pattern.language) => {
            align_c_assign(pattern, pat_id, source, src_id)
        }
        AstNodeKind::Lambda if pattern.language == LanguageId::Go => {
            align_go_literal(pattern, pk, source, sk)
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

/// The placement arguments of a `new` expression, and its type and constructor arguments.
fn split_placement(ast: &NormalizedAst, id: AstNodeId) -> (&[AstNodeId], &[AstNodeId]) {
    let children = ast.child_ids(id);
    let text = ast.node_text(id);
    let after_new = text
        .split_once("new")
        .map_or("", |(_, rest)| rest.trim_start());
    let mut placed = 0;
    if after_new.starts_with('(') {
        let open = ast.node(id).span.start + (text.len() - after_new.len()) as u32;
        let mut depth = 0i32;
        let close = after_new.bytes().position(|b| {
            depth += i32::from(b == b'(') - i32::from(b == b')');
            depth == 0
        });
        if let Some(close) = close {
            let close = open + close as u32;
            placed = children
                .iter()
                .take_while(|&&c| ast.node(c).span.end <= close)
                .count();
        }
    }
    // `new (Foo)` parenthesizes the type and has no placement.
    if placed == children.len() {
        placed = 0;
    }
    children.split_at(placed)
}

/// The type and constructor arguments of a `new` expression in the code: a brace initializer
/// counts as the argument list.
fn new_operands(source: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    let mut operands = split_placement(source, id).1.to_vec();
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
    let (placement, written) = if new {
        split_placement(pattern, pat_id)
    } else {
        (&[][..], pattern.child_ids(pat_id))
    };
    let Some((&callee, args)) = written.split_first() else {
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
    let mut steps = Vec::new();
    // A rule's placement arguments need the code to have some; one without ignores the code's.
    if !placement.is_empty() {
        let found = split_placement(source, src_id).0;
        if found.is_empty() {
            return Shape::Mismatch;
        }
        steps.push(Step::List {
            keyed: Vec::new(),
            ordered: Cow::Borrowed(placement),
            sources: Cow::Borrowed(found),
            gap: Gap::Arguments,
            open: false,
        });
    }
    steps.push(Step::Node(callee, src_callee));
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

/// Rule arguments are taken in turn, each from what the call has left: a keyword argument
/// by name wherever it is, a positional one first in line, `...` any number from the front.
/// Without a last `...` nothing may remain.
fn align_arguments<'a>(
    pattern: &'a NormalizedAst,
    args: &'a [AstNodeId],
    sources: &'a [AstNodeId],
    steps: &mut Vec<Step<'a>>,
) {
    let is_keyword = |&a: &AstNodeId| pattern.node(a).kind == AstNodeKind::KeywordArg;
    steps.push(if args.iter().any(is_keyword) {
        Step::Arguments(args, sources)
    } else {
        ordered(args, sources, Gap::Arguments)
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

/// Whether a pattern can match the node on its own: no scope, no operator, not the `a::b` in
/// `a::b::c`, which names something else, and no part of the type in Go's `var x T = v`.
pub(crate) fn is_searched(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let kind = |id| ast.node(id).kind;
    let is_name = |id| kind(id) == AstNodeKind::Attribute && ast.op_text(id) == "::";
    let parent = ast.node(id).parent;
    match (kind(id), ast.language) {
        (AstNodeKind::Module | AstNodeKind::Block | AstNodeKind::Operator, _) => false,
        (_, LanguageId::Cpp) => !(is_name(id) && parent.is_some_and(is_name)),
        (_, LanguageId::Go) => !is_in_declared_type(ast, id),
        _ => true,
    }
}

/// The length of an array in the type is an expression, and no part of it here.
fn is_in_declared_type(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::{Attribute, Container, Parameter, Parameters};
    let mut inner = id;
    while let Some(outer) = ast.node(inner).parent {
        let is_array = detail_is(ast, outer, ContainerKind::PunctuatedType(TypeForm::Array));
        if is_array && ast.child_ids(outer).first() == Some(&inner) {
            return false;
        }
        match ast.node(outer).kind {
            // What a type can consist of.
            Attribute | Container | Parameter | Parameters => inner = outer,
            AstNodeKind::Assign => {
                return matches!(*ast.child_ids(outer), [_, written, _] if written == inner);
            }
            _ => return false,
        }
    }
    false
}

/// Whether a pattern may match the code at `id` as a whole. A pattern that is one name, literal or
/// metavariable matches only code that stands for a value; any other pattern matches anywhere.
pub(crate) fn may_start_at(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    id: AstNodeId,
) -> bool {
    let one_word = match pattern.node(pat_id).kind {
        AstNodeKind::Identifier => true,
        AstNodeKind::Literal => !is_ellipsis_literal(pattern, pat_id),
        AstNodeKind::Hole { kind, .. } => {
            matches!(kind, HoleKind::Metavariable | HoleKind::StringContent)
        }
        _ => false,
    };
    !one_word || stands_for_value(source, id)
}

/// Whether the code at `id` stands for a value: it is read, or an assignment or a declaration
/// gives it one. A member name, a parameter, a type or the name of a function does not, and
/// neither does anything in an import, a label or a preprocessor line.
fn stands_for_value(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::*;
    // Only a name, a literal and the nodes that can consist of one can be other than a value.
    if !matches!(
        ast.node(id).kind,
        Identifier
            | Literal
            | Parameter
            | Lambda
            | Import
            | Container
            | PreprocDirective
            | Opaque(_)
    ) {
        return true;
    }
    match ast.language {
        LanguageId::Python => is_python_value(ast, id),
        LanguageId::Go => is_go_value(ast, id),
        LanguageId::C | LanguageId::Cpp => is_c_value(ast, id),
    }
}

/// What holds in every language, where the rules of the one have nothing to say.
fn is_value_by_common_rules(ast: &NormalizedAst, parent: AstNodeId, id: AstNodeId) -> bool {
    use AstNodeKind::*;
    let first = is_first(ast, parent, id);
    match ast.node(parent).kind {
        // `goto a`, `break a`, `global a`
        ControlJump | Goto => false,
        // `a: int` gives no value.
        Assign => {
            !(first
                && matches!(ast.child_ids(parent), [_, annotation]
                    if written_before(ast, *annotation).ends_with(':')))
        }
        // The `a` in Python's `case a.b`. An `import` has modules, not values.
        Import => {
            let case = |kind| matches!(kind, Opaque(_));
            first && ast.child_ids(parent).len() > 1 && parent_is(ast, parent, case)
        }
        // `a:`, `f(a=1)`, `class a`, `(a)x`
        Label | LabeledStmt | KeywordArg | ClassDef | Cast => !first,
        // The name and the result type of `int a()`.
        FunctionDef => ast.node(id).kind != Identifier,
        // The object of `a.b`, and the `b` of C++'s `a.*b`. Neither part of `a::b` is a value.
        Attribute => {
            let before = written_before(ast, id);
            let pointed_at = before.ends_with(".*") || before.ends_with("->*");
            first && ast.op_text(parent) != "::" || pointed_at
        }
        _ => true,
    }
}

fn is_python_value(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::*;
    let kind = ast.node(id).kind;
    // `case a`, and the parameters of a `lambda`, lowered like a `lambda` of their own.
    if is_case_binding(ast, id) || kind == Lambda && !is_lambda_itself(ast, id) {
        return false;
    }
    let Some(parent) = ast.node(id).parent else {
        return true;
    };
    let first = is_first(ast, parent, id);
    match ast.node(parent).kind {
        // `def f(a)`
        Parameters => false,
        // `def f(x=a)`, `def f(x: a)`. `*a, b = x` is lowered like a parameter.
        Parameter => {
            written_before(ast, id).ends_with(['=', ':']) || !is_python_parameter(ast, parent)
        }
        // `lambda a: x`
        Lambda => !is_python_parameter(ast, id),
        // `case *a`, `case C(a=1)`, and the names that `def f[a]` and `type a = int` declare.
        Opaque(_) => {
            let owner = |kind| matches!(kind, FunctionDef | ClassDef);
            let type_parameters = parent_is(ast, parent, owner);
            // `def f(*args: *a)` unpacks a value.
            let captured = parent_is(ast, parent, |kind| matches!(kind, Opaque(_)));
            !(captured && written_before(ast, id).ends_with('*')
                || written_after(ast, id).starts_with('=')
                || detail_is(ast, id, ContainerKind::Other) && type_parameters)
        }
        Container => match container_kind(ast, parent) {
            // `as a` gives a value in a `with`, and not in an `except` or a `case`.
            Some(ContainerKind::AsPattern) => first || parent_is(ast, parent, |kind| kind == With),
            // The `a` of `as a`, and of an annotation: as where the whole stands.
            Some(ContainerKind::AsTarget | ContainerKind::Other) => stands_for_value(ast, parent),
            _ => true,
        },
        _ => is_value_by_common_rules(ast, parent, id),
    }
}

fn is_go_value(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::*;
    let kind = ast.node(id).kind;
    let Some(parent) = ast.node(id).parent else {
        return true;
    };
    // `T{a: 1}` names a member; `"a": 1` and `{1}: 2` are entries of a map.
    if is_member_key(ast, id) || is_member_key(ast, parent) {
        let written = ast
            .child_ids(id)
            .first()
            .map_or(kind, |&c| ast.node(c).kind);
        return written == Literal || detail_is(ast, id, ContainerKind::List);
    }
    let first = is_first(ast, parent, id);
    let name = kind == Identifier;
    match ast.node(parent).kind {
        // `func f(a T) (b U)`
        Parameters | Parameter => false,
        // `var a T` (`var a = 1` is an assignment), the result of `func() a {}`, and `case a:`
        // of a type switch; the values of another `case` are in a list.
        Declaration | Lambda | Case => !name,
        Container => match container_kind(ast, parent) {
            // `x.(a)`
            Some(ContainerKind::TypeAssertion) => first,
            // `[]a`, `*a`, `map[a]b`; the length in `[a]int` is a value.
            Some(ContainerKind::PunctuatedType(form)) => !name || form == TypeForm::Array && first,
            // The type and the braces of `a{...}`.
            Some(ContainerKind::List) => {
                ast.child_ids(parent).len() != 2 || ast.node_text(parent).starts_with('{')
            }
            // Fields, methods and types, but for a name alone, which is embedded. The header of
            // a `for` is kept as such a container too.
            Some(ContainerKind::Other) => {
                !name
                    || ast.child_ids(parent).len() == 1
                    || starts_with_keyword(ast.node_text(parent), "interface")
                    || parent_is(ast, parent, |kind| kind == Loop)
                    || is_in_doubled_index(ast, parent, id)
            }
            _ => true,
        },
        _ => is_value_by_common_rules(ast, parent, id),
    }
}

fn is_c_value(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use AstNodeKind::*;
    let kind = ast.node(id).kind;
    // `*p`, `p[3]` and `(*p)(int)` declare `p` where all of it is declared.
    let id = whole_declarator(ast, id);
    let Some(parent) = ast.node(id).parent else {
        return true;
    };
    // `.a = 1`
    if is_member_key(ast, id) {
        return false;
    }
    let first = is_first(ast, parent, id);
    match ast.node(parent).kind {
        // `#define a`, `#ifdef a`. Code that the parser could not place may follow the condition.
        PreprocDirective => {
            !first && kind != PreprocDirective && ast.node_text(parent).starts_with('#')
        }
        // `int f(a x);`, but `Z z(a);` constructs.
        Parameters => is_constructor_arguments(ast, parent),
        // `int x = a` among parameters.
        Parameter => {
            let constructs = |list| is_constructor_arguments(ast, list);
            written_before(ast, id).ends_with('=')
                || ast.node(parent).parent.is_some_and(constructs)
        }
        // `int a;`, but not `if (T *a = f())`.
        Declaration => {
            !(kind == Identifier || is_declarator(ast, id))
                || written_after(ast, id).starts_with(['=', '{'])
        }
        // `int *a(void)`: the name, with what stands around it.
        FunctionDef => kind != Identifier,
        // `Z a(x);` declares `a`; `Z` is its type.
        AmbiguousDeclOrCtor => ast.node(id).kind != Identifier,
        // The type in `for (a x : y)`.
        Loop => {
            let header = ast
                .child_ids(parent)
                .split_last()
                .map_or(&[][..], |(_, h)| h);
            !(first && is_range_for(ast, header))
        }
        // The type in `new a`.
        Call => {
            !(is_new_expression(ast, parent) && split_placement(ast, parent).1.first() == Some(&id))
        }
        Container => match container_kind(ast, parent) {
            // A member of a struct or class is a value where it is given one, as in `int a = 1;`.
            Some(ContainerKind::StructField) => {
                !(kind == Identifier || is_declarator(ast, id))
                    || written_before(ast, id).ends_with('=')
                    || written_after(ast, id).starts_with(['=', '{', ':'])
            }
            Some(ContainerKind::Other) => is_value_in_c_container(ast, parent, id),
            _ => true,
        },
        _ => is_value_by_common_rules(ast, parent, id),
    }
}

fn is_first(ast: &NormalizedAst, parent: AstNodeId, id: AstNodeId) -> bool {
    ast.child_ids(parent).first() == Some(&id)
}

fn parent_is(ast: &NormalizedAst, id: AstNodeId, is: impl Fn(AstNodeKind) -> bool) -> bool {
    let parent = ast.node(id).parent;
    parent.is_some_and(|parent| is(ast.node(parent).kind))
}

fn container_kind(ast: &NormalizedAst, id: AstNodeId) -> Option<ContainerKind> {
    match ast.node(id).detail {
        AstNodeDetail::Container(kind) => Some(kind),
        _ => None,
    }
}

/// Go's `m[i.x][k]` may be read as a type argument. Whether `id` is the `m` or the `i` there.
fn is_in_doubled_index(ast: &NormalizedAst, parent: AstNodeId, id: AstNodeId) -> bool {
    let after = ByteSpan::new(ast.node(id).span.end, ast.node(parent).span.end);
    ast.slice(after).starts_with(['[', '.'])
        && std::iter::successors(Some(parent), |&id| ast.node(id).parent)
            .find(|&id| !detail_is(ast, id, ContainerKind::Other))
            .is_some_and(|id| ast.node(id).kind == AstNodeKind::AmbiguousCallOrCast)
}

/// The C lowerer keeps types, namespaces, enumerators and much else as containers, which differ
/// only in what is written.
fn is_value_in_c_container(ast: &NormalizedAst, container: AstNodeId, id: AstNodeId) -> bool {
    const NAMING: [&str; 12] = [
        "struct",
        "union",
        "enum",
        "class",
        "typedef",
        "using",
        "namespace",
        "typename",
        "friend",
        "operator",
        "template",
        "->",
    ];
    let text = ast.node_text(container);
    // A base class, a captured variable and an enumerator.
    let listed = ast.node(container).parent.is_some_and(|outer| {
        matches!(
            ast.node(outer).kind,
            AstNodeKind::ClassDef | AstNodeKind::Lambda
        ) || starts_with_keyword(ast.node_text(outer), "enum")
    });
    if listed || NAMING.iter().any(|word| starts_with_keyword(text, word)) {
        return false;
    }
    match ast.child_ids(container) {
        // `a` in `(a)y` stands where the type does, and in `new int[a]` where `[a]` does.
        [_] => stands_for_value(ast, container),
        // The type in `a *` and `a{1}`, and the member in `: a(1)`, but not the condition in
        // `static_assert(a, "")`.
        [first, ..] => *first != id || starts_with_keyword(text, "static_assert"),
        [] => true,
    }
}

fn is_declarator(ast: &NormalizedAst, id: AstNodeId) -> bool {
    use ContainerKind::{DeclArray, DeclFn, DeclParen, DeclPointer};
    matches!(
        ast.node(id).detail,
        AstNodeDetail::Container(DeclPointer | DeclArray | DeclFn | DeclParen)
    )
}

/// The outermost declarator that declares `id`, or `id` itself.
fn whole_declarator(ast: &NormalizedAst, mut id: AstNodeId) -> AstNodeId {
    while let Some(outer) = ast.node(id).parent
        && is_declarator(ast, outer)
    {
        let children = ast.child_ids(outer);
        // `*const p` has its name last; `int[n]` without a name has only a length.
        let name = match ast.node(outer).detail {
            AstNodeDetail::Container(ContainerKind::DeclPointer) => children.last(),
            _ => children
                .first()
                .filter(|_| !ast.node_text(outer).starts_with('[')),
        };
        if name != Some(&id) {
            break;
        }
        id = outer;
    }
    id
}

/// What is written in front of `id` within its parent, without the spaces and opening
/// parentheses at the end.
fn written_before(ast: &NormalizedAst, id: AstNodeId) -> &str {
    let node = ast.node(id);
    let from = node
        .parent
        .map_or(node.span.start, |p| ast.node(p).span.start);
    ast.slice(ByteSpan::new(from, node.span.start))
        .trim_end_matches(|c: char| c.is_whitespace() || c == '(')
}

/// What is written after `id` within its parent, without the spaces in front.
fn written_after(ast: &NormalizedAst, id: AstNodeId) -> &str {
    let node = ast.node(id);
    let to = node.parent.map_or(node.span.end, |p| ast.node(p).span.end);
    ast.slice(ByteSpan::new(node.span.end, to)).trim_start()
}

/// Whether `id` is the key or the designator of an entry in Go or C.
fn is_member_key(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).parent.is_some_and(|entry| {
        detail_is(ast, entry, ContainerKind::Pair) && ast.child_ids(entry).last() != Some(&id)
    })
}

/// Whether these are the arguments in `Z z(a)`, which is lowered like a prototype.
fn is_constructor_arguments(ast: &NormalizedAst, list: AstNodeId) -> bool {
    ast.node(list)
        .parent
        .and_then(|declarator| ast.node(declarator).parent)
        .is_some_and(|p| ast.node(p).kind == AstNodeKind::AmbiguousDeclOrCtor)
}

/// `a` in Python's `case a`, which binds the name, unlike `case a.b`.
fn is_case_binding(ast: &NormalizedAst, id: AstNodeId) -> bool {
    match (ast.node(id).kind, ast.child_ids(id)) {
        (AstNodeKind::Import, [_]) => true,
        (AstNodeKind::Opaque(_), [only]) => is_case_binding(ast, *only),
        _ => false,
    }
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
                // The signature compares a trailing return type.
                && !text.starts_with("->")
        })
        .collect()
}

/// Whether a C++ identifier with template arguments, which the lowering keeps as one leaf.
pub(crate) fn is_template_name(ast: &NormalizedAst, text: &str) -> bool {
    ast.language == LanguageId::Cpp && text.contains('<') && !text.starts_with("operator")
}

/// The name of `name<arguments>`.
pub(crate) fn template_base(text: &str) -> &str {
    text.split('<').next().unwrap_or(text).trim_end()
}

/// The name the pattern parser wrote in place of each metavariable or `...`.
pub(crate) fn hole_names(pattern: &ParsedPattern) -> impl Iterator<Item = (&str, &PatternHole)> {
    pattern
        .holes
        .iter()
        .map(|hole| (pattern.ast.slice(hole.rewritten_span), hole))
}

pub(crate) fn tokens(text: &str) -> Vec<&str> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let end = if is_word(first) {
            rest.find(|c| !is_word(c)).unwrap_or(rest.len())
        } else if rest.starts_with("::") {
            2
        } else {
            first.len_utf8()
        };
        out.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    out
}

/// Whether `found` can be one template argument or name: brackets paired, no comma outside them.
fn is_one_argument(found: &[&str]) -> bool {
    let mut depth = 0usize;
    for &token in found {
        match token {
            "<" | "(" | "[" => depth += 1,
            ">" | ")" | "]" => match depth.checked_sub(1) {
                Some(less) => depth = less,
                None => return false,
            },
            "," if depth == 0 => return false,
            _ => {}
        }
    }
    depth == 0
}

fn tokens_match(wanted: &[&str], found: &[&str], holes: &[String]) -> bool {
    match wanted.split_first() {
        None => found.is_empty(),
        Some((first, rest)) if holes.iter().any(|hole| hole == first) => (1..=found.len())
            .any(|end| is_one_argument(&found[..end]) && tokens_match(rest, &found[end..], holes)),
        Some((first, rest)) => {
            found.first() == Some(first) && tokens_match(rest, &found[1..], holes)
        }
    }
}

/// Whether two names with template arguments agree in the arguments.
pub(crate) fn template_matches(wanted: &str, found: &str, holes: &[String]) -> bool {
    let arguments = |text: &str| text.find('<').map(|at| text[at..].to_string());
    match (arguments(wanted), arguments(found)) {
        (Some(wanted), Some(found)) => tokens_match(&tokens(&wanted), &tokens(&found), holes),
        _ => false,
    }
}

/// Whether two identifiers are the same name. In C++ a rule name without template arguments
/// matches any, and a metavariable among them stands for one of them.
pub(crate) fn identifiers_match(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
    holes: &[String],
) -> bool {
    let (wanted, found) = (pattern.node_text(pat_id), source.node_text(src_id));
    if wanted == found {
        return true;
    }
    if is_template_name(pattern, wanted) {
        tokens_match(&tokens(wanted), &tokens(found), holes)
    } else {
        is_template_name(source, found) && template_base(found) == wanted
    }
}

/// A `...` does not look inside the `else` of a loop.
pub(crate) fn is_loop_else(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    ast.language == LanguageId::Python
        && node.detail == AstNodeDetail::Clause(ClauseKind::Else)
        && node
            .parent
            .is_some_and(|p| ast.node(p).kind == AstNodeKind::Loop)
}

/// What a node writes around its children, which tells `a[:n]` from `a[n:]`, `yield` from
/// `yield from`, and one format spec, f-string text or comprehension bracket from another.
pub(crate) fn written_around_children(ast: &NormalizedAst, id: AstNodeId) -> String {
    let node = ast.node(id);
    let mut out = String::new();
    let mut at = node.span.start;
    let push = |out: &mut String, from: u32, to: u32| {
        out.extend(
            ast.slice(ByteSpan::new(from, to))
                .chars()
                .filter(|c| !c.is_whitespace()),
        );
    };
    for &child in ast.child_ids(id) {
        let span = ast.node(child).span;
        push(&mut out, at, span.start.max(at));
        out.push('\u{1}');
        at = span.end.max(at);
    }
    push(&mut out, at, node.span.end);
    match node.kind {
        // An empty step says nothing: `a[1:2:]` is `a[1:2]`.
        AstNodeKind::Slice => out.truncate(out.trim_end_matches(':').len()),
        // Quote style and the case of the prefix do not matter.
        AstNodeKind::FormatString => {
            let prefix = out.len() - out.trim_start_matches(char::is_alphabetic).len();
            out[..prefix].make_ascii_lowercase();
            out = out.replace('\'', "\"");
        }
        _ => {}
    }
    out
}

/// Whether the rule wrote `...` where it reads as Python's `Ellipsis`, as in `....close()`.
pub(crate) fn is_ellipsis_literal(pattern: &NormalizedAst, id: AstNodeId) -> bool {
    pattern.node(id).detail == AstNodeDetail::Literal(LiteralKind::Ellipsis)
}

/// Whether `left` is one more link of the chain of one operator that `chain` is, as `a + b` is of
/// `a + b + c`.
fn is_link(ast: &NormalizedAst, chain: AstNodeId, left: AstNodeId) -> bool {
    let kind = ast.node(chain).kind;
    matches!(kind, AstNodeKind::BinaryOp | AstNodeKind::BoolOp)
        && ast.node(left).kind == kind
        && ast.op_text(left) == ast.op_text(chain)
}

/// The nodes below `src_id` that a pattern `L op ...` may match as well: in both tools the `...`
/// stands for all further operands, so in `a + b + c` the pattern `a + ...` matches the whole.
/// These are the links of the chain down its left side. Where `L` is neither an operation nor a
/// metavariable, which can hold one, it matches no link, so only the lowest one is worth a try:
/// each try counts against the match budget.
pub(crate) fn shorter_chains<'a>(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> impl Iterator<Item = AstNodeId> + 'a {
    let operands = pattern.child_ids(pat_id);
    let is_open = operands.last().is_some_and(|&last| {
        is_ellipsis_literal(pattern, last)
            || matches!(
                pattern.node(last).kind,
                AstNodeKind::Hole {
                    kind: HoleKind::Ellipsis,
                    ..
                }
            )
    });
    let may_match_a_link = operands.first().is_some_and(|&first| {
        is_metavariable_hole(pattern, first)
            || matches!(
                pattern.node(first).kind,
                AstNodeKind::BinaryOp | AstNodeKind::BoolOp
            )
    });
    let left = move |&id: &AstNodeId| {
        let left = source.child_ids(id).first().copied();
        left.filter(|&left| is_link(source, id, left))
    };
    let first = left(&src_id).filter(|_| is_open);
    std::iter::successors(first, left).filter(move |id| may_match_a_link || left(id).is_none())
}

/// A sink can match a chain of one operator, as `a + b + c`, at more than one link. Both tools take
/// only the longest match as the sink, so the sinks of one rule, `specs[from..]`, that lie in a
/// longer one are dropped. The longer one checks all that they would if both are exact, or
/// neither: an exact one sees less than a shorter one that is not.
///
/// In a condition, an `and` or `or` that assigns is tested part by part, without a value for all of
/// it. So its longest link that does not assign stays, and is reported as the whole chain.
pub(crate) fn drop_shorter_sinks(ast: &NormalizedAst, specs: &mut Vec<RawSpecMatch>, from: usize) {
    let is_sink = |s: &RawSpecMatch| s.role == TaintClauseKind::Sink && s.focus.is_none();
    let mut sinks: Vec<&RawSpecMatch> = specs[from..].iter().filter(|s| is_sink(s)).collect();
    // Longest first, so that each chain is walked once, from its top.
    sinks.sort_by_key(|s| std::cmp::Reverse(s.match_span.end - s.match_span.start));
    // By node and exactness, the report span of a link that stays.
    let mut shorter: FxHashMap<(AstNodeId, bool), Option<ByteSpan>> = FxHashMap::default();
    for sink in sinks {
        let mut links = Vec::new();
        let mut chain = sink.ast_node;
        while let Some(&left) = ast.child_ids(chain).first()
            && is_link(ast, chain, left)
            && !shorter.contains_key(&(left, sink.exact))
        {
            links.push(left);
            chain = left;
        }
        let part = tested_part(ast, sink.ast_node, &links);
        for link in links {
            let stays_as = (Some(link) == part).then_some(sink.report_span);
            shorter.insert((link, sink.exact), stays_as);
        }
    }
    let mut at = 0;
    specs.retain_mut(|spec| {
        at += 1;
        if at <= from || !is_sink(spec) {
            return true;
        }
        match shorter.get(&(spec.ast_node, spec.exact)) {
            Some(&Some(report_span)) => {
                spec.report_span = report_span;
                true
            }
            link => link.is_none(),
        }
    });
}

/// The longest of the `links` of `chain`, which are in order from the top, that does not assign,
/// where `chain` is an `and` or `or` that does.
fn tested_part(ast: &NormalizedAst, chain: AstNodeId, links: &[AstNodeId]) -> Option<AstNodeId> {
    let is_boolean = matches!(ast.op_text(chain).trim(), "&&" | "||" | "and" | "or");
    if !is_boolean || links.is_empty() || !assigns(ast, chain) || assigns(ast, *links.last()?) {
        return None;
    }
    // From the bottom, so that each operand is looked at once.
    let is_free = |link: &&AstNodeId| {
        let others = ast.child_ids(**link).iter().skip(1);
        others.copied().all(|operand| !assigns(ast, operand))
    };
    links.iter().rev().take_while(is_free).last().copied()
}

/// Whether `id` or something in it assigns, which is what makes the lowering test it in parts.
fn assigns(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let mut below = vec![id];
    while let Some(id) = below.pop() {
        if matches!(
            ast.node(id).kind,
            AstNodeKind::Assign | AstNodeKind::NamedExpr
        ) {
            return true;
        }
        below.extend(ast.child_ids(id));
    }
    false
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
    match (if_parts(pattern, pk), if_parts(source, sk)) {
        (Some(rule), Some(code)) => align_if_parts(pattern, rule, source, code),
        _ => Shape::Exact,
    }
}

fn align_if_parts<'a>(
    pattern: &'a NormalizedAst,
    rule: IfParts<'a>,
    source: &'a NormalizedAst,
    code: IfParts<'a>,
) -> Shape<'a> {
    let mut steps = vec![Step::Node(rule.condition, code.condition)];
    // A rule initializer `$I` is any initializer.
    let any_init = match (rule.init, code.init) {
        ([only], [found]) => lone_hole(pattern, *only).map(|hole| (hole, *found)),
        _ => None,
    };
    if let Some((hole, found)) = any_init {
        steps.push(Step::Node(hole, found));
    } else if !rule.init.is_empty() {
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

/// Whether a rule block has a `...`, which leaves its end open.
pub(crate) fn has_statement_gap(pattern: &NormalizedAst, block: AstNodeId) -> bool {
    pattern
        .child_ids(block)
        .iter()
        .any(|&s| is_statement_gap(pattern, s))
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

/// Go declares several parameters in one list entry, `a, b int`: the name, if `id` is one.
fn go_grouped_name(ast: &NormalizedAst, id: AstNodeId) -> Option<(AstNodeId, AstNodeId)> {
    let parent = ast.node(id).parent?;
    if ast.node(parent).kind != AstNodeKind::Parameter {
        return None;
    }
    match ast.child_ids(parent) {
        [names @ .., ty] if names.len() > 1 && names.contains(&id) => Some((id, *ty)),
        _ => None,
    }
}

/// The parameters of a Go list, one per declared name.
fn go_parameters(ast: &NormalizedAst, list: AstNodeId) -> Vec<AstNodeId> {
    let mut out = Vec::new();
    for &entry in ast.child_ids(list) {
        match ast.child_ids(entry) {
            [names @ .., _]
                if names.len() > 1 && ast.node(entry).kind == AstNodeKind::Parameter =>
            {
                out.extend_from_slice(names);
            }
            _ => out.push(entry),
        }
    }
    out
}

/// Comparisons between nodes whose kinds or shapes need not agree, made before kinds are
/// compared and before expression statements are unwrapped.
pub(crate) fn align_loose<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    match pattern.language {
        LanguageId::Go => align_go_grouped(pattern, pat_id, source, src_id)
            .or_else(|| align_go_keyed_element(pattern, pat_id, source, src_id))
            .or_else(|| align_go_spec(pattern, pat_id, source, src_id))
            .or_else(|| align_go_struct(pattern, pat_id, source, src_id)),
        LanguageId::Python => align_python_parameter(pattern, pat_id, source, src_id)
            .or_else(|| align_decorator(pattern, pat_id, source, src_id))
            .or_else(|| align_elif(pattern, pat_id, source, src_id)),
        LanguageId::C | LanguageId::Cpp => align_member_prototype(pattern, pat_id, source, src_id),
    }
}

/// A rule declaring one line with `var`, `const` or `type`, which parses as a declaration of an
/// assignment, a declaration or a type.
pub(crate) fn is_go_declaration(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Go
        && ast.node(id).kind == AstNodeKind::Declaration
        && matches!(
            ast.child_ids(id),
            [only] if ast.node(*only).detail == AstNodeDetail::VarDecl
                || ast.node(*only).kind == AstNodeKind::Declaration
                || go_keyword(ast, id) == Some("type")
        )
}

/// The keyword a Go declaration is written with. It is not in the nodes: a `const` has those of a
/// `var`.
pub(crate) fn go_keyword(ast: &NormalizedAst, id: AstNodeId) -> Option<&'static str> {
    if ast.language != LanguageId::Go || ast.node(id).kind != AstNodeKind::Declaration {
        return None;
    }
    let text = ast.node_text(id);
    ["var", "const", "type"]
        .into_iter()
        .find(|keyword| starts_with_keyword(text, keyword))
}

/// `type S = T`, which has the nodes of the definition `type S T`.
pub(crate) fn is_go_alias(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    if ast.language != LanguageId::Go
        || node.kind != AstNodeKind::Container
        || node.parent.and_then(|p| go_keyword(ast, p)) != Some("type")
    {
        return false;
    }
    // Before the `=` stands the name, or the type parameters up to their `]`. After it there can be
    // a comment or a parenthesis.
    let [.., before, written] = ast.child_ids(id) else {
        return false;
    };
    let between = ByteSpan::new(ast.node(*before).span.end, ast.node(*written).span.start);
    let after_name = ast.slice(between).trim_start();
    after_name
        .trim_start_matches(']')
        .trim_start()
        .starts_with('=')
}

/// A one-name declaration rule matches each line of a grouped `var ( )`, `const ( )` or `type ( )`
/// rather than the group as a whole.
fn align_go_spec<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if !is_go_declaration(pattern, pat_id) {
        return None;
    }
    // The line, without its keyword, is what matches: `x = v` in `var x = v`.
    if go_keyword(source, src_id).is_some() {
        return Some(Shape::Mismatch);
    }
    let keyword = go_keyword(source, source.node(src_id).parent?)?;
    if go_keyword(pattern, pat_id) == Some("const") && keyword != "const" {
        return Some(Shape::Mismatch);
    }
    let line = Step::Node(pattern.child_ids(pat_id)[0], src_id);
    Some(Shape::Steps(vec![line]))
}

/// Whether two nodes of one kind are written alike. An assignment of a Go rule that writes one name
/// also matches `var x = v` and `const x = v`.
pub(crate) fn details_agree(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> bool {
    let (wanted, found) = (pattern.node(pat_id), source.node(src_id));
    let writes_one_name = || {
        let name = pattern.child_ids(pat_id).first();
        name.is_some_and(|&name| only_entry(pattern, name).is_some())
    };
    let is_declared_assignment = pattern.language == LanguageId::Go
        && wanted.kind == AstNodeKind::Assign
        && wanted.detail == AstNodeDetail::None
        && found.detail == AstNodeDetail::VarDecl
        && writes_one_name();
    wanted.detail == found.detail || is_declared_assignment
}

/// The names or values of a Go assignment: those of its list, or the one there is.
fn entries(ast: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    match detail_is(ast, id, ContainerKind::Tuple) {
        true => ast.child_ids(id).to_vec(),
        false => vec![id],
    }
}

fn only_entry(ast: &NormalizedAst, id: AstNodeId) -> Option<AstNodeId> {
    match entries(ast, id)[..] {
        [only] => Some(only),
        _ => None,
    }
}

/// Each name of `var a, b = f(), g()` is a definition of its own. The type, if the rule writes
/// none, is left out.
fn align_go_definitions<'a>(
    pattern: &NormalizedAst,
    pk: &[AstNodeId],
    source: &NormalizedAst,
    sk: &[AstNodeId],
    declares: bool,
) -> Shape<'a> {
    let (&[name, .., value], &[names, .., values]) = (pk, sk) else {
        return Shape::Exact;
    };
    let types = match (pk, sk) {
        ([_, wanted, _], [_, found, _]) => Some((*wanted, *found)),
        ([_, _, _], _) => return Shape::Mismatch,
        _ => None,
    };
    let (name, value, definitions) = match (only_entry(pattern, name), only_entry(pattern, value)) {
        (Some(name), Some(value)) => {
            let each_name = entries(source, names);
            let each_value = entries(source, values);
            // A list is empty where the limit for the nodes of a file cut it off.
            let definitions = match (&each_name[..], &each_value[..]) {
                (&[name], &[value, ..]) | (&[name, ..], &[value]) => vec![(name, value)],
                // `var a, b = f(), g()`: a rule with `var` takes the names and the values as
                // lists.
                _ if declares => vec![(names, values)],
                // Without `var` it is left out: a match is the whole line, so a source or a
                // sanitizer of one pair would act on the other.
                _ => Vec::new(),
            };
            (name, value, definitions)
        }
        _ => (name, value, vec![(names, values)]),
    };
    let steps = definitions.into_iter().map(|(found_name, found_value)| {
        let mut steps = vec![Step::Node(name, found_name)];
        steps.extend(types.map(|(wanted, found)| Step::Node(wanted, found)));
        steps.push(Step::Node(value, found_value));
        steps
    });
    Shape::Any(steps.collect())
}

/// `var $X T` matches each name of `var a, b T`.
fn align_go_names<'a>(pk: &[AstNodeId], source: &NormalizedAst, sk: &[AstNodeId]) -> Shape<'a> {
    let (&[name, wanted_type], Some((&found_type, names))) = (pk, sk.split_last()) else {
        return Shape::Exact;
    };
    let is_name = |&id: &AstNodeId| source.node(id).kind == AstNodeKind::Identifier;
    if names.len() < 2 || !names.iter().all(is_name) {
        return Shape::Exact;
    }
    let steps = names.iter().map(|&found| {
        let written_type = Step::Node(wanted_type, found_type);
        vec![Step::Node(name, found), written_type]
    });
    Shape::Any(steps.collect())
}

/// The fields a rule writes are found among those of the struct, in any order.
fn align_go_struct<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    // Every case below is a container; this is asked at each comparison.
    if pattern.node(pat_id).kind != AstNodeKind::Container {
        return None;
    }
    // `type $T struct` is a definition; an alias is not one.
    if is_go_alias(pattern, pat_id) != is_go_alias(source, src_id) {
        return Some(Shape::Mismatch);
    }
    let (pk, sk) = (pattern.child_ids(pat_id), source.child_ids(src_id));
    if is_go_field_list(pattern, pat_id) {
        if !is_go_field_list(source, src_id) {
            return Some(Shape::Mismatch);
        }
        let is_dots = |field| matches!(pattern.child_ids(field), [only] if is_gap(pattern, *only, Gap::Elements));
        return Some(Shape::Steps(vec![Step::List {
            keyed: pk
                .iter()
                .copied()
                .filter(|&field| !is_dots(field))
                .collect(),
            ordered: Cow::Borrowed(&[]),
            sources: Cow::Borrowed(sk),
            gap: Gap::Elements,
            open: true,
        }]));
    }
    // The type parameters of `type E[T any] struct` need not be written.
    if let (&[name, body], &[source_name, _, source_body]) = (pk, sk)
        && starts_with_keyword(pattern.node_text(body), "struct")
        && starts_with_keyword(source.node_text(source_body), "struct")
    {
        let body = Step::Node(body, source_body);
        return Some(Shape::Steps(vec![Step::Node(name, source_name), body]));
    }
    if !is_go_field_list(pattern, pattern.node(pat_id).parent?) {
        return None;
    }
    // A field is its names, its type and its tag.
    let split = |ast: &NormalizedAst, kids: &'a [AstNodeId]| {
        let is_tag = |&id: &AstNodeId| {
            kids.len() > 1 && ast.node(id).detail == AstNodeDetail::Literal(LiteralKind::String)
        };
        let tag = kids.last().copied().filter(is_tag);
        let typed = &kids[..kids.len() - usize::from(tag.is_some())];
        typed
            .split_last()
            .map(|(&type_, names)| (names, type_, tag))
    };
    let (names, wanted_type, wanted_tag) = split(pattern, pk)?;
    let Some((source_names, found_type, found_tag)) = split(source, sk) else {
        return Some(Shape::Mismatch);
    };
    if wanted_tag.is_some() && found_tag.is_none() {
        return Some(Shape::Mismatch);
    }
    let rest = || {
        let tags = wanted_tag.zip(found_tag);
        let tags = tags.map(|(wanted, found)| Step::Node(wanted, found));
        std::iter::once(Step::Node(wanted_type, found_type)).chain(tags)
    };
    Some(match (names, source_names) {
        // Any of the names of `a, b int`.
        (&[name], _) => {
            let with = |&found| std::iter::once(Step::Name(name, found)).chain(rest());
            Shape::Any(source_names.iter().map(|n| with(n).collect()).collect())
        }
        _ if names.len() == source_names.len() => {
            let named = names
                .iter()
                .zip(source_names)
                .map(|(&n, &f)| Step::Name(n, f));
            Shape::Steps(named.chain(rest()).collect())
        }
        _ => Shape::Mismatch,
    })
}

/// As in Semgrep, a sequence does not start in a package-level declaration of several names and run
/// on past it. One that starts with `x = v`, without a keyword, does not start at package level at
/// all: each `var` there would begin a walk over the rest of the file, and a dozen of them reach the
/// limit for matching before the functions are looked at.
fn starts_in_package_group(
    pattern: &NormalizedAst,
    pat_stmt: AstNodeId,
    source: &NormalizedAst,
    src_stmt: AstNodeId,
) -> bool {
    let several_names = |&line: &AstNodeId| match (source.node(line).kind, source.child_ids(line)) {
        (AstNodeKind::Assign, [names, ..]) => entries(source, *names).len() > 1,
        (AstNodeKind::Declaration, kids) => kids.len() > 2,
        _ => false,
    };
    let lines = source.child_ids(src_stmt);
    let is_top = (source.node(src_stmt).parent)
        .is_some_and(|parent| source.node(parent).kind == AstNodeKind::Module);
    let starts = (pattern.node(pat_stmt).parent)
        .is_some_and(|parent| pattern.child_ids(parent).first() == Some(&pat_stmt));
    let without_keyword = go_keyword(pattern, pat_stmt).is_none();
    is_top && starts && (without_keyword || lines.len() > 1 || lines.iter().any(several_names))
}

/// A Go `struct { ... }`, which only its text tells from other containers.
pub(crate) fn is_go_struct(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Go
        && ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ast.child_ids(id).len() == 1
        && starts_with_keyword(ast.node_text(id), "struct")
}

/// The list between the braces of a Go struct type, the one child of `struct`.
fn is_go_field_list(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
        && ast.node(id).parent.is_some_and(|p| is_go_struct(ast, p))
}

/// A prototype also matches a member function declared in a class, unless it is pure virtual.
fn align_member_prototype<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if !is_prototype(pattern, pat_id) || !detail_is(source, src_id, ContainerKind::StructField) {
        return None;
    }
    let (_, declarators) = split_declaration(source, source.child_ids(src_id));
    Some(
        if declarators.len() == 1 && is_prototype_like(source, declarators[0]) {
            align_c_declaration(pattern, pat_id, source, src_id)
        } else {
            Shape::Mismatch
        },
    )
}

fn is_prototype_like(ast: &NormalizedAst, declarator: AstNodeId) -> bool {
    peel(ast, declarator)
        .1
        .is_some_and(|d| detail_is(ast, d, ContainerKind::DeclFn))
}

/// A lambda matches whatever it captures and whether or not it is `mutable`; its parameters
/// and whether it writes a return type must agree.
fn align_cpp_lambda<'a>(
    pattern: &'a NormalizedAst,
    pk: &'a [AstNodeId],
    source: &'a NormalizedAst,
    sk: &'a [AstNodeId],
) -> Shape<'a> {
    /// The parameter list, the return type and the body.
    fn parts(
        ast: &NormalizedAst,
        children: &[AstNodeId],
    ) -> Option<(Option<AstNodeId>, Option<AstNodeId>, AstNodeId)> {
        let &body = children.last()?;
        let declarator = children
            .iter()
            .copied()
            .find(|&c| detail_is(ast, c, ContainerKind::DeclFn));
        let parameters = declarator.and_then(|d| {
            ast.child_ids(d)
                .iter()
                .copied()
                .find(|&c| ast.node(c).kind == AstNodeKind::Parameters)
        });
        let result = declarator.and_then(|d| trailing_return(ast, d));
        Some((parameters, result, body))
    }
    let (Some((parameters, result, body)), Some((found, found_result, found_body))) =
        (parts(pattern, pk), parts(source, sk))
    else {
        return Shape::Exact;
    };
    let mut steps = match (result, found_result) {
        (Some(wanted), Some(written)) => {
            match match_type(
                pattern,
                &trailing_type(pattern, wanted),
                source,
                &trailing_type(source, written),
                |_| false,
            ) {
                Some(steps) => steps,
                None => return Shape::Mismatch,
            }
        }
        (None, None) => Vec::new(),
        // `-> $T` also matches a lambda that leaves its return type to be deduced.
        (Some(wanted), None)
            if matches!(pattern.child_ids(wanted), [only]
                if is_metavariable_hole(pattern, *only)) =>
        {
            Vec::new()
        }
        _ => return Shape::Mismatch,
    };
    steps.push(Step::List {
        keyed: Vec::new(),
        ordered: Cow::Borrowed(parameters.map_or(&[][..], |p| pattern.child_ids(p))),
        sources: Cow::Borrowed(found.map_or(&[][..], |p| source.child_ids(p))),
        gap: Gap::Parameters,
        open: false,
    });
    steps.push(Step::Node(body, found_body));
    Shape::Steps(steps)
}

/// Whether a `for` header is `declaration : range`.
fn is_range_for(ast: &NormalizedAst, header: &[AstNodeId]) -> bool {
    matches!(header, [.., declarator, range] if ast
        .slice(ByteSpan::new(ast.node(*declarator).span.end, ast.node(*range).span.start))
        .trim()
        == ":")
}

/// A range `for` and a three-part one are different statements.
fn align_c_loop<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (Some((&body, header)), Some((&found_body, found))) = (pk.split_last(), sk.split_last())
    else {
        return Shape::Exact;
    };
    if is_range_for(pattern, header) != is_range_for(source, found) {
        return Shape::Mismatch;
    }
    if is_range_for(pattern, header) {
        let (Some((&range, declaration)), Some((&found_range, found_declaration))) =
            (header.split_last(), found.split_last())
        else {
            return Shape::Exact;
        };
        let (before, names) = split_declaration(pattern, declaration);
        let (found_before, found_names) = split_declaration(source, found_declaration);
        let Some(mut steps) = match_declarator(
            pattern,
            &before,
            names.first().copied(),
            source,
            &found_before,
            found_names.first().copied(),
            |_| false,
        ) else {
            return Shape::Mismatch;
        };
        steps.push(Step::Node(range, found_range));
        steps.push(Step::Node(body, found_body));
        return Shape::Steps(steps);
    }
    // A metavariable in place of a part does not stand for a declaration.
    let declares = |(&p, &s): (&AstNodeId, &AstNodeId)| {
        is_metavariable_hole(pattern, p)
            && matches!(
                source.node(s).kind,
                AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
            )
    };
    if header.iter().zip(found).any(declares) {
        return Shape::Mismatch;
    }
    Shape::Exact
}

/// Compares two Go parameters when either of them shares its type with other names.
fn align_go_grouped<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    let grouped = go_grouped_name(pattern, pat_id);
    let found = go_grouped_name(source, src_id);
    if grouped.is_none() && found.is_none() {
        return None;
    }
    let parts = |ast: &NormalizedAst, id: AstNodeId| match ast.child_ids(id) {
        [name, ty] if ast.node(id).kind == AstNodeKind::Parameter => Some((*name, *ty)),
        _ => None,
    };
    // Anything but a parameter in the rule, such as a lone `$X`, matches as usual.
    let (name, ty) = grouped.or_else(|| parts(pattern, pat_id))?;
    Some(match found.or_else(|| parts(source, src_id)) {
        Some((found_name, found_ty)) => {
            Shape::Steps(vec![Step::Name(name, found_name), Step::Node(ty, found_ty)])
        }
        None => Shape::Mismatch,
    })
}

/// An entry of a Python `def` or `lambda` parameter list.
struct PythonParameter {
    /// `""`, `"*"` or `"**"`.
    splat: &'static str,
    name: AstNodeId,
    annotation: Option<AstNodeId>,
    default: Option<AstNodeId>,
}

/// `None` for the separators `*` and `/`.
fn python_parameter(ast: &NormalizedAst, id: AstNodeId) -> Option<PythonParameter> {
    let children = ast.child_ids(id);
    let plain = |splat, name| PythonParameter {
        splat,
        name,
        annotation: None,
        default: None,
    };
    if ast.node(id).kind != AstNodeKind::Parameter {
        return Some(plain("", id));
    }
    let &first = children.first()?;
    // A typed `*a: T` wraps the splat.
    let mut out = if ast.node(first).kind == AstNodeKind::Parameter {
        python_parameter(ast, first)?
    } else {
        let text = ast.node_text(id);
        let splat = if text.starts_with("**") {
            "**"
        } else if text.starts_with('*') {
            "*"
        } else {
            ""
        };
        plain(splat, first)
    };
    for &child in &children[1..] {
        if detail_is(ast, child, ContainerKind::Other) {
            out.annotation = Some(child);
        } else {
            out.default = Some(child);
        }
    }
    Some(out)
}

fn is_lambda_itself(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node_text(id).starts_with("lambda")
}

/// Whether `id` is listed in the parameters of a `def` or a `lambda`.
fn is_python_parameter(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).parent.is_some_and(|list| {
        match ast.node(list).kind {
            AstNodeKind::Parameters => true,
            // A lambda's parameter list is lowered as a `Lambda` of its own.
            AstNodeKind::Lambda => !is_lambda_itself(ast, list),
            _ => false,
        }
    })
}

/// A rule parameter requires the annotation and default it writes and allows others, and its
/// metavariable stands for the name.
fn align_python_parameter<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if !is_python_parameter(pattern, pat_id) || !is_python_parameter(source, src_id) {
        return None;
    }
    let wanted = python_parameter(pattern, pat_id)?;
    let Some(found) = python_parameter(source, src_id) else {
        return Some(Shape::Mismatch);
    };
    if wanted.splat != found.splat {
        return Some(Shape::Mismatch);
    }
    let mut steps = vec![Step::Name(wanted.name, found.name)];
    for (wanted, found) in [
        (wanted.annotation, found.annotation),
        (wanted.default, found.default),
    ] {
        match (wanted, found) {
            (Some(wanted), Some(found)) => steps.push(Step::Node(wanted, found)),
            (Some(_), None) => return Some(Shape::Mismatch),
            (None, _) => {}
        }
    }
    Some(Shape::Steps(steps))
}

/// `@x` is `@x()`.
fn align_decorator<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if !is_decorator(pattern, pat_id) || !is_decorator(source, src_id) {
        return None;
    }
    fn parts(ast: &NormalizedAst, decorator: AstNodeId) -> Option<(AstNodeId, &[AstNodeId])> {
        let &expression = ast.child_ids(decorator).first()?;
        match ast.node(expression).kind {
            AstNodeKind::Call => {
                let (&callee, args) = ast.child_ids(expression).split_first()?;
                Some((callee, args))
            }
            _ => Some((expression, &[])),
        }
    }
    let ((callee, args), (found, found_args)) = (parts(pattern, pat_id)?, parts(source, src_id)?);
    let mut steps = vec![Step::Node(callee, found)];
    align_arguments(pattern, args, found_args, &mut steps);
    Some(Shape::Steps(steps))
}

pub(crate) fn is_decorator(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Decorator
}

fn is_elif(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Clause(ClauseKind::Elif)
}

/// An `elif` is matched as an `if` whose `else` part is the clauses after it.
fn align_elif<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if pattern.node(pat_id).kind != AstNodeKind::If || !is_elif(source, src_id) {
        return None;
    }
    let siblings = source.child_ids(source.node(src_id).parent?);
    let at = siblings.iter().position(|&c| c == src_id)?;
    let &[condition, then] = source.child_ids(src_id) else {
        return Some(Shape::Mismatch);
    };
    let code = IfParts {
        init: &[],
        condition,
        then,
        otherwise: &siblings[at + 1..],
    };
    let rule = if_parts(pattern, pattern.child_ids(pat_id))?;
    Some(align_if_parts(pattern, rule, source, code))
}

/// The span reported for a match: an `if` found at an `elif` runs to the end of its chain.
pub(crate) fn match_span(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> ByteSpan {
    let node = source.node(src_id);
    match node.parent {
        Some(parent) if pattern.node(pat_id).kind == AstNodeKind::If && is_elif(source, src_id) => {
            ByteSpan::new(node.span.start, source.node(parent).span.end)
        }
        _ => node.span,
    }
}

/// A rule without a result accepts any. Without a receiver it also matches methods, whose
/// receiver is not a parameter: only `...` passes over it.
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
    ] {
        match (wanted, found) {
            (Some(wanted), Some(found)) => steps.push(Step::Node(wanted, found)),
            (Some(_), None) => return Shape::Mismatch,
            (None, _) => {}
        }
    }
    match (rule.result, code.result) {
        (Some(wanted), Some(found)) => match go_result(pattern, wanted, source, found) {
            Some(step) => steps.push(step),
            None => return Shape::Mismatch,
        },
        (Some(_), None) => return Shape::Mismatch,
        (None, _) => {}
    }
    match code.receiver {
        // The receiver list itself matches no parameter pattern.
        Some(receiver) if rule.receiver.is_none() => {
            let mut sources = vec![receiver];
            sources.extend(go_parameters(source, code.parameters));
            steps.push(Step::List {
                keyed: Vec::new(),
                ordered: Cow::Owned(go_parameters(pattern, rule.parameters)),
                sources: Cow::Owned(sources),
                gap: Gap::Parameters,
                open: false,
            });
        }
        _ => steps.push(Step::Node(rule.parameters, code.parameters)),
    }
    steps.push(Step::Node(rule.body, code.body));
    Shape::Steps(steps)
}

/// The types a Go result list declares, one per result; names do not matter.
fn go_result_types(ast: &NormalizedAst, result: AstNodeId) -> Vec<AstNodeId> {
    if ast.node(result).kind != AstNodeKind::Parameters {
        return vec![result];
    }
    let mut out = Vec::new();
    for &entry in ast.child_ids(result) {
        match ast.child_ids(entry) {
            [names @ .., ty] if ast.node(entry).kind == AstNodeKind::Parameter => {
                out.extend(std::iter::repeat_n(*ty, names.len().max(1)));
            }
            _ => out.push(entry),
        }
    }
    out
}

/// A rule with one result, in parentheses or not, matches code with one; a list or `...`
/// matches code with several. A bare `$R` stands for the whole result.
fn go_result<'a>(
    pattern: &'a NormalizedAst,
    wanted: AstNodeId,
    source: &'a NormalizedAst,
    found: AstNodeId,
) -> Option<Step<'a>> {
    if is_metavariable_hole(pattern, wanted) {
        return Some(Step::Node(wanted, found));
    }
    let (wanted, found) = (
        go_result_types(pattern, wanted),
        go_result_types(source, found),
    );
    match wanted.as_slice() {
        [one] if !is_gap(pattern, *one, Gap::Elements) => match found.as_slice() {
            [found] => Some(Step::Node(*one, *found)),
            _ => None,
        },
        _ if found.len() < 2 => None,
        _ => Some(Step::List {
            keyed: Vec::new(),
            ordered: Cow::Owned(wanted),
            sources: Cow::Owned(found),
            gap: Gap::Elements,
            open: false,
        }),
    }
}

/// `[parameters, result?, body]` of a func literal: a rule without a result accepts any.
fn align_go_literal<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    match (pk, sk) {
        ([parameters, body], [src_parameters, _, src_body])
            if pattern.node(*body).kind == AstNodeKind::Block =>
        {
            pairwise(&[*parameters, *body], &[*src_parameters, *src_body])
        }
        ([parameters, result, body], [src_parameters, src_result, src_body]) => {
            match go_result(pattern, *result, source, *src_result) {
                Some(step) => Shape::Steps(vec![
                    Step::Node(*parameters, *src_parameters),
                    step,
                    Step::Node(*body, *src_body),
                ]),
                None => Shape::Mismatch,
            }
        }
        _ => Shape::Exact,
    }
}

/// Whether `id` stands for a `for` clause part that was not written.
pub(crate) fn is_placeholder(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    node.detail == AstNodeDetail::Jump(JumpKind::Pass) && node.span.start == node.span.end
}

/// A `for` header: the condition, `range` clause or three-part clause, if any.
fn align_go_loop<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (Some((&body, header)), Some((&found_body, found))) = (pk.split_last(), sk.split_last())
    else {
        return Shape::Exact;
    };
    let is_clause = |ast: &NormalizedAst, id| detail_is(ast, id, ContainerKind::Other);
    // `for ; ; {}` is `for {}`.
    let written = |ast: &NormalizedAst, header: &[AstNodeId]| match header {
        [only]
            if is_clause(ast, *only)
                && ast.child_ids(*only).iter().all(|&c| is_placeholder(ast, c)) =>
        {
            Vec::new()
        }
        other => other.to_vec(),
    };
    let (header, found) = (written(pattern, header), written(source, found));
    let mut steps = vec![Step::Node(body, found_body)];
    match (header.as_slice(), found.as_slice()) {
        // `for ...` is any header.
        ([any], _)
            if matches!(pattern.node(*any).kind, AstNodeKind::Hole { .. })
                && is_gap(pattern, *any, Gap::Elements) => {}
        // `for $X` is a condition, not a clause.
        ([condition], [other])
            if is_metavariable_hole(pattern, *condition)
                && (is_clause(source, *other)
                    || source.node(*other).detail == AstNodeDetail::Clause(ClauseKind::Range)) =>
        {
            return Shape::Mismatch;
        }
        ([clause], [other]) if is_clause(pattern, *clause) && is_clause(source, *other) => {
            let (wanted, found) = (pattern.child_ids(*clause), source.child_ids(*other));
            if wanted.len() != found.len() {
                return Shape::Mismatch;
            }
            steps.extend(
                wanted
                    .iter()
                    .zip(found)
                    .map(|(&p, &s)| Step::Node(lone_hole(pattern, p).unwrap_or(p), s)),
            );
        }
        (header, found) => {
            let Shape::Steps(parts) = pairwise(header, found) else {
                return Shape::Mismatch;
            };
            steps.extend(parts);
        }
    }
    Shape::Steps(steps)
}

/// The rule's cases are among the code's, in any order. An initializer the rule does not
/// write is accepted.
fn align_go_switch<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let split = |ast: &NormalizedAst, children: &[AstNodeId]| -> (Vec<AstNodeId>, Vec<AstNodeId>) {
        children
            .iter()
            .copied()
            .partition(|&c| ast.node(c).kind != AstNodeKind::Case)
    };
    let ((head, cases), (found_head, found_cases)) = (split(pattern, pk), split(source, sk));
    if cases.is_empty() {
        return Shape::Exact;
    }
    let skipped = found_head.len().saturating_sub(head.len());
    let Shape::Steps(mut steps) = pairwise(&head, &found_head[skipped..]) else {
        return Shape::Mismatch;
    };
    steps.push(Step::List {
        keyed: cases,
        ordered: Cow::Owned(Vec::new()),
        sources: Cow::Owned(found_cases),
        gap: Gap::Elements,
        open: true,
    });
    Shape::Steps(steps)
}

/// As in Go, the rule's cases are among the code's, in any order.
fn align_c_switch<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let is_case = |ast: &NormalizedAst, id: &AstNodeId| ast.node(*id).kind == AstNodeKind::Case;
    let (&[condition, body], &[found_condition, found_body]) = (pk, sk) else {
        return Shape::Exact;
    };
    let cases = pattern.child_ids(body);
    if cases.is_empty() || !cases.iter().all(|c| is_case(pattern, c)) {
        return Shape::Exact;
    }
    Shape::Steps(vec![
        Step::Node(condition, found_condition),
        Step::List {
            keyed: cases.to_vec(),
            ordered: Cow::Owned(Vec::new()),
            sources: Cow::Owned(
                source
                    .child_ids(found_body)
                    .iter()
                    .copied()
                    .filter(|c| is_case(source, c))
                    .collect(),
            ),
            gap: Gap::Elements,
            open: true,
        },
    ])
}

/// A case body is a statement sequence, closed unless the rule writes `...` in it.
fn align_go_case<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let (pk, sk) = (pattern.child_ids(pat_id), source.child_ids(src_id));
    let values =
        usize::from(pattern.node(pat_id).detail != AstNodeDetail::Clause(ClauseKind::Default));
    if pk.len() < values || sk.len() < values {
        return Shape::Exact;
    }
    let mut steps: Vec<Step> = pk[..values]
        .iter()
        .zip(&sk[..values])
        .map(|(&p, &s)| {
            // A type switch records a case's type without the list around it. The `<-c` of a
            // `select` has one part as well, but is not a list.
            let is_list = |ast, id| detail_is(ast, id, ContainerKind::Tuple);
            match pattern.child_ids(p) {
                [only] if is_list(pattern, p) && !is_list(source, s) => Step::Node(*only, s),
                _ => Step::Node(lone_hole(pattern, p).unwrap_or(p), s),
            }
        })
        .collect();
    let body = &pk[values..];
    steps.push(Step::Statements {
        pattern: body,
        source: &sk[values..],
        within: src_id,
        exact: !body.iter().any(|&s| is_statement_gap(pattern, s)),
    });
    Shape::Steps(steps)
}

/// `K: V` parses as a label; it also stands for a keyed element of a composite literal.
fn align_go_keyed_element<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Option<Shape<'a>> {
    if pattern.node(pat_id).kind != AstNodeKind::LabeledStmt
        || !detail_is(source, src_id, ContainerKind::Pair)
    {
        return None;
    }
    // Each side of an element is wrapped in a one-child list.
    let unwrap = |id: AstNodeId| match source.child_ids(id) {
        [only] if detail_is(source, id, ContainerKind::List) => *only,
        _ => id,
    };
    let (&[key, value], &[found_key, found_value]) =
        (pattern.child_ids(pat_id), source.child_ids(src_id))
    else {
        return Some(Shape::Mismatch);
    };
    let value = match pattern.child_ids(value) {
        [only] if pattern.node(value).kind == AstNodeKind::ExprStmt => *only,
        _ => return Some(Shape::Mismatch),
    };
    let found_key = unwrap(found_key);
    // A string or computed key is not a field name.
    if source.node(found_key).kind != AstNodeKind::Identifier {
        return Some(Shape::Mismatch);
    }
    Some(Shape::Steps(vec![
        Step::Node(key, found_key),
        Step::Node(value, unwrap(found_value)),
    ]))
}

fn detail_is(ast: &NormalizedAst, id: AstNodeId, container: ContainerKind) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(container)
}

/// The pointer, reference or array operator of a declarator layer.
pub(crate) fn declarator_layer(ast: &NormalizedAst, id: AstNodeId) -> Option<&'static str> {
    if detail_is(ast, id, ContainerKind::DeclArray) {
        return Some("[]");
    }
    if !detail_is(ast, id, ContainerKind::DeclPointer) {
        return None;
    }
    let text = ast.node_text(id);
    Some(if text.starts_with("&&") {
        "&&"
    } else if text.starts_with('&') {
        "&"
    } else {
        "*"
    })
}

/// A declarator's layers from the outside in, and what they wrap: the name, or a function or
/// parenthesized declarator. The last layer, next to the name, is the outermost part of the
/// type: `int *&p` is a reference to a pointer.
fn peel(ast: &NormalizedAst, mut id: AstNodeId) -> (Vec<AstNodeId>, Option<AstNodeId>) {
    let mut layers = Vec::new();
    while let Some(layer) = declarator_layer(ast, id) {
        layers.push(id);
        let children = ast.child_ids(id);
        let inner = if layer == "[]" {
            // `int []` has no name.
            children
                .first()
                .filter(|_| !ast.node_text(id).starts_with('['))
        } else {
            children
                .iter()
                .rev()
                .find(|&&c| ast.node(c).kind != AstNodeKind::Operator)
        };
        match inner {
            Some(&inner) => id = inner,
            None => return (layers, None),
        }
    }
    (layers, Some(id))
}

/// A `const` or the like belongs to one layer of a type; every other specifier, such as a
/// storage class, is written only in front of the whole declaration.
fn is_type_qualifier(text: &str) -> bool {
    matches!(
        text,
        "const" | "volatile" | "restrict" | "__restrict" | "__restrict__" | "_Atomic"
    )
}

fn is_storage_class(text: &str) -> bool {
    matches!(
        text,
        "static"
            | "extern"
            | "register"
            | "inline"
            | "__inline"
            | "__inline__"
            | "__forceinline"
            | "thread_local"
            | "_Thread_local"
            | "__thread"
    )
}

/// Which specifiers other than type qualifiers a rule's declaration requires of the code.
type Required = fn(&str) -> bool;

/// Whether every specifier `required` of the rule's side is written on the code's side too.
fn specifiers_present(
    pattern: &NormalizedAst,
    wanted: &[AstNodeId],
    source: &NormalizedAst,
    found: &[AstNodeId],
    required: impl Fn(&str) -> bool,
) -> bool {
    let is_required = |ast: &NormalizedAst, id: AstNodeId| {
        ast.node(id).kind == AstNodeKind::Operator && required(ast.node_text(id))
    };
    wanted
        .iter()
        .filter(|&&w| is_required(pattern, w))
        .all(|&w| {
            found
                .iter()
                .any(|&f| is_required(source, f) && source.node_text(f) == pattern.node_text(w))
        })
}

/// The written type in front of a declarator.
struct DeclaredType {
    /// Qualifiers and storage classes.
    specifiers: Vec<AstNodeId>,
    /// The type itself; constructors and destructors have none.
    base: Vec<AstNodeId>,
    /// Pointer, reference and array layers, from the outside of the declarator in.
    layers: Vec<AstNodeId>,
}

fn declared_type(
    ast: &NormalizedAst,
    before: &[AstNodeId],
    layers: Vec<AstNodeId>,
) -> DeclaredType {
    let (specifiers, base) = unfiltered(ast, before)
        .into_iter()
        .partition(|&id| ast.node(id).kind == AstNodeKind::Operator);
    DeclaredType {
        specifiers,
        base,
        layers,
    }
}

/// The steps to match the rule's type against the code's, or `None` if they differ. A lone
/// metavariable type stands for any type, including its pointer and reference layers.
fn match_type<'a>(
    pattern: &'a NormalizedAst,
    wanted: &DeclaredType,
    source: &'a NormalizedAst,
    found: &DeclaredType,
    also: Required,
) -> Option<Vec<Step<'a>>> {
    let mut steps = Vec::new();
    let mut left = found.layers.len();
    for &layer in wanted.layers.iter().rev() {
        left = left.checked_sub(1)?;
        let code = found.layers[left];
        if declarator_layer(pattern, layer) != declarator_layer(source, code)
            || !specifiers_present(
                pattern,
                pattern.child_ids(layer),
                source,
                source.child_ids(code),
                is_type_qualifier,
            )
        {
            return None;
        }
        // The size of an array, when the rule writes one.
        if declarator_layer(pattern, layer) == Some("[]")
            && let [.., _, size] = pattern.child_ids(layer)
        {
            match source.child_ids(code) {
                [.., _, found_size] => steps.push(Step::Node(*size, *found_size)),
                _ => return None,
            }
        }
    }
    let any_type = matches!(wanted.base.as_slice(), [only] if is_metavariable_hole(pattern, *only));
    if any_type {
        // The rule's qualifiers apply to what `$T` stands for.
        let top: &[AstNodeId] = match found.layers[..left].last() {
            Some(&layer) => source.child_ids(layer),
            None => &found.specifiers,
        };
        if !specifiers_present(pattern, &wanted.specifiers, source, top, is_type_qualifier)
            || !specifiers_present(pattern, &wanted.specifiers, source, &found.specifiers, also)
        {
            return None;
        }
        if let ([hole], [base]) = (wanted.base.as_slice(), found.base.as_slice()) {
            steps.push(Step::Node(*hole, *base));
        }
    } else {
        if left != 0
            || wanted.base.len() != found.base.len()
            || !specifiers_present(
                pattern,
                &wanted.specifiers,
                source,
                &found.specifiers,
                |text| is_type_qualifier(text) || also(text),
            )
        {
            return None;
        }
        steps.extend(
            wanted
                .base
                .iter()
                .zip(&found.base)
                .map(|(&p, &s)| Step::Node(p, s)),
        );
    }
    Some(steps)
}

/// The children of a C or C++ node without attributes and `noexcept`.
fn unfiltered(ast: &NormalizedAst, ids: &[AstNodeId]) -> Vec<AstNodeId> {
    ids.iter()
        .copied()
        .filter(|&id| {
            let text = ast.node_text(id);
            !text.starts_with("__attribute__")
                && !text.starts_with("[[")
                && !text.starts_with("noexcept")
        })
        .collect()
}

struct CSignature {
    result: DeclaredType,
    declarator: AstNodeId,
    body: AstNodeId,
}

/// The `-> T` of a function or lambda declarator.
fn trailing_return(ast: &NormalizedAst, declarator: AstNodeId) -> Option<AstNodeId> {
    ast.child_ids(declarator)
        .iter()
        .copied()
        .find(|&c| detail_is(ast, c, ContainerKind::Other) && ast.node_text(c).starts_with("->"))
}

/// The type written after `->`, which takes the place of the one in front.
fn trailing_type(ast: &NormalizedAst, trailing: AstNodeId) -> DeclaredType {
    let written = ast.child_ids(trailing);
    let parts = match written {
        // `[qualifiers..., type, abstract declarator?]`
        [descriptor] if detail_is(ast, *descriptor, ContainerKind::Other) => {
            ast.child_ids(*descriptor)
        }
        _ => written,
    };
    match parts.split_last() {
        Some((&last, before)) if declarator_layer(ast, last).is_some() => {
            declared_type(ast, before, peel(ast, last).0)
        }
        _ => declared_type(ast, parts, Vec::new()),
    }
}

/// `[return type?, declarator, member initializers?, body]`.
fn c_signature(ast: &NormalizedAst, children: &[AstNodeId]) -> Option<CSignature> {
    let children = unfiltered(ast, children);
    let (at, layers, declarator) = children.iter().enumerate().find_map(|(at, &id)| {
        let (layers, inner) = peel(ast, id);
        let inner = inner.filter(|&d| detail_is(ast, d, ContainerKind::DeclFn))?;
        Some((at, layers, inner))
    })?;
    let &body = children.last()?;
    let result = match trailing_return(ast, declarator) {
        Some(trailing) => trailing_type(ast, trailing),
        None => declared_type(ast, &children[..at], layers),
    };
    Some(CSignature {
        result,
        declarator,
        body,
    })
}

/// Storage classes are neither required nor excluded on a function; the return type is matched
/// like any declared type.
fn align_c_function<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (Some(rule), Some(code)) = (c_signature(pattern, pk), c_signature(source, sk)) else {
        return Shape::Exact;
    };
    let Some(mut steps) = match_type(pattern, &rule.result, source, &code.result, |_| false) else {
        return Shape::Mismatch;
    };
    steps.push(Step::Node(rule.declarator, code.declarator));
    steps.push(Step::Node(rule.body, code.body));
    Shape::Steps(steps)
}

/// `[specifiers..., type, specifiers..., declarators...]` of a parameter, declaration or member.
fn split_declaration(
    ast: &NormalizedAst,
    children: &[AstNodeId],
) -> (Vec<AstNodeId>, Vec<AstNodeId>) {
    let children = unfiltered(ast, children);
    let is_specifier = |&id: &AstNodeId| ast.node(id).kind == AstNodeKind::Operator;
    let base = children
        .iter()
        .position(|id| !is_specifier(id))
        .map_or(children.len(), |i| i + 1);
    // `int const x`
    let end = children[base..]
        .iter()
        .position(|id| !is_specifier(id))
        .map_or(children.len(), |i| base + i);
    (children[..end].to_vec(), children[end..].to_vec())
}

/// The type and the name of one declarator. `peel`ed layers belong to the type.
fn match_declarator<'a>(
    pattern: &'a NormalizedAst,
    before: &[AstNodeId],
    wanted: Option<AstNodeId>,
    source: &'a NormalizedAst,
    code_before: &[AstNodeId],
    found: Option<AstNodeId>,
    also: Required,
) -> Option<Vec<Step<'a>>> {
    // `declarator = values...`
    let split = |ast: &'a NormalizedAst, id: Option<AstNodeId>| match id {
        Some(id) if ast.node(id).kind == AstNodeKind::Assign => {
            let (&first, values) = ast.child_ids(id).split_first()?;
            Some((Some(first), values))
        }
        other => Some((other, &[] as &[AstNodeId])),
    };
    let (wanted, values) = split(pattern, wanted)?;
    let (found, found_values) = split(source, found)?;
    if values.len() != found_values.len() {
        return None;
    }
    let (layers, name) = wanted.map_or((Vec::new(), None), |id| peel(pattern, id));
    let (code_layers, code_name) = found.map_or((Vec::new(), None), |id| peel(source, id));
    let declared = |ast: &NormalizedAst, before, layers, name: Option<AstNodeId>| match name
        .and_then(|name| trailing_return(ast, name))
    {
        Some(trailing) => {
            let mut written = trailing_type(ast, trailing);
            // A storage class stays in front of `auto`.
            let front = declared_type(ast, before, Vec::new()).specifiers;
            written.specifiers.extend(
                front
                    .into_iter()
                    .filter(|&id| is_storage_class(ast.node_text(id))),
            );
            written
        }
        None => declared_type(ast, before, layers),
    };
    let mut steps = match_type(
        pattern,
        &declared(pattern, before, layers, name),
        source,
        &declared(source, code_before, code_layers, code_name),
        also,
    )?;
    match (name, code_name) {
        (Some(name), Some(code_name)) => {
            // A metavariable stands for a name, not for a function pointer's declarator.
            steps.push(Step::Node(name, code_name));
        }
        (None, None) => {}
        _ => return None,
    }
    steps.extend(
        values
            .iter()
            .zip(found_values)
            .map(|(&p, &s)| Step::Node(p, s)),
    );
    Some(steps)
}

fn align_c_parameter<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (before, names) = split_declaration(pattern, pk);
    let (code_before, code_names) = split_declaration(source, sk);
    if names.len() > 1 || code_names.len() > 1 {
        return Shape::Exact;
    }
    match match_declarator(
        pattern,
        &before,
        names.first().copied(),
        source,
        &code_before,
        code_names.first().copied(),
        |_| false,
    ) {
        Some(steps) => Shape::Steps(steps),
        None => Shape::Mismatch,
    }
}

/// The declarator that a match on the declaration `node` is about: the one with a captured name.
/// Without one, the first if any is constructed, or else `node` itself.
pub(crate) fn matched_declarator(
    ast: &NormalizedAst,
    node: AstNodeId,
    captured: impl Iterator<Item = AstNodeId>,
) -> AstNodeId {
    let is_constructed = match ast.node(node).kind {
        AstNodeKind::AmbiguousDeclOrCtor => true,
        AstNodeKind::Declaration => false,
        _ => return node,
    };
    let (_, declarators) = split_declaration(ast, ast.child_ids(node));
    let mut around =
        captured.flat_map(|id| std::iter::successors(Some(id), |&id| ast.node(id).parent));
    let named = around.find(|id| declarators.contains(id));
    let first = declarators.first().copied().filter(|_| is_constructed);
    named.or(first).unwrap_or(node)
}

/// Whether the rule declaration declares a function: a prototype.
pub(crate) fn is_prototype(ast: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(
        ast.node(id).kind,
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
    ) && ast.child_ids(id).iter().any(|&c| {
        peel(ast, c)
            .1
            .is_some_and(|d| detail_is(ast, d, ContainerKind::DeclFn))
    })
}

/// A rule declaring one name takes any declarator of the statement; its type is matched with
/// that declarator's pointers and references.
fn align_c_declaration<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let (before, declarators) = split_declaration(pattern, pattern.child_ids(pat_id));
    let (code_before, code_declarators) = split_declaration(source, source.child_ids(src_id));
    if declarators.is_empty() {
        return Shape::Exact;
    }
    // A prototype's storage class is required of it, and `virtual` or `constexpr` are not.
    let also: Required = if is_prototype(pattern, pat_id) {
        is_storage_class
    } else {
        |text| !is_type_qualifier(text)
    };
    let each = |wanted: AstNodeId, found: AstNodeId| {
        match_declarator(
            pattern,
            &before,
            Some(wanted),
            source,
            &code_before,
            Some(found),
            also,
        )
    };
    match declarators.as_slice() {
        [one] => Shape::Any(
            code_declarators
                .iter()
                .filter_map(|&found| each(*one, found))
                .collect(),
        ),
        several => {
            if several.len() != code_declarators.len() {
                return Shape::Mismatch;
            }
            let mut steps = Vec::new();
            for (&wanted, &found) in several.iter().zip(&code_declarators) {
                match each(wanted, found) {
                    Some(more) => steps.extend(more),
                    None => return Shape::Mismatch,
                }
            }
            Shape::Steps(steps)
        }
    }
}

/// `$X = v` also matches the initializer of `T *x = v`, where `$X` is the name `x`.
fn align_c_assign<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let declares = |ast: &NormalizedAst, id: AstNodeId| {
        ast.node(id).parent.is_some_and(|p| {
            matches!(
                ast.node(p).kind,
                AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
            )
        })
    };
    if declares(pattern, pat_id) || !declares(source, src_id) {
        return Shape::Exact;
    }
    match (pattern.child_ids(pat_id), source.child_ids(src_id)) {
        ([target, value], [declarator, found_value])
            if declarator_layer(pattern, *target).is_none() =>
        {
            match peel(source, *declarator).1 {
                Some(name) => Shape::Steps(vec![
                    Step::Node(*target, name),
                    Step::Node(*value, *found_value),
                ]),
                None => Shape::Exact,
            }
        }
        _ => Shape::Exact,
    }
}

/// Whether the values of a `return` are just `...`.
fn is_only_ellipsis(pattern: &NormalizedAst, values: &[AstNodeId]) -> bool {
    match values {
        // Go wraps the values in a tuple.
        [only] if detail_is(pattern, *only, ContainerKind::Tuple) => {
            is_only_ellipsis(pattern, pattern.child_ids(*only))
        }
        [only] => is_gap(pattern, *only, Gap::Elements),
        _ => false,
    }
}

/// The metavariable of a statement that is just `$S`.
fn lone_hole(pattern: &NormalizedAst, statement: AstNodeId) -> Option<AstNodeId> {
    match pattern.child_ids(statement) {
        [hole]
            if pattern.node(statement).kind == AstNodeKind::ExprStmt
                && is_metavariable_hole(pattern, *hole) =>
        {
            Some(*hole)
        }
        _ => None,
    }
}

fn is_else(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Clause(ClauseKind::Else)
}

/// The rule's handlers are among the code's, in any order; `else` and `finally` must agree.
/// A rule with only `finally` accepts any handlers.
fn align_python_try<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    struct Parts {
        handlers: Vec<AstNodeId>,
        otherwise: Option<AstNodeId>,
        finally: Option<AstNodeId>,
    }
    let parts = |ast: &NormalizedAst, children: &[AstNodeId]| Parts {
        handlers: children
            .iter()
            .copied()
            .filter(|&c| ast.node(c).kind == AstNodeKind::Except)
            .collect(),
        otherwise: children.iter().copied().find(|&c| is_else(ast, c)),
        finally: children
            .iter()
            .copied()
            .find(|&c| ast.node(c).kind == AstNodeKind::Finally),
    };
    let (Some(&body), Some(&found_body)) = (pk.first(), sk.first()) else {
        return Shape::Exact;
    };
    let (rule, code) = (parts(pattern, pk), parts(source, sk));
    let mut steps = vec![Step::Node(body, found_body)];
    let only_finally =
        rule.handlers.is_empty() && rule.otherwise.is_none() && rule.finally.is_some();
    if only_finally {
        if code.finally.is_none() {
            return Shape::Mismatch;
        }
    } else {
        if rule.otherwise.is_some() != code.otherwise.is_some()
            || rule.finally.is_some() != code.finally.is_some()
        {
            return Shape::Mismatch;
        }
        steps.push(Step::List {
            keyed: rule.handlers,
            ordered: Cow::Owned(Vec::new()),
            sources: Cow::Owned(code.handlers),
            gap: Gap::Elements,
            open: true,
        });
    }
    for (wanted, found) in [
        (rule.otherwise, code.otherwise),
        (rule.finally, code.finally),
    ] {
        if let (Some(wanted), Some(found)) = (wanted, found) {
            steps.push(Step::Node(wanted, found));
        }
    }
    Shape::Steps(steps)
}

/// `except ...:` stands for any handler; a type written without `as` does not match one
/// that names the exception.
fn align_python_except<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    match (pk, sk) {
        ([any, body], [.., found_body])
            if matches!(pattern.node(*any).kind, AstNodeKind::Hole { .. })
                && is_gap(pattern, *any, Gap::Elements) =>
        {
            Shape::Steps(vec![Step::Node(*body, *found_body)])
        }
        ([ty, _], [found, _])
            if detail_is(source, *found, ContainerKind::AsPattern)
                && !detail_is(pattern, *ty, ContainerKind::AsPattern) =>
        {
            Shape::Mismatch
        }
        _ => Shape::Exact,
    }
}

/// The rule's items are a run of the statement's. `with a, b:` stands for `b` nested in `a`,
/// so when items remain after the run the rule's body can only be `...`.
fn align_python_with<'a>(
    pattern: &'a NormalizedAst,
    pk: &[AstNodeId],
    source: &'a NormalizedAst,
    sk: &[AstNodeId],
) -> Shape<'a> {
    let (&[clause, body], &[found_clause, found_body]) = (pk, sk) else {
        return Shape::Exact;
    };
    let items = pattern.child_ids(clause);
    let found = source.child_ids(found_clause);
    let any_body = pattern
        .child_ids(body)
        .iter()
        .all(|&s| is_statement_gap(pattern, s));
    let Some(last_start) = found.len().checked_sub(items.len()) else {
        return Shape::Mismatch;
    };
    Shape::Any(
        (0..=last_start)
            .filter(|&start| start == last_start || any_body)
            .map(|start| {
                let mut steps: Vec<Step> = items
                    .iter()
                    .zip(&found[start..])
                    .map(|(&p, &s)| Step::Node(p, s))
                    .collect();
                if start == last_start {
                    steps.push(Step::Node(body, found_body));
                }
                steps
            })
            .collect(),
    )
}

/// `match` statements and their cases are lowered as unsupported constructs, told apart by
/// their first word. The rule's cases are among the code's, in any order. As in Semgrep,
/// guards are ignored.
fn align_python_match<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let (pk, sk) = (pattern.child_ids(pat_id), source.child_ids(src_id));
    let is_match = |ast: &NormalizedAst, id| starts_with_keyword(ast.node_text(id), "match");
    let is_case = |ast: &NormalizedAst, id| starts_with_keyword(ast.node_text(id), "case");
    if pk.is_empty() && sk.is_empty() {
        // Leaves such as `_` record only their text.
        return if pattern.node_text(pat_id) == source.node_text(src_id) {
            Shape::Exact
        } else {
            Shape::Mismatch
        };
    }
    if is_match(pattern, pat_id) && is_match(source, src_id) {
        let (&[subject, cases], &[found_subject, found_cases]) = (pk, sk) else {
            return Shape::Exact;
        };
        return Shape::Steps(vec![
            Step::Node(subject, found_subject),
            Step::List {
                keyed: pattern.child_ids(cases).to_vec(),
                ordered: Cow::Owned(Vec::new()),
                sources: Cow::Borrowed(source.child_ids(found_cases)),
                gap: Gap::Elements,
                open: true,
            },
        ]);
    }
    if !is_case(pattern, pat_id) || !is_case(source, src_id) {
        return Shape::Exact;
    }
    let unguarded = |ast: &NormalizedAst, ids: &[AstNodeId]| -> Vec<AstNodeId> {
        ids.iter()
            .copied()
            .filter(|&c| ast.node(c).kind != AstNodeKind::Comprehension)
            .collect()
    };
    let (wanted, found) = (unguarded(pattern, pk), unguarded(source, sk));
    if wanted.len() != found.len() {
        return Shape::Mismatch;
    }
    Shape::Steps(
        wanted
            .iter()
            .zip(&found)
            .map(|(&p, &s)| match case_capture(pattern, p) {
                Some(hole) => Step::Node(hole, s),
                None => Step::Node(p, s),
            })
            .collect(),
    )
}

/// The metavariable of a case pattern that is nothing else.
pub(crate) fn case_capture(pattern: &NormalizedAst, mut id: AstNodeId) -> Option<AstNodeId> {
    loop {
        match (pattern.node(id).kind, pattern.child_ids(id)) {
            (AstNodeKind::Hole { .. }, _) => return Some(id),
            (AstNodeKind::Opaque(_) | AstNodeKind::Import, [only]) => id = *only,
            _ => return None,
        }
    }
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

/// A rule's import also matches a statement that imports the same thing in another form.
fn align_python_import<'a>(
    pattern: &'a NormalizedAst,
    pat_id: AstNodeId,
    source: &'a NormalizedAst,
    src_id: AstNodeId,
) -> Shape<'a> {
    let same = align_same_import(pattern, pat_id, source, src_id);
    let mut forms = imports_across_forms(pattern, pat_id, source, src_id);
    if forms.is_empty() {
        return same;
    }
    if let Shape::Steps(steps) = same {
        forms.push(steps);
    }
    Shape::Any(forms)
}

/// Importing `a.b.c` in any form also imports `a` and `a.b`, so `import a.b`, `import a.b.c`,
/// `from a import b` and `from a.b import c` all match both `import a` and `from a import b`.
/// This holds for a rule that imports one name and gives it no other.
fn imports_across_forms<'a>(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
) -> Vec<Vec<Step<'a>>> {
    let is_statement = |ast: &NormalizedAst, id| {
        is_from_import(ast, id) || starts_with_keyword(ast.node_text(id), "import")
    };
    let (entries, src_entries) = (pattern.child_ids(pat_id), source.child_ids(src_id));
    if !is_statement(pattern, pat_id) || !is_statement(source, src_id) {
        return Vec::new();
    }
    let (from, src_from) = (
        is_from_import(pattern, pat_id),
        is_from_import(source, src_id),
    );
    let last = match (from, entries) {
        (false, [only]) | (true, [_, only]) if !is_aliased(pattern, *only) => *only,
        _ => return Vec::new(),
    };
    // A lone metavariable stands for the module a `from` statement names.
    if let ([hole], true, true) = (pattern.child_ids(last), !from, src_from)
        && is_metavariable_hole(pattern, *hole)
    {
        let Some(&module) = src_entries.first() else {
            return Vec::new();
        };
        let module = match source.child_ids(module) {
            [name] if source.node(*name).kind == AstNodeKind::Identifier => *name,
            _ => module,
        };
        return vec![vec![Step::Node(*hole, module)]];
    }
    // The parts of a dotted name; `None` for a relative one and for `*`.
    let parts = |ast: &NormalizedAst, entry: AstNodeId| {
        let name = match ast.child_ids(entry) {
            [name, _] if is_aliased(ast, entry) => *name,
            _ => entry,
        };
        let parts = ast.child_ids(name);
        let plain = parts
            .iter()
            .all(|&p| ast.node(p).kind != AstNodeKind::Import);
        (plain && !parts.is_empty()).then(|| parts.to_vec())
    };
    if parts(pattern, last).is_none() {
        return Vec::new();
    }
    let imported = |ast: &NormalizedAst, from: bool, entries: &[AstNodeId]| {
        let (module, names) = if from {
            let (&module, names) = entries.split_first()?;
            (parts(ast, module)?, names)
        } else {
            (Vec::new(), entries)
        };
        let full = names
            .iter()
            .map(|&name| [module.as_slice(), &parts(ast, name).unwrap_or_default()].concat());
        Some(full.collect::<Vec<_>>())
    };
    let Some(wanted) = imported(pattern, from, entries).and_then(|mut names| names.pop()) else {
        return Vec::new();
    };
    let whole = from == src_from;
    imported(source, src_from, src_entries)
        .unwrap_or_default()
        .into_iter()
        .filter(|found| wanted.len() < found.len() || (!whole && wanted.len() == found.len()))
        .map(|found| {
            let pairs = wanted.iter().zip(found);
            pairs.map(|(&p, s)| Step::Node(p, s)).collect()
        })
        .collect()
}

/// Each rule entry takes one entry of the statement, which may import more. A rule entry
/// without `as` ignores an alias in the code.
fn align_same_import<'a>(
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
        if !starts_with_keyword(source.node_text(src_id), "import") {
            return Shape::Mismatch;
        }
        let specs = go_import_specs(pattern, pat_id);
        let sources = go_import_specs(source, src_id);
        // Several entries stand next to each other, in the order written.
        let from = |start: usize| {
            vec![Step::List {
                keyed: Vec::new(),
                ordered: Cow::Borrowed(specs),
                sources: Cow::Borrowed(&sources[start..]),
                gap: Gap::Arguments,
                open: true,
            }]
        };
        return Shape::Any((0..sources.len()).map(from).collect());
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
/// `r = sink(a)`, `return f(sink(a))`. A returned or declared value is searched throughout;
/// elsewhere some expressions keep their parts to themselves. In C and C++ an assignment also matches the
/// initializer of a declaration. A label and a Go `if` or `switch` initializer are looked
/// through.
pub(crate) fn statement_alternatives(
    pattern: &NormalizedAst,
    pat_stmt: AstNodeId,
    source: &NormalizedAst,
    src_stmt: AstNodeId,
) -> Vec<(AstNodeId, AstNodeId)> {
    let node = pattern.node(pat_stmt);
    let mut out = Vec::new();
    if let Some(inner) = wrapped_statement(source, src_stmt) {
        out.push((pat_stmt, inner));
        out.extend(statement_alternatives(pattern, pat_stmt, source, inner));
    }
    // Each line of a Go `var`, `const` or `type` is a statement of its own.
    if go_keyword(source, src_stmt).is_some()
        && !starts_in_package_group(pattern, pat_stmt, source, src_stmt)
    {
        let lines = source.child_ids(src_stmt).iter();
        out.extend(lines.map(|&line| (pat_stmt, line)));
    }
    match (node.kind, pattern.child_ids(pat_stmt)) {
        // A lone `$S` stands for any statement.
        (AstNodeKind::ExprStmt, [wanted])
            if is_metavariable_hole(pattern, *wanted)
                && source.node(src_stmt).kind != AstNodeKind::ExprStmt =>
        {
            out.push((*wanted, src_stmt));
        }
        (AstNodeKind::ExprStmt, [wanted])
            if !matches!(pattern.node(*wanted).kind, AstNodeKind::Hole { .. }) =>
        {
            let kind = pattern.node(*wanted).kind;
            let is_call = |k| matches!(k, AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast);
            for (value, throughout) in statement_values(source, src_stmt) {
                let mut pending = vec![value];
                while let Some(id) = pending.pop() {
                    let found = source.node(id).kind;
                    if found == kind
                        || (is_call(found) && is_call(kind))
                        || (kind == AstNodeKind::Attribute && source.names.has(id))
                    {
                        out.push((*wanted, id));
                    }
                    if throughout || !is_closed_value(source, id) {
                        pending.extend_from_slice(source.child_ids(id));
                    }
                }
            }
        }
        (AstNodeKind::Assign, _)
            if is_c_like(pattern.language)
                && source.node(src_stmt).kind == AstNodeKind::Declaration =>
        {
            out.extend(
                source
                    .child_ids(src_stmt)
                    .iter()
                    .filter(|&&c| source.node(c).kind == AstNodeKind::Assign)
                    .map(|&c| (pat_stmt, c)),
            );
        }
        _ => {}
    }
    out
}

/// The statement behind a label, or in front of a Go condition.
fn wrapped_statement(source: &NormalizedAst, stmt: AstNodeId) -> Option<AstNodeId> {
    let children = source.child_ids(stmt);
    match source.node(stmt).kind {
        AstNodeKind::Label | AstNodeKind::LabeledStmt => children.get(1).copied(),
        AstNodeKind::If | AstNodeKind::Switch if source.language == LanguageId::Go => {
            children.first().copied().filter(|&c| {
                matches!(
                    source.node(c).kind,
                    AstNodeKind::ExprStmt | AstNodeKind::Assign | AstNodeKind::AugAssign
                )
                // `switch t := x.(type)` has no initializer.
                && !source
                    .slice(ByteSpan::new(source.node(c).span.end, source.node(stmt).span.end))
                    .starts_with(".(type)")
            })
        }
        _ => None,
    }
}

/// Expressions whose parts a statement pattern does not search.
fn is_closed_value(source: &NormalizedAst, id: AstNodeId) -> bool {
    let node = source.node(id);
    let language = source.language;
    match node.kind {
        AstNodeKind::Lambda
        | AstNodeKind::Comprehension
        | AstNodeKind::Conditional
        | AstNodeKind::Block
        | AstNodeKind::Subscript
        | AstNodeKind::Slice
        | AstNodeKind::Opaque(_) => true,
        // `a < b < c`
        AstNodeKind::Compare => {
            language == LanguageId::Python
                && source
                    .child_ids(id)
                    .iter()
                    .filter(|&&c| source.node(c).kind == AstNodeKind::Operator)
                    .count()
                    > 1
        }
        // Dereferences and address-of.
        AstNodeKind::UnaryOp => matches!(source.op_text(id), "*" | "&"),
        AstNodeKind::Attribute => is_c_like(language) && source.op_text(id) == "->",
        AstNodeKind::Container => match node.detail {
            // A Go composite literal.
            AstNodeDetail::Container(ContainerKind::List | ContainerKind::Pair) => {
                language == LanguageId::Go
            }
            // A C comma expression.
            AstNodeDetail::Container(ContainerKind::Tuple) => is_c_like(language),
            _ => false,
        },
        _ => false,
    }
}

/// The expressions a simple statement evaluates for their value, each with whether all of it
/// is searched.
fn statement_values(source: &NormalizedAst, stmt: AstNodeId) -> Vec<(AstNodeId, bool)> {
    let children = source.child_ids(stmt);
    let node = source.node(stmt);
    let each = |ids: &[AstNodeId], throughout: bool| {
        ids.iter().map(|&id| (id, throughout)).collect::<Vec<_>>()
    };
    let last = &children[children.len().saturating_sub(1)..];
    match node.kind {
        AstNodeKind::ExprStmt => children
            .iter()
            // Semgrep does not look into a `new` whose result is dropped.
            .filter(|&&c| !is_new_expression(source, c))
            .map(|&c| (c, false))
            .collect(),
        AstNodeKind::Return => each(children, true),
        AstNodeKind::Yield => each(children, false),
        // `throw`; Python's `raise` is not searched.
        AstNodeKind::Raise if source.language == LanguageId::Cpp => each(children, false),
        AstNodeKind::Assign => {
            // A Go `var`, or a Python assignment with a type.
            let declares = node.detail == AstNodeDetail::VarDecl
                || (source.language == LanguageId::Python && children.len() == 3);
            each(last, declares)
        }
        AstNodeKind::AugAssign => each(last, false),
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor => children
            .iter()
            .filter(|&&c| source.node(c).kind == AstNodeKind::Assign)
            .flat_map(|&c| {
                let parts = source.child_ids(c);
                // `T x = v` and `T x{v}`, not the arguments of `T x(a, b)`.
                let initializer = source.node(c).detail == AstNodeDetail::VarDecl
                    || parts.first().is_some_and(|&name| {
                        let start = source.node(name).span.end as usize;
                        let rest =
                            source.slice(ByteSpan::new(start as u32, source.node(c).span.end));
                        rest.trim_start().starts_with(['=', '{'])
                    });
                each(parts.get(1..).unwrap_or_default(), initializer)
            })
            .collect(),
        _ => Vec::new(),
    }
}
