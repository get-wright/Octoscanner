//! Matching rules shared by the naive and optimized matchers, so both decide them the same way.

use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, HoleKind, LanguageId, LiteralKind,
    NormalizedAst, ParsedPattern, PatternHole, PatternHoleKind, literal_matches,
    string_literal_parts,
};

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
