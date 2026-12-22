//! Matching rules shared by the naive and optimized matchers, so both decide them the same way.

use octo_core::{
    AstNodeId, AstNodeKind, LanguageId, NormalizedAst, literal_matches, string_literal_parts,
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
