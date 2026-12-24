//! What every language's pattern parser needs: `$X` and `...` tokens rewritten to identifiers the
//! grammar accepts, spans mapped back to the rule, and errors in the parsed tree.

use octo_core::{ByteSpan, LanguageId, PatternHole, PatternParseError};
use tree_sitter::{Node, TreeCursor};

fn display_name(language: LanguageId) -> &'static str {
    match language {
        LanguageId::Python => "Python",
        LanguageId::Go => "Go",
        LanguageId::C => "C",
        LanguageId::Cpp => "C++",
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct SpanSegment {
    pub(crate) rewritten_start: u32,
    pub(crate) rewritten_end: u32,
    pub(crate) orig_start: u32,
    pub(crate) orig_end: u32,
}

#[derive(Debug)]
pub(crate) struct RewriteOutput {
    pub(crate) rewritten: String,
    pub(crate) holes: Vec<PatternHole>,
    pub(crate) segments: Vec<SpanSegment>,
}

impl RewriteOutput {
    pub(crate) fn map_rewritten_span(&self, span: ByteSpan, orig_len: usize) -> ByteSpan {
        let mapped_start = self
            .segments
            .iter()
            .find(|s| span.start >= s.rewritten_start && span.start <= s.rewritten_end)
            .map(|s| {
                if s.rewritten_end == s.rewritten_start {
                    s.orig_start
                } else {
                    let delta = span.start - s.rewritten_start;
                    (s.orig_start + delta).min(s.orig_end)
                }
            })
            .unwrap_or(orig_len as u32);
        let mapped_end = self
            .segments
            .iter()
            .find(|s| span.end >= s.rewritten_start && span.end <= s.rewritten_end)
            .map(|s| {
                if s.rewritten_end == s.rewritten_start {
                    s.orig_end
                } else {
                    let delta = span.end - s.rewritten_start;
                    (s.orig_start + delta).min(s.orig_end)
                }
            })
            .unwrap_or(mapped_start.max(orig_len as u32));
        ByteSpan::new(mapped_start, mapped_end.max(mapped_start))
    }

    pub(crate) fn shift_spans(&self, offset: u32) -> Vec<PatternHole> {
        self.holes
            .iter()
            .map(|h| {
                let mut cloned = h.clone();
                cloned.rewritten_span = ByteSpan::new(
                    h.rewritten_span.start + offset,
                    h.rewritten_span.end + offset,
                );
                cloned
            })
            .collect()
    }
}

pub(crate) fn find_first_syntax_error(root: Node<'_>, language: LanguageId) -> (String, ByteSpan) {
    let mut cursor = root.walk();
    if let Some(found) = find_error_node(&mut cursor, language) {
        return found;
    }
    (
        format!("invalid {} pattern syntax", display_name(language)),
        ByteSpan::new(root.start_byte() as u32, root.end_byte() as u32),
    )
}

pub(crate) fn find_error_node(
    cursor: &mut TreeCursor<'_>,
    language: LanguageId,
) -> Option<(String, ByteSpan)> {
    let node = cursor.node();
    if !node.has_error() && !node.is_error() && !node.is_missing() {
        return None;
    }
    if node.is_missing() {
        return Some((
            format!(
                "missing syntax element `{}` in {} pattern",
                node.kind(),
                display_name(language)
            ),
            ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32),
        ));
    }
    if cursor.goto_first_child() {
        loop {
            if let Some(found) = find_error_node(cursor, language) {
                cursor.goto_parent();
                return Some(found);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
    if node.is_error() {
        return Some((
            format!(
                "unexpected syntax error in {} pattern",
                display_name(language)
            ),
            ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32),
        ));
    }
    Some((
        format!("invalid {} pattern syntax", display_name(language)),
        ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32),
    ))
}

pub(crate) fn choose_collision_free_prefix(source: &str) -> String {
    let mut prefix = "__octo_hole_".to_string();
    while source.contains(&prefix) {
        prefix.push('_');
    }
    prefix
}

pub(crate) fn next_non_ws_byte(bytes: &[u8], mut pos: usize) -> Option<u8> {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    bytes.get(pos).copied()
}

pub(crate) fn consume_unicode_ident_tail(source: &str, mut end: usize) -> usize {
    while let Some(ch) = source[end..].chars().next() {
        if ch.is_alphanumeric() || ch == '_' {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

pub(crate) fn parse_metavar(
    source: &str,
    start: usize,
) -> Result<(String, usize), PatternParseError> {
    let bytes = source.as_bytes();
    let next = start + 1;
    if next >= bytes.len() {
        return Err(PatternParseError::new(
            "bare `$` is not a valid metavariable; expected uppercase name like `$VALUE`",
            ByteSpan::new(start as u32, next as u32),
        ));
    }

    if bytes[next..].starts_with(b"...") {
        let end = consume_unicode_ident_tail(source, next + 3);
        return Err(PatternParseError::new(
            format!(
                "ellipsis metavariable `{}` is not supported in this profile",
                &source[start..end]
            ),
            ByteSpan::new(start as u32, end as u32),
        ));
    }

    let first = bytes[next];
    if first.is_ascii_uppercase() {
        let mut end = next + 1;
        while end < bytes.len()
            && (bytes[end].is_ascii_uppercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        if let Some(ch) = source[end..].chars().next()
            && (ch.is_alphanumeric() || ch == '_')
        {
            let full_end = consume_unicode_ident_tail(source, end);
            return Err(PatternParseError::new(
                format!(
                    "invalid metavariable `{}`: metavariable names must use uppercase ASCII letters, digits, and underscores",
                    &source[start..full_end]
                ),
                ByteSpan::new(start as u32, full_end as u32),
            ));
        }
        return Ok((source[start..end].to_string(), end));
    }

    if first.is_ascii_lowercase() {
        let end = consume_unicode_ident_tail(source, next + 1);
        return Err(PatternParseError::new(
            format!(
                "invalid lowercase metavariable `{}`: metavariables must be uppercase (e.g., `${}`)",
                &source[start..end],
                source[next..end].to_ascii_uppercase()
            ),
            ByteSpan::new(start as u32, end as u32),
        ));
    }

    if first == b'_' {
        let end = consume_unicode_ident_tail(source, next + 1);
        return Err(PatternParseError::new(
            format!(
                "anonymous or underscore-prefixed metavariable `{}` is not supported in this profile",
                &source[start..end]
            ),
            ByteSpan::new(start as u32, end as u32),
        ));
    }

    let end = consume_unicode_ident_tail(source, next);
    let display_end = if end == next {
        next + source[next..].chars().next().map_or(0, char::len_utf8)
    } else {
        end
    };
    Err(PatternParseError::new(
        format!(
            "invalid metavariable `{}`: expected uppercase name like `$VALUE`",
            &source[start..display_end]
        ),
        ByteSpan::new(start as u32, display_end as u32),
    ))
}
