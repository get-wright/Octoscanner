use crate::parser_pool::with_parser;
use crate::python_lower::lower_python_pattern_tree;
use octo_core::{
    ByteSpan, LanguageId, ParsedPattern, PatternFragmentKind, PatternHole, PatternHoleKind,
    PatternParseError,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::{Node, TreeCursor};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FrameKind {
    ParamList {
        at_param_start: bool,
    },
    CallArgList {
        at_arg_start: bool,
    },
    Paren,
    Bracket,
    Brace {
        /// The display holds `key: value` entries.
        is_dict: bool,
    },
    FStringExpr {
        quote: u8,
        triple: bool,
        is_raw: bool,
    },
}

#[derive(Copy, Clone, Debug)]
struct StringDelim {
    quote_pos: usize,
    quote: u8,
    triple: bool,
    is_raw: bool,
    is_fstring: bool,
}

#[derive(Copy, Clone, Debug)]
struct SpanSegment {
    rewritten_start: u32,
    rewritten_end: u32,
    orig_start: u32,
    orig_end: u32,
}

#[derive(Debug)]
struct RewriteOutput {
    rewritten: String,
    holes: Vec<PatternHole>,
    segments: Vec<SpanSegment>,
}

impl RewriteOutput {
    fn map_rewritten_span(&self, span: ByteSpan, orig_len: usize) -> ByteSpan {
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
}

pub fn parse_python_pattern(source: &str) -> Result<ParsedPattern, PatternParseError> {
    if source.trim().is_empty() {
        return Err(PatternParseError::new(
            "pattern must not be empty",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let rewritten_out = rewrite_python_pattern(source)?;

    let tree = with_parser(LanguageId::Python, |parser| {
        parser
            .parse(&rewritten_out.rewritten, None)
            .ok_or_else(|| "tree-sitter-python failed to produce a syntax tree".to_string())
    })
    .map_err(|msg| PatternParseError::new(msg, ByteSpan::new(0, source.len() as u32)))?;

    let root = tree.root_node();
    if root.has_error() {
        let (msg, err_span) = find_first_syntax_error(root);
        let mapped = rewritten_out.map_rewritten_span(err_span, source.len());
        return Err(PatternParseError::new(msg, mapped));
    }

    if let Some((msg, err_span)) = find_empty_block(root) {
        let mapped = rewritten_out.map_rewritten_span(err_span, source.len());
        return Err(PatternParseError::new(msg, mapped));
    }

    if !has_non_comment_child(root) {
        return Err(PatternParseError::new(
            "pattern contains no executable syntax (only comments or whitespace)",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let fragment = classify_fragment(root);
    let ast = lower_python_pattern_tree(
        Arc::from(rewritten_out.rewritten.as_str()),
        root,
        &rewritten_out.holes,
    );
    let mut bound_set = BTreeSet::new();
    for hole in &rewritten_out.holes {
        if let PatternHoleKind::Metavariable { name } = &hole.kind {
            bound_set.insert(name.clone());
        }
    }

    Ok(ParsedPattern {
        language: LanguageId::Python,
        fragment,
        source: source.to_string(),
        ast,
        holes: rewritten_out.holes,
        bound_metavars: bound_set.into_iter().collect(),
    })
}

fn has_non_comment_child(root: Node<'_>) -> bool {
    let mut cursor = root.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" {
                return true;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    false
}

fn classify_fragment(root: Node<'_>) -> PatternFragmentKind {
    let mut non_comment_count = 0usize;
    let mut first_kind = None;
    let mut cursor = root.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" {
                non_comment_count += 1;
                if first_kind.is_none() {
                    first_kind = Some(child.kind());
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if non_comment_count == 1 && first_kind == Some("expression_statement") {
        return PatternFragmentKind::Expression;
    }
    if non_comment_count == 1 {
        return PatternFragmentKind::Statement;
    }
    PatternFragmentKind::Module
}

fn node_byte_span(node: Node<'_>) -> ByteSpan {
    ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn find_empty_block(root: Node<'_>) -> Option<(String, ByteSpan)> {
    let mut cursor = root.walk();
    find_empty_block_cursor(&mut cursor)
}

fn find_empty_block_cursor(cursor: &mut TreeCursor<'_>) -> Option<(String, ByteSpan)> {
    let node = cursor.node();
    if node.kind() == "block" && node.child_count() == 0 {
        return Some((
            "missing indented block body in pattern".to_string(),
            node_byte_span(node),
        ));
    }
    if cursor.goto_first_child() {
        loop {
            if let Some(found) = find_empty_block_cursor(cursor) {
                cursor.goto_parent();
                return Some(found);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
    None
}

fn find_first_syntax_error(root: Node<'_>) -> (String, ByteSpan) {
    let mut cursor = root.walk();
    if let Some(found) = find_error_node(&mut cursor) {
        return found;
    }
    (
        "invalid Python pattern syntax".to_string(),
        node_byte_span(root),
    )
}

fn find_error_node(cursor: &mut TreeCursor<'_>) -> Option<(String, ByteSpan)> {
    let node = cursor.node();
    if !node.has_error() && !node.is_error() && !node.is_missing() {
        return None;
    }
    if node.is_missing() {
        return Some((
            format!("missing syntax element `{}` in pattern", node.kind()),
            node_byte_span(node),
        ));
    }
    if cursor.goto_first_child() {
        loop {
            if let Some(found) = find_error_node(cursor) {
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
            "unexpected syntax error in pattern".to_string(),
            node_byte_span(node),
        ));
    }
    Some((
        "invalid Python pattern syntax".to_string(),
        node_byte_span(node),
    ))
}

fn choose_collision_free_prefix(source: &str) -> String {
    let mut prefix = "__octo_hole_".to_string();
    while source.contains(&prefix) {
        prefix.push('_');
    }
    prefix
}

fn next_non_ws_is_arg_end(bytes: &[u8], mut pos: usize) -> bool {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos < bytes.len() && matches!(bytes[pos], b',' | b')')
}

fn prev_non_ws(bytes: &[u8], pos: usize) -> Option<u8> {
    bytes[..pos]
        .iter()
        .rev()
        .find(|b| !b.is_ascii_whitespace())
        .copied()
}

fn next_non_ws_is_entry_end(bytes: &[u8], pos: usize) -> bool {
    bytes[pos..]
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b',' || b == b'}')
}

/// Whether the display opened just before `pos` has a `:` of its own, which makes it a dict.
fn brace_holds_entries(bytes: &[u8], mut pos: usize) -> bool {
    let mut depth = 0usize;
    while pos < bytes.len() {
        if let Some(delim) = match_string_start(bytes, pos) {
            pos = scan_string_end(bytes, delim);
            continue;
        }
        match bytes[pos] {
            b'(' | b'[' | b'{' => depth += 1,
            b'}' if depth == 0 => return false,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => return true,
            _ => {}
        }
        pos += 1;
    }
    false
}

fn is_python_keyword_non_callable(ident: &str) -> bool {
    matches!(
        ident,
        "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
    )
}

fn clear_arg_start(frames: &mut [FrameKind]) {
    match frames.last_mut() {
        Some(FrameKind::CallArgList { at_arg_start }) => *at_arg_start = false,
        Some(FrameKind::ParamList { at_param_start }) => *at_param_start = false,
        _ => {}
    }
}

fn rewrite_python_pattern(source: &str) -> Result<RewriteOutput, PatternParseError> {
    let bytes = source.as_bytes();
    let prefix = choose_collision_free_prefix(source);
    let mut rewritten = String::with_capacity(source.len() + 32);
    let mut holes = Vec::new();
    let mut segments = Vec::new();

    let mut i = 0usize;
    let mut at_line_start = true;
    let mut saw_def_keyword = false;
    let mut awaiting_def_params = false;
    let mut prev_can_call = false;
    let mut frames: Vec<FrameKind> = Vec::new();

    let push_verbatim =
        |out: &mut String, segs: &mut Vec<SpanSegment>, start: usize, end: usize| {
            if start == end {
                return;
            }
            let rs = out.len() as u32;
            out.push_str(&source[start..end]);
            let re = out.len() as u32;
            segs.push(SpanSegment {
                rewritten_start: rs,
                rewritten_end: re,
                orig_start: start as u32,
                orig_end: end as u32,
            });
        };

    while i < bytes.len() {
        let b = bytes[i];

        // Comment: preserve verbatim until newline or EOF.
        if b == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_verbatim(&mut rewritten, &mut segments, start, i);
            continue;
        }

        // String literal (with optional prefixes such as r, b, u, f).
        if let Some(delim) = match_string_start(bytes, i) {
            clear_arg_start(&mut frames);
            if delim.is_fstring {
                let start = i;
                i = delim.quote_pos + if delim.triple { 3 } else { 1 };
                push_verbatim(&mut rewritten, &mut segments, start, i);
                i = consume_fstring_segment(
                    source,
                    i,
                    delim,
                    &mut rewritten,
                    &mut segments,
                    &mut frames,
                );
            } else {
                let end = scan_string_end(bytes, delim);
                push_verbatim(&mut rewritten, &mut segments, i, end);
                i = end;
            }
            at_line_start = false;
            saw_def_keyword = false;
            awaiting_def_params = false;
            prev_can_call = false;
            continue;
        }

        // Inside an f-string interpolation, `}` closes the expression and resumes literal text.
        if b == b'}'
            && let Some(FrameKind::FStringExpr {
                quote,
                triple,
                is_raw,
            }) = frames.last().copied()
        {
            frames.pop();
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            let delim = StringDelim {
                quote_pos: i,
                quote,
                triple,
                is_raw,
                is_fstring: true,
            };
            i = consume_fstring_segment(
                source,
                i,
                delim,
                &mut rewritten,
                &mut segments,
                &mut frames,
            );
            prev_can_call = false;
            continue;
        }

        // Whitespace / newline tracking.
        if b == b'\n' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            at_line_start = frames.is_empty();
            prev_can_call = false;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            continue;
        }

        // Metavariable token starting with `$`.
        if b == b'$' {
            clear_arg_start(&mut frames);
            let start = i;
            let (name, end) = parse_metavar(source, start)?;
            let id = holes.len() as u32;
            let placeholder = format!("{prefix}m{id}");
            let rs = rewritten.len() as u32;
            rewritten.push_str(&placeholder);
            let re = rewritten.len() as u32;
            segments.push(SpanSegment {
                rewritten_start: rs,
                rewritten_end: re,
                orig_start: start as u32,
                orig_end: end as u32,
            });
            holes.push(PatternHole {
                id,
                kind: PatternHoleKind::Metavariable { name },
                original_span: ByteSpan::new(start as u32, end as u32),
                rewritten_span: ByteSpan::new(rs, re),
            });
            i = end;
            at_line_start = false;
            if saw_def_keyword {
                saw_def_keyword = false;
                awaiting_def_params = true;
            }
            prev_can_call = true;
            continue;
        }

        // Pattern ellipsis `...` (not part of a longer dot run).
        if b == b'.'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'.'
            && (i == 0 || bytes[i - 1] != b'.')
            && (i + 3 == bytes.len() || bytes[i + 3] != b'.')
        {
            // `...` between dict entries is spelled `**...` so the display still parses.
            if matches!(frames.last(), Some(FrameKind::Brace { is_dict: true }))
                && matches!(prev_non_ws(bytes, i), Some(b'{' | b','))
                && next_non_ws_is_entry_end(bytes, i + 3)
            {
                rewritten.push_str("**");
            }
            let kind = match frames.last() {
                Some(FrameKind::ParamList {
                    at_param_start: true,
                }) if next_non_ws_is_arg_end(bytes, i + 3) => PatternHoleKind::ParameterEllipsis,
                Some(FrameKind::CallArgList { at_arg_start: true })
                    if next_non_ws_is_arg_end(bytes, i + 3) =>
                {
                    PatternHoleKind::ArgumentEllipsis
                }
                Some(
                    FrameKind::ParamList { .. }
                    | FrameKind::CallArgList { .. }
                    | FrameKind::Paren
                    | FrameKind::Bracket
                    | FrameKind::Brace { .. },
                ) => PatternHoleKind::Ellipsis,
                _ if at_line_start => PatternHoleKind::StatementEllipsis,
                _ => PatternHoleKind::Ellipsis,
            };
            clear_arg_start(&mut frames);
            let id = holes.len() as u32;
            let placeholder = format!("{prefix}e{id}");
            let rs = rewritten.len() as u32;
            rewritten.push_str(&placeholder);
            let re = rewritten.len() as u32;
            segments.push(SpanSegment {
                rewritten_start: rs,
                rewritten_end: re,
                orig_start: i as u32,
                orig_end: (i + 3) as u32,
            });
            holes.push(PatternHole {
                id,
                kind,
                original_span: ByteSpan::new(i as u32, (i + 3) as u32),
                rewritten_span: ByteSpan::new(rs, re),
            });
            i += 3;
            at_line_start = false;
            saw_def_keyword = false;
            awaiting_def_params = false;
            prev_can_call = false;
            continue;
        }

        // Delimiters for context tracking.
        match b {
            b'(' => {
                clear_arg_start(&mut frames);
                if awaiting_def_params {
                    frames.push(FrameKind::ParamList {
                        at_param_start: true,
                    });
                    awaiting_def_params = false;
                } else if prev_can_call {
                    frames.push(FrameKind::CallArgList { at_arg_start: true });
                } else {
                    frames.push(FrameKind::Paren);
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                prev_can_call = false;
                continue;
            }
            b')' => {
                if matches!(
                    frames.last(),
                    Some(
                        FrameKind::ParamList { .. }
                            | FrameKind::CallArgList { .. }
                            | FrameKind::Paren
                    )
                ) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                prev_can_call = true;
                continue;
            }
            b'[' => {
                clear_arg_start(&mut frames);
                frames.push(FrameKind::Bracket);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                awaiting_def_params = false;
                prev_can_call = false;
                continue;
            }
            b']' => {
                if matches!(frames.last(), Some(FrameKind::Bracket)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                prev_can_call = true;
                continue;
            }
            b'{' => {
                clear_arg_start(&mut frames);
                frames.push(FrameKind::Brace {
                    is_dict: brace_holds_entries(bytes, i + 1),
                });
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                awaiting_def_params = false;
                prev_can_call = false;
                continue;
            }
            b'}' => {
                if matches!(frames.last(), Some(FrameKind::Brace { .. })) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                prev_can_call = false;
                continue;
            }
            b',' => {
                match frames.last_mut() {
                    Some(FrameKind::CallArgList { at_arg_start }) => *at_arg_start = true,
                    Some(FrameKind::ParamList { at_param_start }) => *at_param_start = true,
                    _ => {}
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                prev_can_call = false;
                continue;
            }
            _ => {}
        }

        // Identifiers / keywords.
        if is_ident_start(b) {
            clear_arg_start(&mut frames);
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &source[start..i];
            push_verbatim(&mut rewritten, &mut segments, start, i);
            if ident == "def" && frames.is_empty() {
                saw_def_keyword = true;
                awaiting_def_params = false;
                prev_can_call = false;
            } else if saw_def_keyword {
                saw_def_keyword = false;
                awaiting_def_params = true;
                prev_can_call = false;
            } else {
                awaiting_def_params = false;
                prev_can_call = !is_python_keyword_non_callable(ident);
            }
            at_line_start = false;
            continue;
        }

        // Any other UTF-8 character.
        clear_arg_start(&mut frames);
        let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
        push_verbatim(&mut rewritten, &mut segments, i, i + ch_len);
        at_line_start = (b == b':' || b == b';') && frames.is_empty();
        i += ch_len;
        saw_def_keyword = false;
        awaiting_def_params = false;
        prev_can_call = false;
    }

    Ok(RewriteOutput {
        rewritten,
        holes,
        segments,
    })
}

fn consume_unicode_ident_tail(source: &str, mut end: usize) -> usize {
    while let Some(ch) = source[end..].chars().next() {
        if ch.is_alphanumeric() || ch == '_' {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn parse_metavar(source: &str, start: usize) -> Result<(String, usize), PatternParseError> {
    let bytes = source.as_bytes();
    let next = start + 1;
    if next >= bytes.len() {
        return Err(PatternParseError::new(
            "bare `$` is not a valid metavariable; expected uppercase name like `$VALUE`",
            ByteSpan::new(start as u32, next as u32),
        ));
    }

    // Reject ellipsis metavariable `$...NAME`.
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
        // Reject mixed-case or Unicode-continued metavariables like `$Foo` or `$Xé`.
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

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Checks if `bytes[pos..]` starts a Python string literal.
fn match_string_start(bytes: &[u8], pos: usize) -> Option<StringDelim> {
    let mut p = pos;
    let mut is_raw = false;
    let mut is_fstring = false;
    let mut prefix_len = 0usize;

    while p < bytes.len() && prefix_len < 2 {
        match bytes[p] {
            b'r' | b'R' => {
                is_raw = true;
                p += 1;
                prefix_len += 1;
            }
            b'f' | b'F' => {
                is_fstring = true;
                p += 1;
                prefix_len += 1;
            }
            b'b' | b'B' | b'u' | b'U' => {
                p += 1;
                prefix_len += 1;
            }
            _ => break,
        }
    }

    if p >= bytes.len() {
        return None;
    }
    let quote = bytes[p];
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let triple = p + 2 < bytes.len() && bytes[p + 1] == quote && bytes[p + 2] == quote;
    Some(StringDelim {
        quote_pos: p,
        quote,
        triple,
        is_raw,
        is_fstring,
    })
}

fn scan_string_end(bytes: &[u8], delim: StringDelim) -> usize {
    let mut i = delim.quote_pos + if delim.triple { 3 } else { 1 };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\'
            && i + 1 < bytes.len()
            && (!delim.is_raw || bytes[i + 1] == delim.quote || bytes[i + 1] == b'\\')
        {
            i += 2;
            continue;
        }
        if delim.triple {
            if i + 2 < bytes.len()
                && bytes[i] == delim.quote
                && bytes[i + 1] == delim.quote
                && bytes[i + 2] == delim.quote
            {
                return i + 3;
            }
        } else if b == delim.quote || b == b'\n' {
            return if b == delim.quote { i + 1 } else { i };
        }
        i += 1;
    }
    bytes.len()
}

fn consume_fstring_segment(
    source: &str,
    mut i: usize,
    delim: StringDelim,
    rewritten: &mut String,
    segments: &mut Vec<SpanSegment>,
    frames: &mut Vec<FrameKind>,
) -> usize {
    let bytes = source.as_bytes();
    let start = i;
    while i < bytes.len() {
        let b = bytes[i];
        // In Python f-strings, `\` never escapes `{` or `}` (only `{{` and `}}` do).
        if b == b'\\'
            && i + 1 < bytes.len()
            && bytes[i + 1] != b'{'
            && bytes[i + 1] != b'}'
            && (!delim.is_raw || bytes[i + 1] == delim.quote || bytes[i + 1] == b'\\')
        {
            i += 2;
            continue;
        }
        if b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let rs = rewritten.len() as u32;
            rewritten.push_str(&source[start..=i]);
            let re = rewritten.len() as u32;
            segments.push(SpanSegment {
                rewritten_start: rs,
                rewritten_end: re,
                orig_start: start as u32,
                orig_end: (i + 1) as u32,
            });
            frames.push(FrameKind::FStringExpr {
                quote: delim.quote,
                triple: delim.triple,
                is_raw: delim.is_raw,
            });
            return i + 1;
        }
        if b == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            i += 2;
            continue;
        }
        if delim.triple {
            if i + 2 < bytes.len()
                && bytes[i] == delim.quote
                && bytes[i + 1] == delim.quote
                && bytes[i + 2] == delim.quote
            {
                i += 3;
                break;
            }
        } else if b == delim.quote || b == b'\n' {
            if b == delim.quote {
                i += 1;
            }
            break;
        }
        i += 1;
    }
    if i > start {
        let rs = rewritten.len() as u32;
        rewritten.push_str(&source[start..i]);
        let re = rewritten.len() as u32;
        segments.push(SpanSegment {
            rewritten_start: rs,
            rewritten_end: re,
            orig_start: start as u32,
            orig_end: i as u32,
        });
    }
    i
}
