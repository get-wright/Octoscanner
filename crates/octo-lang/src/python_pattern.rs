use octo_core::{
    ByteSpan, LanguageId, ParsedPattern, PatternAst, PatternFragmentKind, PatternHole,
    PatternHoleKind, PatternNode, PatternParseError,
};
use std::collections::{BTreeSet, HashMap};
use tree_sitter::{Node, Parser, TreeCursor};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FrameKind {
    ParamList,
    Paren,
    Bracket,
    Brace,
    FStringExpr {
        quote: u8,
        triple: bool,
        is_raw: bool,
    },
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
    fn map_rewritten_span(&self, start: usize, end: usize, orig_len: usize) -> ByteSpan {
        let rs = start as u32;
        let re = end as u32;
        let mapped_start = self
            .segments
            .iter()
            .find(|s| rs >= s.rewritten_start && rs <= s.rewritten_end)
            .map(|s| {
                if s.rewritten_end == s.rewritten_start {
                    s.orig_start
                } else {
                    let delta = rs - s.rewritten_start;
                    (s.orig_start + delta).min(s.orig_end)
                }
            })
            .unwrap_or(orig_len as u32);
        let mapped_end = self
            .segments
            .iter()
            .find(|s| re >= s.rewritten_start && re <= s.rewritten_end)
            .map(|s| {
                if s.rewritten_end == s.rewritten_start {
                    s.orig_end
                } else {
                    let delta = re - s.rewritten_start;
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

    let mut parser = Parser::new();
    let language = tree_sitter_python::LANGUAGE.into();
    parser.set_language(&language).map_err(|err| {
        PatternParseError::new(
            format!("failed to configure Python grammar: {err}"),
            ByteSpan::new(0, source.len() as u32),
        )
    })?;

    let tree = parser
        .parse(&rewritten_out.rewritten, None)
        .ok_or_else(|| {
            PatternParseError::new(
                "tree-sitter-python failed to produce a syntax tree",
                ByteSpan::new(0, source.len() as u32),
            )
        })?;

    let root = tree.root_node();
    if root.has_error() {
        let (msg, err_span) = find_first_syntax_error(root);
        let mapped = rewritten_out.map_rewritten_span(err_span.0, err_span.1, source.len());
        return Err(PatternParseError::new(msg, mapped));
    }

    if let Some((msg, err_span)) = find_empty_block(root) {
        let mapped = rewritten_out.map_rewritten_span(err_span.0, err_span.1, source.len());
        return Err(PatternParseError::new(msg, mapped));
    }

    let mut has_syntax = false;
    let mut top_cursor = root.walk();
    if top_cursor.goto_first_child() {
        loop {
            let child = top_cursor.node();
            if child.is_named() && child.kind() != "comment" {
                has_syntax = true;
                break;
            }
            if !top_cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if !has_syntax {
        return Err(PatternParseError::new(
            "pattern contains no executable syntax (only comments or whitespace)",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let fragment = classify_fragment(root);
    let mut hole_by_rewritten = HashMap::with_capacity(rewritten_out.holes.len());
    let mut bound_set = BTreeSet::new();
    for hole in &rewritten_out.holes {
        hole_by_rewritten.insert(
            (hole.rewritten_span.start, hole.rewritten_span.end),
            hole.id,
        );
        if let PatternHoleKind::Metavariable { name } = &hole.kind {
            bound_set.insert(name.clone());
        }
    }

    let ast = lower_pattern_ast(root, &hole_by_rewritten);

    Ok(ParsedPattern {
        language: LanguageId::Python,
        raw: source.to_string(),
        rewritten: rewritten_out.rewritten,
        fragment,
        ast,
        holes: rewritten_out.holes,
        bound_metavars: bound_set.into_iter().collect(),
    })
}

fn classify_fragment(root: Node<'_>) -> PatternFragmentKind {
    if root.named_child_count() == 1
        && let Some(child) = root.named_child(0)
        && child.kind() == "expression_statement"
    {
        return PatternFragmentKind::Expression;
    }
    if root.named_child_count() == 1 {
        return PatternFragmentKind::Statement;
    }
    PatternFragmentKind::Module
}

fn find_empty_block(root: Node<'_>) -> Option<(String, (usize, usize))> {
    let mut cursor = root.walk();
    find_empty_block_cursor(&mut cursor)
}

fn find_empty_block_cursor(cursor: &mut TreeCursor<'_>) -> Option<(String, (usize, usize))> {
    let node = cursor.node();
    if node.kind() == "block" && node.child_count() == 0 {
        return Some((
            "missing indented block body in pattern".to_string(),
            (node.start_byte(), node.end_byte()),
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

fn find_first_syntax_error(root: Node<'_>) -> (String, (usize, usize)) {
    let mut cursor = root.walk();
    if let Some(found) = find_error_node(&mut cursor) {
        return found;
    }
    (
        "invalid Python pattern syntax".to_string(),
        (root.start_byte(), root.end_byte()),
    )
}

fn find_error_node(cursor: &mut TreeCursor<'_>) -> Option<(String, (usize, usize))> {
    let node = cursor.node();
    if !node.has_error() && !node.is_error() && !node.is_missing() {
        return None;
    }
    if node.is_missing() {
        return Some((
            format!("missing syntax element `{}` in pattern", node.kind()),
            (node.start_byte(), node.end_byte()),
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
            (node.start_byte(), node.end_byte()),
        ));
    }
    Some((
        "invalid Python pattern syntax".to_string(),
        (node.start_byte(), node.end_byte()),
    ))
}

fn lower_pattern_ast(root: Node<'_>, hole_by_rewritten: &HashMap<(u32, u32), u32>) -> PatternAst {
    let mut nodes = Vec::new();
    let mut cursor = root.walk();
    let root_id = build_pattern_node(&mut cursor, None, hole_by_rewritten, &mut nodes);
    PatternAst {
        root: root_id,
        nodes,
    }
}

fn build_pattern_node(
    cursor: &mut TreeCursor<'_>,
    field: Option<&str>,
    hole_by_rewritten: &HashMap<(u32, u32), u32>,
    nodes: &mut Vec<PatternNode>,
) -> u32 {
    let node = cursor.node();
    let start = node.start_byte() as u32;
    let end = node.end_byte() as u32;
    let id = nodes.len() as u32;
    nodes.push(PatternNode {
        kind: node.kind().to_string(),
        span: ByteSpan::new(start, end),
        hole_id: hole_by_rewritten.get(&(start, end)).copied(),
        field: field.map(str::to_string),
        is_named: node.is_named(),
        children: Vec::new(),
    });

    let mut children = Vec::new();
    if cursor.goto_first_child() {
        loop {
            let child_field = cursor.field_name();
            let child_id = build_pattern_node(cursor, child_field, hole_by_rewritten, nodes);
            children.push(child_id);
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
    nodes[id as usize].children = children;
    id
}

fn choose_collision_free_prefix(source: &str) -> String {
    let mut prefix = "__octo_hole_".to_string();
    while source.contains(&prefix) {
        prefix.push('_');
    }
    prefix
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
        if let Some((prefix_end, quote, triple, is_raw, is_fstring)) = match_string_start(bytes, i)
        {
            if is_fstring {
                let start = i;
                i = prefix_end + if triple { 3 } else { 1 };
                // Emit opening prefix + quotes verbatim.
                push_verbatim(&mut rewritten, &mut segments, start, i);
                // Consume literal content until closing quote or `{` expression.
                i = consume_fstring_segment(
                    source,
                    i,
                    quote,
                    triple,
                    is_raw,
                    &mut rewritten,
                    &mut segments,
                    &mut frames,
                );
            } else {
                let end = scan_string_end(bytes, prefix_end, quote, triple, is_raw);
                push_verbatim(&mut rewritten, &mut segments, i, end);
                i = end;
            }
            at_line_start = false;
            saw_def_keyword = false;
            awaiting_def_params = false;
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
            i = consume_fstring_segment(
                source,
                i,
                quote,
                triple,
                is_raw,
                &mut rewritten,
                &mut segments,
                &mut frames,
            );
            continue;
        }

        // Whitespace / newline tracking.
        if b == b'\n' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            at_line_start = true;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            continue;
        }

        // Metavariable token starting with `$`.
        if b == b'$' {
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
            let kind = match frames.last() {
                Some(FrameKind::ParamList) => PatternHoleKind::ParameterEllipsis,
                Some(FrameKind::Paren) => PatternHoleKind::ArgumentEllipsis,
                Some(FrameKind::Bracket | FrameKind::Brace) => PatternHoleKind::Ellipsis,
                _ if at_line_start => PatternHoleKind::StatementEllipsis,
                _ => PatternHoleKind::Ellipsis,
            };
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
            continue;
        }

        // Delimiters for context tracking.
        match b {
            b'(' => {
                if awaiting_def_params {
                    frames.push(FrameKind::ParamList);
                    awaiting_def_params = false;
                } else {
                    frames.push(FrameKind::Paren);
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                continue;
            }
            b')' => {
                if matches!(frames.last(), Some(FrameKind::ParamList | FrameKind::Paren)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                continue;
            }
            b'[' => {
                frames.push(FrameKind::Bracket);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                awaiting_def_params = false;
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
                continue;
            }
            b'{' => {
                frames.push(FrameKind::Brace);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                awaiting_def_params = false;
                continue;
            }
            b'}' => {
                if matches!(frames.last(), Some(FrameKind::Brace)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_line_start = false;
                saw_def_keyword = false;
                continue;
            }
            _ => {}
        }

        // Identifiers / keywords.
        if is_ident_start(b) {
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
            } else if saw_def_keyword {
                saw_def_keyword = false;
                awaiting_def_params = true;
            } else {
                awaiting_def_params = false;
            }
            at_line_start = false;
            continue;
        }

        // Any other UTF-8 character.
        let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
        push_verbatim(&mut rewritten, &mut segments, i, i + ch_len);
        at_line_start = b == b':' && frames.is_empty();
        i += ch_len;
        saw_def_keyword = false;
        awaiting_def_params = false;
    }

    Ok(RewriteOutput {
        rewritten,
        holes,
        segments,
    })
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
        let mut end = next + 3;
        while end < bytes.len() && is_ident_continue(bytes[end]) {
            end += 1;
        }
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
        // Reject mixed-case metavariable like `$Foo` or `$Value`.
        if end < bytes.len() && bytes[end].is_ascii_lowercase() {
            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }
            return Err(PatternParseError::new(
                format!(
                    "invalid metavariable `{}`: metavariable names must use uppercase ASCII letters, digits, and underscores",
                    &source[start..end]
                ),
                ByteSpan::new(start as u32, end as u32),
            ));
        }
        return Ok((source[start..end].to_string(), end));
    }

    if first.is_ascii_lowercase() {
        let mut end = next + 1;
        while end < bytes.len() && is_ident_continue(bytes[end]) {
            end += 1;
        }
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
        let mut end = next + 1;
        while end < bytes.len() && is_ident_continue(bytes[end]) {
            end += 1;
        }
        return Err(PatternParseError::new(
            format!(
                "anonymous or underscore-prefixed metavariable `{}` is not supported in this profile",
                &source[start..end]
            ),
            ByteSpan::new(start as u32, end as u32),
        ));
    }

    let mut end = next + 1;
    while end < bytes.len() && is_ident_continue(bytes[end]) {
        end += 1;
    }
    Err(PatternParseError::new(
        format!(
            "invalid metavariable `{}`: expected uppercase name like `$VALUE`",
            &source[start..end]
        ),
        ByteSpan::new(start as u32, end as u32),
    ))
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Checks if `bytes[pos..]` starts a Python string literal.
/// Returns `(quote_pos, quote_byte, is_triple, is_raw, is_fstring)`.
fn match_string_start(bytes: &[u8], pos: usize) -> Option<(usize, u8, bool, bool, bool)> {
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
    Some((p, quote, triple, is_raw, is_fstring))
}

fn scan_string_end(bytes: &[u8], quote_pos: usize, quote: u8, triple: bool, is_raw: bool) -> usize {
    let mut i = quote_pos + if triple { 3 } else { 1 };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            // Even in raw strings, `\"` / `\'` escapes the quote delimiter so scanning continues.
            if !is_raw || bytes[i + 1] == quote || bytes[i + 1] == b'\\' {
                i += 2;
                continue;
            }
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return i + 3;
            }
        } else if b == quote || b == b'\n' {
            return if b == quote { i + 1 } else { i };
        }
        i += 1;
    }
    bytes.len()
}

#[allow(clippy::too_many_arguments)]
fn consume_fstring_segment(
    source: &str,
    mut i: usize,
    quote: u8,
    triple: bool,
    is_raw: bool,
    rewritten: &mut String,
    segments: &mut Vec<SpanSegment>,
    frames: &mut Vec<FrameKind>,
) -> usize {
    let bytes = source.as_bytes();
    let start = i;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\'
            && i + 1 < bytes.len()
            && (!is_raw || bytes[i + 1] == quote || bytes[i + 1] == b'\\')
        {
            i += 2;
            continue;
        }
        if b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            // Emit literal up to and including `{`, then push f-string expr frame.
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
                quote,
                triple,
                is_raw,
            });
            return i + 1;
        }
        if b == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            i += 2;
            continue;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                i += 3;
                break;
            }
        } else if b == quote || b == b'\n' {
            if b == quote {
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
