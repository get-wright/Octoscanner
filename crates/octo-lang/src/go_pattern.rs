//! Token-aware Go pattern rewriting and fail-closed validation (`$METAVAR` and `...`).
//!
//! Distinguishes pattern ellipses from Go's native variadic syntax (`args...`, `...T`, `[...]T`)
//! and wraps expression/statement/declaration fragments in a minimal synthetic Go context while
//! mapping syntax error spans back to the original pattern source bytes.

use crate::go_lower::lower_go_pattern_subtree;
use crate::parser_pool::with_parser;
use octo_core::{
    ByteSpan, LanguageId, ParsedPattern, PatternFragmentKind, PatternHole, PatternHoleKind,
    PatternParseError,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::{Node, TreeCursor};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FrameKind {
    ParamList { at_param_start: bool },
    CallArgList { at_arg_start: bool },
    Paren { is_receiver: bool },
    Bracket { is_type_params: bool },
    Brace,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FuncState {
    None,
    /// Immediately after `func` keyword (next `(` may be receiver or anonymous param list; ident is name).
    AfterFunc,
    /// Inside receiver `(r *T)` of a method declaration.
    InReceiver,
    /// Immediately after receiver `)` (expecting method name).
    AfterReceiver,
    /// After function/method name (next `[` starts type params; next `(` starts param list).
    AfterName,
    /// Inside generic type parameter list `[T any]`.
    InTypeParams,
    /// Immediately after generic type parameter list `]` (expecting param list `(`).
    AfterTypeParams,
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

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum WrapperKind {
    None,
    Package,
    FunctionBody,
}

pub fn parse_go_pattern(source: &str) -> Result<ParsedPattern, PatternParseError> {
    if source.trim().is_empty() {
        return Err(PatternParseError::new(
            "pattern must not be empty",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let wrapper = select_wrapper(source);
    let rewritten_out = rewrite_go_pattern(source, wrapper)?;

    let tree = with_parser(LanguageId::Go, |parser| {
        parser
            .parse(&rewritten_out.rewritten, None)
            .ok_or_else(|| "tree-sitter-go failed to produce a syntax tree".to_string())
    })
    .map_err(|msg| PatternParseError::new(msg, ByteSpan::new(0, source.len() as u32)))?;

    let root = tree.root_node();
    if root.has_error() {
        let (msg, err_span) = find_first_syntax_error(root);
        let mapped = rewritten_out.map_rewritten_span(err_span, source.len());
        return Err(PatternParseError::new(msg, mapped));
    }

    let container = match wrapper {
        WrapperKind::None | WrapperKind::Package => root,
        WrapperKind::FunctionBody => extract_synthetic_func_body(root).ok_or_else(|| {
            PatternParseError::new(
                "invalid Go pattern: unexpected unbalanced braces or top-level declaration",
                ByteSpan::new(0, source.len() as u32),
            )
        })?,
    };

    if !has_non_comment_child(container, wrapper == WrapperKind::Package) {
        return Err(PatternParseError::new(
            "pattern contains no executable syntax (only comments or whitespace)",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let fragment = classify_fragment(container, wrapper);
    let ast = lower_go_pattern_subtree(
        Arc::from(rewritten_out.rewritten.as_str()),
        container,
        &rewritten_out.holes,
    );

    // Strip the synthetic `package _` declaration child when using WrapperKind::Package
    // so patterns like `import "fmt"` or `func $F(...) { ... }` match cleanly.
    let ast = if wrapper == WrapperKind::Package {
        strip_leading_package_clause(ast)
    } else {
        ast
    };

    let mut bound_set = BTreeSet::new();
    for hole in &rewritten_out.holes {
        if let PatternHoleKind::Metavariable { name } = &hole.kind {
            bound_set.insert(name.clone());
        }
    }

    Ok(ParsedPattern {
        language: LanguageId::Go,
        fragment,
        source: source.to_string(),
        ast,
        holes: rewritten_out.holes,
        bound_metavars: bound_set.into_iter().collect(),
    })
}

fn strip_leading_package_clause(mut ast: octo_core::NormalizedAst) -> octo_core::NormalizedAst {
    let root_idx = ast.root.0 as usize;
    let start = ast.nodes[root_idx].child_start as usize;
    let len = ast.nodes[root_idx].child_len as usize;
    if len > 0 {
        let first_id = ast.children[start];
        if ast.nodes[first_id.0 as usize].kind == octo_core::AstNodeKind::Declaration
            && ast.node_text(first_id).trim_start().starts_with("package ")
        {
            ast.nodes[root_idx].child_start += 1;
            ast.nodes[root_idx].child_len -= 1;
        }
    }
    ast
}

fn extract_synthetic_func_body(root: Node<'_>) -> Option<Node<'_>> {
    let mut named = Vec::new();
    let mut cursor = root.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" {
                named.push(child);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if named.len() != 2 {
        return None;
    }
    if named[0].kind() != "package_clause" || named[1].kind() != "function_declaration" {
        return None;
    }
    named[1].child_by_field_name("body")
}

fn select_wrapper(source: &str) -> WrapperKind {
    let trimmed = skip_leading_ws_and_comments(source);
    if starts_with_keyword(trimmed, "package") {
        return WrapperKind::None;
    }
    if starts_with_keyword(trimmed, "import") || starts_with_keyword(trimmed, "type") {
        return WrapperKind::Package;
    }
    if starts_with_keyword(trimmed, "func") {
        let after = trimmed["func".len()..].trim_start();
        if after.starts_with('(') {
            // Distinguish method declaration `func (r *T) Name(...)` from func literal `func(...) {`.
            if let Some(close) = find_matching_paren(after) {
                let post = after[close + 1..].trim_start();
                if post
                    .chars()
                    .next()
                    .is_some_and(|c| c == '$' || c.is_ascii_alphabetic() || c == '_')
                {
                    return WrapperKind::Package;
                }
            }
            return WrapperKind::FunctionBody;
        }
        return WrapperKind::Package;
    }
    WrapperKind::FunctionBody
}

fn skip_leading_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("//") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return s,
            }
        } else {
            return s;
        }
    }
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    let Some(rest) = s.strip_prefix(kw) else {
        return false;
    };
    !rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn has_non_comment_child(container: Node<'_>, skip_first_package: bool) -> bool {
    let inner = unwrap_block_statement_list(container);
    let mut cursor = inner.walk();
    let mut skipped_pkg = !skip_first_package;
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" && child.kind() != "empty_statement" {
                if !skipped_pkg && child.kind() == "package_clause" {
                    skipped_pkg = true;
                } else {
                    return true;
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    false
}

fn unwrap_block_statement_list(container: Node<'_>) -> Node<'_> {
    if container.kind() == "block" {
        let mut cursor = container.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if child.kind() == "statement_list" {
                    return child;
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
    container
}

fn classify_fragment(container: Node<'_>, wrapper: WrapperKind) -> PatternFragmentKind {
    let inner = unwrap_block_statement_list(container);
    let mut count = 0usize;
    let mut first_kind = None;
    let mut skipped_pkg = wrapper != WrapperKind::Package;
    let mut cursor = inner.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" && child.kind() != "empty_statement" {
                if !skipped_pkg && child.kind() == "package_clause" {
                    skipped_pkg = true;
                } else {
                    count += 1;
                    if first_kind.is_none() {
                        first_kind = Some(child.kind());
                    }
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if count == 1 && first_kind == Some("expression_statement") {
        PatternFragmentKind::Expression
    } else if count == 1 {
        PatternFragmentKind::Statement
    } else {
        PatternFragmentKind::Module
    }
}

fn node_byte_span(node: Node<'_>) -> ByteSpan {
    ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn find_first_syntax_error(root: Node<'_>) -> (String, ByteSpan) {
    let mut cursor = root.walk();
    if let Some(found) = find_error_node(&mut cursor) {
        return found;
    }
    (
        "invalid Go pattern syntax".to_string(),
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
        "invalid Go pattern syntax".to_string(),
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

fn next_non_ws_byte(bytes: &[u8], mut pos: usize) -> Option<u8> {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    bytes.get(pos).copied()
}

fn prev_non_ws_byte(bytes: &[u8], mut pos: usize) -> Option<u8> {
    while pos > 0 {
        pos -= 1;
        if !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            return Some(bytes[pos]);
        }
    }
    None
}

fn is_go_keyword_non_callable(ident: &str) -> bool {
    matches!(
        ident,
        "break"
            | "case"
            | "chan"
            | "const"
            | "continue"
            | "default"
            | "defer"
            | "else"
            | "fallthrough"
            | "for"
            | "func"
            | "go"
            | "goto"
            | "if"
            | "import"
            | "interface"
            | "map"
            | "package"
            | "range"
            | "return"
            | "select"
            | "struct"
            | "switch"
            | "type"
            | "var"
    )
}

fn clear_arg_start(frames: &mut [FrameKind]) {
    match frames.last_mut() {
        Some(FrameKind::CallArgList { at_arg_start }) => *at_arg_start = false,
        Some(FrameKind::ParamList { at_param_start }) => *at_param_start = false,
        _ => {}
    }
}

fn rewrite_go_pattern(
    source: &str,
    wrapper: WrapperKind,
) -> Result<RewriteOutput, PatternParseError> {
    let bytes = source.as_bytes();
    let prefix = choose_collision_free_prefix(source);
    let mut rewritten = String::with_capacity(source.len() + 64);
    let mut holes = Vec::new();
    let mut segments = Vec::new();

    match wrapper {
        WrapperKind::None => {}
        WrapperKind::Package => rewritten.push_str("package _\n"),
        WrapperKind::FunctionBody => rewritten.push_str("package _\nfunc _() {\n"),
    }

    let mut i = 0usize;
    let mut at_stmt_start = true;
    let mut func_state = FuncState::None;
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

        // Line comment `//...`
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_verbatim(&mut rewritten, &mut segments, start, i);
            continue;
        }

        // Block comment `/*...*/`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_verbatim(&mut rewritten, &mut segments, start, i);
            continue;
        }

        // Interpreted string literal `"..."` or rune literal `'...'`
        if b == b'"' || b == b'\'' {
            clear_arg_start(&mut frames);
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_verbatim(&mut rewritten, &mut segments, start, i);
            at_stmt_start = false;
            func_state = FuncState::None;
            prev_can_call = false;
            continue;
        }

        // Raw string literal `` `...` `` (no backslash escaping in Go)
        if b == b'`' {
            clear_arg_start(&mut frames);
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            push_verbatim(&mut rewritten, &mut segments, start, i);
            at_stmt_start = false;
            func_state = FuncState::None;
            prev_can_call = false;
            continue;
        }

        // Newline / whitespace.
        if b == b'\n' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            at_stmt_start = !matches!(
                frames.last(),
                Some(
                    FrameKind::CallArgList { .. }
                        | FrameKind::ParamList { .. }
                        | FrameKind::Paren { .. }
                        | FrameKind::Bracket { .. }
                )
            );
            prev_can_call = false;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            continue;
        }

        // Metavariable `$NAME`.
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
            at_stmt_start = false;
            func_state = match func_state {
                FuncState::AfterFunc | FuncState::AfterReceiver => FuncState::AfterName,
                FuncState::InReceiver => FuncState::InReceiver,
                FuncState::InTypeParams => FuncState::InTypeParams,
                _ => FuncState::None,
            };
            prev_can_call = true;
            continue;
        }

        // `...` — distinguish Go's native variadic syntax from pattern ellipsis!
        if b == b'.'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'.'
            && (i == 0 || bytes[i - 1] != b'.')
            && (i + 3 == bytes.len() || bytes[i + 3] != b'.')
        {
            let next_b = next_non_ws_byte(bytes, i + 3);
            let prev_b = prev_non_ws_byte(bytes, i);
            let is_native_array_len = prev_b == Some(b'[') && next_b == Some(b']');
            let is_native_variadic_arg = matches!(
                frames.last(),
                Some(FrameKind::CallArgList {
                    at_arg_start: false
                })
            );
            let is_native_variadic_param =
                matches!(frames.last(), Some(FrameKind::ParamList { .. }))
                    && !matches!(next_b, Some(b',' | b')'));

            if is_native_array_len || is_native_variadic_arg || is_native_variadic_param {
                // Keep Go's native `...` verbatim!
                clear_arg_start(&mut frames);
                push_verbatim(&mut rewritten, &mut segments, i, i + 3);
                i += 3;
                at_stmt_start = false;
                prev_can_call = false;
                continue;
            }

            let kind = match frames.last() {
                Some(FrameKind::ParamList {
                    at_param_start: true,
                }) if matches!(next_b, Some(b',' | b')')) => PatternHoleKind::ParameterEllipsis,
                Some(FrameKind::CallArgList { at_arg_start: true })
                    if matches!(next_b, Some(b',' | b')')) =>
                {
                    PatternHoleKind::ArgumentEllipsis
                }
                _ if at_stmt_start => PatternHoleKind::StatementEllipsis,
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
            at_stmt_start = false;
            if !matches!(func_state, FuncState::InReceiver | FuncState::InTypeParams) {
                func_state = FuncState::None;
            }
            prev_can_call = false;
            continue;
        }

        // Delimiters for context tracking.
        match b {
            b'(' => {
                clear_arg_start(&mut frames);
                match func_state {
                    FuncState::AfterFunc => {
                        // Distinguish method receiver `func (r *T) Name(...)` from anonymous `func(...)`.
                        let is_receiver = find_matching_paren(&source[i..]).is_some_and(|close| {
                            next_non_ws_byte(bytes, i + close + 1).is_some_and(|nb| {
                                nb == b'$' || nb.is_ascii_alphabetic() || nb == b'_'
                            })
                        });
                        if is_receiver {
                            frames.push(FrameKind::Paren { is_receiver: true });
                            func_state = FuncState::InReceiver;
                        } else {
                            frames.push(FrameKind::ParamList {
                                at_param_start: true,
                            });
                            func_state = FuncState::None;
                        }
                    }
                    FuncState::AfterName | FuncState::AfterTypeParams => {
                        frames.push(FrameKind::ParamList {
                            at_param_start: true,
                        });
                        func_state = FuncState::None;
                    }
                    FuncState::InReceiver | FuncState::InTypeParams => {
                        frames.push(FrameKind::Paren { is_receiver: false });
                    }
                    _ if prev_can_call => {
                        frames.push(FrameKind::CallArgList { at_arg_start: true });
                        func_state = FuncState::None;
                    }
                    _ => {
                        frames.push(FrameKind::Paren { is_receiver: false });
                        func_state = FuncState::None;
                    }
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = false;
                continue;
            }
            b')' => {
                if let Some(frame) = frames.last().copied()
                    && matches!(
                        frame,
                        FrameKind::ParamList { .. }
                            | FrameKind::CallArgList { .. }
                            | FrameKind::Paren { .. }
                    )
                {
                    frames.pop();
                    if matches!(frame, FrameKind::Paren { is_receiver: true }) {
                        func_state = FuncState::AfterReceiver;
                    }
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = true;
                continue;
            }
            b'[' => {
                clear_arg_start(&mut frames);
                let is_type_params = func_state == FuncState::AfterName;
                frames.push(FrameKind::Bracket { is_type_params });
                if is_type_params {
                    func_state = FuncState::InTypeParams;
                } else if !matches!(func_state, FuncState::InReceiver | FuncState::InTypeParams) {
                    func_state = FuncState::None;
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = false;
                continue;
            }
            b']' => {
                if let Some(FrameKind::Bracket { is_type_params }) = frames.last().copied() {
                    frames.pop();
                    if is_type_params {
                        func_state = FuncState::AfterTypeParams;
                    }
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = true;
                continue;
            }
            b'{' => {
                clear_arg_start(&mut frames);
                frames.push(FrameKind::Brace);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = true;
                func_state = FuncState::None;
                prev_can_call = false;
                continue;
            }
            b'}' => {
                if matches!(frames.last(), Some(FrameKind::Brace)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                func_state = FuncState::None;
                // A func literal can be called where it ends: `func() { ... }(...)`.
                prev_can_call = true;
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
                at_stmt_start = false;
                if !matches!(func_state, FuncState::InReceiver | FuncState::InTypeParams) {
                    func_state = FuncState::None;
                }
                prev_can_call = false;
                continue;
            }
            b';' => {
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = !matches!(
                    frames.last(),
                    Some(
                        FrameKind::CallArgList { .. }
                            | FrameKind::ParamList { .. }
                            | FrameKind::Paren { .. }
                            | FrameKind::Bracket { .. }
                    )
                );
                func_state = FuncState::None;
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
            if ident == "func" {
                func_state = FuncState::AfterFunc;
                prev_can_call = false;
            } else if matches!(func_state, FuncState::AfterFunc | FuncState::AfterReceiver) {
                func_state = FuncState::AfterName;
                prev_can_call = false;
            } else if matches!(func_state, FuncState::InReceiver | FuncState::InTypeParams) {
                prev_can_call = false;
            } else {
                func_state = FuncState::None;
                prev_can_call = !is_go_keyword_non_callable(ident);
            }
            at_stmt_start = false;
            continue;
        }

        // Any other UTF-8 character.
        clear_arg_start(&mut frames);
        let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
        push_verbatim(&mut rewritten, &mut segments, i, i + ch_len);
        at_stmt_start = false;
        i += ch_len;
        if !matches!(func_state, FuncState::InReceiver | FuncState::InTypeParams) {
            func_state = FuncState::None;
        }
        prev_can_call = false;
    }

    match wrapper {
        WrapperKind::None | WrapperKind::Package => {}
        WrapperKind::FunctionBody => rewritten.push_str("\n}\n"),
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

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
