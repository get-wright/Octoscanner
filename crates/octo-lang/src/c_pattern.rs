//! Annotated token-aware C and C++ pattern rewriting and fail-closed validation (ADR 0001 & ADR 0004).
//!
//! C++ reads everything C does, so one rewriter serves both. Only for C++:
//! - `::` qualified names (`std::system($X)`, `$NS::run(...)`)
//! - `template<...>` declarations and `foo<T>(...)` template calls
//! - Raw string literals `R"delim(...)delim"` (with `u8`/`L`/`u`/`U` prefixes)
//! - References (`&`/`&&`) and `const`/`virtual`/`override`/`final` qualifiers
//! - `catch(...)` vs argument, parameter, and statement `...` ellipsis holes
//! - Fail-closed rejection of any `tree-sitter-cpp` syntax error or missing node.

use crate::c_lower::lower_pattern_tree;
use crate::c_preproc::scan_cpp_raw_string_end;
use crate::parser_pool::with_parser;
use crate::pattern_rewrite::{
    RewriteOutput, SpanSegment, choose_collision_free_prefix, find_first_syntax_error,
    next_non_ws_byte, parse_metavar,
};
use octo_core::{
    AstNodeDetail, AstNodeKind, ByteSpan, ContainerKind, LanguageId, ParsedPattern,
    PatternFragmentKind, PatternHole, PatternHoleKind, PatternParseError,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::{Node, TreeCursor};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FrameKind {
    ParamList {
        at_param_start: bool,
        has_prev_param: bool,
    },
    CatchParamList,
    CallArgList {
        at_arg_start: bool,
    },
    Paren,
    Bracket,
    Brace,
    Angle,
}

/// Parses and validates a single C or C++ rule pattern string, failing closed on any recovery error.
pub fn parse_c_family_pattern(
    language: LanguageId,
    source: &str,
) -> Result<ParsedPattern, PatternParseError> {
    if source.trim().is_empty() {
        return Err(PatternParseError::new(
            "pattern must not be empty",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let rewritten_out = rewrite_c_family_pattern(language, source)?;
    let trimmed = source.trim_start();
    // `[...](...) {}` also parses at the top level and as a statement without `;`, both times
    // as something else than a lambda.
    let is_cpp = language == LanguageId::Cpp;
    let lambda = is_cpp && trimmed.starts_with('[') && !trimmed.starts_with("[[");
    let prefer_top_level = looks_like_top_level(language, trimmed);

    let attempt = if lambda {
        try_parse_wrapped(language, &rewritten_out, true)
            .or_else(|| try_parse_wrapped(language, &rewritten_out, false))
            .or_else(|| try_parse_top_level(language, &rewritten_out))
    } else if prefer_top_level {
        try_parse_top_level(language, &rewritten_out)
            .or_else(|| try_parse_wrapped(language, &rewritten_out, false))
            .or_else(|| try_parse_wrapped(language, &rewritten_out, true))
    } else {
        try_parse_wrapped(language, &rewritten_out, false)
            .or_else(|| try_parse_wrapped(language, &rewritten_out, true))
            .or_else(|| try_parse_top_level(language, &rewritten_out))
    };

    // `a * b` without `;` is a product, though `a *b;` declares `b`.
    let product = attempt
        .as_ref()
        .filter(|parsed| {
            !source.trim_end().ends_with([';', '}']) && is_bare_pointer_declaration(&parsed.ast)
        })
        .and_then(|_| rewrite_c_family_pattern(language, &format!("({source})")).ok())
        .and_then(|rewritten| try_parse_wrapped(language, &rewritten, true));
    let attempt = product.or(attempt);

    let Some(parsed) = attempt else {
        let (err_msg, err_span, prefix_len) =
            diagnose_pattern_error(language, &rewritten_out, prefer_top_level);
        let unshifted = ByteSpan::new(
            err_span.start.saturating_sub(prefix_len),
            err_span.end.saturating_sub(prefix_len),
        );
        let mapped = rewritten_out.map_rewritten_span(unshifted, source.len());
        return Err(PatternParseError::new(err_msg, mapped));
    };

    if parsed.empty_non_comment {
        return Err(PatternParseError::new(
            "pattern contains no executable syntax (only comments or whitespace)",
            ByteSpan::new(0, source.len() as u32),
        ));
    }

    let mut bound_set = BTreeSet::new();
    for hole in &parsed.holes {
        if let PatternHoleKind::Metavariable { name } = &hole.kind {
            bound_set.insert(name.clone());
        }
    }

    Ok(ParsedPattern {
        language,
        fragment: parsed.fragment,
        source: source.to_string(),
        ast: parsed.ast,
        holes: parsed.holes,
        bound_metavars: bound_set.into_iter().collect(),
    })
}

struct ParsedCandidate {
    ast: octo_core::NormalizedAst,
    holes: Vec<PatternHole>,
    fragment: PatternFragmentKind,
    empty_non_comment: bool,
}

fn looks_like_top_level(language: LanguageId, trimmed: &str) -> bool {
    let is_cpp = language == LanguageId::Cpp;
    let first_word: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if matches!(
        first_word.as_str(),
        "struct" | "union" | "enum" | "typedef" | "extern" | "static" | "inline"
    ) || (is_cpp
        && matches!(
            first_word.as_str(),
            "class" | "namespace" | "template" | "using" | "virtual" | "constexpr" | "consteval"
        ))
    {
        return true;
    }
    if trimmed.starts_with('#') {
        return true;
    }
    // Function definition pattern like `void Widget::run($X) { ... }` or `int foo(...) { ... }`.
    if let Some(brace) = trimmed.find('{')
        && let Some(rparen) = trimmed[..brace].rfind(')')
        && !matches!(
            first_word.as_str(),
            "if" | "for" | "while" | "switch" | "do"
        )
        && !(is_cpp && matches!(first_word.as_str(), "try" | "catch"))
    {
        let between = trimmed[rparen + 1..brace].trim();
        if between.is_empty()
            || is_cpp
                && between
                    .split_whitespace()
                    .all(|w| matches!(w, "const" | "override" | "final" | "noexcept"))
        {
            return true;
        }
    }
    false
}

fn try_parse_top_level(language: LanguageId, rewritten: &RewriteOutput) -> Option<ParsedCandidate> {
    let text = rewritten.rewritten.clone();
    let tree = with_parser(language, |parser| {
        parser
            .parse(&text, None)
            .ok_or_else(|| "parse failed".to_string())
    })
    .ok()?;
    let root = tree.root_node();
    if root.has_error() || has_missing(root) {
        return None;
    }
    if is_bogus_bare_expr_declaration(root) {
        return None;
    }
    let count = count_non_comment_children(root);
    let fragment = if count == 1 {
        PatternFragmentKind::Statement
    } else {
        PatternFragmentKind::Module
    };
    let ast = lower_pattern_tree(
        language,
        Arc::from(text.as_str()),
        root,
        &rewritten.holes,
        false,
    );
    Some(ParsedCandidate {
        ast,
        holes: rewritten.holes.clone(),
        fragment,
        empty_non_comment: count == 0,
    })
}

const WRAP_PREFIX: &str = "void __octo_wrap() {\n";
const WRAP_SUFFIX_PLAIN: &str = "\n}\n";
const WRAP_SUFFIX_SEMI: &str = "\n;\n}\n";

/// Whether the pattern is one declaration of pointers or references without initializers.
fn is_bare_pointer_declaration(ast: &octo_core::NormalizedAst) -> bool {
    let [only] = ast.child_ids(ast.root) else {
        return false;
    };
    let declarators = ast.child_ids(*only);
    matches!(
        ast.node(*only).kind,
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
    ) && declarators.len() == 2
        && ast.node(declarators[1]).detail == AstNodeDetail::Container(ContainerKind::DeclPointer)
}

fn try_parse_wrapped(
    language: LanguageId,
    rewritten: &RewriteOutput,
    add_semi: bool,
) -> Option<ParsedCandidate> {
    let suffix = if add_semi {
        WRAP_SUFFIX_SEMI
    } else {
        WRAP_SUFFIX_PLAIN
    };
    let wrapped = format!("{WRAP_PREFIX}{}{suffix}", rewritten.rewritten);
    let tree = with_parser(language, |parser| {
        parser
            .parse(&wrapped, None)
            .ok_or_else(|| "parse failed".to_string())
    })
    .ok()?;
    let root = tree.root_node();
    if root.has_error() || has_missing(root) {
        return None;
    }
    let fn_node = root.child(0)?;
    if fn_node.kind() != "function_definition" {
        return None;
    }
    let body = fn_node.child_by_field_name("body")?;
    let count = count_non_comment_children(body);
    let fragment = if count == 1 {
        let first_kind = first_non_comment_child_kind(body);
        if first_kind == Some("expression_statement") && add_semi {
            PatternFragmentKind::Expression
        } else {
            PatternFragmentKind::Statement
        }
    } else {
        PatternFragmentKind::Module
    };
    let shifted_holes = rewritten.shift_spans(WRAP_PREFIX.len() as u32);
    let ast = lower_pattern_tree(
        language,
        Arc::from(wrapped.as_str()),
        body,
        &shifted_holes,
        true,
    );
    Some(ParsedCandidate {
        ast,
        holes: shifted_holes,
        fragment,
        empty_non_comment: count == 0,
    })
}

fn is_bogus_bare_expr_declaration(root: Node<'_>) -> bool {
    let mut cursor = root.walk();
    if !cursor.goto_first_child() {
        return false;
    }
    loop {
        let child = cursor.node();
        if child.kind() == "declaration"
            && let Some(last) = child.child(child.child_count().saturating_sub(1))
            && last.kind() != ";"
        {
            return true;
        }
        if !cursor.goto_next_sibling() {
            break;
        }
    }
    false
}

fn diagnose_pattern_error(
    language: LanguageId,
    rewritten: &RewriteOutput,
    prefer_top_level: bool,
) -> (String, ByteSpan, u32) {
    let (text, prefix_len) = if prefer_top_level {
        (rewritten.rewritten.clone(), 0u32)
    } else {
        (
            format!("{WRAP_PREFIX}{}{WRAP_SUFFIX_PLAIN}", rewritten.rewritten),
            WRAP_PREFIX.len() as u32,
        )
    };
    let tree = with_parser(language, |parser| {
        parser
            .parse(&text, None)
            .ok_or_else(|| "parse failed".to_string())
    });
    match tree {
        Ok(t) => {
            let root = t.root_node();
            let (msg, span) = find_first_syntax_error(root, language);
            (msg, span, prefix_len)
        }
        Err(msg) => (msg, ByteSpan::new(0, text.len() as u32), prefix_len),
    }
}

fn count_non_comment_children(node: Node<'_>) -> usize {
    let mut count = 0usize;
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" {
                count += 1;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    count
}

fn first_non_comment_child_kind(node: Node<'_>) -> Option<&str> {
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.is_named() && child.kind() != "comment" {
                return Some(child.kind());
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    None
}

fn has_missing(root: Node<'_>) -> bool {
    let mut cursor = root.walk();
    has_missing_cursor(&mut cursor)
}

fn has_missing_cursor(cursor: &mut TreeCursor<'_>) -> bool {
    let node = cursor.node();
    if node.is_missing() {
        return true;
    }
    if !node.has_error() {
        return false;
    }
    if cursor.goto_first_child() {
        loop {
            if has_missing_cursor(cursor) {
                cursor.goto_parent();
                return true;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
    false
}

fn is_keyword_non_callable(language: LanguageId, ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "return"
            | "break"
            | "continue"
            | "goto"
            | "sizeof"
            | "alignof"
            | "typedef"
            | "struct"
            | "union"
            | "enum"
    ) || (language == LanguageId::Cpp
        && matches!(
            ident,
            "class"
                | "namespace"
                | "using"
                | "try"
                | "catch"
                | "throw"
                | "new"
                | "delete"
                | "template"
                | "typename"
                | "operator"
                | "constexpr"
                | "consteval"
                | "decltype"
                | "noexcept"
                | "static_assert"
                | "co_await"
                | "co_return"
                | "co_yield"
        ))
}

fn clear_arg_start(frames: &mut [FrameKind]) {
    match frames.last_mut() {
        Some(FrameKind::CallArgList { at_arg_start }) => *at_arg_start = false,
        Some(FrameKind::ParamList {
            at_param_start,
            has_prev_param,
        }) => {
            *at_param_start = false;
            *has_prev_param = true;
        }
        _ => {}
    }
}

fn rewrite_c_family_pattern(
    language: LanguageId,
    source: &str,
) -> Result<RewriteOutput, PatternParseError> {
    let is_cpp = language == LanguageId::Cpp;
    let bytes = source.as_bytes();
    let prefix = choose_collision_free_prefix(source);
    let mut rewritten = String::with_capacity(source.len() + 32);
    let mut holes = Vec::new();
    let mut segments = Vec::new();

    let mut i = 0usize;
    let mut at_stmt_start = true;
    let mut prev_can_call = false;
    let mut prev_ident_char = false;
    let mut prev_word: Option<&str> = None;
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

        // Line comment `//...`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_verbatim(&mut rewritten, &mut segments, start, i);
            prev_ident_char = false;
            continue;
        }

        // Block comment `/*...*/`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_verbatim(&mut rewritten, &mut segments, start, i);
            prev_ident_char = false;
            continue;
        }

        // C++ raw string literal: `R"delim(...)delim"`, `u8R"..."`, `LR"..."`, `uR"..."`, `UR"..."`.
        if is_cpp && let Some(end) = scan_cpp_raw_string_end(bytes, i) {
            clear_arg_start(&mut frames);
            let start = i;
            i = end;
            push_verbatim(&mut rewritten, &mut segments, start, i);
            at_stmt_start = false;
            prev_can_call = false;
            prev_ident_char = false;
            prev_word = None;
            continue;
        }

        // Prefixed string/char literal (`u8"..."`, `L"..."`, `u'...'`, `U"..."`) or ordinary string/char.
        let str_prefix_len = match b {
            b'u' if bytes.get(i + 1) == Some(&b'8')
                && matches!(bytes.get(i + 2), Some(b'"' | b'\'')) =>
            {
                2
            }
            b'L' | b'u' | b'U' if matches!(bytes.get(i + 1), Some(b'"' | b'\'')) => 1,
            _ => 0,
        };
        if b == b'"' || b == b'\'' || str_prefix_len > 0 {
            clear_arg_start(&mut frames);
            let start = i;
            let quote = bytes[i + str_prefix_len];
            i = i + str_prefix_len + 1;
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
            prev_can_call = false;
            prev_ident_char = false;
            prev_word = None;
            continue;
        }

        // Whitespace.
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            push_verbatim(&mut rewritten, &mut segments, i, i + 1);
            i += 1;
            prev_ident_char = false;
            continue;
        }

        // Scope resolution `::`.
        if is_cpp && b == b':' && bytes.get(i + 1) == Some(&b':') {
            clear_arg_start(&mut frames);
            push_verbatim(&mut rewritten, &mut segments, i, i + 2);
            i += 2;
            at_stmt_start = false;
            prev_can_call = false;
            prev_ident_char = false;
            prev_word = Some("::");
            continue;
        }

        // Metavariable token `$NAME` (ignoring mid-identifier `$` extensions).
        if b == b'$' {
            if prev_ident_char {
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                prev_ident_char = true;
                continue;
            }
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
            prev_can_call = true;
            prev_ident_char = true;
            prev_word = None;
            continue;
        }

        // Ellipsis `...`.
        if b == b'.'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'.'
            && (i == 0 || bytes[i - 1] != b'.')
            && (i + 3 == bytes.len() || bytes[i + 3] != b'.')
        {
            let next_b = next_non_ws_byte(bytes, i + 3);
            let is_arg_end =
                matches!(next_b, Some(b',' | b')')) || (is_cpp && next_b == Some(b'>'));

            // Preserve `catch (...)` verbatim as C++ catch-all syntax (not a rewritten hole ID).
            if matches!(frames.last(), Some(FrameKind::CatchParamList)) {
                push_verbatim(&mut rewritten, &mut segments, i, i + 3);
                i += 3;
                at_stmt_start = false;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }

            // Preserve `std::...`? No — `...` after `::` is not valid C++; fail closed during parse.
            let (kind, keep_variadic_token, insert_semi) = match frames.last().copied() {
                Some(FrameKind::CallArgList { at_arg_start: true }) if is_arg_end => {
                    (PatternHoleKind::ArgumentEllipsis, false, false)
                }
                Some(FrameKind::ParamList {
                    at_param_start: true,
                    has_prev_param,
                }) if is_arg_end => (PatternHoleKind::ParameterEllipsis, has_prev_param, false),
                Some(FrameKind::Angle) => (PatternHoleKind::Ellipsis, false, false),
                Some(
                    FrameKind::CallArgList { .. }
                    | FrameKind::ParamList { .. }
                    | FrameKind::Paren
                    | FrameKind::Bracket,
                ) => (PatternHoleKind::Ellipsis, false, false),
                _ if at_stmt_start => (
                    PatternHoleKind::StatementEllipsis,
                    false,
                    next_b != Some(b';'),
                ),
                _ => (PatternHoleKind::Ellipsis, false, false),
            };
            clear_arg_start(&mut frames);
            let id = holes.len() as u32;
            let rs = rewritten.len() as u32;
            if keep_variadic_token {
                rewritten.push_str("...");
            } else {
                rewritten.push_str(&format!("{prefix}e{id}"));
            }
            let re = rewritten.len() as u32;
            if insert_semi {
                rewritten.push(';');
            }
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
            at_stmt_start = insert_semi;
            prev_can_call = false;
            prev_ident_char = false;
            prev_word = None;
            continue;
        }

        // Delimiters.
        match b {
            b'(' => {
                clear_arg_start(&mut frames);
                if is_cpp && prev_word == Some("catch") {
                    frames.push(FrameKind::CatchParamList);
                } else if looks_like_fn_param_list(language, source, i) {
                    frames.push(FrameKind::ParamList {
                        at_param_start: true,
                        has_prev_param: false,
                    });
                } else if prev_can_call {
                    frames.push(FrameKind::CallArgList { at_arg_start: true });
                } else {
                    frames.push(FrameKind::Paren);
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b')' => {
                if matches!(
                    frames.last(),
                    Some(
                        FrameKind::ParamList { .. }
                            | FrameKind::CatchParamList
                            | FrameKind::CallArgList { .. }
                            | FrameKind::Paren
                    )
                ) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = true;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b'[' => {
                clear_arg_start(&mut frames);
                frames.push(FrameKind::Bracket);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b']' => {
                if matches!(frames.last(), Some(FrameKind::Bracket)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = true;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b'<' if is_cpp && (prev_can_call || prev_word == Some("template")) => {
                // Only enter Angle frame when a matching `>` appears before `;` or `{` to avoid
                // treating comparison `a < b` as a template argument list.
                if looks_like_template_angle(source, i) {
                    clear_arg_start(&mut frames);
                    frames.push(FrameKind::Angle);
                    push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                    i += 1;
                    at_stmt_start = false;
                    prev_can_call = false;
                    prev_ident_char = false;
                    prev_word = None;
                    continue;
                }
            }
            b'>' if matches!(frames.last(), Some(FrameKind::Angle)) => {
                frames.pop();
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = true;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b'{' => {
                clear_arg_start(&mut frames);
                frames.push(FrameKind::Brace);
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = true;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b'}' => {
                if matches!(frames.last(), Some(FrameKind::Brace)) {
                    frames.pop();
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = true;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b',' => {
                match frames.last_mut() {
                    Some(FrameKind::CallArgList { at_arg_start }) => *at_arg_start = true,
                    Some(FrameKind::ParamList {
                        at_param_start,
                        has_prev_param,
                    }) => {
                        *at_param_start = true;
                        *has_prev_param = true;
                    }
                    _ => {}
                }
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = false;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            b';' => {
                push_verbatim(&mut rewritten, &mut segments, i, i + 1);
                i += 1;
                at_stmt_start = true;
                prev_can_call = false;
                prev_ident_char = false;
                prev_word = None;
                continue;
            }
            _ => {}
        }

        // Ordinary C++ identifier / keyword.
        if b.is_ascii_alphabetic() || b == b'_' {
            clear_arg_start(&mut frames);
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &source[start..i];
            push_verbatim(&mut rewritten, &mut segments, start, i);
            at_stmt_start = false;
            prev_can_call = !is_keyword_non_callable(language, ident);
            prev_ident_char = true;
            prev_word = Some(ident);
            continue;
        }

        // Other UTF-8 char.
        clear_arg_start(&mut frames);
        let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
        push_verbatim(&mut rewritten, &mut segments, i, i + ch_len);
        at_stmt_start = false;
        prev_can_call = false;
        prev_ident_char = false;
        prev_word = None;
        i += ch_len;
    }

    Ok(RewriteOutput {
        rewritten,
        holes,
        segments,
    })
}

fn looks_like_template_angle(source: &str, lt_idx: usize) -> bool {
    let bytes = source.as_bytes();
    let mut depth = 1usize;
    let mut j = lt_idx + 1;
    while j < bytes.len() && depth > 0 {
        match bytes[j] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b';' | b'{' | b'}' => return false,
            _ => {}
        }
        j += 1;
    }
    depth == 0
}

fn looks_like_fn_param_list(language: LanguageId, source: &str, lparen_idx: usize) -> bool {
    let bytes = source.as_bytes();
    let mut depth = 1usize;
    let mut j = lparen_idx + 1;
    while j < bytes.len() && depth > 0 {
        match bytes[j] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        return false;
    }
    let after = source[j..].trim_start();
    // `:` starts a C++ constructor's initializers.
    let initializers =
        language == LanguageId::Cpp && after.starts_with(':') && !after.starts_with("::");
    if after.starts_with('{') || initializers {
        let before = source[..lparen_idx].trim_end();
        let word: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if matches!(word.as_str(), "if" | "for" | "while" | "switch")
            || (language == LanguageId::Cpp && word == "catch")
        {
            return false;
        }
        return true;
    }
    false
}
