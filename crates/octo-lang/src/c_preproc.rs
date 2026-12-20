//! Private bounded C preprocessor with `OriginSpan`, `SpanMap`, and `ExpansionTable` provenance
//! (ADR 0002 & ADR 0004).
//!
//! Expands local `#include "..."` (and configured `-I` include directories),
//! `#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`, and simple object-like & function-like
//! `#define` macros under explicit depth, token, and byte budgets without invoking any compiler.

use octo_core::{
    ByteSpan, ExpansionEntry, ExpansionId, ExpansionTable, FileId, IncompleteCode,
    IncompleteSiteKey, OriginSpan, SpanMap, SpanMapEntry,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Explicit resource bounds and configuration for the bounded C preprocessor.
#[derive(Clone, Debug)]
pub struct PreprocConfig {
    /// Additional header search directories (`-I` / `--include-dir`), searched in order.
    pub include_dirs: Vec<PathBuf>,
    /// Predefined macros (`-D NAME` as `None`, `-D NAME=VALUE` as `Some(value)`).
    pub defines: Vec<(String, Option<String>)>,
    /// Maximum nested macro expansion depth (default `32`).
    pub max_macro_depth: u32,
    /// Maximum nested `#include` depth (default `16`).
    pub max_include_depth: u32,
    /// Maximum expanded UTF-8 output buffer size in bytes (default `4 MiB`).
    pub max_expanded_bytes: usize,
    /// Maximum expanded token count emitted (default `500_000`).
    pub max_expanded_tokens: usize,
}

impl Default for PreprocConfig {
    fn default() -> Self {
        Self {
            include_dirs: Vec::new(),
            defines: Vec::new(),
            max_macro_depth: 32,
            max_include_depth: 16,
            max_expanded_bytes: 4 * 1024 * 1024,
            max_expanded_tokens: 500_000,
        }
    }
}

/// Header file read and expanded during bounded C preprocessing.
#[derive(Clone, Debug)]
pub struct IncludedHeader {
    pub file_id: FileId,
    pub path: PathBuf,
    pub text: Arc<str>,
}

/// Output of bounded C preprocessing, ready to be parsed by `tree-sitter-c` and dropped
/// once lowered to `NormalizedAst`.
#[derive(Clone, Debug)]
pub(crate) struct PreprocOutput {
    pub expanded: Arc<str>,
    pub span_map: Arc<SpanMap>,
    pub expansions: Arc<ExpansionTable>,
    pub included_headers: Vec<IncludedHeader>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum TokKind {
    Ident,
    Number,
    StringLit,
    CharLit,
    Punct,
    Newline,
}

#[derive(Clone, Debug)]
struct PpToken {
    kind: TokKind,
    text: String,
    origin: OriginSpan,
    /// Whether whitespace (or comment) preceded this token on the same line.
    leading_space: bool,
}

#[derive(Clone, Debug)]
struct MacroDef {
    name: String,
    params: Option<Vec<String>>,
    is_variadic: bool,
    body: Vec<PpToken>,
    def_site: OriginSpan,
    has_token_paste: bool,
}

#[derive(Copy, Clone, Debug)]
struct CondFrame {
    parent_active: bool,
    branch_active: bool,
    any_taken: bool,
    seen_else: bool,
}

pub(crate) fn preprocess_c(
    root_file_id: FileId,
    root_path: Option<&Path>,
    root_text: &str,
    config: &PreprocConfig,
) -> PreprocOutput {
    let mut pp = Preprocessor {
        config,
        macros: FxHashMap::default(),
        include_stack: Vec::new(),
        next_header_file_id: root_file_id.0.saturating_add(100_000),
        included_headers: Vec::new(),
        expansions: ExpansionTable::new(),
        out_buf: String::with_capacity(root_text.len()),
        span_entries: Vec::new(),
        last_tok_kind: None,
        last_tok_text: String::new(),
        at_line_start: true,
        emitted_tokens: 0,
        budget_exceeded: false,
        incomplete: Vec::new(),
        reported_sites: FxHashSet::default(),
    };

    // Seed command-line `-D` definitions with synthetic origin at file start.
    let cli_origin = OriginSpan::direct(root_file_id, ByteSpan::new(0, 0));
    for (name, val) in &config.defines {
        let body_text = val.as_deref().unwrap_or("1");
        let raw_toks = tokenize(root_file_id, body_text);
        let body: Vec<PpToken> = raw_toks
            .into_iter()
            .filter(|t| t.kind != TokKind::Newline)
            .map(|mut t| {
                t.origin = cli_origin;
                t
            })
            .collect();
        pp.macros.insert(
            name.clone(),
            MacroDef {
                name: name.clone(),
                params: None,
                is_variadic: false,
                has_token_paste: body.iter().any(|t| t.text == "##"),
                body,
                def_site: cli_origin,
            },
        );
    }

    if let Some(p) = root_path {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        pp.include_stack.push(canon);
    }

    let base_dir = root_path.and_then(|p| p.parent());
    pp.process_source(root_file_id, base_dir, root_text, 0);

    PreprocOutput {
        expanded: Arc::from(pp.out_buf),
        span_map: Arc::new(SpanMap::new(pp.span_entries)),
        expansions: Arc::new(pp.expansions),
        included_headers: pp.included_headers,
        incomplete: pp.incomplete,
    }
}

struct Preprocessor<'c> {
    config: &'c PreprocConfig,
    macros: FxHashMap<String, MacroDef>,
    include_stack: Vec<PathBuf>,
    next_header_file_id: u32,
    included_headers: Vec<IncludedHeader>,
    expansions: ExpansionTable,
    out_buf: String,
    span_entries: Vec<SpanMapEntry>,
    last_tok_kind: Option<TokKind>,
    last_tok_text: String,
    at_line_start: bool,
    emitted_tokens: usize,
    budget_exceeded: bool,
    incomplete: Vec<IncompleteSiteKey>,
    reported_sites: FxHashSet<IncompleteSiteKey>,
}

impl<'c> Preprocessor<'c> {
    fn record(&mut self, origin: OriginSpan, code: IncompleteCode) {
        let key = IncompleteSiteKey::new(origin.file, origin.range, code, None);
        if self.reported_sites.insert(key) {
            self.incomplete.push(key);
        }
    }

    fn check_output_budget(&mut self, origin: OriginSpan, extra_bytes: usize) -> bool {
        if self.budget_exceeded {
            return false;
        }
        if self.emitted_tokens >= self.config.max_expanded_tokens
            || self.out_buf.len().saturating_add(extra_bytes) > self.config.max_expanded_bytes
        {
            self.budget_exceeded = true;
            self.record(origin, IncompleteCode::PreprocBudgetExceeded);
            return false;
        }
        true
    }

    fn emit_token(&mut self, tok: &PpToken) {
        if tok.kind == TokKind::Newline {
            if !self.at_line_start {
                if !self.check_output_budget(tok.origin, 1) {
                    return;
                }
                self.out_buf.push('\n');
                self.at_line_start = true;
                self.last_tok_kind = Some(TokKind::Newline);
                self.last_tok_text.clear();
            }
            return;
        }

        let need_space = if self.at_line_start {
            false
        } else {
            tok.leading_space || tokens_need_separator(self.last_tok_kind, &self.last_tok_text, tok)
        };
        let extra = usize::from(need_space) + tok.text.len();
        if !self.check_output_budget(tok.origin, extra) {
            return;
        }

        if need_space {
            self.out_buf.push(' ');
        }

        let start = self.out_buf.len() as u32;
        self.out_buf.push_str(&tok.text);
        let end = self.out_buf.len() as u32;
        self.emitted_tokens += 1;
        self.at_line_start = false;
        self.last_tok_kind = Some(tok.kind);
        self.last_tok_text.clear();
        self.last_tok_text.push_str(&tok.text);

        // Coalesce adjacent verbatim unexpanded tokens from the same file to keep SpanMap compact.
        if let Some(last) = self.span_entries.last_mut()
            && last.origin.file == tok.origin.file
            && last.origin.expansion.is_none()
            && tok.origin.expansion.is_none()
            && last.expanded_end == start
            && last.origin.range.end == tok.origin.range.start
            && (end - start) == tok.origin.range.len()
            && last.expanded_end.saturating_sub(last.expanded_start) == last.origin.range.len()
        {
            last.expanded_end = end;
            last.origin.range.end = tok.origin.range.end;
            return;
        }

        self.span_entries.push(SpanMapEntry {
            expanded_start: start,
            expanded_end: end,
            origin: tok.origin,
        });
    }

    fn process_source(
        &mut self,
        file_id: FileId,
        current_dir: Option<&Path>,
        text: &str,
        include_depth: u32,
    ) {
        let tokens = tokenize(file_id, text);
        let lines = split_lines(tokens);
        let mut cond_stack: Vec<CondFrame> = Vec::new();
        let mut line_idx = 0usize;

        while line_idx < lines.len() && !self.budget_exceeded {
            let line = &lines[line_idx];
            let active = cond_stack
                .last()
                .is_none_or(|f| f.parent_active && f.branch_active);

            if is_directive_line(line) {
                let Some(dir_tok) = line.get(1) else {
                    line_idx += 1;
                    continue;
                };
                if dir_tok.kind != TokKind::Ident {
                    line_idx += 1;
                    continue;
                }
                let dir_name = dir_tok.text.as_str();
                let args = &line[2..];
                let dir_origin = OriginSpan::direct(
                    file_id,
                    ByteSpan::new(
                        line[0].origin.range.start,
                        line.last()
                            .map_or(dir_tok.origin.range.end, |t| t.origin.range.end),
                    ),
                );

                match dir_name {
                    "ifdef" | "ifndef" => {
                        let parent_active = active;
                        if parent_active {
                            check_split_braces_in_group(&lines, line_idx, dir_origin, self);
                        }
                        let is_def = args.first().is_some_and(|t| {
                            t.kind == TokKind::Ident && self.macros.contains_key(&t.text)
                        });
                        let cond = if dir_name == "ifdef" { is_def } else { !is_def };
                        let take = parent_active && cond;
                        cond_stack.push(CondFrame {
                            parent_active,
                            branch_active: take,
                            any_taken: take,
                            seen_else: false,
                        });
                    }
                    "if" => {
                        let parent_active = active;
                        if parent_active {
                            check_split_braces_in_group(&lines, line_idx, dir_origin, self);
                        }
                        let take = parent_active && self.eval_if_expr(args, dir_origin);
                        cond_stack.push(CondFrame {
                            parent_active,
                            branch_active: take,
                            any_taken: take,
                            seen_else: false,
                        });
                    }
                    "elif" => {
                        if let Some(frame) = cond_stack.last().copied() {
                            if frame.seen_else {
                                self.record(dir_origin, IncompleteCode::SyntaxParseError);
                            }
                            let take = frame.parent_active
                                && !frame.any_taken
                                && self.eval_if_expr(args, dir_origin);
                            if let Some(f) = cond_stack.last_mut() {
                                f.branch_active = take;
                                f.any_taken |= take;
                            }
                        } else {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "else" => {
                        if let Some(frame) = cond_stack.last_mut() {
                            if frame.seen_else {
                                self.record(dir_origin, IncompleteCode::SyntaxParseError);
                            }
                            frame.seen_else = true;
                            frame.branch_active = frame.parent_active && !frame.any_taken;
                            frame.any_taken = true;
                        } else {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "endif" => {
                        if cond_stack.pop().is_none() {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "define" if active => {
                        self.handle_define(args, dir_origin);
                    }
                    "undef" if active => {
                        if let Some(name_tok) = args.first()
                            && name_tok.kind == TokKind::Ident
                        {
                            self.macros.remove(&name_tok.text);
                        }
                    }
                    "include" if active => {
                        self.handle_include(args, current_dir, dir_origin, include_depth);
                    }
                    "error" if active => {
                        self.record(dir_origin, IncompleteCode::UnsupportedLanguageConstruct);
                    }
                    _ => {
                        // Ignore `#pragma`, `#line`, `#warning`, or directives inside inactive branches.
                    }
                }
                line_idx += 1;
                continue;
            }

            if !active {
                line_idx += 1;
                continue;
            }

            // Collect non-directive tokens until a multi-line function-like macro invocation closes.
            // Most lines are self-contained; merge continuation lines only when a macro call spans lines.
            let mut stream: Vec<PpToken> = line.to_vec();
            let mut next_idx = line_idx + 1;
            while has_open_macro_call(&stream, &self.macros)
                && next_idx < lines.len()
                && !is_directive_line(&lines[next_idx])
            {
                stream.push(PpToken {
                    kind: TokKind::Newline,
                    text: "\n".to_string(),
                    origin: OriginSpan::direct(
                        file_id,
                        ByteSpan::new(
                            lines[next_idx - 1].last().map_or(0, |t| t.origin.range.end),
                            lines[next_idx - 1].last().map_or(0, |t| t.origin.range.end),
                        ),
                    ),
                    leading_space: false,
                });
                stream.extend(lines[next_idx].iter().cloned());
                next_idx += 1;
            }
            line_idx = next_idx;

            let mut hideset = FxHashSet::default();
            let expanded = self.expand_tokens(&stream, 0, &mut hideset);
            for tok in &expanded {
                if self.budget_exceeded {
                    break;
                }
                self.emit_token(tok);
            }
            if !self.budget_exceeded && !self.at_line_start {
                let end_span = stream
                    .last()
                    .map_or(OriginSpan::direct(file_id, ByteSpan::new(0, 0)), |t| {
                        t.origin
                    });
                self.emit_token(&PpToken {
                    kind: TokKind::Newline,
                    text: "\n".to_string(),
                    origin: end_span,
                    leading_space: false,
                });
            }
        }
    }

    fn handle_define(&mut self, args: &[PpToken], dir_origin: OriginSpan) {
        let Some(name_tok) = args.first() else {
            return;
        };
        if name_tok.kind != TokKind::Ident {
            return;
        }
        let name = name_tok.text.clone();
        let mut idx = 1usize;

        // Function-like macro ONLY when `(` immediately follows `name` with zero whitespace.
        let (params, is_variadic) = if let Some(lparen) = args.get(idx)
            && lparen.text == "("
            && !lparen.leading_space
        {
            idx += 1;
            let mut param_names = Vec::new();
            let mut variadic = false;
            while idx < args.len() {
                let tok = &args[idx];
                if tok.text == ")" {
                    idx += 1;
                    break;
                }
                if tok.text == "," {
                    idx += 1;
                    continue;
                }
                if tok.text == "..." {
                    variadic = true;
                    idx += 1;
                    continue;
                }
                if tok.kind == TokKind::Ident {
                    param_names.push(tok.text.clone());
                }
                idx += 1;
            }
            (Some(param_names), variadic)
        } else {
            (None, false)
        };

        let mut body: Vec<PpToken> = args[idx..]
            .iter()
            .filter(|t| t.kind != TokKind::Newline)
            .cloned()
            .collect();
        if let Some(first) = body.first_mut() {
            first.leading_space = false;
        }
        let has_token_paste = body.iter().any(|t| t.text == "##");
        let def_site = if let (Some(first), Some(last)) = (body.first(), body.last()) {
            OriginSpan::direct(
                dir_origin.file,
                ByteSpan::new(first.origin.range.start, last.origin.range.end),
            )
        } else {
            name_tok.origin
        };

        self.macros.insert(
            name.clone(),
            MacroDef {
                name,
                params,
                is_variadic,
                body,
                def_site,
                has_token_paste,
            },
        );
    }

    fn handle_include(
        &mut self,
        args: &[PpToken],
        current_dir: Option<&Path>,
        dir_origin: OriginSpan,
        include_depth: u32,
    ) {
        if include_depth >= self.config.max_include_depth {
            self.record(dir_origin, IncompleteCode::PreprocBudgetExceeded);
            return;
        }

        let Some((header_name, is_quoted)) = parse_include_target(args, self) else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            return;
        };

        let resolved = self.resolve_header(&header_name, is_quoted, current_dir);
        let Some(path) = resolved else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            return;
        };

        let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if self.include_stack.contains(&canon) {
            // Include cycle guard (prevent infinite recursion).
            self.record(dir_origin, IncompleteCode::PreprocBudgetExceeded);
            return;
        }

        let Ok(content) = fs::read_to_string(&path) else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            return;
        };

        let header_id = FileId(self.next_header_file_id);
        self.next_header_file_id = self.next_header_file_id.saturating_add(1);
        let content_arc: Arc<str> = Arc::from(content);
        self.included_headers.push(IncludedHeader {
            file_id: header_id,
            path: path.clone(),
            text: Arc::clone(&content_arc),
        });

        self.include_stack.push(canon);
        let header_dir = path.parent();
        self.process_source(header_id, header_dir, &content_arc, include_depth + 1);
        self.include_stack.pop();
    }

    fn resolve_header(
        &self,
        header_name: &str,
        is_quoted: bool,
        current_dir: Option<&Path>,
    ) -> Option<PathBuf> {
        if is_quoted && let Some(dir) = current_dir {
            let candidate = dir.join(header_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for inc_dir in &self.config.include_dirs {
            let candidate = inc_dir.join(header_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn expand_tokens(
        &mut self,
        tokens: &[PpToken],
        depth: u32,
        hideset: &mut FxHashSet<String>,
    ) -> Vec<PpToken> {
        let mut out = Vec::with_capacity(tokens.len());
        let mut i = 0usize;

        while i < tokens.len() && !self.budget_exceeded {
            let tok = &tokens[i];
            if tok.kind != TokKind::Ident {
                out.push(tok.clone());
                i += 1;
                continue;
            }

            let Some(def) = self.macros.get(&tok.text).cloned() else {
                out.push(tok.clone());
                i += 1;
                continue;
            };

            // Recursive macro detection (standard hideset prevents infinite expansion).
            if hideset.contains(&def.name) {
                self.record(tok.origin, IncompleteCode::PreprocBudgetExceeded);
                out.push(tok.clone());
                i += 1;
                continue;
            }

            if depth >= self.config.max_macro_depth {
                self.record(tok.origin, IncompleteCode::PreprocBudgetExceeded);
                out.push(tok.clone());
                i += 1;
                continue;
            }

            if let Some(params) = &def.params {
                // Find `(` (skipping optional Newlines for multi-line calls).
                let mut lp = i + 1;
                while lp < tokens.len() && tokens[lp].kind == TokKind::Newline {
                    lp += 1;
                }
                if tokens.get(lp).is_none_or(|t| t.text != "(") {
                    out.push(tok.clone());
                    i += 1;
                    continue;
                }

                let Some((raw_args, close_idx)) = parse_macro_call_args(tokens, lp) else {
                    self.record(tok.origin, IncompleteCode::SyntaxParseError);
                    out.push(tok.clone());
                    i += 1;
                    continue;
                };

                let call_origin = OriginSpan {
                    file: tok.origin.file,
                    range: ByteSpan::new(
                        tok.origin.range.start,
                        tokens[close_idx].origin.range.end,
                    ),
                    expansion: tok.origin.expansion,
                };

                // Complex token pasting `##`: emit PrecisionTierGap and leave call verbatim.
                if def.has_token_paste {
                    self.record(call_origin, IncompleteCode::UnsupportedLanguageConstruct);
                    out.extend(tokens[i..=close_idx].iter().cloned());
                    i = close_idx + 1;
                    continue;
                }

                let min_args = params.len();
                let arity_ok = if def.is_variadic {
                    raw_args.len() >= min_args
                } else {
                    raw_args.len() == min_args
                        || (min_args == 0 && raw_args.len() == 1 && raw_args[0].is_empty())
                };
                if !arity_ok {
                    self.record(call_origin, IncompleteCode::UnsupportedLanguageConstruct);
                    out.extend(tokens[i..=close_idx].iter().cloned());
                    i = close_idx + 1;
                    continue;
                }

                let exp_id = self.expansions.push(ExpansionEntry {
                    call_site: call_origin,
                    def_site: def.def_site,
                    macro_name: def.name.clone(),
                });

                // Pre-expand each argument (unless used with `#` stringification).
                let mut expanded_args: Vec<Vec<PpToken>> = Vec::with_capacity(raw_args.len());
                for arg in &raw_args {
                    expanded_args.push(self.expand_tokens(arg, depth + 1, hideset));
                }

                let substituted = substitute_function_macro(
                    &def,
                    params,
                    &raw_args,
                    &expanded_args,
                    call_origin,
                    exp_id,
                    tok.leading_space,
                );

                hideset.insert(def.name.clone());
                let res = self.expand_tokens(&substituted, depth + 1, hideset);
                hideset.remove(&def.name);

                out.extend(res);
                i = close_idx + 1;
            } else {
                // Object-like macro.
                if def.has_token_paste {
                    self.record(tok.origin, IncompleteCode::UnsupportedLanguageConstruct);
                    out.push(tok.clone());
                    i += 1;
                    continue;
                }

                let exp_id = self.expansions.push(ExpansionEntry {
                    call_site: tok.origin,
                    def_site: def.def_site,
                    macro_name: def.name.clone(),
                });

                let substituted: Vec<PpToken> = def
                    .body
                    .iter()
                    .enumerate()
                    .map(|(bi, bt)| PpToken {
                        kind: bt.kind,
                        text: bt.text.clone(),
                        origin: OriginSpan {
                            file: tok.origin.file,
                            range: tok.origin.range,
                            expansion: Some(exp_id),
                        },
                        leading_space: if bi == 0 {
                            tok.leading_space
                        } else {
                            bt.leading_space
                        },
                    })
                    .collect();

                hideset.insert(def.name.clone());
                let res = self.expand_tokens(&substituted, depth + 1, hideset);
                hideset.remove(&def.name);

                out.extend(res);
                i += 1;
            }
        }

        out
    }

    fn eval_if_expr(&mut self, args: &[PpToken], origin: OriginSpan) -> bool {
        // Resolve `defined(X)` and `defined X` before macro expansion.
        let mut pre: Vec<PpToken> = Vec::with_capacity(args.len());
        let mut i = 0usize;
        while i < args.len() {
            if args[i].kind == TokKind::Ident && args[i].text == "defined" {
                let (name, next_i) = if args.get(i + 1).is_some_and(|t| t.text == "(") {
                    let n = args
                        .get(i + 2)
                        .filter(|t| t.kind == TokKind::Ident)
                        .map(|t| t.text.as_str());
                    let close = if args.get(i + 3).is_some_and(|t| t.text == ")") {
                        i + 4
                    } else {
                        i + 3
                    };
                    (n, close)
                } else {
                    let n = args
                        .get(i + 1)
                        .filter(|t| t.kind == TokKind::Ident)
                        .map(|t| t.text.as_str());
                    (n, i + 2)
                };
                let val = if name.is_some_and(|n| self.macros.contains_key(n)) {
                    "1"
                } else {
                    "0"
                };
                pre.push(PpToken {
                    kind: TokKind::Number,
                    text: val.to_string(),
                    origin,
                    leading_space: true,
                });
                i = next_i;
                continue;
            }
            pre.push(args[i].clone());
            i += 1;
        }

        let mut hideset = FxHashSet::default();
        let expanded = self.expand_tokens(&pre, 0, &mut hideset);
        let mut parser = IfExprParser {
            tokens: &expanded,
            pos: 0,
        };
        parser.parse_ternary() != 0
    }
}

fn substitute_function_macro(
    def: &MacroDef,
    params: &[String],
    raw_args: &[Vec<PpToken>],
    expanded_args: &[Vec<PpToken>],
    call_origin: OriginSpan,
    exp_id: ExpansionId,
    call_leading_space: bool,
) -> Vec<PpToken> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let body = &def.body;

    while i < body.len() {
        let bt = &body[i];
        // Handle `#param` stringification.
        if bt.text == "#"
            && let Some(next) = body.get(i + 1)
            && next.kind == TokKind::Ident
            && let Some(pidx) = params.iter().position(|p| p == &next.text)
        {
            let mut literal = String::from("\"");
            for (ai, at) in raw_args[pidx].iter().enumerate() {
                if ai > 0 && at.leading_space {
                    literal.push(' ');
                }
                for ch in at.text.chars() {
                    if ch == '"' || ch == '\\' {
                        literal.push('\\');
                    }
                    literal.push(ch);
                }
            }
            literal.push('"');
            out.push(PpToken {
                kind: TokKind::StringLit,
                text: literal,
                origin: OriginSpan {
                    file: call_origin.file,
                    range: call_origin.range,
                    expansion: Some(exp_id),
                },
                leading_space: if out.is_empty() {
                    call_leading_space
                } else {
                    bt.leading_space
                },
            });
            i += 2;
            continue;
        }

        // Substitute `__VA_ARGS__` when variadic.
        if def.is_variadic && bt.kind == TokKind::Ident && bt.text == "__VA_ARGS__" {
            let mut first = true;
            for (vi, varg) in expanded_args.iter().enumerate().skip(params.len()) {
                if vi > params.len() {
                    out.push(PpToken {
                        kind: TokKind::Punct,
                        text: ",".to_string(),
                        origin: OriginSpan {
                            file: call_origin.file,
                            range: call_origin.range,
                            expansion: Some(exp_id),
                        },
                        leading_space: false,
                    });
                }
                for at in varg {
                    if at.kind == TokKind::Newline {
                        continue;
                    }
                    let mut cloned = at.clone();
                    if cloned.origin.expansion.is_none() {
                        cloned.origin.expansion = Some(exp_id);
                    }
                    if first {
                        cloned.leading_space = if out.is_empty() {
                            call_leading_space
                        } else {
                            bt.leading_space
                        };
                        first = false;
                    }
                    out.push(cloned);
                }
            }
            i += 1;
            continue;
        }

        // Substitute named parameter preserving argument token's ORIGINAL UTF-8 span!
        if bt.kind == TokKind::Ident
            && let Some(pidx) = params.iter().position(|p| p == &bt.text)
        {
            for (ai, at) in expanded_args[pidx].iter().enumerate() {
                if at.kind == TokKind::Newline {
                    continue;
                }
                let mut cloned = at.clone();
                if cloned.origin.expansion.is_none() {
                    cloned.origin.expansion = Some(exp_id);
                }
                if ai == 0 {
                    cloned.leading_space = if out.is_empty() {
                        call_leading_space
                    } else {
                        bt.leading_space
                    };
                }
                out.push(cloned);
            }
            i += 1;
            continue;
        }

        out.push(PpToken {
            kind: bt.kind,
            text: bt.text.clone(),
            origin: OriginSpan {
                file: call_origin.file,
                range: call_origin.range,
                expansion: Some(exp_id),
            },
            leading_space: if out.is_empty() {
                call_leading_space
            } else {
                bt.leading_space
            },
        });
        i += 1;
    }

    out
}

fn parse_include_target(args: &[PpToken], pp: &mut Preprocessor<'_>) -> Option<(String, bool)> {
    let first = args.first()?;
    if first.kind == TokKind::StringLit && first.text.len() >= 2 {
        return Some((first.text[1..first.text.len() - 1].to_string(), true));
    }
    if first.text == "<" {
        let mut name = String::new();
        for tok in &args[1..] {
            if tok.text == ">" {
                return Some((name, false));
            }
            name.push_str(&tok.text);
        }
        return None;
    }
    // Macro-computed `#include HEADER_NAME`: expand once.
    let mut hideset = FxHashSet::default();
    let expanded = pp.expand_tokens(args, 0, &mut hideset);
    let ef = expanded.first()?;
    if ef.kind == TokKind::StringLit && ef.text.len() >= 2 {
        return Some((ef.text[1..ef.text.len() - 1].to_string(), true));
    }
    if ef.text == "<" {
        let mut name = String::new();
        for tok in &expanded[1..] {
            if tok.text == ">" {
                return Some((name, false));
            }
            name.push_str(&tok.text);
        }
    }
    None
}

fn parse_macro_call_args(
    tokens: &[PpToken],
    lparen_idx: usize,
) -> Option<(Vec<Vec<PpToken>>, usize)> {
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut depth = 1usize;
    let mut i = lparen_idx + 1;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.text == "(" {
            depth += 1;
            cur.push(tok.clone());
        } else if tok.text == ")" {
            depth -= 1;
            if depth == 0 {
                args.push(cur);
                return Some((args, i));
            }
            cur.push(tok.clone());
        } else if tok.text == "," && depth == 1 {
            args.push(cur);
            cur = Vec::new();
        } else {
            cur.push(tok.clone());
        }
        i += 1;
    }
    None
}

fn has_open_macro_call(tokens: &[PpToken], macros: &FxHashMap<String, MacroDef>) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind == TokKind::Ident
            && let Some(def) = macros.get(&tok.text)
            && def.params.is_some()
            && tokens.get(i + 1).is_some_and(|t| t.text == "(")
            && parse_macro_call_args(tokens, i + 1).is_none()
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Checks whether any branch of the `#if`/`#ifdef`/`#ifndef` group starting at `start_idx`
/// has an unbalanced `{` / `}` brace delta (split-brace conditional).
fn check_split_braces_in_group(
    lines: &[Vec<PpToken>],
    start_idx: usize,
    dir_origin: OriginSpan,
    pp: &mut Preprocessor<'_>,
) {
    let mut depth = 1usize;
    let mut branch_delta = 0i32;
    let mut split = false;

    for line in &lines[start_idx + 1..] {
        if is_directive_line(line) {
            let name = line.get(1).map(|t| t.text.as_str()).unwrap_or("");
            match name {
                "if" | "ifdef" | "ifndef" => depth += 1,
                "elif" | "else" if depth == 1 => {
                    if branch_delta != 0 {
                        split = true;
                        break;
                    }
                    branch_delta = 0;
                }
                "endif" => {
                    depth -= 1;
                    if depth == 0 {
                        if branch_delta != 0 {
                            split = true;
                        }
                        break;
                    }
                }
                _ => {}
            }
        } else if depth == 1 {
            for tok in line {
                if tok.kind == TokKind::Punct {
                    if tok.text == "{" {
                        branch_delta += 1;
                    } else if tok.text == "}" {
                        branch_delta -= 1;
                    }
                }
            }
        }
    }

    if split {
        pp.record(dir_origin, IncompleteCode::UnsupportedLanguageConstruct);
    }
}

fn is_directive_line(line: &[PpToken]) -> bool {
    line.first()
        .is_some_and(|t| t.kind == TokKind::Punct && t.text == "#")
}

fn split_lines(tokens: Vec<PpToken>) -> Vec<Vec<PpToken>> {
    let mut lines = Vec::new();
    let mut cur = Vec::new();
    for tok in tokens {
        if tok.kind == TokKind::Newline {
            if !cur.is_empty() {
                lines.push(cur);
                cur = Vec::new();
            }
        } else {
            cur.push(tok);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn tokens_need_separator(prev_kind: Option<TokKind>, prev_text: &str, next: &PpToken) -> bool {
    let Some(pk) = prev_kind else {
        return false;
    };
    if matches!(pk, TokKind::Ident | TokKind::Number)
        && matches!(next.kind, TokKind::Ident | TokKind::Number)
    {
        return true;
    }
    if pk == TokKind::Punct && next.kind == TokKind::Punct {
        // Avoid accidentally forming multi-character operators or comments (`//`, `/*`, `++`, `--`, `==`, etc.).
        let combo = format!("{prev_text}{}", next.text);
        if matches!(
            combo.as_str(),
            "//" | "/*"
                | "++"
                | "--"
                | "=="
                | "!="
                | "<="
                | ">="
                | "&&"
                | "||"
                | "<<"
                | ">>"
                | "->"
                | "##"
                | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "&="
                | "|="
                | "^="
        ) {
            return true;
        }
    }
    false
}

/// Lexes C source into preprocessor tokens with exact original UTF-8 byte spans.
fn tokenize(file_id: FileId, text: &str) -> Vec<PpToken> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut leading_space = false;

    while i < bytes.len() {
        let b = bytes[i];

        // Line continuation `\\\n` or `\\\r\n`: splice seamlessly.
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            leading_space = true;
            continue;
        }
        if b == b'\\' && i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
            i += 3;
            leading_space = true;
            continue;
        }

        // Horizontal whitespace.
        if b == b' ' || b == b'\t' || b == b'\r' {
            leading_space = true;
            i += 1;
            continue;
        }

        // Newline.
        if b == b'\n' {
            out.push(PpToken {
                kind: TokKind::Newline,
                text: "\n".to_string(),
                origin: OriginSpan::direct(file_id, ByteSpan::new(i as u32, (i + 1) as u32)),
                leading_space: false,
            });
            leading_space = false;
            i += 1;
            continue;
        }

        // Line comment `//...`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            leading_space = true;
            continue;
        }

        // Block comment `/*...*/`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut saw_nl = false;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    saw_nl = true;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            if saw_nl {
                out.push(PpToken {
                    kind: TokKind::Newline,
                    text: "\n".to_string(),
                    origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, i as u32)),
                    leading_space: false,
                });
                leading_space = false;
            } else {
                leading_space = true;
            }
            continue;
        }

        // Prefixed string/char literals: `u8"..."`, `L"..."`, `u'...'`, `U"..."`.
        let str_prefix_len = match b {
            b'u' if bytes.get(i + 1) == Some(&b'8')
                && matches!(bytes.get(i + 2), Some(b'"' | b'\'')) =>
            {
                2
            }
            b'L' | b'u' | b'U' if matches!(bytes.get(i + 1), Some(b'"' | b'\'')) => 1,
            _ => 0,
        };

        // String or char literal.
        if b == b'"' || b == b'\'' || str_prefix_len > 0 {
            let start = i;
            let qpos = i + str_prefix_len;
            let quote = bytes[qpos];
            i = qpos + 1;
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
            let kind = if quote == b'"' {
                TokKind::StringLit
            } else {
                TokKind::CharLit
            };
            out.push(PpToken {
                kind,
                text: text[start..i].to_string(),
                origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, i as u32)),
                leading_space,
            });
            leading_space = false;
            continue;
        }

        // Identifier.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(PpToken {
                kind: TokKind::Ident,
                text: text[start..i].to_string(),
                origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, i as u32)),
                leading_space,
            });
            leading_space = false;
            continue;
        }

        // Preprocessor number.
        if b.is_ascii_digit() || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_alphanumeric()
                    || c == b'_'
                    || c == b'.'
                    || (matches!(c, b'+' | b'-')
                        && matches!(bytes[i - 1], b'e' | b'E' | b'p' | b'P'))
                {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(PpToken {
                kind: TokKind::Number,
                text: text[start..i].to_string(),
                origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, i as u32)),
                leading_space,
            });
            leading_space = false;
            continue;
        }

        // Multi-character punctuation tokens.
        let start = i;
        let punct_len = match_punct_len(&bytes[i..]);
        let ch_len = if punct_len > 0 {
            punct_len
        } else {
            text[i..].chars().next().map_or(1, char::len_utf8)
        };
        i = (i + ch_len).min(bytes.len());
        out.push(PpToken {
            kind: TokKind::Punct,
            text: text[start..i].to_string(),
            origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, i as u32)),
            leading_space,
        });
        leading_space = false;
    }

    out
}

fn match_punct_len(rest: &[u8]) -> usize {
    if rest.len() >= 3 {
        let s3 = &rest[..3];
        if matches!(s3, b"..." | b"<<=" | b">>=") {
            return 3;
        }
    }
    if rest.len() >= 2 {
        let s2 = &rest[..2];
        if matches!(
            s2,
            b"##"
                | b"->"
                | b"++"
                | b"--"
                | b"<<"
                | b">>"
                | b"<="
                | b">="
                | b"=="
                | b"!="
                | b"&&"
                | b"||"
                | b"+="
                | b"-="
                | b"*="
                | b"/="
                | b"%="
                | b"&="
                | b"|="
                | b"^="
        ) {
            return 2;
        }
    }
    1
}

/// Integer constant expression evaluator for `#if` / `#elif`.
struct IfExprParser<'a> {
    tokens: &'a [PpToken],
    pos: usize,
}

impl<'a> IfExprParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|t| t.text.as_str())
    }

    fn peek_tok(&self) -> Option<&PpToken> {
        self.tokens.get(self.pos)
    }

    fn parse_ternary(&mut self) -> i64 {
        let cond = self.parse_log_or();
        if self.peek() == Some("?") {
            self.pos += 1;
            let tval = self.parse_ternary();
            if self.peek() == Some(":") {
                self.pos += 1;
            }
            let fval = self.parse_ternary();
            if cond != 0 { tval } else { fval }
        } else {
            cond
        }
    }

    fn parse_log_or(&mut self) -> i64 {
        let mut v = self.parse_log_and();
        while self.peek() == Some("||") {
            self.pos += 1;
            let r = self.parse_log_and();
            v = i64::from(v != 0 || r != 0);
        }
        v
    }

    fn parse_log_and(&mut self) -> i64 {
        let mut v = self.parse_bit_or();
        while self.peek() == Some("&&") {
            self.pos += 1;
            let r = self.parse_bit_or();
            v = i64::from(v != 0 && r != 0);
        }
        v
    }

    fn parse_bit_or(&mut self) -> i64 {
        let mut v = self.parse_bit_xor();
        while self.peek() == Some("|") {
            self.pos += 1;
            v |= self.parse_bit_xor();
        }
        v
    }

    fn parse_bit_xor(&mut self) -> i64 {
        let mut v = self.parse_bit_and();
        while self.peek() == Some("^") {
            self.pos += 1;
            v ^= self.parse_bit_and();
        }
        v
    }

    fn parse_bit_and(&mut self) -> i64 {
        let mut v = self.parse_eq();
        while self.peek() == Some("&") {
            self.pos += 1;
            v &= self.parse_eq();
        }
        v
    }

    fn parse_eq(&mut self) -> i64 {
        let mut v = self.parse_rel();
        while let Some(op) = self.peek() {
            match op {
                "==" => {
                    self.pos += 1;
                    v = i64::from(v == self.parse_rel());
                }
                "!=" => {
                    self.pos += 1;
                    v = i64::from(v != self.parse_rel());
                }
                _ => break,
            }
        }
        v
    }

    fn parse_rel(&mut self) -> i64 {
        let mut v = self.parse_shift();
        while let Some(op) = self.peek() {
            match op {
                "<" => {
                    self.pos += 1;
                    v = i64::from(v < self.parse_shift());
                }
                "<=" => {
                    self.pos += 1;
                    v = i64::from(v <= self.parse_shift());
                }
                ">" => {
                    self.pos += 1;
                    v = i64::from(v > self.parse_shift());
                }
                ">=" => {
                    self.pos += 1;
                    v = i64::from(v >= self.parse_shift());
                }
                _ => break,
            }
        }
        v
    }

    fn parse_shift(&mut self) -> i64 {
        let mut v = self.parse_add();
        while let Some(op) = self.peek() {
            match op {
                "<<" => {
                    self.pos += 1;
                    let r = self.parse_add().clamp(0, 63) as u32;
                    v = v.wrapping_shl(r);
                }
                ">>" => {
                    self.pos += 1;
                    let r = self.parse_add().clamp(0, 63) as u32;
                    v = v.wrapping_shr(r);
                }
                _ => break,
            }
        }
        v
    }

    fn parse_add(&mut self) -> i64 {
        let mut v = self.parse_mul();
        while let Some(op) = self.peek() {
            match op {
                "+" => {
                    self.pos += 1;
                    v = v.wrapping_add(self.parse_mul());
                }
                "-" => {
                    self.pos += 1;
                    v = v.wrapping_sub(self.parse_mul());
                }
                _ => break,
            }
        }
        v
    }

    fn parse_mul(&mut self) -> i64 {
        let mut v = self.parse_unary();
        while let Some(op) = self.peek() {
            match op {
                "*" => {
                    self.pos += 1;
                    v = v.wrapping_mul(self.parse_unary());
                }
                "/" => {
                    self.pos += 1;
                    let r = self.parse_unary();
                    v = if r == 0 { 0 } else { v.wrapping_div(r) };
                }
                "%" => {
                    self.pos += 1;
                    let r = self.parse_unary();
                    v = if r == 0 { 0 } else { v.wrapping_rem(r) };
                }
                _ => break,
            }
        }
        v
    }

    fn parse_unary(&mut self) -> i64 {
        match self.peek() {
            Some("!") => {
                self.pos += 1;
                i64::from(self.parse_unary() == 0)
            }
            Some("~") => {
                self.pos += 1;
                !self.parse_unary()
            }
            Some("-") => {
                self.pos += 1;
                self.parse_unary().wrapping_neg()
            }
            Some("+") => {
                self.pos += 1;
                self.parse_unary()
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> i64 {
        let Some(tok) = self.peek_tok() else {
            return 0;
        };
        if tok.text == "(" {
            self.pos += 1;
            let v = self.parse_ternary();
            if self.peek() == Some(")") {
                self.pos += 1;
            }
            return v;
        }
        let kind = tok.kind;
        let text = tok.text.clone();
        self.pos += 1;
        match kind {
            TokKind::Number => parse_c_int(&text),
            TokKind::CharLit => parse_c_char(&text),
            TokKind::Ident => 0, // Remaining undefined identifiers evaluate to 0 per ISO C.
            _ => 0,
        }
    }
}

fn parse_c_int(raw: &str) -> i64 {
    let trimmed = raw.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).unwrap_or(0)
    } else if let Some(bin) = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
    {
        i64::from_str_radix(bin, 2).unwrap_or(0)
    } else if trimmed.len() > 1 && trimmed.starts_with('0') {
        i64::from_str_radix(&trimmed[1..], 8).unwrap_or(0)
    } else {
        trimmed.parse::<i64>().unwrap_or(0)
    }
}

fn parse_c_char(raw: &str) -> i64 {
    let inner = raw
        .trim_start_matches(['L', 'u', 'U'])
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .unwrap_or("");
    if let Some(esc) = inner.strip_prefix('\\') {
        match esc.chars().next() {
            Some('n') => b'\n' as i64,
            Some('r') => b'\r' as i64,
            Some('t') => b'\t' as i64,
            Some('0') => 0,
            Some(c) => c as i64,
            None => 0,
        }
    } else {
        inner.chars().next().map_or(0, |c| c as i64)
    }
}
