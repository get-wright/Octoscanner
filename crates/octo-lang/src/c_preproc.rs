//! Private bounded C preprocessor with `OriginSpan` and `SpanMap` provenance
//! (ADR 0002 & ADR 0004).
//!
//! Expands local `#include "..."` (and configured `-I` include directories),
//! `#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`, and simple object-like & function-like
//! `#define` macros under explicit depth, token, and byte budgets without invoking any compiler.

use crate::header_lookup::{IncludeFacts, UnresolvedInclude};
use octo_core::{
    ByteSpan, ExpansionId, FileId, IncompleteCode, IncompleteSiteKey, OriginSpan, SpanMap,
    SpanMapEntry,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

/// Explicit resource bounds and configuration for the bounded C preprocessor.
#[derive(Clone, Debug)]
pub struct PreprocConfig {
    /// Additional header search directories (`-I` / `--include-dir`), searched in order.
    pub include_dirs: Vec<PathBuf>,
    /// Predefined macros (`-D NAME` as `None`, `-D NAME=VALUE` as `Some(value)`).
    pub defines: Vec<(String, Option<String>)>,
    /// Explicitly undefined macros (`-U NAME`), distinguished from unknown build flags.
    pub undefines: Vec<String>,
    /// Files that count as included before the first line (`-include`, `-imacros`).
    pub forced_includes: Vec<ForcedInclude>,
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
            undefines: Vec::new(),
            forced_includes: Vec::new(),
            max_macro_depth: 32,
            max_include_depth: 16,
            max_expanded_bytes: 4 * 1024 * 1024,
            max_expanded_tokens: 500_000,
        }
    }
}

/// A file that the build options include before the first line of the source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForcedInclude {
    pub name: String,
    /// The folder of the build, where the file is looked for first.
    pub dir: PathBuf,
    /// `-imacros`: the text of the file does not count, only its macros.
    pub only_macros: bool,
}

/// Header file read and expanded during bounded C preprocessing.
#[derive(Clone, Debug)]
pub struct IncludedHeader {
    pub file_id: FileId,
    pub path: PathBuf,
}

/// Output of bounded C preprocessing, ready to be parsed by `tree-sitter-c` and dropped
/// once lowered to `NormalizedAst`.
#[derive(Clone, Debug)]
pub(crate) struct PreprocOutput {
    pub expanded: Arc<str>,
    pub span_map: Arc<SpanMap>,
    pub included_headers: Vec<IncludedHeader>,
    pub include_facts: IncludeFacts,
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
    /// Sentinel produced inside `#if` / `#elif` for `defined(UNKNOWN_MACRO)`.
    UnknownSym,
    /// An identifier in its plain meaning, although it may be a macro.
    PlainIdent,
    /// Around and between the alternatives of a macro that may be several things. They stay in the
    /// expanded tokens until [`Preprocessor::resolve_alternatives`] sees what they stand in.
    AltOpen,
    AltNext,
    AltClose,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CondVal {
    True,
    False,
    Unknown,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum IfVal {
    Known(i64),
    Unknown,
}

impl IfVal {
    #[inline]
    fn zip_with(self, rhs: Self, op: impl FnOnce(i64, i64) -> i64) -> Self {
        match (self, rhs) {
            (Self::Known(a), Self::Known(b)) => Self::Known(op(a, b)),
            _ => Self::Unknown,
        }
    }

    #[inline]
    fn map(self, op: impl FnOnce(i64) -> i64) -> Self {
        match self {
            Self::Known(a) => Self::Known(op(a)),
            Self::Unknown => Self::Unknown,
        }
    }
}

/// What stands between a `{` and its `}`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum BraceKind {
    Code,
    /// Members, or the declarations of a namespace.
    Declarations,
    Values,
}

/// An open `{`, and what was open before it.
struct Brace {
    kind: BraceKind,
    parens_before: usize,
    statement_before: usize,
    /// Where it is in [`Preprocessor::written`].
    at: usize,
}

/// A token without its place in the source.
#[derive(Copy, Clone)]
struct Piece<'t> {
    kind: TokKind,
    text: &'t str,
}

impl Piece<'_> {
    fn is_identifier(self) -> bool {
        matches!(self.kind, TokKind::Ident | TokKind::PlainIdent)
    }

    fn is_operand(self) -> bool {
        self.is_identifier()
            || matches!(
                self.kind,
                TokKind::Number | TokKind::StringLit | TokKind::CharLit
            )
    }

    /// Whether a value can end with it.
    fn ends_value(self) -> bool {
        match self.kind {
            TokKind::Punct => matches!(self.text, ")" | "]" | "}" | "++" | "--"),
            _ => !is_prefix_word(self.text),
        }
    }
}

#[derive(Clone, Debug)]
struct PpToken {
    kind: TokKind,
    text: String,
    origin: OriginSpan,
    /// Whether whitespace (or comment) preceded this token on the same line.
    leading_space: bool,
}

impl PpToken {
    fn piece(&self) -> Piece<'_> {
        Piece {
            kind: self.kind,
            text: &self.text,
        }
    }
}

#[derive(Clone, Debug)]
struct MacroDef {
    name: String,
    params: Option<Vec<String>>,
    is_variadic: bool,
    body: Vec<PpToken>,
    has_token_paste: bool,
}

/// One thing that a name may be.
#[derive(Clone, Debug)]
enum Meaning {
    Undefined,
    Defined(Rc<MacroDef>),
    /// A macro whose definition we have not seen.
    DefinedElsewhere,
}

/// What each name may be. A name that is missing is [`UNSEEN`].
type MacroTable = FxHashMap<String, Rc<[Meaning]>>;

const UNSEEN: &[Meaning] = &[Meaning::Undefined, Meaning::DefinedElsewhere];

fn meanings<'m>(macros: &'m MacroTable, name: &str) -> &'m [Meaning] {
    macros.get(name).map_or(UNSEEN, |may_be| may_be)
}

fn is_defined(macros: &MacroTable, name: &str) -> CondVal {
    let may_be = meanings(macros, name);
    let undefined = may_be.iter().filter(|m| matches!(m, Meaning::Undefined));
    match undefined.count() {
        0 => CondVal::True,
        n if n == may_be.len() => CondVal::False,
        _ => CondVal::Unknown,
    }
}

/// Keeps only what `name` may be where it is known to be `defined`, or not to be.
fn narrow(macros: &mut MacroTable, (name, defined): (&str, bool)) {
    let left = meanings(macros, name)
        .iter()
        .filter(|m| matches!(m, Meaning::Undefined) != defined)
        .cloned()
        .collect();
    macros.insert(name.to_string(), left);
}

/// The macro that alone decides a condition, and whether it has to be defined.
fn tested_macro<'t>(directive: &str, args: &'t [PpToken]) -> Option<(&'t str, bool)> {
    let (name, defined) = match (directive, args) {
        ("ifdef", [name, ..]) => (name, true),
        ("ifndef", [name, ..]) => (name, false),
        ("if" | "elif", [not, rest @ ..]) if not.text == "!" => {
            let (name, defined) = tested_macro(directive, rest)?;
            return Some((name, !defined));
        }
        ("if" | "elif", [def, name]) if def.text == "defined" => (name, true),
        ("if" | "elif", [def, open, name, _]) if def.text == "defined" && open.text == "(" => {
            (name, true)
        }
        _ => return None,
    };
    (name.kind == TokKind::Ident).then_some((name.text.as_str(), defined))
}

#[derive(Default)]
struct CondFrame {
    parent_active: bool,
    branch_active: bool,
    definitely_taken: bool,
    ambiguous: bool,
    emitted_branches: u32,
    seen_else: bool,
    shape: GroupShape,
    /// In a [`GroupShape::Joined`] group: an `else` of the current branch with fewer open braces than
    /// this belongs to an `if` from before the group.
    shared_else_below: usize,
    /// How many branches so far have such an `else`.
    shared_elses: u32,
    saved_state: Option<MacroTable>,
    /// Where the output begins that depends on a condition nobody told us.
    unknown_from: Option<usize>,
    branch_snapshots: Vec<MacroTable>,
}

/// How the branches of a conditional group fit into the code around it.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
enum GroupShape {
    /// Every branch can stand in a block of its own, so each one gets an `if (1) { ... }`.
    #[default]
    Whole,
    /// A branch goes on with a statement from before the group, as in `} else {` and `case 1:`, or
    /// leaves one for the code after it, as in `if (x)`. The branches follow each other as they are.
    Joined,
    /// A branch leaves other braces or parentheses open than it found. Only `#else` is kept.
    Split,
}

/// Scans a C++ raw string literal starting at `start` (`R"delim(...)delim"`, `u8R"..."`,
/// `LR"..."`, `uR"..."`, `UR"..."`).
///
/// Returns `Some(end_byte)` (exclusive) if `bytes[start..]` starts with a raw string prefix,
/// or `None` otherwise.
pub(crate) fn scan_cpp_raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let b = *bytes.get(start)?;
    let raw_prefix_len = match b {
        b'R' if bytes.get(start + 1) == Some(&b'"') => 1,
        b'L' | b'u' | b'U'
            if bytes.get(start + 1) == Some(&b'R') && bytes.get(start + 2) == Some(&b'"') =>
        {
            2
        }
        b'u' if bytes.get(start + 1) == Some(&b'8')
            && bytes.get(start + 2) == Some(&b'R')
            && bytes.get(start + 3) == Some(&b'"') =>
        {
            3
        }
        _ => return None,
    };
    let delim_start = start + raw_prefix_len + 1;
    let rel_paren = bytes.get(delim_start..)?.iter().position(|&c| c == b'(')?;
    let delim = &bytes[delim_start..delim_start + rel_paren];
    let mut j = delim_start + rel_paren + 1;
    while j < bytes.len() {
        if bytes[j] == b')'
            && bytes.len() - (j + 1) > delim.len()
            && &bytes[j + 1..j + 1 + delim.len()] == delim
            && bytes[j + 1 + delim.len()] == b'"'
        {
            return Some(j + 1 + delim.len() + 1);
        }
        j += 1;
    }
    Some(bytes.len())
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
        in_forced_include: false,
        next_header_file_id: root_file_id.0.saturating_add(100_000),
        included_headers: Vec::new(),
        include_facts: IncludeFacts::default(),
        unknown_conditions: 0,
        expansion_count: 0,
        out_buf: String::with_capacity(root_text.len()),
        span_entries: Vec::new(),
        last_tok_kind: None,
        last_tok_text: String::new(),
        last_sig_text: String::new(),
        brace_stack: Vec::new(),
        open_parens: 0,
        written: Vec::new(),
        statement_start: 0,
        copies: 1,
        at_line_start: true,
        emitted_tokens: 0,
        budget_exceeded: false,
        incomplete: Vec::new(),
        reported_sites: FxHashSet::default(),
    };

    // Seed explicit `-U` undefines first, then `-D` definitions (defines win if also listed).
    for name in &config.undefines {
        pp.macros
            .insert(name.clone(), Rc::new([Meaning::Undefined]));
    }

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
        pp.define(MacroDef {
            name: name.clone(),
            params: None,
            is_variadic: false,
            has_token_paste: body.iter().any(|t| t.text == "##"),
            body,
        });
    }

    if let Some(p) = root_path {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        pp.include_stack.push(canon);
    }

    pp.in_forced_include = true;
    let (macro_files, files): (Vec<_>, Vec<_>) =
        (config.forced_includes.iter()).partition(|file| file.only_macros);
    for file in macro_files {
        pp.include_file(&file.name, true, Some(&file.dir), cli_origin, 0);
    }
    pp.drop_output();
    for file in files {
        pp.include_file(&file.name, true, Some(&file.dir), cli_origin, 0);
    }
    pp.in_forced_include = false;

    let base_dir = root_path.and_then(|p| p.parent());
    pp.process_source(root_file_id, base_dir, root_text, 0);
    let mut facts = pp.include_facts;
    facts.unresolved.sort_unstable();
    // An include that is also written without a condition comes first.
    facts.unresolved.dedup_by(|b, a| a.path == b.path);
    facts.macros.sort_unstable();
    facts.macros.dedup();

    PreprocOutput {
        expanded: Arc::from(pp.out_buf),
        span_map: Arc::new(SpanMap::new(pp.span_entries)),
        included_headers: pp.included_headers,
        include_facts: facts,
        incomplete: pp.incomplete,
    }
}

struct Preprocessor<'c> {
    config: &'c PreprocConfig,
    macros: MacroTable,
    include_stack: Vec<PathBuf>,
    /// Whether the build options still include files, before the first line of the source.
    in_forced_include: bool,
    next_header_file_id: u32,
    included_headers: Vec<IncludedHeader>,
    include_facts: IncludeFacts,
    /// How many of the open conditionals have a condition nobody told us.
    unknown_conditions: u32,
    expansion_count: u32,
    out_buf: String,
    span_entries: Vec<SpanMapEntry>,
    last_tok_kind: Option<TokKind>,
    last_tok_text: String,
    last_sig_text: String,
    brace_stack: Vec<Brace>,
    /// Open parentheses since the last open brace.
    open_parens: usize,
    /// The tokens of the statements and declarations that are not over yet, and where they are in the
    /// output. What was between braces that are closed again is left out.
    written: Vec<(TokKind, ByteSpan)>,
    /// Where the current statement or declaration begins in `written`.
    statement_start: usize,
    /// How often what is being expanded will be in the output, because each alternative of the macros
    /// around it has its own copy.
    copies: usize,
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

        self.track_statement(tok, ByteSpan::new(start, end));
        self.last_sig_text.clear();
        self.last_sig_text.push_str(&tok.text);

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

    /// Follows the braces, the parentheses and where a statement begins.
    fn track_statement(&mut self, tok: &PpToken, span: ByteSpan) {
        let at = self.written.len();
        self.written.push((tok.kind, span));
        let mut ends = false;
        match tok.text.as_str() {
            "(" => self.open_parens += 1,
            ")" => self.open_parens = self.open_parens.saturating_sub(1),
            "{" => {
                self.brace_stack.push(Brace {
                    kind: self.brace_kind(),
                    parens_before: std::mem::take(&mut self.open_parens),
                    statement_before: self.statement_start,
                    at,
                });
                self.statement_start = at + 1;
            }
            "}" => {
                ends = true;
                if let Some(brace) = self.brace_stack.pop() {
                    self.open_parens = brace.parens_before;
                    self.statement_start = brace.statement_before;
                    self.written.truncate(brace.at + 1);
                    self.written.push((tok.kind, span));
                    ends = brace.kind != BraceKind::Values && brace.parens_before == 0;
                }
            }
            ";" => ends = self.open_parens == 0,
            "," => ends = self.open_parens == 0 && self.scope() == Some(BraceKind::Values),
            // A label: `case 1:`, `default:`, `out:`, `public:`.
            ":" if self.open_parens == 0 => {
                let statement = self.statement();
                ends = statement.len() == 2 || statement[0].text == "case";
            }
            _ => {}
        }
        if ends {
            self.written.truncate(self.statement_start);
        }
    }

    /// The current statement or declaration so far.
    fn statement(&self) -> Vec<Piece<'_>> {
        let text = |span: ByteSpan| &self.out_buf[span.start as usize..span.end as usize];
        self.written[self.statement_start..]
            .iter()
            .map(|&(kind, span)| Piece {
                kind,
                text: text(span),
            })
            .collect()
    }

    /// What the `{` opens that was just written.
    fn brace_kind(&self) -> BraceKind {
        let statement = self.statement();
        let head = &statement[..statement.len() - 1];
        let in_values = self.scope() == Some(BraceKind::Values);
        match head.last() {
            Some(last) if matches!(last.text, "=" | "," | "[" | "(") => BraceKind::Values,
            None if in_values => BraceKind::Values,
            // `extern "C" {`
            Some(last) if last.kind == TokKind::StringLit => BraceKind::Declarations,
            _ => match head.iter().rposition(|t| is_scope_key(t.text)) {
                Some(key) if !has_parameters(&head[key + 1..]) => BraceKind::Declarations,
                _ => BraceKind::Code,
            },
        }
    }

    fn scope(&self) -> Option<BraceKind> {
        self.brace_stack.last().map(|brace| brace.kind)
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

                if dir_name == "define" {
                    self.note_macro(args);
                }
                match dir_name {
                    "ifdef" | "ifndef" | "if" => {
                        let tested = tested_macro(dir_name, args);
                        let cond = if !active {
                            CondVal::False
                        } else if let Some((name, false)) = tested
                            && self.brace_stack.is_empty()
                            && !self.macros.contains_key(name)
                            && is_include_guard(&lines, line_idx, name)
                        {
                            // Take the body of a guarded header without reporting an unknown branch.
                            CondVal::True
                        } else if let Some((name, wanted)) = tested {
                            match is_defined(&self.macros, name) {
                                CondVal::Unknown => CondVal::Unknown,
                                known if (known == CondVal::True) == wanted => CondVal::True,
                                _ => CondVal::False,
                            }
                        } else {
                            self.eval_if_expr(args, dir_origin)
                        };
                        let frame = self
                            .open_cond_frame(active, cond, tested, &lines, line_idx, dir_origin);
                        cond_stack.push(frame);
                    }
                    "elif" => {
                        if let Some(mut frame) = cond_stack.pop() {
                            if frame.seen_else {
                                self.record(dir_origin, IncompleteCode::SyntaxParseError);
                            }
                            if !frame.parent_active || frame.definitely_taken {
                                frame.branch_active = false;
                            } else {
                                self.leave_branch(&mut frame);
                                let cond = self.eval_if_expr(args, dir_origin);
                                match cond {
                                    CondVal::False => {
                                        frame.branch_active = false;
                                    }
                                    CondVal::True => {
                                        if frame.ambiguous {
                                            if frame.shape == GroupShape::Whole {
                                                self.emit_synthetic_raw(
                                                    "\n} else if (1) {\n",
                                                    dir_origin,
                                                );
                                            }
                                            frame.emitted_branches += 1;
                                        }
                                        frame.branch_active = true;
                                        frame.definitely_taken = true;
                                    }
                                    CondVal::Unknown => {
                                        self.record(
                                            dir_origin,
                                            IncompleteCode::AmbiguousPreprocessorBranch,
                                        );
                                        if frame.unknown_from.is_none() {
                                            frame.unknown_from = self.enter_unknown_condition();
                                        }
                                        if frame.shape == GroupShape::Split {
                                            frame.branch_active = false;
                                        } else {
                                            if !frame.ambiguous {
                                                frame.ambiguous = true;
                                                if frame.shape == GroupShape::Whole {
                                                    self.emit_synthetic_raw(
                                                        "\nif (1) {\n",
                                                        dir_origin,
                                                    );
                                                }
                                            } else {
                                                if frame.shape == GroupShape::Whole {
                                                    self.emit_synthetic_raw(
                                                        "\n} else if (1) {\n",
                                                        dir_origin,
                                                    );
                                                }
                                            }
                                            let tested = tested_macro(dir_name, args);
                                            self.enter_branch(&mut frame, tested);
                                            frame.emitted_branches += 1;
                                            frame.branch_active = true;
                                        }
                                    }
                                }
                            }
                            cond_stack.push(frame);
                        } else {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "else" => {
                        if let Some(mut frame) = cond_stack.pop() {
                            if frame.seen_else {
                                self.record(dir_origin, IncompleteCode::SyntaxParseError);
                            }
                            frame.seen_else = true;
                            if !frame.parent_active || frame.definitely_taken {
                                frame.branch_active = false;
                            } else if frame.ambiguous {
                                self.leave_branch(&mut frame);
                                if frame.shape == GroupShape::Whole {
                                    self.emit_synthetic_raw("\n} else {\n", dir_origin);
                                }
                                frame.emitted_branches += 1;
                                frame.branch_active = true;
                            } else {
                                frame.branch_active = true;
                                frame.definitely_taken = true;
                            }
                            cond_stack.push(frame);
                        } else {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "endif" => {
                        if let Some(mut frame) = cond_stack.pop() {
                            let unknown_from = frame.unknown_from;
                            if frame.ambiguous {
                                self.leave_branch(&mut frame);
                                if frame.shape == GroupShape::Whole {
                                    self.emit_synthetic_raw("\n}\n", dir_origin);
                                }
                                self.finalize_ambiguous_macros(frame);
                            }
                            self.leave_condition(unknown_from);
                        } else {
                            self.record(dir_origin, IncompleteCode::SyntaxParseError);
                        }
                    }
                    "define" if active => {
                        self.handle_define(args);
                    }
                    "undef" if active => {
                        if let Some(name_tok) = args.first()
                            && name_tok.kind == TokKind::Ident
                        {
                            let undefined = Rc::new([Meaning::Undefined]);
                            self.macros.insert(name_tok.text.clone(), undefined);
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
                if matches!(dir_name, "if" | "ifdef" | "ifndef" | "elif" | "else")
                    && let Some(frame) = cond_stack.last_mut()
                    && frame.shape == GroupShape::Joined
                {
                    let next = lines.get(line_idx + 1);
                    let starts_with_else = next.is_some_and(|line| line[0].text == "else");
                    frame.shared_else_below =
                        self.brace_stack.len() + usize::from(starts_with_else);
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
            let mut expanded = self.expand_tokens(&stream, 0, &mut hideset);
            let next_line = lines.get(line_idx).filter(|line| !is_directive_line(line));
            let next_line = next_line.map_or(&[][..], |line| line);
            expanded.reverse();
            while let Some(tok) = expanded.pop() {
                if self.budget_exceeded {
                    break;
                }
                if tok.kind == TokKind::AltOpen {
                    self.resolve_alternatives(&tok, &mut expanded, next_line);
                    continue;
                }
                let shared_else = self.is_shared_else(&mut cond_stack, &tok, expanded.last());
                self.emit_token(&tok);
                if shared_else {
                    self.emit_synthetic_raw(" if (1) ", tok.origin);
                }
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
        for frame in cond_stack {
            self.leave_condition(frame.unknown_from);
        }
    }

    /// Notes a macro that may stand where a function is called. One that expands to a number or a
    /// string cannot.
    fn note_macro(&mut self, args: &[PpToken]) {
        let is_value = args
            .get(1)
            .is_some_and(|t| matches!(t.kind, TokKind::Number | TokKind::StringLit));
        if let Some(name) = args.first()
            && !is_value
        {
            self.include_facts.macros.push(name.text.clone());
        }
    }

    fn note_unresolved(&mut self, path: String) {
        let conditional = self.unknown_conditions > 0;
        self.include_facts
            .unresolved
            .push(UnresolvedInclude { path, conditional });
    }

    /// Returns where the part of the output begins that depends on the condition.
    fn enter_unknown_condition(&mut self) -> Option<usize> {
        self.unknown_conditions += 1;
        Some(self.out_buf.len())
    }

    fn leave_condition(&mut self, unknown_from: Option<usize>) {
        let Some(start) = unknown_from else {
            return;
        };
        self.unknown_conditions -= 1;
        // The outermost one covers those inside it.
        if self.unknown_conditions == 0 {
            let part = ByteSpan::new(start as u32, self.out_buf.len() as u32);
            self.include_facts.conditional.push(part);
        }
    }

    fn handle_define(&mut self, args: &[PpToken]) {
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

        self.define(MacroDef {
            name,
            params,
            is_variadic,
            body,
            has_token_paste,
        });
    }

    fn define(&mut self, def: MacroDef) {
        self.macros
            .insert(def.name.clone(), Rc::new([Meaning::Defined(Rc::new(def))]));
    }

    fn emit_synthetic_raw(&mut self, text: &str, origin: OriginSpan) {
        if !self.check_output_budget(origin, text.len()) {
            return;
        }
        self.out_buf.push_str(text);
        self.at_line_start = text.ends_with('\n');
        self.written.truncate(self.statement_start);
        self.last_tok_kind = Some(TokKind::Newline);
        self.last_tok_text.clear();
    }

    /// Whether a block can stand here: inside a function, where a statement begins.
    fn is_statement_start(&self) -> bool {
        self.scope() == Some(BraceKind::Code) && self.written.len() == self.statement_start
    }

    /// Whether `tok`, which comes next, is an `else` that must leave its `if` open, because another
    /// branch goes on with that `if` or has no `else` for it. It is then written as `else if (1)`.
    fn is_shared_else(
        &self,
        frames: &mut [CondFrame],
        tok: &PpToken,
        next: Option<&PpToken>,
    ) -> bool {
        let is_else = tok.text == "else" && next.is_none_or(|t| t.text != "if");
        if !is_else && (tok.text == "else" || self.last_sig_text != "}") {
            return false;
        }
        let open = self.brace_stack.len();
        let mut shared = false;
        for frame in frames.iter_mut().filter(|f| open < f.shared_else_below) {
            if !is_else {
                // That `if` has ended. A later `else` belongs to an `if` of this branch.
                frame.shared_else_below = open;
            } else if !(frame.seen_else || frame.definitely_taken) {
                frame.shared_elses += 1;
                shared = true;
            } else if frame.shared_elses + 1 < frame.emitted_branches {
                shared = true;
            }
        }
        shared
    }

    fn open_cond_frame(
        &mut self,
        parent_active: bool,
        cond: CondVal,
        tested: Option<(&str, bool)>,
        lines: &[Vec<PpToken>],
        line_idx: usize,
        dir_origin: OriginSpan,
    ) -> CondFrame {
        let mut frame = CondFrame {
            parent_active,
            definitely_taken: !parent_active,
            ..CondFrame::default()
        };
        if !parent_active {
            return frame;
        }
        frame.shape = group_shape(lines, line_idx, &self.macros);
        if frame.shape == GroupShape::Split {
            self.record(dir_origin, IncompleteCode::UnsupportedLanguageConstruct);
        } else if !self.is_statement_start() {
            frame.shape = GroupShape::Joined;
        }
        match cond {
            CondVal::True => {
                frame.branch_active = true;
                frame.definitely_taken = true;
                frame.emitted_branches = 1;
            }
            CondVal::False => {}
            CondVal::Unknown => {
                self.record(dir_origin, IncompleteCode::AmbiguousPreprocessorBranch);
                frame.unknown_from = self.enter_unknown_condition();
                // With split braces, only the `#else` branch is kept, so that syntax stays valid.
                if frame.shape != GroupShape::Split {
                    self.enter_branch(&mut frame, tested);
                    if frame.shape == GroupShape::Whole {
                        self.emit_synthetic_raw("\nif (1) {\n", dir_origin);
                    }
                    frame.branch_active = true;
                    frame.ambiguous = true;
                    frame.emitted_branches = 1;
                }
            }
        }
        frame
    }

    /// Starts a branch that is taken if its condition, about which `tested` may tell something, holds.
    /// Every later branch is taken if it does not.
    fn enter_branch(&mut self, frame: &mut CondFrame, tested: Option<(&str, bool)>) {
        let saved = frame.saved_state.get_or_insert_with(|| self.macros.clone());
        if let Some((name, defined)) = tested {
            narrow(saved, (name, !defined));
            narrow(&mut self.macros, (name, defined));
        }
    }

    fn leave_branch(&mut self, frame: &mut CondFrame) {
        if let Some(saved) = &frame.saved_state {
            let branch = std::mem::replace(&mut self.macros, saved.clone());
            if frame.branch_active {
                frame.branch_snapshots.push(branch);
            }
        }
    }

    /// After a group with an unknown condition, a macro may be what it is at the end of any branch.
    fn finalize_ambiguous_macros(&mut self, frame: CondFrame) {
        let Some(saved) = frame.saved_state else {
            return;
        };
        let mut branches = frame.branch_snapshots;
        // Without `#else` (and without a definitely-taken `#elif`), the skipped path is also possible.
        if !frame.seen_else && !frame.definitely_taken {
            branches.push(saved.clone());
        }
        self.macros = saved;
        let names: FxHashSet<&String> = branches.iter().flat_map(FxHashMap::keys).collect();
        for name in names {
            let before = self.macros.get(name);
            if branches
                .iter()
                .all(|branch| branch.get(name).map(Rc::as_ptr) == before.map(Rc::as_ptr))
            {
                continue;
            }
            let mut may_be = Vec::new();
            for meaning in branches.iter().flat_map(|branch| meanings(branch, name)) {
                if !may_be.iter().any(|known| same_meaning(known, meaning)) {
                    may_be.push(meaning.clone());
                }
            }
            use Meaning::{DefinedElsewhere, Undefined};
            if let [Undefined, DefinedElsewhere] | [DefinedElsewhere, Undefined] = may_be[..] {
                self.macros.remove(name);
            } else {
                self.macros.insert(name.clone(), may_be.into());
            }
        }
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

        self.include_file(
            &header_name,
            is_quoted,
            current_dir,
            dir_origin,
            include_depth,
        );
    }

    fn include_file(
        &mut self,
        header_name: &str,
        is_quoted: bool,
        current_dir: Option<&Path>,
        dir_origin: OriginSpan,
        include_depth: u32,
    ) {
        let resolved = self.resolve_header(header_name, is_quoted, current_dir);
        let Some(path) = resolved else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            self.note_unresolved(header_name.to_string());
            return;
        };

        let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        // The source itself, a header analyzed on its own. It comes right after.
        if self.in_forced_include && self.include_stack.first() == Some(&canon) {
            return;
        }
        if self.include_stack.contains(&canon) {
            // Benign mutually-guarded headers (e.g., A.h <-> B.h with `#ifndef GUARD`)
            // are skipped silently once GUARD is active; unguarded cycles still degrade.
            if let Ok(content) = fs::read_to_string(&path)
                && has_active_include_guard(&content, &self.macros)
            {
                return;
            }
            // Include cycle guard (prevent infinite recursion).
            self.record(dir_origin, IncompleteCode::PreprocBudgetExceeded);
            return;
        }

        let Ok(content) = fs::read_to_string(&path) else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            self.note_unresolved(header_name.to_string());
            return;
        };

        let header_id = FileId(self.next_header_file_id);
        self.next_header_file_id = self.next_header_file_id.saturating_add(1);
        let content_arc: Arc<str> = Arc::from(content);
        self.included_headers.push(IncludedHeader {
            file_id: header_id,
            path: path.clone(),
        });

        self.include_stack.push(canon);
        let header_dir = path.parent();
        self.process_source(header_id, header_dir, &content_arc, include_depth + 1);
        self.include_stack.pop();
    }

    /// Forgets the text so far, but not the macros.
    fn drop_output(&mut self) {
        self.out_buf.clear();
        self.span_entries.clear();
        self.last_tok_kind = None;
        self.last_tok_text.clear();
        self.last_sig_text.clear();
        self.brace_stack.clear();
        self.open_parens = 0;
        self.written.clear();
        self.statement_start = 0;
        self.at_line_start = true;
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

            let is_macro =
                |may_be: &&Rc<[Meaning]>| may_be.iter().any(|m| matches!(m, Meaning::Defined(_)));
            let Some(may_be) = self.macros.get(&tok.text).filter(is_macro).cloned() else {
                out.push(tok.clone());
                i += 1;
                continue;
            };
            if hideset.contains(&tok.text) || depth >= self.config.max_macro_depth {
                self.record(tok.origin, IncompleteCode::PreprocBudgetExceeded);
                out.push(tok.clone());
                i += 1;
                continue;
            }
            if may_be.len() > 1 {
                self.record(tok.origin, IncompleteCode::AmbiguousPreprocessorBranch);
            }
            let (mut alternatives, next_i) =
                self.expand_alternatives(&may_be, tokens, i, depth, hideset);
            if alternatives.len() == 1 {
                out.append(&mut alternatives[0]);
            } else {
                let mark = |kind| PpToken {
                    kind,
                    text: String::new(),
                    origin: OriginSpan {
                        range: ByteSpan::new(
                            tok.origin.range.start,
                            tokens[next_i - 1].origin.range.end,
                        ),
                        ..tok.origin
                    },
                    leading_space: tok.leading_space,
                };
                let mut before = TokKind::AltOpen;
                for alternative in &mut alternatives {
                    out.push(mark(before));
                    out.append(alternative);
                    before = TokKind::AltNext;
                }
                out.push(mark(TokKind::AltClose));
            }
            i = next_i;
        }

        out
    }

    /// What the macro at `i` may expand to, its plain meaning first, and where the code goes on.
    fn expand_alternatives(
        &mut self,
        may_be: &[Meaning],
        tokens: &[PpToken],
        i: usize,
        depth: u32,
        hideset: &mut FxHashSet<String>,
    ) -> (Vec<Vec<PpToken>>, usize) {
        let mut defs: Vec<Option<&MacroDef>> = Vec::new();
        for meaning in may_be {
            match meaning {
                Meaning::Undefined => defs.insert(0, None),
                Meaning::Defined(def) => defs.push(Some(def)),
                Meaning::DefinedElsewhere => {}
            }
        }
        if self.copies * defs.len() > MAX_COPIES {
            self.record(tokens[i].origin, IncompleteCode::PreprocBudgetExceeded);
            defs.retain(Option::is_some);
            defs.truncate(1);
        }
        let several = defs.len() > 1;
        let copies = self.copies;
        self.copies *= defs.len();

        let mut expanded: Vec<(Vec<PpToken>, usize)> = Vec::new();
        for def in defs {
            let mut plain = tokens[i].clone();
            if def.is_none() {
                plain.kind = TokKind::PlainIdent;
            }
            let expansion =
                def.and_then(|def| self.expand_single_macro(def, tokens, i, depth, hideset));
            expanded.push(expansion.unwrap_or_else(|| (vec![plain], i + 1)));
        }
        // Each alternative has the arguments that follow, as only some of them may take these.
        let mut end = expanded.iter().map(|(_, end)| *end).max().unwrap_or(i + 1);
        if several
            && tokens.get(i + 1).is_some_and(|t| t.text == "(")
            && let Some((_, close)) = parse_macro_call_args(tokens, i + 1)
        {
            end = end.max(close + 1);
        }
        let mut alternatives: Vec<Vec<PpToken>> = Vec::new();
        for (mut alternative, own_end) in expanded {
            if own_end < end {
                let rest = self.expand_tokens(&tokens[own_end..end], depth + 1, hideset);
                alternative.extend(rest);
            }
            let same = |other: &Vec<PpToken>| {
                other
                    .iter()
                    .map(|t| &t.text)
                    .eq(alternative.iter().map(|t| &t.text))
            };
            if !alternatives.iter().any(same) {
                alternatives.push(alternative);
            }
        }
        self.copies = copies;
        (alternatives, end)
    }

    /// Takes the alternatives of a macro from the front of `rest`, which is in reverse, and puts back
    /// code with as many of them as can stand here.
    fn resolve_alternatives(&self, open: &PpToken, rest: &mut Vec<PpToken>, next_line: &[PpToken]) {
        let alternatives = take_alternatives(rest);
        let is_code = |t: &&PpToken| !matches!(t.kind, TokKind::Newline | TokKind::AltOpen);
        let mut after = rest.iter().rev().chain(next_line).filter(is_code);
        let next = [after.next(), after.next()].map(|t| t.map(PpToken::piece));

        let statement = self.statement();
        let place = self.place(&statement);
        let all = |test: fn(&[PpToken]) -> bool| alternatives.iter().all(|a| test(a));
        let are_values = place != Place::Declaration
            && all(is_expression)
            && takes_value(&statement, next, all(is_name));
        let are_complete = all(|a| a.last().is_none_or(|t| ends_statement(&t.text)));
        let rest_of_statement = (place == Place::Statement
            && (are_values || next[0].is_some_and(|t| t.text == ";")))
        .then(|| statement_end(rest))
        .flatten();

        let mut code = match place {
            Place::Statement
                if all(is_balanced) && (are_complete || rest_of_statement.is_some()) =>
            {
                let end = rest_of_statement.map_or(Vec::new(), |end| rest.split_off(end));
                as_statements(alternatives, &end, open.origin)
            }
            Place::Declaration if all(is_balanced) && are_complete => alternatives.concat(),
            _ if are_values => as_value(alternatives, open.origin),
            _ => {
                let more_follows =
                    statement.is_empty() || next[0].is_some_and(Piece::is_identifier);
                one_of(alternatives, more_follows)
            }
        };
        if let Some(first) = code.first_mut() {
            first.leading_space = open.leading_space;
        }
        rest.extend(code.into_iter().rev());
    }

    /// What can stand after `statement`, the current one so far.
    fn place(&self, statement: &[Piece<'_>]) -> Place {
        match self.scope() {
            Some(BraceKind::Values) => Place::Value,
            Some(BraceKind::Code) => {
                let last = statement.last().map_or("", |t| t.text);
                let after_head = last == ")"
                    && opening_paren(statement)
                        .and_then(|open| statement.get(open.checked_sub(1)?))
                        .is_some_and(|t| is_statement_head(t.text));
                if statement.is_empty() || after_head || matches!(last, "else" | "do") {
                    Place::Statement
                } else {
                    Place::Value
                }
            }
            _ if is_after_equals(statement) => Place::Value,
            _ => Place::Declaration,
        }
    }

    fn next_expansion(&mut self) -> ExpansionId {
        let id = ExpansionId(self.expansion_count);
        self.expansion_count += 1;
        id
    }

    fn expand_single_macro(
        &mut self,
        def: &MacroDef,
        tokens: &[PpToken],
        i: usize,
        depth: u32,
        hideset: &mut FxHashSet<String>,
    ) -> Option<(Vec<PpToken>, usize)> {
        let tok = &tokens[i];
        if let Some(params) = &def.params {
            let mut lp = i + 1;
            while lp < tokens.len() && tokens[lp].kind == TokKind::Newline {
                lp += 1;
            }
            if tokens.get(lp).is_none_or(|t| t.text != "(") {
                return None;
            }
            let Some((raw_args, close_idx)) = parse_macro_call_args(tokens, lp) else {
                self.record(tok.origin, IncompleteCode::SyntaxParseError);
                return None;
            };
            let call_origin = OriginSpan {
                file: tok.origin.file,
                range: ByteSpan::new(tok.origin.range.start, tokens[close_idx].origin.range.end),
                expansion: tok.origin.expansion,
            };
            if def.has_token_paste {
                self.record(call_origin, IncompleteCode::UnsupportedLanguageConstruct);
                return Some((tokens[i..=close_idx].to_vec(), close_idx + 1));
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
                return Some((tokens[i..=close_idx].to_vec(), close_idx + 1));
            }
            let exp_id = self.next_expansion();
            let mut expanded_args: Vec<Vec<PpToken>> = Vec::with_capacity(raw_args.len());
            for arg in &raw_args {
                expanded_args.push(self.expand_tokens(arg, depth + 1, hideset));
            }
            let substituted = substitute_function_macro(
                def,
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
            Some((res, close_idx + 1))
        } else {
            if def.has_token_paste {
                self.record(tok.origin, IncompleteCode::UnsupportedLanguageConstruct);
                return Some((vec![tok.clone()], i + 1));
            }
            let exp_id = self.next_expansion();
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
            Some((res, i + 1))
        }
    }

    fn eval_if_expr(&mut self, args: &[PpToken], origin: OriginSpan) -> CondVal {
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
                let (kind, text) = match name.map(|n| is_defined(&self.macros, n)) {
                    Some(CondVal::True) => (TokKind::Number, "1"),
                    Some(CondVal::Unknown) => (TokKind::UnknownSym, ""),
                    Some(CondVal::False) | None => (TokKind::Number, "0"),
                };
                pre.push(PpToken {
                    kind,
                    text: text.to_string(),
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
        let mut rest = self.expand_tokens(&pre, 0, &mut hideset);
        rest.reverse();
        let mut expanded = Vec::with_capacity(rest.len());
        while let Some(mut tok) = rest.pop() {
            if tok.kind == TokKind::AltOpen {
                take_alternatives(&mut rest);
                tok.kind = TokKind::UnknownSym;
            }
            expanded.push(tok);
        }
        let mut parser = IfExprParser {
            tokens: &expanded,
            pos: 0,
            macros: &self.macros,
        };
        match parser.parse_ternary() {
            IfVal::Known(0) => CondVal::False,
            IfVal::Known(_) => CondVal::True,
            IfVal::Unknown => CondVal::Unknown,
        }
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
                if at.kind == TokKind::Newline {
                    literal.push(' ');
                    continue;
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

/// Returns `true` when `content`'s first non-comment preprocessor directive is an
/// include guard (`#ifndef GUARD` or `#if !defined(GUARD)`) whose `GUARD` macro is
/// already defined in `macros`.
fn has_active_include_guard(content: &str, macros: &MacroTable) -> bool {
    let mut rest = content.trim_start_matches(BYTE_ORDER_MARK);
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix("/*") {
            let Some(end) = after.find("*/") else {
                return false;
            };
            rest = &after[end + 2..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("//") {
            rest = after.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        break;
    }
    let Some(line) = rest.lines().next() else {
        return false;
    };
    let Some(dir) = line.trim_start().strip_prefix('#') else {
        return false;
    };
    let dir = dir.trim_start();
    let name = if let Some(after) = dir.strip_prefix("ifndef") {
        after.split_whitespace().next()
    } else {
        dir.strip_prefix("if")
            .and_then(|after| after.trim_start().strip_prefix("!defined"))
            .map(|after| after.trim_start().trim_start_matches('('))
            .map(|name| &name[..identifier_len(name)])
    };
    name.is_some_and(|name| is_defined(macros, name) == CondVal::True)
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
        if tok.text == "(" || tok.kind == TokKind::AltOpen {
            depth += 1;
            cur.push(tok.clone());
        } else if tok.text == ")" || tok.kind == TokKind::AltClose {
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

fn macro_defs_eq(a: &MacroDef, b: &MacroDef) -> bool {
    a.params == b.params
        && a.is_variadic == b.is_variadic
        && a.body.len() == b.body.len()
        && a.body
            .iter()
            .zip(b.body.iter())
            .all(|(x, y)| x.kind == y.kind && x.text == y.text)
}

fn same_meaning(a: &Meaning, b: &Meaning) -> bool {
    match (a, b) {
        (Meaning::Defined(a), Meaning::Defined(b)) => Rc::ptr_eq(a, b) || macro_defs_eq(a, b),
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// How many alternatives there can be of one piece of code, all macros around it taken together.
const MAX_COPIES: usize = 64;

/// What the code around a macro takes in its place.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Place {
    Statement,
    Value,
    Declaration,
}

/// Takes the alternatives after an [`TokKind::AltOpen`] from the end of `rest`, which is in reverse.
fn take_alternatives(rest: &mut Vec<PpToken>) -> Vec<Vec<PpToken>> {
    let mut alternatives = vec![Vec::new()];
    let mut open = 1;
    while let Some(tok) = rest.pop() {
        match tok.kind {
            TokKind::AltOpen => open += 1,
            TokKind::AltClose => open -= 1,
            _ => {}
        }
        if open == 0 {
            break;
        }
        if open == 1 && tok.kind == TokKind::AltNext {
            alternatives.push(Vec::new());
        } else if let Some(last) = alternatives.last_mut() {
            last.push(tok);
        }
    }
    alternatives
}

fn synthetic(words: &[&str], origin: OriginSpan) -> impl Iterator<Item = PpToken> {
    words.iter().map(move |word| PpToken {
        kind: TokKind::Punct,
        text: word.to_string(),
        origin,
        leading_space: true,
    })
}

/// `if (1) { a; } else if (1) { b; } else { c; }`, where `end` is the rest of the statement, in reverse.
fn as_statements(
    alternatives: Vec<Vec<PpToken>>,
    end: &[PpToken],
    origin: OriginSpan,
) -> Vec<PpToken> {
    let last = alternatives.len() - 1;
    let mut code = Vec::new();
    for (idx, alternative) in alternatives.into_iter().enumerate() {
        let head = match idx {
            0 => &["if", "(", "1", ")", "{"][..],
            _ if idx < last => &["else", "if", "(", "1", ")", "{"],
            _ => &["else", "{"],
        };
        code.extend(synthetic(head, origin));
        code.extend(alternative);
        code.extend(end.iter().rev().cloned());
        code.extend(synthetic(&["}"], origin));
    }
    code
}

/// `(0 ? (a) : (0 ? (b) : (c)))`
fn as_value(mut alternatives: Vec<Vec<PpToken>>, origin: OriginSpan) -> Vec<PpToken> {
    let last = alternatives.pop().unwrap_or_default();
    let closing = vec![")"; alternatives.len() + 1];
    let mut code = Vec::new();
    for alternative in alternatives {
        code.extend(synthetic(&["(", "0", "?", "("], origin));
        code.extend(alternative);
        code.extend(synthetic(&[")", ":"], origin));
    }
    code.extend(synthetic(&["("], origin));
    code.extend(last);
    code.extend(synthetic(&closing, origin));
    code
}

/// The alternative that leaves valid code where only one can stand, as a type, an attribute or the
/// name of a function. The plain name, which comes first, can be the one that is declared, but not
/// where more of the declaration follows.
fn one_of(mut alternatives: Vec<Vec<PpToken>>, more_follows: bool) -> Vec<PpToken> {
    let first = alternatives[0].first();
    if more_follows && first.is_some_and(|t| t.kind == TokKind::PlainIdent) {
        alternatives.remove(0);
    }
    // A `static` that only some builds have must not hide a function from other files.
    let hides = |a: &Vec<PpToken>| a.iter().any(|t| t.text == "static");
    alternatives.sort_by_key(|a| (hides(a), a.is_empty()));
    alternatives.swap_remove(0)
}

fn is_statement_head(word: &str) -> bool {
    matches!(word, "if" | "for" | "while" | "switch" | "constexpr")
}

fn is_scope_key(word: &str) -> bool {
    matches!(word, "class" | "struct" | "union" | "enum" | "namespace")
}

/// Keywords that a value can follow.
fn is_prefix_word(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "else"
            | "do"
            | "case"
            | "throw"
            | "sizeof"
            | "delete"
            | "and"
            | "or"
            | "not"
            | "co_return"
            | "co_yield"
            | "co_await"
    )
}

/// Keywords that are not part of a value, unless parentheses are around them.
pub(crate) fn is_declaration_or_statement_word(word: &str) -> bool {
    is_scope_key(word)
        || is_statement_head(word)
        || word.starts_with("__attribute")
        || matches!(
            word,
            "void"
                | "char"
                | "short"
                | "int"
                | "long"
                | "float"
                | "double"
                | "signed"
                | "unsigned"
                | "bool"
                | "_Bool"
                | "auto"
                | "const"
                | "volatile"
                | "static"
                | "extern"
                | "inline"
                | "register"
                | "typedef"
                | "restrict"
                | "typename"
                | "template"
                | "virtual"
                | "explicit"
                | "friend"
                | "mutable"
                | "noexcept"
                | "override"
                | "final"
                | "public"
                | "private"
                | "protected"
                | "using"
                | "operator"
                | "alignas"
                | "_Alignas"
                | "__declspec"
                | "__inline"
                | "__inline__"
                | "__forceinline"
                | "__restrict"
                | "__cdecl"
                | "__stdcall"
                | "__fastcall"
                | "__vectorcall"
                | "asm"
                | "__asm"
                | "__asm__"
                | "_Pragma"
                | "return"
                | "break"
                | "continue"
                | "goto"
                | "do"
                | "else"
                | "case"
                | "default"
                | "try"
                | "catch"
        )
}

/// Whether `tokens` are one complete value, judged by how its operands and operators follow each
/// other. What is inside parentheses is not looked at.
fn is_expression(tokens: &[PpToken]) -> bool {
    let mut depth = 0i32;
    let mut last: Option<Piece<'_>> = None;
    for tok in tokens.iter().filter(|t| t.kind != TokKind::Newline) {
        let tok = tok.piece();
        let is_close = matches!(tok.text, ")" | "]" | "}") || tok.kind == TokKind::AltClose;
        depth -= i32::from(is_close);
        if depth < 0 {
            return false;
        }
        if depth == 0 && !is_close {
            // After `)`, which can end a cast, another value can follow.
            let after_value = last.is_some_and(Piece::ends_value);
            let starts_value = !after_value || last.is_some_and(|t| t.text == ")");
            let fits = match tok.kind {
                TokKind::Ident | TokKind::PlainIdent => {
                    starts_value && !is_declaration_or_statement_word(tok.text)
                }
                TokKind::StringLit => starts_value || last.is_some_and(|t| t.kind == tok.kind),
                TokKind::Number | TokKind::CharLit | TokKind::AltOpen => starts_value,
                TokKind::AltNext => false,
                _ => match tok.text {
                    "," | ";" => false,
                    "(" | "[" | "+" | "-" | "*" | "&" | "!" | "~" | "++" | "--" | "::" => true,
                    _ => after_value,
                },
            };
            if !fits {
                return false;
            }
        }
        depth += i32::from(matches!(tok.text, "(" | "[" | "{") || tok.kind == TokKind::AltOpen);
        last = Some(tok);
    }
    depth == 0 && last.is_some_and(Piece::ends_value)
}

/// Whether `tokens` are only a name, so that they can be a value or a type.
fn is_name(tokens: &[PpToken]) -> bool {
    tokens
        .iter()
        .all(|t| t.piece().is_identifier() || t.text == "::")
}

/// Whether a value can stand between the statement so far and the tokens that come `next`. If it may
/// be a type, `may_be_type`, then not where a type is the usual reading.
fn takes_value(statement: &[Piece<'_>], next: [Option<Piece<'_>>; 2], may_be_type: bool) -> bool {
    let fits_before = match statement.last() {
        Some(t) if t.is_operand() => is_prefix_word(t.text),
        Some(t) => !matches!(t.text, "]" | "}"),
        None => true,
    };
    let next_text = next[0].map_or("", |t| t.text);
    if !fits_before || next[0].is_some_and(Piece::is_operand) || next_text == "{" {
        return false;
    }
    if !may_be_type {
        return true;
    }
    let before = |n| statement.iter().nth_back(n);
    let last = before(0).map_or("", |t| t.text);
    match next_text {
        "*" | "::" => false,
        "&" | "&&" | "<" => !statement.is_empty(),
        ">" => !matches!(last, "<" | ","),
        "," => last != "<",
        // `(T)x`, but not `f(x)`, `if (x) y`
        ")" if last == "(" => {
            before(1).is_some_and(|t| t.ends_value())
                || !next[1].is_some_and(|t| t.is_operand() || t.text == "(")
        }
        _ => true,
    }
}

fn is_balanced(tokens: &[PpToken]) -> bool {
    let mut open = Vec::new();
    for tok in tokens {
        let expected = match tok.text.as_str() {
            text @ ("(" | "[" | "{") => {
                open.push(text);
                continue;
            }
            ")" => "(",
            "]" => "[",
            "}" => "{",
            _ => continue,
        };
        if open.pop() != Some(expected) {
            return false;
        }
    }
    open.is_empty()
}

/// Where the `(` is that belongs to the `)` at the end.
fn opening_paren(tokens: &[Piece<'_>]) -> Option<usize> {
    let mut depth = 0i32;
    tokens.iter().rposition(|t| {
        depth += match t.text {
            ")" => 1,
            "(" => -1,
            _ => 0,
        };
        depth == 0
    })
}

/// Where the `;` of the current statement is in `rest`, which is in reverse.
fn statement_end(rest: &[PpToken]) -> Option<usize> {
    let mut depth = 0i32;
    let end = rest.iter().rposition(|t| {
        match t.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        depth < 0 || depth == 0 && t.text == ";"
    })?;
    (rest[end].text == ";").then_some(end)
}

/// Whether a declaration has come to a value: after `=`, or in the list of a constructor.
fn is_after_equals(declaration: &[Piece<'_>]) -> bool {
    let mut depth = 0usize;
    let mut value: Option<usize> = None;
    let mut last = "";
    for tok in declaration {
        match tok.text {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            "=" => value = value.or(Some(depth)),
            ":" if depth == 0 && last == ")" => value = Some(0),
            _ => {}
        }
        // `= x` ends with the parameter that has it.
        if value.is_some_and(|at| depth < at || tok.text == "," && depth == at && at > 0) {
            value = None;
        }
        last = tok.text;
    }
    value.is_some()
}

/// Whether `head`, from after `struct` up to a `{`, is the start of a function and not of a type:
/// `S f(int x)`, but not `ATTRIBUTE(1) S`.
fn has_parameters(mut head: &[Piece<'_>]) -> bool {
    while let [name, open, ..] = head
        && name.is_identifier()
        && open.text == "("
    {
        let mut depth = 0i32;
        let close = head.iter().position(|t| {
            depth += i32::from(t.text == "(") - i32::from(t.text == ")");
            t.text == ")" && depth == 0
        });
        head = close.map_or(&[], |close| &head[close + 1..]);
    }
    head.iter().any(|t| t.text == ")")
}

fn has_open_macro_call(tokens: &[PpToken], macros: &MacroTable) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind == TokKind::Ident {
            let may_be = macros.get(&tok.text).map_or(&[][..], |may_be| may_be);
            let is_fn_macro = |m: &Meaning| matches!(m, Meaning::Defined(d) if d.params.is_some());
            let takes_arguments = may_be.len() > 1 || may_be.iter().any(is_fn_macro);
            if takes_arguments
                && tokens.get(i + 1).is_some_and(|t| t.text == "(")
                && parse_macro_call_args(tokens, i + 1).is_none()
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_case_label(tok: &PpToken) -> bool {
    matches!(tok.text.as_str(), "case" | "default")
}

fn ends_statement(text: &str) -> bool {
    matches!(text, ";" | "{" | "}")
}

/// Compares the open braces and parentheses in each branch of the group that starts at `start_idx`
/// with those that are open before it.
fn group_shape(lines: &[Vec<PpToken>], start_idx: usize, macros: &MacroTable) -> GroupShape {
    // Braces and parentheses that are open, and what they were before each open group.
    let (mut braces, mut parens) = (0i32, 0i32);
    let mut open: Vec<(i32, i32, bool)> = Vec::new();
    let (mut joined, mut split) = (false, false);
    // The last token of the current branch, if there is one, and the first one of its statement.
    let mut last: Option<&str> = None;
    let mut first = "";

    for line in &lines[start_idx..] {
        if !is_directive_line(line) {
            for tok in line {
                // A macro that uses others can leave braces open in one and close them in the next.
                let parts = match meanings(macros, &tok.text) {
                    [Meaning::Defined(def)]
                        if !def.body.iter().any(|t| macros.contains_key(&t.text)) =>
                    {
                        &def.body[..]
                    }
                    _ => std::slice::from_ref(tok),
                };
                for part in parts {
                    if last.is_none_or(ends_statement) && parens == 0 {
                        first = &part.text;
                    }
                    match part.text.as_str() {
                        "{" => braces += 1,
                        "}" => braces -= 1,
                        "(" => parens += 1,
                        ")" => parens -= 1,
                        "else" => joined |= last.is_none(),
                        _ => joined |= braces == 0 && is_case_label(part),
                    }
                    joined |= braces < 0 || parens < 0;
                    last = Some(&part.text);
                }
            }
            continue;
        }
        let name = line.get(1).map_or("", |t| t.text.as_str());
        match name {
            "if" | "ifdef" | "ifndef" => open.push((braces, parens, false)),
            "elif" | "else" | "endif" => {
                let is_outermost = open.len() == 1;
                let Some((old_braces, old_parens, seen_else)) = open.last_mut() else {
                    break;
                };
                if is_outermost {
                    split |= (braces, parens) != (*old_braces, *old_parens);
                    // `FOO(x)` can be a macro that is a statement, but `if (x)` needs another.
                    joined |= match last {
                        Some(")") => matches!(first, "if" | "else" | "for" | "while" | "switch"),
                        _ => !last.is_none_or(ends_statement),
                    };
                    last = None;
                }
                // What follows an inner group goes on from its `#else` branch: if the branches
                // differ, that is the one to be kept.
                if name != "endif" || !*seen_else {
                    (braces, parens) = (*old_braces, *old_parens);
                }
                *seen_else |= name == "else";
                if name == "endif" {
                    open.pop();
                    if is_outermost {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    match (split, joined) {
        (true, _) => GroupShape::Split,
        (false, true) => GroupShape::Joined,
        (false, false) => GroupShape::Whole,
    }
}

/// Detects the standard C header include-guard idiom:
/// `#ifndef GUARD\n#define GUARD ...\n...\n#endif` with no `#elif`/`#else`.
fn is_include_guard(lines: &[Vec<PpToken>], start_idx: usize, guard_name: &str) -> bool {
    let Some(next_line) = lines.get(start_idx + 1) else {
        return false;
    };
    let defines_guard = is_directive_line(next_line)
        && next_line.get(1).is_some_and(|t| t.text == "define")
        && next_line
            .get(2)
            .is_some_and(|t| t.kind == TokKind::Ident && t.text == guard_name);
    if !defines_guard {
        return false;
    }
    let mut depth = 1usize;
    for line in &lines[start_idx + 1..] {
        if is_directive_line(line) {
            let name = line.get(1).map(|t| t.text.as_str()).unwrap_or("");
            match name {
                "if" | "ifdef" | "ifndef" => depth += 1,
                "elif" | "else" if depth == 1 => return false,
                "endif" => {
                    depth -= 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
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
    let is_word = |kind| matches!(kind, TokKind::Ident | TokKind::PlainIdent | TokKind::Number);
    if is_word(pk) && is_word(next.kind) {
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

const BYTE_ORDER_MARK: char = '\u{feff}';

/// Lexes C source into preprocessor tokens with exact original UTF-8 byte spans.
fn tokenize(file_id: FileId, text: &str) -> Vec<PpToken> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    // Some editors start a file with a byte order mark, which is not part of the code.
    let mut i = if text.starts_with(BYTE_ORDER_MARK) {
        BYTE_ORDER_MARK.len_utf8()
    } else {
        0
    };
    let mut leading_space = false;
    let token = |out: &mut Vec<PpToken>, kind, start: usize, end: usize, leading_space| {
        out.push(PpToken {
            kind,
            text: text[start..end].to_string(),
            origin: OriginSpan::direct(file_id, ByteSpan::new(start as u32, end as u32)),
            leading_space,
        });
    };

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

        // C++ raw string literals: `R"delim(...)delim"`, `u8R"..."`, `LR"..."`, `uR"..."`, `UR"..."`.
        if let Some(end) = scan_cpp_raw_string_end(bytes, i) {
            let start = i;
            i = end;
            token(&mut out, TokKind::StringLit, start, i, leading_space);
            leading_space = false;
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
            token(&mut out, kind, start, i, leading_space);
            leading_space = false;
            continue;
        }

        // Identifier.
        let ident_len = identifier_len(&text[i..]);
        if ident_len > 0 {
            let start = i;
            i += ident_len;
            token(&mut out, TokKind::Ident, start, i, leading_space);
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
            token(&mut out, TokKind::Number, start, i, leading_space);
            leading_space = false;
            continue;
        }

        // Punctuation, or any other character.
        let start = i;
        i += match_punct_len(&text[i..]);
        token(&mut out, TokKind::Punct, start, i, leading_space);
        leading_space = false;
    }

    out
}

/// Length in bytes of the identifier that `text` starts with. Its letters can be of any script.
pub(crate) fn identifier_len(text: &str) -> usize {
    if text.starts_with(|c: char| c.is_alphabetic() || c == '_') {
        text.find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(text.len())
    } else {
        0
    }
}

/// Length in bytes of the operator that `text` starts with, or of its first character.
fn match_punct_len(text: &str) -> usize {
    let rest = text.as_bytes();
    if rest.len() >= 3 {
        let s3 = &rest[..3];
        if matches!(s3, b"..." | b"<<=" | b">>=" | b"->*") {
            return 3;
        }
    }
    if rest.len() >= 2 {
        let s2 = &rest[..2];
        if matches!(
            s2,
            b"##"
                | b"::"
                | b".*"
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
    text.chars().next().map_or(0, char::len_utf8)
}

/// Tri-state integer constant expression evaluator for `#if` / `#elif`.
struct IfExprParser<'a> {
    tokens: &'a [PpToken],
    pos: usize,
    macros: &'a MacroTable,
}

impl<'a> IfExprParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|t| t.text.as_str())
    }

    fn peek_tok(&self) -> Option<&PpToken> {
        self.tokens.get(self.pos)
    }

    fn parse_ternary(&mut self) -> IfVal {
        let cond = self.parse_binary(1);
        if self.peek() == Some("?") {
            self.pos += 1;
            let tval = self.parse_ternary();
            if self.peek() == Some(":") {
                self.pos += 1;
            }
            let fval = self.parse_ternary();
            match cond {
                IfVal::Known(c) if c != 0 => tval,
                IfVal::Known(_) => fval,
                IfVal::Unknown => {
                    if tval == fval {
                        tval
                    } else {
                        IfVal::Unknown
                    }
                }
            }
        } else {
            cond
        }
    }

    /// Operators that bind at least as tightly as `min`.
    fn parse_binary(&mut self, min: u8) -> IfVal {
        let mut left = self.parse_unary();
        while let Some(op) = self.peek().map(str::to_string)
            && let Some(level) = precedence(&op).filter(|&level| level >= min)
        {
            self.pos += 1;
            let right = self.parse_binary(level + 1);
            left = apply_binary(&op, left, right);
        }
        left
    }

    fn parse_unary(&mut self) -> IfVal {
        match self.peek() {
            Some("!") => {
                self.pos += 1;
                self.parse_unary().map(|a| i64::from(a == 0))
            }
            Some("~") => {
                self.pos += 1;
                self.parse_unary().map(|a| !a)
            }
            Some("-") => {
                self.pos += 1;
                self.parse_unary().map(i64::wrapping_neg)
            }
            Some("+") => {
                self.pos += 1;
                self.parse_unary()
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> IfVal {
        let Some(tok) = self.peek_tok() else {
            return IfVal::Known(0);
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
            TokKind::Number => IfVal::Known(parse_c_int(&text)),
            TokKind::CharLit => IfVal::Known(parse_c_char(&text)),
            TokKind::UnknownSym => IfVal::Unknown,
            TokKind::Ident => {
                if is_defined(self.macros, &text) == CondVal::False {
                    IfVal::Known(0)
                } else {
                    IfVal::Unknown
                }
            }
            _ => IfVal::Known(0),
        }
    }
}

fn precedence(op: &str) -> Option<u8> {
    Some(match op {
        "||" => 1,
        "&&" => 2,
        "|" => 3,
        "^" => 4,
        "&" => 5,
        "==" | "!=" => 6,
        "<" | "<=" | ">" | ">=" => 7,
        "<<" | ">>" => 8,
        "+" | "-" => 9,
        "*" | "/" | "%" => 10,
        _ => return None,
    })
}

fn apply_binary(op: &str, left: IfVal, right: IfVal) -> IfVal {
    // One side can decide these alone.
    let decided = match op {
        "||" => Some(1),
        "&&" => Some(0),
        _ => None,
    };
    let truth = |v| match v {
        IfVal::Known(v) => Some(i64::from(v != 0)),
        IfVal::Unknown => None,
    };
    if decided.is_some() && (truth(left) == decided || truth(right) == decided) {
        return IfVal::Known(decided.unwrap_or(0));
    }
    left.zip_with(right, |a, b| match op {
        "||" => 0,
        "&&" => 1,
        "|" => a | b,
        "^" => a ^ b,
        "&" => a & b,
        "==" => i64::from(a == b),
        "!=" => i64::from(a != b),
        "<" => i64::from(a < b),
        "<=" => i64::from(a <= b),
        ">" => i64::from(a > b),
        ">=" => i64::from(a >= b),
        "<<" => a.wrapping_shl(b.clamp(0, 63) as u32),
        ">>" => a.wrapping_shr(b.clamp(0, 63) as u32),
        "+" => a.wrapping_add(b),
        "-" => a.wrapping_sub(b),
        "*" => a.wrapping_mul(b),
        "/" | "%" if b == 0 => 0,
        "/" => a.wrapping_div(b),
        _ => a.wrapping_rem(b),
    })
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
