//! Private bounded C preprocessor with `OriginSpan` and `SpanMap` provenance
//! (ADR 0002 & ADR 0004).
//!
//! Expands local `#include "..."` (and configured `-I` include directories),
//! `#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`, and simple object-like & function-like
//! `#define` macros under explicit depth, copy, token, and byte budgets without invoking any compiler.

use crate::c_context::{
    BraceKind, Statement, Writer, is_statement_head, needs_value, variables_at, what_opens,
};
use crate::header_lookup::{IncludeFacts, UnresolvedInclude};
use octo_core::{
    ByteSpan, ExpansionId, FileId, IncompleteCode, IncompleteSiteKey, OriginSpan, SpanMap,
    SpanMapEntry,
};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::cell::LazyCell;
use std::collections::VecDeque;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

/// How many alternatives there can be of one piece of code, all macros around it taken together.
const MAX_COPIES: usize = 64;

/// Explicit resource bounds and configuration for the bounded C preprocessor.
#[derive(Clone, Debug)]
pub struct PreprocConfig {
    /// Additional header search directories (`-I` / `--include-dir`), searched in order unless
    /// `include_orders` says more.
    pub include_dirs: Vec<PathBuf>,
    /// The order of each build, if the file is built in several ways that do not search the same
    /// directories in the same order. That of the first build comes first.
    pub include_orders: Arc<[Vec<PathBuf>]>,
    /// The options of the first build alone, if there are several.
    pub first_build: Option<Arc<PreprocConfig>>,
    /// The options are those of other files. A build that does not find a header is then not one that
    /// uses it.
    pub is_borrowed: bool,
    /// Predefined macros (`-D NAME` as `None`, `-D NAME=VALUE` as `Some(value)`). A name that is
    /// there more than once can have each of the values, that of the first build before the others.
    pub defines: Vec<(String, Option<String>)>,
    /// Names in `defines` of which some values were left out.
    pub partly_known: Vec<String>,
    /// Explicitly undefined macros (`-U NAME`), distinguished from unknown build flags. A name that
    /// is also in `defines` can be either.
    pub undefines: Vec<String>,
    /// Files that count as included before the first line (`-include`, `-imacros`), for each way in
    /// which the file is built, that of the first build first.
    pub forced_includes: Vec<ForcedIncludes>,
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
            include_orders: Arc::default(),
            first_build: None,
            is_borrowed: false,
            defines: Vec::new(),
            partly_known: Vec::new(),
            undefines: Vec::new(),
            forced_includes: Vec::new(),
            max_macro_depth: 32,
            max_include_depth: 16,
            max_expanded_bytes: 4 * 1024 * 1024,
            max_expanded_tokens: 500_000,
        }
    }
}

/// How many values of a macro, or files for one `#include`, are taken from the build options. The
/// others are left out, and reported with [`IncompleteCode::AmbiguousPreprocessorBranch`].
const MAX_VARIANTS: usize = 4;

/// Leaves out what is too much. What the first build has comes first and stays. Returns whether
/// something was left out.
pub(crate) fn limit_variants<T>(variants: &mut Vec<T>) -> bool {
    let is_limited = variants.len() > MAX_VARIANTS;
    variants.truncate(MAX_VARIANTS);
    is_limited
}

/// The value of a `-D` as the code sees it: `0` and ` 0` are the same.
pub(crate) fn define_tokens(value: &Option<String>) -> String {
    let tokens = tokenize(FileId(0), value.as_deref().unwrap_or("1"));
    let texts: Vec<&str> = tokens.iter().map(|t| t.text.as_str()).collect();
    texts.join(" ")
}

/// What some of the builds include before the first line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForcedIncludes {
    pub files: Vec<ForcedInclude>,
    /// The search orders of these builds, by their place in [`PreprocConfig::include_orders`].
    pub orders: Vec<usize>,
}

/// A file that the build options include before the first line of the source.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ForcedInclude {
    pub name: String,
    /// The folder of the build, where the file is looked for first.
    pub dir: PathBuf,
    /// `-imacros`: the text of the file does not count, only its macros.
    pub only_macros: bool,
}

/// The search order of each build that the current code belongs to.
type SearchOrders<'c> = Rc<[&'c [PathBuf]]>;

/// What can go on at one place, as the builds do not agree or a macro has several values.
struct Ways<T> {
    followed: Vec<T>,
    /// Whether there are more.
    is_limited: bool,
}

/// A macro that may be several things, and what it is taken for in turn.
struct OpenMacro {
    name: String,
    may_be: Rc<MayBe>,
    choices: Vec<Rc<MayBe>>,
}

struct HeaderWay<'c> {
    name: String,
    /// `None` if it is not found.
    path: Option<PathBuf>,
    /// The builds for which it is so.
    orders: SearchOrders<'c>,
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
    choices: Choices,
}

/// What one build makes of the file, by [`Preprocessor::place`].
#[derive(Clone, Debug, Default)]
struct Choices {
    /// What each `#if` and `#elif` came to: known if it was always the same.
    conditions: FxHashMap<u64, CondVal>,
    /// What each macro in the code is there. It can be something else further down.
    macros: FxHashMap<u64, Rc<MayBe>>,
}

fn hash_of(value: impl Hash) -> u64 {
    let mut hasher = FxHasher::default();
    value.hash(&mut hasher);
    hasher.finish()
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum TokKind {
    Ident,
    Number,
    StringLit,
    CharLit,
    Punct,
    Newline,
    /// Sentinel produced inside `#if` / `#elif` for `defined(UNKNOWN_MACRO)` and for a macro that may
    /// have several values.
    UnknownSym,
    /// An identifier in its plain meaning, although it may be a macro.
    PlainIdent,
    /// Around and between the alternatives of a macro that may be several things. They stay in the
    /// expanded tokens until [`Preprocessor::resolve_alternatives`] sees what they stand in. Their text
    /// is no code: it tells what decides between the alternatives.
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

/// An open `{`, and what was open before it.
struct Brace {
    kind: BraceKind,
    parens_before: usize,
    statement_before: usize,
    value_before: Option<usize>,
    /// Where it is in [`Preprocessor::written`].
    at: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct PpToken {
    pub(crate) kind: TokKind,
    pub(crate) text: String,
    pub(crate) origin: OriginSpan,
    /// Whether whitespace (or comment) preceded this token on the same line.
    pub(crate) leading_space: bool,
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

#[derive(Debug)]
struct MayBe {
    meanings: Vec<Meaning>,
    /// The condition that decides between them, one for each of its branches. `None` if there is more
    /// than that to it.
    condition: Option<String>,
}

impl MayBe {
    fn only(meaning: Meaning) -> Rc<Self> {
        Rc::new(Self {
            meanings: vec![meaning],
            condition: None,
        })
    }

    /// The same, if only whether there is a definition counts, and not what is in it.
    fn without_values(&self) -> Rc<Self> {
        let mut meanings = Vec::new();
        for meaning in &self.meanings {
            push_unique(
                &mut meanings,
                match meaning {
                    Meaning::Undefined => meaning,
                    _ => &Meaning::DefinedElsewhere,
                },
            );
        }
        Rc::new(Self {
            meanings,
            condition: None,
        })
    }
}

/// What each name may be. A name that is missing is [`UNSEEN`].
type MacroTable = FxHashMap<String, Rc<MayBe>>;

const UNSEEN: &[Meaning] = &[Meaning::Undefined, Meaning::DefinedElsewhere];

fn meanings<'m>(macros: &'m MacroTable, name: &str) -> &'m [Meaning] {
    macros.get(name).map_or(UNSEEN, |may_be| &may_be.meanings)
}

fn is_defined(macros: &MacroTable, name: &str) -> CondVal {
    let may_be = meanings(macros, name);
    let is_undefined = |m: &Meaning| matches!(m, Meaning::Undefined);
    if may_be.iter().all(is_undefined) {
        CondVal::False
    } else if may_be.iter().any(is_undefined) {
        CondVal::Unknown
    } else {
        CondVal::True
    }
}

/// Keeps only what `name` may be where it is known to be `defined`, or not to be. Until now both were
/// possible.
fn narrow(macros: &mut MacroTable, name: &str, defined: bool) {
    let left = meanings(macros, name)
        .iter()
        .filter(|m| matches!(m, Meaning::Undefined) != defined)
        .cloned()
        .collect();
    let left = MayBe {
        meanings: left,
        condition: None,
    };
    macros.insert(name.to_string(), Rc::new(left));
}

/// A condition that holds if `name` is a macro, or if it is none.
#[derive(Copy, Clone)]
struct MacroTest<'t> {
    name: &'t str,
    defined: bool,
}

/// The macro that alone decides the condition of a directive, if there is one.
fn tested_macro<'t>(directive: &str, mut args: &'t [PpToken]) -> Option<MacroTest<'t>> {
    // Each `!` in front turns the test around.
    let mut is_negated = false;
    while let ("if" | "elif", [not, rest @ ..]) = (directive, args)
        && not.text == "!"
    {
        (is_negated, args) = (!is_negated, rest);
    }
    let (name, defined) = match (directive, args) {
        ("ifdef", [name, ..]) => (name, true),
        ("ifndef", [name, ..]) => (name, false),
        ("if" | "elif", [def, name]) if def.text == "defined" => (name, true),
        ("if" | "elif", [def, open, name, _]) if def.text == "defined" && open.text == "(" => {
            (name, true)
        }
        _ => return None,
    };
    (name.kind == TokKind::Ident).then_some(MacroTest {
        name: &name.text,
        defined: defined != is_negated,
    })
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
    /// Whether its branches cannot stand next to each other.
    is_cut: bool,
    /// The conditions of its branches, as [`Preprocessor::condition_text`] gives them.
    condition: String,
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
    /// Each branch only adds to a condition, as in `if (a` with `&& b`. As the build may have none of
    /// them, they become `&& (1 || (1 && b))`.
    Appended,
    /// The same with `b &&`.
    Prepended,
    /// A branch leaves other braces or parentheses open than it found. Only `#else` is kept.
    Split,
}

/// Where the code between the branches of a group stands.
#[derive(Copy, Clone)]
enum Border {
    Start,
    /// Before a branch that has a condition, or has none.
    Elif,
    Else,
    End,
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
    let ask_first_build = || {
        let config = config.first_build.as_ref()?;
        Some(preprocess_c(root_file_id, root_path, root_text, config).choices)
    };
    let orders: SearchOrders = match &config.include_orders[..] {
        [] => Rc::new([&config.include_dirs[..]]),
        orders => orders.iter().map(Vec::as_slice).collect(),
    };
    let mut pp = Preprocessor {
        config,
        visit: 0,
        directive: 0,
        choices: Choices::default(),
        first_build: LazyCell::new(&ask_first_build),
        orders,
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
        value_parens: None,
        copies: 1,
        copy_tokens_left: config.max_expanded_tokens / 2,
        known_names: FxHashSet::default(),
        local_names: Vec::new(),
        at_line_start: true,
        emitted_tokens: 0,
        budget_exceeded: false,
        assumed_undefined: FxHashSet::default(),
        unseen_files: 0,
        changes: FxHashMap::default(),
        incomplete: Vec::new(),
        reported_sites: FxHashSet::default(),
    };

    // Seed what each macro may be, with synthetic origin at file start.
    let mut may_be: FxHashMap<&String, Vec<Meaning>> = FxHashMap::default();
    for name in &config.undefines {
        may_be.insert(name, vec![Meaning::Undefined]);
    }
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
        let value = Meaning::Defined(Rc::new(MacroDef {
            name: name.clone(),
            params: None,
            is_variadic: false,
            has_token_paste: body.iter().any(|t| t.text == "##"),
            body,
        }));
        push_unique(may_be.entry(name).or_default(), &value);
    }
    for name in &config.partly_known {
        push_unique(may_be.entry(name).or_default(), &Meaning::DefinedElsewhere);
    }
    for (name, meanings) in may_be {
        let may_be = MayBe {
            meanings,
            condition: None,
        };
        pp.macros.insert(name.clone(), Rc::new(may_be));
    }

    if let Some(p) = root_path {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        pp.include_stack.push(canon);
    }

    pp.in_forced_include = true;
    pp.include_forced_files(true, cli_origin);
    pp.drop_output();
    pp.include_forced_files(false, cli_origin);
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
        choices: pp.choices,
    }
}

struct Preprocessor<'c> {
    config: &'c PreprocConfig,
    /// Stands for the files that are being read and where each one is included.
    visit: u64,
    /// Where the last directive in the file is. Only there a macro can change.
    directive: u32,
    choices: Choices,
    first_build: LazyCell<Option<Choices>, &'c dyn Fn() -> Option<Choices>>,
    orders: SearchOrders<'c>,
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
    /// How many parentheses were open where the current declaration came to a value.
    value_parens: Option<usize>,
    /// How often what is being expanded will be in the output, because each alternative of the macros
    /// around it has its own copy.
    copies: usize,
    /// How many tokens may still be written a second time.
    copy_tokens_left: usize,
    /// The identifiers in the output so far, without those in the functions before.
    known_names: FxHashSet<String>,
    /// Those that are only in the current function.
    local_names: Vec<String>,
    at_line_start: bool,
    emitted_tokens: usize,
    budget_exceeded: bool,
    /// Names that a condition says are no macros. A file that is not found may define them.
    assumed_undefined: FxHashSet<String>,
    unseen_files: u32,
    /// How many `#define` and `#undef` were read for a name.
    changes: FxHashMap<String, u32>,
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

    /// Writes what separates the branches of a group, if they need it.
    fn emit_border(&mut self, shape: GroupShape, border: Border, origin: OriginSpan) {
        use GroupShape::{Appended, Prepended, Whole};
        let text = match (shape, border) {
            (Whole, Border::Start) => "\nif (1) {\n",
            (Whole, Border::Elif) => "\n} else if (1) {\n",
            (Whole, Border::Else) => "\n} else {\n",
            (Whole, Border::End) => "\n}\n",
            (Appended, Border::Start) => "&& (1 || (1",
            (Appended, Border::Elif | Border::Else) => ")) && (1 || (1",
            (Appended, Border::End) => "))",
            (Prepended, Border::Start) => "(1 || (",
            (Prepended, Border::Elif | Border::Else) => "1)) && (1 || (",
            (Prepended, Border::End) => "1)) &&",
            (GroupShape::Joined | GroupShape::Split, _) => return,
        };
        if shape == Whole {
            return self.emit_synthetic_raw(text, origin);
        }
        for mut tok in tokenize(FileId(0), text) {
            tok.origin = origin;
            tok.leading_space = true;
            self.emit_token(&tok);
        }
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
        if matches!(tok.kind, TokKind::Ident | TokKind::PlainIdent)
            && !self.known_names.contains(&tok.text)
        {
            self.known_names.insert(tok.text.clone());
            if self.is_in_function() {
                self.local_names.push(tok.text.clone());
            }
        }
        if tok.text == "}" && !self.is_in_function() {
            for name in self.local_names.drain(..) {
                self.known_names.remove(&name);
            }
        }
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
        let mut ends = false;
        match tok.text.as_str() {
            "(" => self.open_parens += 1,
            ")" => self.open_parens = self.open_parens.saturating_sub(1),
            "=" => self.value_parens = self.value_parens.or(Some(self.open_parens)),
            "{" => {
                self.brace_stack.push(Brace {
                    kind: what_opens(self.statement()),
                    parens_before: std::mem::take(&mut self.open_parens),
                    statement_before: self.statement_start,
                    value_before: self.value_parens.take(),
                    at,
                });
                self.statement_start = at + 1;
            }
            "}" => {
                ends = true;
                if let Some(brace) = self.brace_stack.pop() {
                    self.open_parens = brace.parens_before;
                    self.statement_start = brace.statement_before;
                    self.value_parens = brace.value_before;
                    self.written.truncate(brace.at + 1);
                    ends = brace.kind != BraceKind::Values && brace.parens_before == 0;
                }
            }
            ";" => ends = self.open_parens == 0,
            "," => ends = self.open_parens == 0 && self.scope() == Some(BraceKind::Values),
            // The list of a constructor, or a label: `case 1:`, `default:`, `out:`, `public:`.
            ":" if self.open_parens == 0 => {
                if self.last_sig_text == ")" {
                    self.value_parens = Some(0);
                }
                let statement = self.statement();
                ends = statement.tokens.len() == 1
                    || statement.iter().next().is_some_and(|t| t.text == "case");
            }
            _ => {}
        }
        self.written.push((tok.kind, span));
        // The value of a parameter ends with it.
        if self.value_parens.is_some_and(|parens| {
            self.open_parens < parens || parens > 0 && tok.text == "," && self.open_parens == parens
        }) {
            self.value_parens = None;
        }
        if ends {
            self.end_statement();
        }
    }

    fn end_statement(&mut self) {
        self.written.truncate(self.statement_start);
        self.value_parens = None;
    }

    fn statement(&self) -> Statement<'_> {
        Statement {
            text: &self.out_buf,
            tokens: &self.written[self.statement_start..],
            scope: self.scope(),
            in_value: self.value_parens.is_some(),
        }
    }

    fn is_in_function(&self) -> bool {
        self.brace_stack.iter().any(|b| b.kind == BraceKind::Code)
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
        let (mut statement_end, mut joined_until) = (0usize, 0usize);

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

                self.directive = line[0].origin.range.start;
                if dir_name == "define" {
                    self.note_macro(args);
                }
                match dir_name {
                    "ifdef" | "ifndef" | "if" => {
                        let tested = tested_macro(dir_name, args);
                        let cond = if !active {
                            CondVal::False
                        } else if let Some(test) = tested
                            && !test.defined
                            && self.brace_stack.is_empty()
                            && !self.macros.contains_key(test.name)
                            && is_include_guard(&lines, line_idx, test.name)
                        {
                            // Take the body of a guarded header without reporting an unknown branch.
                            CondVal::True
                        } else {
                            self.eval_condition(tested, args, dir_origin)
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
                                self.leave_branch(&mut frame);
                                frame.branch_active = false;
                            } else {
                                self.leave_branch(&mut frame);
                                let tested = tested_macro(dir_name, args);
                                let cond = self.eval_condition(tested, args, dir_origin);
                                let cond = self.settle(cond, frame.is_cut, dir_origin);
                                frame.condition += &self.condition_text(line, tested);
                                match cond {
                                    CondVal::False => {
                                        frame.branch_active = false;
                                    }
                                    CondVal::True => {
                                        if frame.ambiguous {
                                            self.emit_border(frame.shape, Border::Elif, dir_origin);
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
                                                self.emit_border(
                                                    frame.shape,
                                                    Border::Start,
                                                    dir_origin,
                                                );
                                            } else {
                                                self.emit_border(
                                                    frame.shape,
                                                    Border::Elif,
                                                    dir_origin,
                                                );
                                            }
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
                                self.leave_branch(&mut frame);
                                frame.branch_active = false;
                            } else if frame.ambiguous {
                                self.leave_branch(&mut frame);
                                self.emit_border(frame.shape, Border::Else, dir_origin);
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
                                self.emit_border(frame.shape, Border::End, dir_origin);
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
                            *self.changes.entry(name_tok.text.clone()).or_default() += 1;
                            let undefined = MayBe::only(Meaning::Undefined);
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

            // Most lines are self-contained; merge continuation lines only when a macro call spans lines,
            // or a statement with a macro that is one of several names.
            if line_idx >= statement_end {
                statement_end = end_of_statement(&lines, line_idx);
                let mut statement = lines[line_idx..statement_end].iter().flatten();
                let has_names = statement.any(|t| self.is_one_of_several_names(t));
                joined_until = if has_names { statement_end } else { line_idx };
            }
            let mut stream: Vec<PpToken> = line.to_vec();
            let mut next_idx = line_idx + 1;
            while next_idx < lines.len()
                && (next_idx < joined_until || has_open_macro_call(&stream, &self.macros))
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
            let next_line = lines.get(line_idx).filter(|line| !is_directive_line(line));
            let next_line = next_line.map_or(&[][..], |line| line);
            let has_alternatives = expanded.iter().any(|t| t.kind == TokKind::AltOpen);
            let has_names = (0..expanded.len()).any(|at| variables_at(&expanded, at).is_some());
            let line_budget = self.copy_tokens_left.min(expanded.len() * MAX_COPIES);
            let mut line_left = line_budget;
            let mut expanded = VecDeque::from(expanded);
            while let Some(origin) = expanded.front().map(|t| t.origin)
                && !self.budget_exceeded
            {
                if has_alternatives {
                    let mut writer = Writer {
                        rest: &mut expanded,
                        next_line,
                        statement: self.statement(),
                        has_names,
                        known_names: &self.known_names,
                        copy_tokens_left: &mut line_left,
                        has_left_out: false,
                    };
                    writer.resolve_next();
                    if writer.has_left_out {
                        self.record(origin, IncompleteCode::PreprocBudgetExceeded);
                    }
                }
                let Some(tok) = expanded.pop_front() else {
                    break;
                };
                let shared_else = self.is_shared_else(&mut cond_stack, &tok, expanded.front());
                self.emit_token(&tok);
                if shared_else {
                    self.emit_synthetic_raw(" if (1) ", tok.origin);
                }
            }
            self.copy_tokens_left -= line_budget - line_left;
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

    /// Whether it is a macro that, in one branch, is only another name for something.
    fn is_one_of_several_names(&self, tok: &PpToken) -> bool {
        let is_name = |meaning: &Meaning| {
            matches!(meaning, Meaning::Defined(def)
                if def.params.is_none() && matches!(&def.body[..], [t] if t.kind == TokKind::Ident))
        };
        let may_be = self.macros.get(&tok.text);
        tok.kind == TokKind::Ident
            && may_be.is_some_and(|m| m.meanings.len() > 1 && m.meanings.iter().any(is_name))
    }

    /// A file that is not read may define what a condition took for undefined.
    fn expect_unseen_code(&mut self) {
        self.unseen_files += 1;
        for name in &self.assumed_undefined {
            if is_defined(&self.macros, name) == CondVal::False {
                self.macros.remove(name);
            }
        }
    }

    fn note_unresolved(&mut self, path: String) {
        self.expect_unseen_code();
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

        *self.changes.entry(name.clone()).or_default() += 1;
        self.define(MacroDef {
            name,
            params,
            is_variadic,
            body,
            has_token_paste,
        });
    }

    fn define(&mut self, def: MacroDef) {
        self.macros.insert(
            def.name.clone(),
            MayBe::only(Meaning::Defined(Rc::new(def))),
        );
    }

    fn emit_synthetic_raw(&mut self, text: &str, origin: OriginSpan) {
        if !self.check_output_budget(origin, text.len()) {
            return;
        }
        self.out_buf.push_str(text);
        self.at_line_start = text.ends_with('\n');
        self.end_statement();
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
        tested: Option<MacroTest<'_>>,
        lines: &[Vec<PpToken>],
        line_idx: usize,
        dir_origin: OriginSpan,
    ) -> CondFrame {
        let mut frame = CondFrame {
            condition: self.condition_text(&lines[line_idx], tested),
            parent_active,
            definitely_taken: !parent_active,
            ..CondFrame::default()
        };
        if !parent_active {
            return frame;
        }
        frame.shape = group_shape(lines, line_idx, &self.macros);
        if frame.shape != GroupShape::Split && !self.is_statement_start() {
            frame.shape = GroupShape::Joined;
            if self.config.first_build.is_some() && self.is_in_function() && self.needs_value() {
                frame.shape = shape_in_condition(lines, line_idx);
                frame.is_cut = frame.shape == GroupShape::Joined;
            }
        }
        frame.is_cut |= frame.shape == GroupShape::Split;
        let cond = self.settle(cond, frame.is_cut, dir_origin);
        if frame.shape == GroupShape::Split {
            self.record(dir_origin, IncompleteCode::UnsupportedLanguageConstruct);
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
                    self.emit_border(frame.shape, Border::Start, dir_origin);
                    frame.branch_active = true;
                    frame.ambiguous = true;
                    frame.emitted_branches = 1;
                }
            }
        }
        frame
    }

    /// The text of an unknown condition. Where the same text comes again, the condition holds in the same
    /// builds: it counts the changes so far of each name that decides about it, and the headers that were
    /// not found.
    fn condition_text(&self, directive: &[PpToken], tested: Option<MacroTest<'_>>) -> String {
        let words: Vec<&str> = directive.iter().map(|t| t.text.as_str()).collect();
        let (mut text, names) = match tested {
            Some(MacroTest { name, defined }) => (format!("{name} {defined}"), vec![name]),
            None => (words.join(" "), self.names_behind(directive)),
        };
        for name in names {
            if let Some(count) = self.changes.get(name) {
                text += &format!(" {name} {count}");
            }
        }
        text + &format!(" after {} unseen files\n", self.unseen_files)
    }

    /// The words in `tokens`, and in what the macros among them may stand for.
    fn names_behind<'t>(&'t self, tokens: &'t [PpToken]) -> Vec<&'t str> {
        let mut names = Vec::new();
        let mut seen = FxHashSet::default();
        let mut open: Vec<&PpToken> = tokens.iter().collect();
        while let Some(tok) = open.pop() {
            if !seen.insert(tok.text.as_str()) {
                continue;
            }
            names.push(tok.text.as_str());
            for meaning in meanings(&self.macros, &tok.text) {
                if let Meaning::Defined(def) = meaning {
                    open.extend(&def.body);
                }
            }
        }
        names
    }

    /// What `read` finds in `tokens` for each combination of what the macros in them may be. Of those
    /// that would make too many, nothing is known, and the second result is `true`.
    fn read_each<T>(
        &mut self,
        tokens: &[PpToken],
        read: impl Fn(&mut Self) -> T,
    ) -> (Vec<T>, bool) {
        let mut combinations = 1;
        let mut is_limited = false;
        let mut open = Vec::new();
        for name in self.names_behind(tokens) {
            let Some(may_be) = self.macros.get(name).filter(|m| m.meanings.len() > 1) else {
                continue;
            };
            let in_order = self.first_build_first(name, may_be);
            let choices = if combinations * may_be.meanings.len() > MAX_COPIES {
                is_limited = true;
                vec![may_be.without_values()]
            } else {
                in_order.meanings.iter().cloned().map(MayBe::only).collect()
            };
            combinations *= choices.len();
            open.push(OpenMacro {
                name: name.to_string(),
                may_be: Rc::clone(may_be),
                choices,
            });
        }
        let mut found = Vec::new();
        self.read_with(&open, &read, &mut found);
        (found, is_limited)
    }

    fn read_with<T>(
        &mut self,
        open: &[OpenMacro],
        read: &impl Fn(&mut Self) -> T,
        found: &mut Vec<T>,
    ) {
        let Some((first, open)) = open.split_first() else {
            found.push(read(self));
            return;
        };
        for choice in &first.choices {
            self.macros.insert(first.name.clone(), Rc::clone(choice));
            self.read_with(open, read, found);
        }
        self.macros
            .insert(first.name.clone(), Rc::clone(&first.may_be));
    }

    /// Starts a branch that is taken if its condition, about which `tested` may tell something, holds.
    /// Every later branch is taken if it does not.
    fn enter_branch(&mut self, frame: &mut CondFrame, tested: Option<MacroTest<'_>>) {
        let saved = frame.saved_state.get_or_insert_with(|| self.macros.clone());
        if let Some(MacroTest { name, defined }) = tested {
            narrow(saved, name, !defined);
            narrow(&mut self.macros, name, defined);
            self.assumed_undefined.insert(name.to_string());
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
                push_unique(&mut may_be, meaning);
            }
            use Meaning::{DefinedElsewhere, Undefined};
            if let [Undefined, DefinedElsewhere] | [DefinedElsewhere, Undefined] = may_be[..] {
                self.macros.remove(name);
            } else {
                let is_one_each = may_be.len() == branches.len()
                    && branches.iter().all(|b| meanings(b, name).len() == 1);
                let may_be = MayBe {
                    meanings: may_be,
                    condition: is_one_each.then(|| frame.condition.clone()),
                };
                self.macros.insert(name.clone(), Rc::new(may_be));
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
            self.expect_unseen_code();
            return;
        }

        let (names, mut is_limited) = self.header_names(args);
        if names.is_empty() {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            self.expect_unseen_code();
        }
        let mut followed = Vec::new();
        for (name, is_quoted) in names {
            let found = self.resolve_header(&name, is_quoted, current_dir);
            is_limited |= found.is_limited;
            followed.extend(found.followed);
        }
        let mut ways = Ways {
            followed,
            is_limited,
        };
        let shape = self.shape_of_headers(&ways.followed);
        if shape == GroupShape::Split && self.config.first_build.is_some() {
            ways.followed.truncate(1);
            ways.is_limited = true;
        }
        self.include_each(&ways, shape, dir_origin, |pp, way| {
            pp.include_header(way, dir_origin, include_depth);
        });
    }

    /// How the code in several headers for one `#include` fits next to each other, as if they were the
    /// branches of a group.
    fn shape_of_headers(&self, ways: &[HeaderWay<'_>]) -> GroupShape {
        if ways.len() < 2 {
            return GroupShape::Joined;
        }
        if self.needs_value() {
            return GroupShape::Split;
        }
        if !self.is_statement_start() {
            return GroupShape::Joined;
        }
        let codes: Vec<String> = (ways.iter())
            .map(|way| {
                way.path
                    .as_ref()
                    .and_then(|path| fs::read_to_string(path).ok())
            })
            .map(Option::unwrap_or_default)
            .collect();
        let group = format!("#if 0\n{}\n#endif\n", codes.join("\n#elif 0\n"));
        group_shape(&split_lines(tokenize(FileId(0), &group)), 0, &self.macros)
    }

    /// Goes on with each of `ways` from here, as with the branches of an unknown condition.
    fn include_each<T>(
        &mut self,
        ways: &Ways<T>,
        shape: GroupShape,
        origin: OriginSpan,
        mut include: impl FnMut(&mut Self, &T),
    ) {
        let mut is_limited = ways.is_limited;
        if ways.followed.len() < 2 && !is_limited {
            return ways.followed.iter().for_each(|way| include(self, way));
        }
        self.record(origin, IncompleteCode::AmbiguousPreprocessorBranch);
        let unknown_from = self.enter_unknown_condition();
        let mut branches = CondFrame {
            // No other choice between files is known to be the same one.
            condition: format!("file {}", self.next_header_file_id),
            branch_active: true,
            seen_else: true,
            ..CondFrame::default()
        };
        let start = self.emitted_tokens;
        for (done, way) in ways.followed.iter().enumerate() {
            // The code after it needs room too, if each way brings the same big header.
            let next = (self.emitted_tokens - start) / done.max(1);
            if done > 0 && self.emitted_tokens + next > self.config.max_expanded_tokens / 3 {
                self.record(origin, IncompleteCode::PreprocBudgetExceeded);
                is_limited = true;
                break;
            }
            let is_last = done + 1 == ways.followed.len();
            let border = match done {
                0 => Border::Start,
                // One of them runs, unless there are more.
                _ if is_last && !ways.is_limited => Border::Else,
                _ => Border::Elif,
            };
            self.emit_border(shape, border, origin);
            self.enter_branch(&mut branches, None);
            include(self, way);
            self.leave_branch(&mut branches);
        }
        self.emit_border(shape, Border::End, origin);
        if is_limited {
            self.enter_branch(&mut branches, None);
            self.forget_changes(&branches.branch_snapshots);
            self.expect_unseen_code();
            self.leave_branch(&mut branches);
        }
        self.finalize_ambiguous_macros(branches);
        self.leave_condition(unknown_from);
    }

    /// What some of the `branches` did to a macro, another one can do in its own way. It can also give any
    /// other macro a new value.
    fn forget_changes(&mut self, branches: &[MacroTable]) {
        for (name, may_be) in branches.iter().flatten() {
            let before = self.macros.get(name);
            if before.is_some_and(|before| !Rc::ptr_eq(before, may_be)) {
                self.macros.remove(name);
            }
        }
        for may_be in self.macros.values_mut() {
            let mut meanings = may_be.meanings.clone();
            if meanings.iter().any(|m| matches!(m, Meaning::Defined(_))) {
                push_unique(&mut meanings, &Meaning::DefinedElsewhere);
                let condition = may_be.condition.clone();
                *may_be = Rc::new(MayBe {
                    meanings,
                    condition,
                });
            }
        }
    }

    /// Reads the files that the options of each build include before the first line.
    fn include_forced_files(&mut self, only_macros: bool, origin: OriginSpan) {
        let builds = &self.config.forced_includes;
        // A header that borrows options needs no code that only some of the others include: it is
        // analyzed with those.
        let has_code = |file: &ForcedInclude| {
            let is_shared = || builds.iter().all(|build| build.files.contains(file));
            !file.only_macros && (!self.config.is_borrowed || is_shared())
        };
        let files_of = |build: &'c ForcedIncludes| -> Vec<&'c ForcedInclude> {
            let files = build.files.iter();
            files.filter(|file| has_code(file) != only_macros).collect()
        };
        // Two builds can name the same file from different folders. This is not known earlier, as the
        // file can appear while `watch` runs.
        let places = |files: &[&ForcedInclude]| -> Vec<PathBuf> {
            let place = |file: &&ForcedInclude| real_place(&file.dir.join(&file.name));
            let places = files.iter().map(|file| (place(file), &file.name));
            places
                .map(|(place, name)| place.unwrap_or_else(|| name.into()))
                .collect()
        };
        let mut followed: Vec<(Vec<&ForcedInclude>, Vec<&'c [PathBuf]>)> = Vec::new();
        let mut way_of: FxHashMap<Vec<PathBuf>, usize> = FxHashMap::default();
        for build in builds {
            let files = files_of(build);
            let way = *way_of.entry(places(&files)).or_insert(followed.len());
            if way == followed.len() {
                followed.push((files, Vec::new()));
            }
            let orders = build.orders.iter();
            (followed[way].1).extend(orders.map(|at| &self.config.include_orders[*at][..]));
        }
        let is_limited = limit_variants(&mut followed);
        let ways = Ways {
            followed,
            is_limited,
        };
        self.include_each(&ways, GroupShape::Joined, origin, |pp, (files, orders)| {
            let all = Rc::clone(&pp.orders);
            if !orders.is_empty() {
                pp.orders = orders.as_slice().into();
            }
            for file in files {
                let ways = pp.resolve_header(&file.name, true, Some(&file.dir));
                pp.include_each(&ways, GroupShape::Joined, origin, |pp, way| {
                    pp.include_header(way, origin, 0);
                });
            }
            pp.orders = all;
        });
    }

    /// The headers that `#include` may name, by their path and whether it is quoted, and whether there
    /// may be more.
    fn header_names(&mut self, args: &[PpToken]) -> (Vec<(String, bool)>, bool) {
        if let Some(path) = header_path(args) {
            return (vec![path], false);
        }
        let (mut names, is_limited) = self.read_each(args, |pp| {
            header_path(&pp.expand_tokens(args, 0, &mut FxHashSet::default()))
        });
        let mut seen = FxHashSet::default();
        names.retain(|name| seen.insert(name.clone()));
        (names.into_iter().flatten().collect(), is_limited)
    }

    fn include_header(&mut self, way: &HeaderWay<'c>, origin: OriginSpan, include_depth: u32) {
        let outer = std::mem::replace(&mut self.orders, Rc::clone(&way.orders));
        if let Some(path) = &way.path {
            self.include_path(path, &way.name, origin, include_depth);
        } else {
            self.record(origin, IncompleteCode::MissingHeader);
            self.note_unresolved(way.name.clone());
        }
        self.orders = outer;
    }

    fn include_path(
        &mut self,
        path: &Path,
        header_name: &str,
        dir_origin: OriginSpan,
        include_depth: u32,
    ) {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        // The source itself, a header analyzed on its own. It comes right after.
        if self.in_forced_include && self.include_stack.first() == Some(&canon) {
            return;
        }
        if self.include_stack.contains(&canon) {
            // Benign mutually-guarded headers (e.g., A.h <-> B.h with `#ifndef GUARD`)
            // are skipped silently once GUARD is active; unguarded cycles still degrade.
            if let Ok(content) = fs::read_to_string(path)
                && has_active_include_guard(&content, &self.macros)
            {
                return;
            }
            // Include cycle guard (prevent infinite recursion).
            self.record(dir_origin, IncompleteCode::PreprocBudgetExceeded);
            return;
        }

        let Ok(content) = fs::read_to_string(path) else {
            self.record(dir_origin, IncompleteCode::MissingHeader);
            self.note_unresolved(header_name.to_string());
            return;
        };

        let header_id = FileId(self.next_header_file_id);
        self.next_header_file_id = self.next_header_file_id.saturating_add(1);
        self.included_headers.push(IncludedHeader {
            file_id: header_id,
            path: path.to_path_buf(),
        });

        let outer = (self.visit, self.directive);
        self.visit = hash_of((outer, &canon));
        self.directive = 0;
        self.include_stack.push(canon);
        let header_dir = path.parent();
        self.process_source(header_id, header_dir, &content, include_depth + 1);
        self.include_stack.pop();
        (self.visit, self.directive) = outer;
    }

    /// Forgets the text so far, but not the macros.
    fn drop_output(&mut self) {
        self.include_facts.conditional.clear();
        self.out_buf.clear();
        self.span_entries.clear();
        self.last_tok_kind = None;
        self.last_tok_text.clear();
        self.last_sig_text.clear();
        self.brace_stack.clear();
        self.open_parens = 0;
        self.written.clear();
        self.value_parens = None;
        self.statement_start = 0;
        self.at_line_start = true;
    }

    /// The files that `#include` finds for the builds here.
    fn resolve_header(
        &self,
        name: &str,
        is_quoted: bool,
        current_dir: Option<&Path>,
    ) -> Ways<HeaderWay<'c>> {
        let path_in = |dir: &Path| Some(dir.join(name)).filter(|path| path.is_file());
        let way = |path: Option<PathBuf>, orders| HeaderWay {
            name: name.to_string(),
            path,
            orders,
        };
        let beside = current_dir.filter(|_| is_quoted).and_then(path_in);
        if beside.is_some() || self.orders.len() == 1 {
            let path = beside.or_else(|| self.orders[0].iter().find_map(|dir| path_in(dir)));
            return Ways {
                followed: vec![way(path, Rc::clone(&self.orders))],
                is_limited: false,
            };
        }
        // Builds share most directories, so ask for each one once.
        let has_file: FxHashSet<&PathBuf> = (self.config.include_dirs.iter())
            .filter(|dir| path_in(dir).is_some())
            .collect();
        let mut found: Vec<(Option<PathBuf>, Vec<&'c [PathBuf]>)> = Vec::new();
        let mut way_of_dir: FxHashMap<Option<&PathBuf>, usize> = FxHashMap::default();
        // Two directories can be the same one.
        let mut way_of_place: FxHashMap<Option<PathBuf>, usize> = FxHashMap::default();
        for order in self.orders.iter() {
            let dir = order.iter().find(|dir| has_file.contains(dir));
            let way = *way_of_dir.entry(dir).or_insert_with(|| {
                let path = dir.map(|dir| dir.join(name));
                let place = path.as_deref().and_then(real_place);
                *way_of_place.entry(place).or_insert_with(|| {
                    found.push((path, Vec::new()));
                    found.len() - 1
                })
            });
            found[way].1.push(order);
        }
        if self.config.is_borrowed && found.len() > 1 {
            found.retain(|(path, _)| path.is_some());
        }
        let is_limited = limit_variants(&mut found);
        let followed = found
            .into_iter()
            .map(|(path, builds)| way(path, builds.into()));
        Ways {
            followed: followed.collect(),
            is_limited,
        }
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

            let is_macro = |may_be: &&Rc<MayBe>| {
                let mut meanings = may_be.meanings.iter();
                meanings.any(|m| matches!(m, Meaning::Defined(_)))
            };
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
            if may_be.meanings.len() > 1 {
                self.record(tok.origin, IncompleteCode::AmbiguousPreprocessorBranch);
            }
            let may_be = self.first_build_first(&tok.text, &may_be);
            let place = self.place(&tok.text);
            self.choices.macros.insert(place, Rc::clone(&may_be));
            let (mut alternatives, next_i) =
                self.expand_alternatives(&may_be.meanings, tokens, i, depth, hideset);
            if alternatives.len() == 1 {
                out.append(&mut alternatives[0]);
            } else {
                // Two macros with the same text here have the same choice in each build.
                let condition = may_be
                    .condition
                    .as_ref()
                    .filter(|_| alternatives.len() == may_be.meanings.len());
                let decided_by = condition.unwrap_or(&tok.text);
                let mark = |kind| PpToken {
                    kind,
                    text: decided_by.clone(),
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

    /// What the macro at `i` may expand to, and where the code goes on. What the first build has comes
    /// first, or the plain name if there are no several builds.
    fn expand_alternatives(
        &mut self,
        may_be: &[Meaning],
        tokens: &[PpToken],
        i: usize,
        depth: u32,
        hideset: &mut FxHashSet<String>,
    ) -> (Vec<Vec<PpToken>>, usize) {
        let has_first_build = self.config.first_build.is_some();
        let mut defs: Vec<Option<&MacroDef>> = Vec::new();
        for meaning in may_be {
            match meaning {
                Meaning::Undefined if has_first_build => defs.push(None),
                Meaning::Undefined => defs.insert(0, None),
                Meaning::Defined(def) => defs.push(Some(def)),
                Meaning::DefinedElsewhere => {}
            }
        }
        if self.copies * defs.len() > MAX_COPIES {
            self.record(tokens[i].origin, IncompleteCode::PreprocBudgetExceeded);
            let is_plain = has_first_build && matches!(may_be.first(), Some(Meaning::Undefined));
            defs.retain(|def| def.is_none() == is_plain);
            defs.truncate(1);
        }
        let several = defs.len() > 1;
        let copies = self.copies;
        self.copies *= defs.len();

        let mut expanded: Vec<(Vec<PpToken>, usize)> = Vec::new();
        for def in defs {
            let expansion =
                def.and_then(|def| self.expand_single_macro(def, tokens, i, depth, hideset));
            expanded.push(expansion.unwrap_or_else(|| (vec![tokens[i].clone()], i + 1)));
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
        // Among others, the plain name must not become a macro again when this is an argument.
        let is_plain = |alternative: &&mut Vec<PpToken>| {
            (alternative.first()).is_some_and(|first| first.text == tokens[i].text)
        };
        if alternatives.len() > 1
            && may_be.iter().any(|m| matches!(m, Meaning::Undefined))
            && let Some(plain) = alternatives.iter_mut().find(is_plain)
        {
            plain[0].kind = TokKind::PlainIdent;
        }
        self.copies = copies;
        (alternatives, end)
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

    /// The answer of the first build to an unknown condition, if the group cuts through a call or a
    /// block: its branches cannot stand next to each other.
    fn settle(&mut self, cond: CondVal, is_cut: bool, origin: OriginSpan) -> CondVal {
        let place = self.place("#if");
        let known = self.choices.conditions.entry(place).or_insert(cond);
        if *known != cond {
            *known = CondVal::Unknown;
        }
        if is_cut
            && cond == CondVal::Unknown
            && let Some(first) = self.first_build.as_ref()
            && let Some(&first) = first.conditions.get(&place)
        {
            self.record(origin, IncompleteCode::AmbiguousPreprocessorBranch);
            return first;
        }
        cond
    }

    /// Stands for a macro or a condition in the current code, the same way for each build.
    fn place(&self, name: &str) -> u64 {
        hash_of((self.visit, self.directive, name))
    }

    /// The same with what the first build has at the front: where only one can stand, it is taken.
    fn first_build_first(&self, name: &str, may_be: &Rc<MayBe>) -> Rc<MayBe> {
        if may_be.meanings.len() < 2 {
            return Rc::clone(may_be);
        }
        let Some(first) = self.first_build.as_ref() else {
            return Rc::clone(may_be);
        };
        let of_first = first.macros.get(&self.place(name));
        let of_first = of_first.map_or(&[Meaning::Undefined][..], |m| &m.meanings);
        let mut meanings = may_be.meanings.clone();
        meanings.sort_by_key(|m| !of_first.iter().any(|first| same_meaning(first, m)));
        Rc::new(MayBe {
            meanings,
            condition: may_be.condition.clone(),
        })
    }

    /// Whether the code stands in the middle of an expression, where one more operand has to follow.
    fn needs_value(&self) -> bool {
        self.open_parens > 0 || needs_value(self.statement())
    }

    fn eval_condition(
        &mut self,
        tested: Option<MacroTest<'_>>,
        args: &[PpToken],
        origin: OriginSpan,
    ) -> CondVal {
        let Some(test) = tested else {
            // It is known if it is the same whatever the macros are.
            let (answers, _) = self.read_each(args, |pp| pp.eval_if_expr(args, origin));
            return match &answers[..] {
                [first, rest @ ..] if rest.iter().all(|other| other == first) => *first,
                _ => CondVal::Unknown,
            };
        };
        match is_defined(&self.macros, test.name) {
            CondVal::Unknown => CondVal::Unknown,
            known if (known == CondVal::True) == test.defined => CondVal::True,
            _ => CondVal::False,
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
        let expanded = self.expand_tokens(&pre, 0, &mut hideset);
        let mut parser = IfExprParser {
            tokens: &expanded,
            pos: 0,
            macros: &self.macros,
            depth: 0,
            too_deep: false,
        };
        let value = parser.parse_ternary();
        if parser.too_deep {
            self.record(origin, IncompleteCode::PreprocBudgetExceeded);
            return CondVal::Unknown;
        }
        match value {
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
            use TokKind::{AltClose, AltNext, AltOpen};
            let mut literal = String::from("\"");
            let mut new_line = false;
            for (ai, at) in raw_args[pidx].iter().enumerate() {
                if at.kind == TokKind::Newline {
                    new_line = true;
                    continue;
                }
                if matches!(at.kind, AltOpen | AltNext | AltClose) {
                    continue;
                }
                if ai > 0 && (at.leading_space || new_line) {
                    literal.push(' ');
                }
                new_line = false;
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
    match split_lines(tokenize(FileId(0), content))
        .first()
        .map(|line| &line[..])
    {
        Some([_, directive, args @ ..]) => tested_macro(&directive.text, args)
            .is_some_and(|test| !test.defined && is_defined(macros, test.name) == CondVal::True),
        _ => false,
    }
}

/// The path in `"path"` or `<path>`, and whether it is quoted.
fn header_path(tokens: &[PpToken]) -> Option<(String, bool)> {
    let (first, rest) = tokens.split_first()?;
    if first.kind == TokKind::StringLit && first.text.len() >= 2 {
        return Some((first.text[1..first.text.len() - 1].to_string(), true));
    }
    let end = rest.iter().position(|t| t.text == ">")?;
    let path = rest[..end].iter().map(|t| t.text.as_str()).collect();
    (first.text == "<").then_some((path, false))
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

/// The path with a real folder. A link stays one, as `#include "x.h"` looks next to it.
fn real_place(path: &Path) -> Option<PathBuf> {
    let folder = fs::canonicalize(path.parent()?).ok()?;
    Some(folder.join(path.file_name()?)).filter(|path| path.is_file())
}

fn push_unique(meanings: &mut Vec<Meaning>, new: &Meaning) {
    if !meanings.iter().any(|known| same_meaning(known, new)) {
        meanings.push(new.clone());
    }
}

fn same_meaning(a: &Meaning, b: &Meaning) -> bool {
    match (a, b) {
        (Meaning::Defined(a), Meaning::Defined(b)) => Rc::ptr_eq(a, b) || macro_defs_eq(a, b),
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// The line after the statement that goes on at `start`, or the next directive.
fn end_of_statement(lines: &[Vec<PpToken>], start: usize) -> usize {
    let ends = |line: &Vec<PpToken>| line.last().is_some_and(|t| ends_statement(&t.text));
    let next = &lines[start + 1..];
    let more = next
        .iter()
        .zip(&lines[start..])
        .take_while(|(line, before)| !ends(before) && !is_directive_line(line));
    start + 1 + more.count()
}

fn has_open_macro_call(tokens: &[PpToken], macros: &MacroTable) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind == TokKind::Ident {
            let may_be = macros.get(&tok.text).map_or(&[][..], |m| &m.meanings);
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

pub(crate) fn ends_statement(text: &str) -> bool {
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
                        Some(")") => first == "else" || is_statement_head(first),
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

/// Whether each branch of a group in the middle of an expression only adds to a condition.
fn shape_in_condition(lines: &[Vec<PpToken>], start_idx: usize) -> GroupShape {
    let joins = |tok: Option<&&PpToken>| tok.is_none_or(|t| matches!(&t.text[..], "&&" | "||"));
    let (mut are_appended, mut are_prepended) = (true, true);
    let mut depth = 0;
    let mut branch: Vec<&PpToken> = Vec::new();
    for line in &lines[start_idx..] {
        if !is_directive_line(line) {
            branch.extend(line);
            continue;
        }
        let name = line.get(1).map_or("", |t| t.text.as_str());
        if depth == 1 && matches!(name, "elif" | "else" | "endif") {
            are_appended &= joins(branch.first());
            are_prepended &= joins(branch.last());
            branch.clear();
        }
        match name {
            "if" | "ifdef" | "ifndef" => depth += 1,
            "endif" if depth == 1 => break,
            "endif" => depth -= 1,
            _ => {}
        }
    }
    if are_appended {
        GroupShape::Appended
    } else if are_prepended {
        GroupShape::Prepended
    } else {
        GroupShape::Joined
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
pub(crate) fn tokenize(file_id: FileId, text: &str) -> Vec<PpToken> {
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

/// How deeply a condition of `#if` is read: parentheses, prefix operators and `?:` within one
/// another. A deeper one is not understood. C requires compilers to take 63 parentheses and C++
/// recommends 256; gcc takes any number.
const MAX_CONDITION_DEPTH: usize = 256;

/// Tri-state integer constant expression evaluator for `#if` / `#elif`.
struct IfExprParser<'a> {
    tokens: &'a [PpToken],
    pos: usize,
    macros: &'a MacroTable,
    depth: usize,
    /// The condition goes deeper than `MAX_CONDITION_DEPTH`, and so was not read to its end.
    too_deep: bool,
}

impl<'a> IfExprParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|t| t.text.as_str())
    }

    fn peek_tok(&self) -> Option<&PpToken> {
        self.tokens.get(self.pos)
    }

    /// Runs `parse` one level further in. Past the last level the rest of the condition is given up,
    /// which ends the walk.
    fn deeper(&mut self, parse: fn(&mut Self) -> IfVal) -> IfVal {
        if self.depth == MAX_CONDITION_DEPTH {
            self.too_deep = true;
            self.pos = self.tokens.len();
            return IfVal::Unknown;
        }
        self.depth += 1;
        let value = parse(self);
        self.depth -= 1;
        value
    }

    fn parse_ternary(&mut self) -> IfVal {
        let cond = self.parse_binary(1);
        if self.peek() == Some("?") {
            self.pos += 1;
            let tval = self.deeper(Self::parse_ternary);
            if self.peek() == Some(":") {
                self.pos += 1;
            }
            let fval = self.deeper(Self::parse_ternary);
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
                self.deeper(Self::parse_unary).map(|a| i64::from(a == 0))
            }
            Some("~") => {
                self.pos += 1;
                self.deeper(Self::parse_unary).map(|a| !a)
            }
            Some("-") => {
                self.pos += 1;
                self.deeper(Self::parse_unary).map(i64::wrapping_neg)
            }
            Some("+") => {
                self.pos += 1;
                self.deeper(Self::parse_unary)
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
            let v = self.deeper(Self::parse_ternary);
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
            TokKind::Ident | TokKind::PlainIdent => {
                if is_defined(self.macros, &text) == CondVal::False {
                    IfVal::Known(0)
                } else {
                    if self.peek() == Some("(") {
                        self.parse_primary();
                    }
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
