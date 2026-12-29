//! Language adapters and `tree-sitter` encapsulation for Octoscanner (ADR 0004).
//!
//! `tree_sitter::Tree`, `Node<'tree>`, `TreeCursor<'tree>`, and grammar `u16` IDs
//! never leave this crate.

mod c_cfg;
mod c_context;
mod c_family;
mod c_index;
mod c_lower;
mod c_pattern;
mod c_pointers;
mod c_preproc;
mod chain;
mod cpp_cfg;
mod cpp_index;
mod cpp_names;
mod cpp_resolve;
mod go_cfg;
mod go_index;
mod go_lower;
mod go_names;
mod go_pattern;
mod go_pointers;
mod go_receiver;
mod header_lookup;
mod index;
mod name_kinds;
mod names;
mod nesting;
mod parser_pool;
mod pattern_rewrite;
mod python_cfg;
mod python_index;
mod python_lower;
mod python_modules;
mod python_names;
mod python_pattern;
mod python_receiver;
mod python_resolve;
mod receiver;
pub mod vocab;

use octo_core::{
    ByteSpan, FileCfgs, FileId, IncompleteCode, IncompleteSiteKey, LanguageId, NormalizedAst,
    ParsedPattern, PatternLanguageHost, PatternParseError,
};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Output of single-pass file parsing and lowering.
///
/// Contains only `'static`, `Send + Sync` IR types; `tree_sitter::Tree` is dropped before return.
#[derive(Clone, Debug)]
pub struct LoweredFile {
    pub ast: NormalizedAst,
    pub incomplete: Vec<IncompleteSiteKey>,
    pub included_headers: Vec<IncludedHeader>,
    pub include_facts: IncludeFacts,
    /// What a file of a language with modules imports and exports.
    pub imports: Option<ImportFacts>,
    pub meanings: Meanings,
    pub cancelled: bool,
    pub timed_out: bool,
}

pub use c_index::{
    CBuildMetadata, CCallHint, CFileIndexSummary, CFlagSet, CFuncSummary, CIndexConfig,
    CompileCommandEntry, build_c_program_model_from_summaries, extract_c_file_index_summary,
    is_c_header_path, load_c_build_metadata, parse_c_compiler_flags, parse_compile_commands_json,
    parse_compile_flags_txt, parse_define_flag, read_build_file, read_regular_file,
    resolve_include_dir, split_shell_command,
};
pub use c_preproc::{ForcedInclude, ForcedIncludes, IncludedHeader, PreprocConfig};
pub use cpp_cfg::{CppProjectTypes, extract_cpp_known_types};
pub use cpp_index::{
    CppCallHint, CppClassSummary, CppFileIndexSummary, CppFuncSummary, CppIndexConfig,
    build_cpp_program_model_from_summaries, lower_cpp_file_and_extract_summary,
};
pub use go_index::{
    GoBindingFact, GoBuildEval, GoCallHint, GoFileIndexSummary, GoFuncSummary, GoImport,
    GoImportAlias, GoIndexConfig, GoModule, GoReplace, GoTargetConfig, GoTypeKindSummary,
    GoTypeRef, GoTypeSummary, GoWorkspace, GoWorkspaceMetadata,
    build_go_program_model_from_summaries, eval_go_build_expr, eval_go_file_build_constraint,
    eval_plus_build_line, extract_go_file_summary, matches_go_filename_constraints, parse_go_mod,
    parse_go_work,
};
pub use header_lookup::{HeaderPaths, IncludeFacts, UnresolvedInclude, collapse_path, file_name};
pub use index::{
    CIndexAdapter, CppIndexAdapter, GoIndexAdapter, IndexedFileSummary, LanguageIndexAdapter,
    ProgramIndex, PythonIndexAdapter,
};
pub use names::{
    FollowedFile, FollowedImports, ImportFacts, ImportTargets, Meanings, RulesThatTell,
    ScannedPackages, follow_imports,
};
pub use nesting::InnerCall;
pub use python_index::{
    FileExportSummary, FileIndexSummary, FsPathProbe, PythonIndexConfig, PythonIndexState,
    build_program_model_from_summaries, build_program_model_with_state,
    build_program_model_with_state_ext, extract_file_index_summary, normalize_rel_path,
};

/// Lowers a parsed [`NormalizedAst`] into immutable [`FileSymbols`] and per-callable [`FunctionCfg`]s.
pub fn lower_file_to_cfgs(ast: &NormalizedAst, file_id: FileId) -> FileCfgs {
    match ast.language {
        LanguageId::Python => python_cfg::lower_file_to_cfgs(ast, file_id),
        LanguageId::Go => go_cfg::lower_file_to_cfgs(ast, file_id),
        LanguageId::C => c_cfg::lower_file_to_cfgs(ast, file_id),
        LanguageId::Cpp => cpp_cfg::lower_file_to_cfgs(ast, file_id),
    }
}

/// Shared cancel/deadline wrapper for bounded C and C++ preprocessing + lowering.
fn preprocess_and_lower_c_like(
    lang: LanguageId,
    file_id: FileId,
    file_path: Option<&Path>,
    text: Arc<str>,
    preproc: &PreprocConfig,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    if limits.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return LoweredFile {
            ast: NormalizedAst::empty(file_id, lang, text),
            incomplete: Vec::new(),
            included_headers: Vec::new(),
            include_facts: IncludeFacts::default(),
            imports: None,
            meanings: Meanings::default(),
            cancelled: true,
            timed_out: false,
        };
    }
    if limits.deadline.is_some_and(|d| Instant::now() >= d) {
        let len = text.len().min(u32::MAX as usize) as u32;
        return LoweredFile {
            ast: NormalizedAst::empty(file_id, lang, text),
            incomplete: vec![IncompleteSiteKey::new(
                file_id,
                ByteSpan::new(0, len),
                IncompleteCode::FileTimeoutExceeded,
                None,
            )],
            included_headers: Vec::new(),
            include_facts: IncludeFacts::default(),
            imports: None,
            meanings: Meanings::default(),
            cancelled: false,
            timed_out: true,
        };
    }
    let lowered = c_lower::preprocess_and_lower(lang, file_id, file_path, &text, preproc, limits);
    match lang {
        LanguageId::Cpp => with_names(lowered, &ImportTargets::default(), limits),
        _ => lowered,
    }
}

/// Runs the bounded C/C++ preprocessor (`#include`, `#ifdef`/`#if`, simple `#define`) and lowers
/// the expanded buffer into a C++ [`NormalizedAst`] with `SpanMap` provenance.
///
/// Any `.h` header included by a C++ translation unit is expanded inside the C++ buffer and
/// parsed as C++ (ADR 0002 & ADR 0004).
pub fn preprocess_and_lower_cpp_file(
    file_id: FileId,
    file_path: Option<&Path>,
    text: Arc<str>,
    preproc: &PreprocConfig,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    preprocess_and_lower_c_like(LanguageId::Cpp, file_id, file_path, text, preproc, limits)
}

/// Runs the bounded C preprocessor (`#include`, `#ifdef`/`#if`, simple `#define`) and lowers
/// the expanded buffer into a [`NormalizedAst`] with `SpanMap` provenance.
///
/// The `tree_sitter::Tree` is dropped before returning. Downstream taint analysis resolves every
/// finding, trace step, and incomplete diagnostic back to original UTF-8 `OriginSpan`s.
pub fn preprocess_and_lower_c_file(
    file_id: FileId,
    file_path: Option<&Path>,
    text: Arc<str>,
    preproc: &PreprocConfig,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    preprocess_and_lower_c_like(LanguageId::C, file_id, file_path, text, preproc, limits)
}

/// Resource limits and cooperative cancellation controls for parsing and lowering.
#[derive(Copy, Clone, Debug)]
pub struct ParseLimits<'a> {
    /// Maximum AST nesting depth allowed during lowering.
    pub max_syntax_depth: u32,
    /// Maximum lowered AST nodes allowed per file.
    pub max_syntax_nodes: u32,
    /// Optional soft wall-clock deadline checked during parsing and lowering.
    pub deadline: Option<Instant>,
    /// Optional cooperative cancellation flag (e.g., wired to `SIGINT`/`SIGTERM`).
    pub cancel: Option<&'a AtomicBool>,
}

impl ParseLimits<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// Whether work on the file should stop.
    pub(crate) fn interrupted(&self) -> bool {
        self.is_cancelled() || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl Default for ParseLimits<'_> {
    fn default() -> Self {
        Self {
            max_syntax_depth: octo_core::limits::MAX_SYNTAX_DEPTH,
            max_syntax_nodes: octo_core::limits::MAX_SYNTAX_NODES,
            deadline: None,
            cancel: None,
        }
    }
}

/// Parses and lowers a source file in a single `TreeCursor` pass into a `'static` [`NormalizedAst`].
///
/// Reuses worker-local `tree_sitter::Parser` instances and drops `tree_sitter::Tree` before returning.
pub fn parse_and_lower_file(file_id: FileId, language: LanguageId, text: Arc<str>) -> LoweredFile {
    parse_and_lower_file_with_limits(file_id, language, text, &ParseLimits::default())
}

/// Parses and lowers a source file with explicit syntax depth/node budgets, soft deadline, and cancellation.
pub fn parse_and_lower_file_with_limits(
    file_id: FileId,
    language: LanguageId,
    text: Arc<str>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    parse_and_lower_file_in_project(file_id, language, text, &ImportTargets::default(), limits)
}

/// Like [`parse_and_lower_file_with_limits`], with what the project says the imports stand for.
pub fn parse_and_lower_file_in_project(
    file_id: FileId,
    language: LanguageId,
    text: Arc<str>,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    if limits.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return LoweredFile {
            ast: NormalizedAst::empty(file_id, language, text),
            incomplete: Vec::new(),
            included_headers: Vec::new(),
            include_facts: IncludeFacts::default(),
            imports: None,
            meanings: Meanings::default(),
            cancelled: true,
            timed_out: false,
        };
    }
    if limits.deadline.is_some_and(|d| Instant::now() >= d) {
        let len = text.len().min(u32::MAX as usize) as u32;
        return LoweredFile {
            ast: NormalizedAst::empty(file_id, language, text),
            incomplete: vec![IncompleteSiteKey::new(
                file_id,
                ByteSpan::new(0, len),
                IncompleteCode::FileTimeoutExceeded,
                None,
            )],
            included_headers: Vec::new(),
            include_facts: IncludeFacts::default(),
            imports: None,
            meanings: Meanings::default(),
            cancelled: false,
            timed_out: true,
        };
    }
    let lowered = match language {
        LanguageId::Python => python_lower::parse_and_lower_python(file_id, text, limits),
        LanguageId::Go => go_lower::parse_and_lower_go(file_id, text, limits),
        LanguageId::C | LanguageId::Cpp => {
            c_lower::parse_and_lower_original(language, file_id, text, limits)
        }
    };
    with_names(lowered, targets, limits)
}

/// Fills in what the names of a parsed file mean.
fn with_names(
    mut lowered: LoweredFile,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    if lowered.cancelled || lowered.timed_out {
        return lowered;
    }
    let code = match names::resolve(&lowered.ast, targets, limits) {
        Some(resolved) => {
            lowered.ast.names = resolved.names;
            lowered.imports = resolved.facts;
            lowered.meanings = resolved.meanings;
            if !resolved.exceeded {
                return lowered;
            }
            IncompleteCode::ImportedNameBudgetExceeded
        }
        None if limits.is_cancelled() => {
            lowered.cancelled = true;
            return lowered;
        }
        None => {
            lowered.timed_out = true;
            IncompleteCode::FileTimeoutExceeded
        }
    };
    let site = IncompleteSiteKey::new(lowered.ast.file, ByteSpan::new(0, 0), code, None);
    lowered.incomplete.push(site);
    lowered
}

/// Registry of language adapters implementing `PatternLanguageHost`.
#[derive(Debug, Default)]
pub struct LanguageRegistry;

impl LanguageRegistry {
    /// Creates a new language registry.
    pub fn new() -> Self {
        Self
    }

    /// Returns the tree-sitter grammar ABI version for `language`.
    ///
    /// Keeps all four pinned MIT grammars verified against the linked runtime (ADR 0004).
    pub fn grammar_abi_version(&self, language: LanguageId) -> usize {
        parser_pool::ts_language(language).abi_version()
    }
}

impl PatternLanguageHost for LanguageRegistry {
    fn parse_pattern(
        &self,
        language: LanguageId,
        source: &str,
    ) -> Result<ParsedPattern, PatternParseError> {
        match language {
            LanguageId::Python => python_pattern::parse_python_pattern(source),
            LanguageId::Go => go_pattern::parse_go_pattern(source),
            LanguageId::C | LanguageId::Cpp => c_pattern::parse_c_family_pattern(language, source),
        }
    }
}
