//! Core domain types and cross-crate contracts for Octoscanner.
//!
//! This crate intentionally has zero `tree-sitter`, CLI, or OS dependencies (ADR 0004).

pub mod ast;
pub mod completeness;
pub mod ids;
pub mod ir;
pub mod library;
pub mod limits;
pub mod names;
pub mod pattern;
pub mod program;
pub mod report;
pub mod rule;
pub mod span;
pub mod yaml;

pub use ast::{
    AstNode, AstNodeDetail, AstNodeKind, ClauseKind, ContainerKind, HoleKind, JumpKind,
    LiteralKind, LoopKind, NormalizedAst, StringPart, TypeForm, literal_equal, literal_matches,
    string_literal_parts,
};
pub use completeness::{IncompleteClass, IncompleteCode, IncompleteCollector, IncompleteSiteKey};
pub use ids::{
    AstNodeId, BasicBlockId, CallableId, ExpansionId, FileId, FuncId, IlNodeId, LanguageId, RuleId,
    ScopeId, SymbolId, TempId,
};
pub use ir::{
    BasicBlock, CallInstr, CallTarget, CapturedVar, DirectCallPatternSpec, EdgeKind, FileCfgs,
    FileSymbols, FocusTarget, FunctionCfg, IlInstr, IlInstrKind, ImportedReceiver,
    IndirectArgConstraint, IndirectSinkHint, Input, LibraryMethod, LibraryName, Lval, LvalOffset,
    Nesting, PACK_MARKER, ParamRef, RawSpecMatch, Rval, RvalKind, ScopeInfo, SecondNames,
    SymbolInfo, Terminator, UNPACKED_ARGS_MARKER, VarBase, extract_buffer_lval, is_result_number,
    without_std_prefix,
};
pub use library::{Fill, Flow, LibraryModel, Place, Vocab, Write};
pub use names::{FullName, ImportedNames, ImportedNamesBuilder, NameId, NameUse};
pub use pattern::{
    ParsedPattern, PatternHole, PatternHoleKind, PatternLanguageHost, PatternParseError,
};
pub use program::{
    CallGraph, CallResolution, CallSiteKey, CallSiteMeta, FuncMeta, OwnPackages,
    PathExistenceProbe, ProgramModel, SelfArg, SelfArgs,
};
pub use report::{
    CompletenessReport, CompletenessSummary, ExitCode, Finding, IncompleteDiagnostic,
    JSON_SCHEMA_VERSION, LOST_TAINT_FLAG, LostTaintNotChecked, RawFinding, RawTraceStep,
    ReportHeader, RuleDescriptor, SARIF_SCHEMA_URI, ScanReport, TraceStep, TraceStepKind,
    UnusedVocabEntry, VocabReport, build_scan_report, classify_exit_code, fixes_note, render_human,
    render_json, render_json_compact, render_sarif, render_sarif_compact,
};
pub use rule::{
    ExactnessDefaults, RuleConfigError, RuleConfigErrorCode, RuleMode, Severity, TaintClauseKind,
};
pub use span::{ByteSpan, LineIndex, OriginSpan, SpanMap, SpanMapEntry, YamlLocation};
