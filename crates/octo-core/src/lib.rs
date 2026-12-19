//! Core domain types and cross-crate contracts for Octoscanner.
//!
//! This crate intentionally has zero `tree-sitter`, CLI, or OS dependencies (ADR 0004).

pub mod ids;
pub mod incomplete;
pub mod pattern;
pub mod rule;
pub mod span;

pub use ids::{ExpansionId, FileId, LanguageId, RuleId};
pub use incomplete::{IncompleteClass, IncompleteCode, IncompleteSiteKey};
pub use pattern::{
    ParsedPattern, PatternAst, PatternFragmentKind, PatternHole, PatternHoleKind,
    PatternLanguageHost, PatternNode, PatternParseError,
};
pub use rule::{
    ExactnessDefaults, RuleConfigError, RuleConfigErrorCode, RuleMode, Severity, TaintClauseKind,
};
pub use span::{ByteSpan, OriginSpan, YamlLocation};
