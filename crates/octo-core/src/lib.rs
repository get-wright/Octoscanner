//! Core domain types and cross-crate contracts for Octoscanner.
//!
//! This crate intentionally has zero `tree-sitter`, CLI, or OS dependencies (ADR 0004).

pub mod ids;
pub mod pattern;
pub mod rule;
pub mod span;

pub use ids::{LanguageId, RuleId};
pub use pattern::{
    ParsedPattern, PatternFragmentKind, PatternHole, PatternHoleKind, PatternLanguageHost,
    PatternParseError,
};
pub use rule::{
    ExactnessDefaults, RuleConfigError, RuleConfigErrorCode, RuleMode, Severity, TaintClauseKind,
};
pub use span::{ByteSpan, YamlLocation};
