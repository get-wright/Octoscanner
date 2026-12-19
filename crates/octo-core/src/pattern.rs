use crate::ast::{HoleKind, NormalizedAst};
use crate::ids::LanguageId;
use crate::span::ByteSpan;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Syntactic fragment kind produced when validating a rule pattern.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PatternFragmentKind {
    Module,
    Statement,
    Expression,
}

/// Placeholder classification inside a rewritten pattern.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PatternHoleKind {
    Metavariable { name: String },
    Ellipsis,
    StatementEllipsis,
    ParameterEllipsis,
    ArgumentEllipsis,
}

impl PatternHoleKind {
    /// Returns the compact `Copy` [`HoleKind`] discriminant for use inside `NormalizedAst`.
    pub const fn as_hole_kind(&self) -> HoleKind {
        match self {
            Self::Metavariable { .. } => HoleKind::Metavariable,
            Self::Ellipsis => HoleKind::Ellipsis,
            Self::StatementEllipsis => HoleKind::StatementEllipsis,
            Self::ParameterEllipsis => HoleKind::ParameterEllipsis,
            Self::ArgumentEllipsis => HoleKind::ArgumentEllipsis,
        }
    }
}

/// Mapping between an original pattern placeholder and its rewritten token span.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PatternHole {
    pub id: u32,
    pub kind: PatternHoleKind,
    pub original_span: ByteSpan,
    pub rewritten_span: ByteSpan,
}

/// Language-agnostic validated rule pattern returned by a `PatternLanguageHost`.
///
/// Both source files and rule patterns lower to the exact same [`NormalizedAst`] IR;
/// grammar-specific tree-sitter node kinds, fields, and CST structure remain strictly
/// private inside `octo-lang` (ADR 0004).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPattern {
    pub language: LanguageId,
    pub fragment: PatternFragmentKind,
    pub source: String,
    pub ast: NormalizedAst,
    pub holes: Vec<PatternHole>,
    pub bound_metavars: Vec<String>,
}

/// Error returned when pattern lowering or parsing fails.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatternParseError {
    pub message: String,
    pub span: ByteSpan,
}

impl PatternParseError {
    pub fn new(message: impl Into<String>, span: ByteSpan) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

impl fmt::Display for PatternParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (bytes {}..{})",
            self.message, self.span.start, self.span.end
        )
    }
}

impl std::error::Error for PatternParseError {}

/// Language seam allowing `octo-match` to compile patterns without linking `tree-sitter`.
pub trait PatternLanguageHost: Send + Sync {
    /// Returns whether pattern parsing for `language` is currently implemented.
    fn supports_language(&self, language: LanguageId) -> bool;

    /// Parses and validates a single pattern string for `language`, failing closed on syntax errors.
    fn parse_pattern(
        &self,
        language: LanguageId,
        source: &str,
    ) -> Result<ParsedPattern, PatternParseError>;
}
