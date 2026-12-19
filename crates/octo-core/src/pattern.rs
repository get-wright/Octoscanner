use crate::ids::LanguageId;
use crate::span::ByteSpan;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Syntactic fragment kind produced when lowering a rule pattern.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PatternFragmentKind {
    Module,
    Statement,
    Expression,
    ParameterList,
    CallArgumentList,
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

/// Mapping between an original pattern placeholder and its rewritten token span.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PatternHole {
    pub id: u32,
    pub kind: PatternHoleKind,
    pub original_span: ByteSpan,
    pub rewritten_span: ByteSpan,
}

/// Tree-sitter-free node in a parsed rule pattern AST.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatternNode {
    pub kind: String,
    pub span: ByteSpan,
    pub hole_id: Option<u32>,
    pub field: Option<String>,
    pub is_named: bool,
    pub children: Vec<u32>,
}

/// Owned, grammar-free representation of a parsed rule pattern.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatternAst {
    pub root: u32,
    pub nodes: Vec<PatternNode>,
}

/// Validated and lowered rule pattern returned by a `PatternLanguageHost`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParsedPattern {
    pub language: LanguageId,
    pub raw: String,
    pub rewritten: String,
    pub fragment: PatternFragmentKind,
    pub ast: PatternAst,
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
