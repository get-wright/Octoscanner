use crate::ids::{ExpansionId, FileId};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical half-open UTF-8 byte range `[start, end)`.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct ByteSpan {
    pub start: u32,
    pub end: u32,
}

impl ByteSpan {
    /// Creates a new byte span.
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// Returns the byte length of this span.
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Returns whether this span is empty.
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// Source provenance span carrying optional macro expansion context (ADR 0004).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct OriginSpan {
    pub file: FileId,
    pub range: ByteSpan,
    pub expansion: Option<ExpansionId>,
}

/// Actionable location inside a YAML rule file (1-based line and column).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct YamlLocation {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub byte_span: ByteSpan,
}

impl YamlLocation {
    pub fn new(file: impl Into<String>, line: usize, column: usize, byte_span: ByteSpan) -> Self {
        Self {
            file: file.into(),
            line,
            column,
            byte_span,
        }
    }
}

impl fmt::Display for YamlLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}
