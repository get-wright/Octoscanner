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

/// Source provenance span carrying file identity and optional macro-expansion link.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct OriginSpan {
    pub file: FileId,
    pub range: ByteSpan,
    pub expansion: Option<ExpansionId>,
}

impl OriginSpan {
    /// Creates a direct (unexpanded) origin span.
    pub const fn direct(file: FileId, range: ByteSpan) -> Self {
        Self {
            file,
            range,
            expansion: None,
        }
    }
}

/// Compact line-start index mapping UTF-8 byte offsets to 1-based `(line, column)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LineIndex {
    line_starts: Vec<u32>,
    text_len: u32,
}

impl LineIndex {
    /// Builds a line index for `text`.
    pub fn new(text: &str) -> Self {
        let mut line_starts = vec![0u32];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' && idx < u32::MAX as usize {
                line_starts.push((idx + 1) as u32);
            }
        }
        Self {
            line_starts,
            text_len: text.len().min(u32::MAX as usize) as u32,
        }
    }

    /// Maps a UTF-8 byte offset to 1-based `(line, col)` where `col` counts Unicode scalars.
    pub fn line_col(&self, text: &str, byte_offset: u32) -> (u32, u32) {
        let clamped = byte_offset.min(self.text_len);
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(idx) => idx,
            Err(idx) => idx.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx] as usize;
        let end = (clamped as usize).min(text.len());
        let col = if line_start <= end && text.is_char_boundary(line_start) {
            let safe_end = floor_char_boundary(text, end);
            text[line_start..safe_end].chars().count() + 1
        } else {
            1
        };
        ((line_idx + 1) as u32, col as u32)
    }

    /// Returns the 0-based source line text (without trailing newline) for a 1-based line number.
    pub fn line_text<'a>(&self, text: &'a str, line_1based: u32) -> Option<&'a str> {
        let idx = line_1based.checked_sub(1)? as usize;
        let start = *self.line_starts.get(idx)? as usize;
        let end = self
            .line_starts
            .get(idx + 1)
            .map_or(text.len(), |&s| s as usize);
        let slice = text.get(start..end)?;
        let no_nl = slice.strip_suffix('\n').unwrap_or(slice);
        Some(no_nl.strip_suffix('\r').unwrap_or(no_nl))
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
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
