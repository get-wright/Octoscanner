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

/// Provenance entry recording a macro expansion's call site and definition site (ADR 0004).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ExpansionEntry {
    pub call_site: OriginSpan,
    pub def_site: OriginSpan,
    pub macro_name: String,
}

/// Table of macro expansions indexed by [`ExpansionId`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExpansionTable {
    entries: Vec<ExpansionEntry>,
}

impl ExpansionTable {
    /// Creates an empty expansion table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an expansion record and returns its [`ExpansionId`].
    pub fn push(&mut self, entry: ExpansionEntry) -> ExpansionId {
        let id = ExpansionId(self.entries.len() as u32);
        self.entries.push(entry);
        id
    }

    /// Returns the expansion entry for `id`.
    #[inline]
    pub fn get(&self, id: ExpansionId) -> Option<&ExpansionEntry> {
        self.entries.get(id.0 as usize)
    }

    /// Returns the number of recorded expansions.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether no expansions have been recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Single sorted interval mapping an expanded-buffer UTF-8 byte range to its [`OriginSpan`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct SpanMapEntry {
    pub expanded_start: u32,
    pub expanded_end: u32,
    pub origin: OriginSpan,
}

/// Binary-searchable mapping from expanded UTF-8 byte spans back to original [`OriginSpan`]s.
///
/// Empty maps act as the identity mapping for unpreprocessed languages (Python/Go).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpanMap {
    entries: Vec<SpanMapEntry>,
}

impl SpanMap {
    /// Creates a new `SpanMap` from entries sorted by `expanded_start`.
    pub fn new(mut entries: Vec<SpanMapEntry>) -> Self {
        entries.sort_by_key(|e| (e.expanded_start, e.expanded_end));
        Self { entries }
    }

    /// Returns whether this map has no intervals (identity mapping).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the underlying sorted entries.
    #[inline]
    pub fn entries(&self) -> &[SpanMapEntry] {
        &self.entries
    }

    /// Resolves a single expanded UTF-8 byte offset via binary search.
    pub fn resolve_offset(&self, offset: u32) -> Option<OriginSpan> {
        if self.entries.is_empty() {
            return None;
        }
        let idx = self.entries.partition_point(|e| e.expanded_start <= offset);
        if idx > 0 {
            let entry = &self.entries[idx - 1];
            if offset < entry.expanded_end
                || (offset == entry.expanded_end && entry.expanded_start == entry.expanded_end)
            {
                return Some(entry.origin);
            }
            if offset == entry.expanded_end {
                return Some(entry.origin);
            }
        }
        self.entries.get(idx).map(|e| e.origin)
    }

    /// Maps an expanded UTF-8 [`ByteSpan`] back to its original [`OriginSpan`].
    ///
    /// - For verbatim unexpanded intervals (`expanded_len == origin_len`), interpolates exact sub-spans.
    /// - For macro-expanded tokens (`expansion.is_some()`), returns the recorded call-site/argument span.
    /// - When a span covers multiple intervals from the same file and expansion, merges their range.
    pub fn resolve_span(&self, span: ByteSpan, fallback_file: FileId) -> OriginSpan {
        if self.entries.is_empty() {
            return OriginSpan::direct(fallback_file, span);
        }
        let start_idx = self.find_entry_index(span.start);
        let Some(si) = start_idx else {
            return OriginSpan::direct(fallback_file, span);
        };
        let first = &self.entries[si];
        let end_probe = if span.end > span.start {
            span.end - 1
        } else {
            span.start
        };
        let ei = self.find_entry_index(end_probe).unwrap_or(si);
        let last = &self.entries[ei];

        // Exact sub-range inside one verbatim (non-resized) segment.
        if si == ei
            && first.origin.expansion.is_none()
            && first.expanded_end.saturating_sub(first.expanded_start) == first.origin.range.len()
        {
            let s_delta = span.start.saturating_sub(first.expanded_start);
            let e_delta = span.end.saturating_sub(first.expanded_start);
            let orig_start = first
                .origin
                .range
                .start
                .saturating_add(s_delta)
                .min(first.origin.range.end);
            let orig_end = first
                .origin
                .range
                .start
                .saturating_add(e_delta)
                .min(first.origin.range.end)
                .max(orig_start);
            return OriginSpan::direct(first.origin.file, ByteSpan::new(orig_start, orig_end));
        }

        // Single macro-expanded segment (e.g., `RUN(cmd)` -> `system(cmd)` or substituted arg `cmd`).
        if si == ei {
            return first.origin;
        }

        // Multi-segment span originating from the exact same file & expansion.
        if first.origin.file == last.origin.file && first.origin.expansion == last.origin.expansion
        {
            let first_verbatim = first.origin.expansion.is_none()
                && first.expanded_end.saturating_sub(first.expanded_start)
                    == first.origin.range.len();
            let last_verbatim = last.origin.expansion.is_none()
                && last.expanded_end.saturating_sub(last.expanded_start) == last.origin.range.len();
            let orig_start = if first_verbatim {
                let delta = span.start.saturating_sub(first.expanded_start);
                first
                    .origin
                    .range
                    .start
                    .saturating_add(delta)
                    .min(first.origin.range.end)
            } else {
                first.origin.range.start
            };
            let orig_end = if last_verbatim {
                let delta = span.end.saturating_sub(last.expanded_start);
                last.origin
                    .range
                    .start
                    .saturating_add(delta)
                    .min(last.origin.range.end)
            } else {
                last.origin.range.end
            };
            let (lo, hi) = if orig_start <= orig_end {
                (orig_start, orig_end)
            } else {
                (
                    first.origin.range.start.min(last.origin.range.start),
                    first.origin.range.end.max(last.origin.range.end),
                )
            };
            return OriginSpan {
                file: first.origin.file,
                range: ByteSpan::new(lo, hi),
                expansion: first.origin.expansion,
            };
        }

        // Macro call spanning body + argument tokens: prefer the outermost expansion call-site origin
        // if `first` or `last` carries an expansion from the same call.
        if let Some(exp_id) = first.origin.expansion
            && last.origin.file == first.origin.file
        {
            let min_s = first.origin.range.start.min(last.origin.range.start);
            let max_e = first.origin.range.end.max(last.origin.range.end);
            return OriginSpan {
                file: first.origin.file,
                range: ByteSpan::new(min_s, max_e),
                expansion: Some(exp_id),
            };
        }

        first.origin
    }

    fn find_entry_index(&self, offset: u32) -> Option<usize> {
        let idx = self.entries.partition_point(|e| e.expanded_start <= offset);
        if idx > 0 {
            let candidate = idx - 1;
            let entry = &self.entries[candidate];
            if offset < entry.expanded_end || entry.expanded_start == entry.expanded_end {
                return Some(candidate);
            }
            if offset == entry.expanded_end {
                return Some(candidate);
            }
            return Some(candidate);
        }
        if self.entries.is_empty() {
            None
        } else {
            Some(0)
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
