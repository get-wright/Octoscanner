//! Where the values of a YAML file are, for the messages of its readers: rule files and vocab
//! files.

use crate::{ByteSpan, YamlLocation};
use saphyr::{MarkedYaml, Scalar, YamlData};
use saphyr_parser::{Marker, Span};

/// Precomputed char-index to UTF-8 byte-offset table for a YAML source string.
pub struct SourceIndex<'a> {
    file: &'a str,
    source: &'a str,
    char_to_byte: Vec<usize>,
}

impl<'a> SourceIndex<'a> {
    pub fn new(file: &'a str, source: &'a str) -> Self {
        let mut char_to_byte = Vec::with_capacity(source.chars().count() + 1);
        for (byte_idx, _) in source.char_indices() {
            char_to_byte.push(byte_idx);
        }
        char_to_byte.push(source.len());
        Self {
            file,
            source,
            char_to_byte,
        }
    }

    pub fn source(&self) -> &'a str {
        self.source
    }

    pub fn byte_offset(&self, char_index: usize) -> u32 {
        let idx = char_index.min(self.char_to_byte.len().saturating_sub(1));
        self.char_to_byte[idx] as u32
    }

    pub fn location_from_span(&self, span: Span) -> YamlLocation {
        let start = self.byte_offset(span.start.index());
        let end = self.byte_offset(span.end.index()).max(start);
        YamlLocation::new(
            self.file,
            span.start.line().max(1),
            span.start.col() + 1,
            ByteSpan::new(start, end),
        )
    }

    pub fn location_from_marker(&self, marker: Marker) -> YamlLocation {
        let byte = self.byte_offset(marker.index());
        YamlLocation::new(
            self.file,
            marker.line().max(1),
            marker.col() + 1,
            ByteSpan::new(byte, byte),
        )
    }

    pub fn location_at_abs_bytes(&self, abs_start: usize, abs_end: usize) -> YamlLocation {
        let s = abs_start.min(self.source.len());
        let e = abs_end.min(self.source.len()).max(s);
        let prefix = &self.source[..s];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
        let column = prefix[line_start..].chars().count() + 1;
        YamlLocation::new(self.file, line, column, ByteSpan::new(s as u32, e as u32))
    }

    pub fn slice_span(&self, span: Span) -> Option<String> {
        let start = self.byte_offset(span.start.index()) as usize;
        let end = self.byte_offset(span.end.index()) as usize;
        if start <= end && end <= self.source.len() {
            Some(self.source[start..end].to_string())
        } else {
            None
        }
    }
}

pub fn as_str<'a>(node: &'a MarkedYaml<'a>) -> Option<&'a str> {
    match &node.data {
        YamlData::Value(Scalar::String(s)) => Some(s.as_ref()),
        _ => None,
    }
}
