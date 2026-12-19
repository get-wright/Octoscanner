use octo_core::{ByteSpan, YamlLocation};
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

    /// Computes a best-effort YAML location pointing to a byte span inside a parsed pattern scalar.
    pub fn location_in_scalar(
        &self,
        scalar_span: Span,
        scalar_text: &str,
        inner_span: ByteSpan,
    ) -> YamlLocation {
        let base_loc = self.location_from_span(scalar_span);
        let offset = (inner_span.start as usize).min(scalar_text.len());
        let prefix = &scalar_text[..offset];
        let extra_lines = prefix.bytes().filter(|&b| b == b'\n').count();
        let line = base_loc.line + extra_lines;
        let col = if extra_lines == 0 {
            base_loc.column + prefix.chars().count()
        } else {
            let last_nl = prefix.rfind('\n').map_or(0, |i| i + 1);
            1 + prefix[last_nl..].chars().count()
        };
        let abs_start = base_loc
            .byte_span
            .start
            .saturating_add(inner_span.start)
            .min(self.source.len() as u32);
        let abs_end = base_loc
            .byte_span
            .start
            .saturating_add(inner_span.end)
            .min(self.source.len() as u32)
            .max(abs_start);
        YamlLocation::new(self.file, line, col, ByteSpan::new(abs_start, abs_end))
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

pub fn as_bool(node: &MarkedYaml<'_>) -> Option<bool> {
    match &node.data {
        YamlData::Value(Scalar::Boolean(b)) => Some(*b),
        _ => None,
    }
}

/// Converts a YAML subtree into inert JSON-compatible data (`metadata`).
pub fn yaml_to_json(node: &MarkedYaml<'_>) -> Result<serde_json::Value, (Span, String)> {
    match &node.data {
        YamlData::Value(Scalar::Null) => Ok(serde_json::Value::Null),
        YamlData::Value(Scalar::Boolean(b)) => Ok(serde_json::Value::Bool(*b)),
        YamlData::Value(Scalar::Integer(i)) => Ok(serde_json::Value::Number((*i).into())),
        YamlData::Value(Scalar::FloatingPoint(f)) => serde_json::Number::from_f64(f.into_inner())
            .map(serde_json::Value::Number)
            .ok_or_else(|| {
                (
                    node.span,
                    "non-finite floating point value is not JSON-compatible in metadata"
                        .to_string(),
                )
            }),
        YamlData::Value(Scalar::String(s)) => Ok(serde_json::Value::String(s.as_ref().to_string())),
        YamlData::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(yaml_to_json(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        YamlData::Mapping(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let key = as_str(k).ok_or_else(|| {
                    (
                        k.span,
                        "metadata mapping keys must be strings for JSON compatibility".to_string(),
                    )
                })?;
                out.insert(key.to_string(), yaml_to_json(v)?);
            }
            Ok(serde_json::Value::Object(out))
        }
        YamlData::Tagged(_, _) => Err((
            node.span,
            "custom YAML tags are not allowed in metadata".to_string(),
        )),
        YamlData::Alias(_) => Err((
            node.span,
            "YAML aliases are not allowed in metadata".to_string(),
        )),
        YamlData::Representation(_, _, _) | YamlData::BadValue => {
            Err((node.span, "invalid YAML value in metadata".to_string()))
        }
    }
}
