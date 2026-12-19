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

    fn location_at_abs_bytes(&self, abs_start: usize, abs_end: usize) -> YamlLocation {
        let s = abs_start.min(self.source.len());
        let e = abs_end.min(self.source.len()).max(s);
        let prefix = &self.source[..s];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
        let column = prefix[line_start..].chars().count() + 1;
        YamlLocation::new(self.file, line, column, ByteSpan::new(s as u32, e as u32))
    }

    /// Computes an accurate YAML location for a byte span inside a parsed pattern scalar,
    /// accounting for plain, single-quoted, double-quoted (with escapes), and block scalars.
    pub fn location_in_scalar(
        &self,
        scalar_span: Span,
        scalar_text: &str,
        inner_span: ByteSpan,
    ) -> YamlLocation {
        let raw_start = self.byte_offset(scalar_span.start.index()) as usize;
        let raw_end = (self.byte_offset(scalar_span.end.index()) as usize)
            .max(raw_start)
            .min(self.source.len());
        let raw_slice = &self.source[raw_start..raw_end];

        let target_start = (inner_span.start as usize).min(scalar_text.len());
        let target_end = (inner_span.end as usize)
            .min(scalar_text.len())
            .max(target_start);

        if let Some(first) = raw_slice.as_bytes().first().copied() {
            let map = match first {
                b'"' => map_double_quoted_scalar(raw_slice),
                b'\'' => map_single_quoted_scalar(raw_slice),
                b'|' | b'>' => map_block_scalar(raw_slice, raw_start, self.source),
                _ => map_plain_scalar(raw_slice),
            };
            if let Some((abs_s, abs_e)) =
                lookup_raw_range(&map, raw_start, target_start, target_end)
            {
                return self.location_at_abs_bytes(abs_s, abs_e);
            }
        }

        // Fallback: search for the offending slice inside the raw scalar bytes.
        let needle = &scalar_text[target_start..target_end];
        if !needle.is_empty()
            && let Some(pos) = raw_slice.find(needle)
        {
            return self.location_at_abs_bytes(raw_start + pos, raw_start + pos + needle.len());
        }
        self.location_at_abs_bytes(raw_start, raw_end)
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

/// Maps decoded byte offsets in a scalar to `(raw_start, raw_end)` relative to `raw_slice`.
fn lookup_raw_range(
    map: &[(usize, usize)],
    raw_base: usize,
    decoded_start: usize,
    decoded_end: usize,
) -> Option<(usize, usize)> {
    if map.is_empty() {
        return None;
    }
    let idx_s = decoded_start.min(map.len() - 1);
    let (rel_s, rel_s_end) = map[idx_s];
    let rel_e = if decoded_end <= decoded_start {
        rel_s_end
    } else {
        let idx_e = (decoded_end - 1).min(map.len() - 1);
        map[idx_e].1.max(rel_s_end)
    };
    Some((raw_base + rel_s, raw_base + rel_e))
}

fn push_char_map(map: &mut Vec<(usize, usize)>, ch: char, rel_start: usize, rel_end: usize) {
    for _ in 0..ch.len_utf8() {
        map.push((rel_start, rel_end));
    }
}

fn map_plain_scalar(raw: &str) -> Vec<(usize, usize)> {
    let mut map = Vec::with_capacity(raw.len() + 1);
    for (idx, ch) in raw.char_indices() {
        push_char_map(&mut map, ch, idx, idx + ch.len_utf8());
    }
    map.push((raw.len(), raw.len()));
    map
}

fn map_single_quoted_scalar(raw: &str) -> Vec<(usize, usize)> {
    let mut map = Vec::with_capacity(raw.len() + 1);
    let bytes = raw.as_bytes();
    let mut i = 1usize; // skip opening `'`
    let end = if bytes.len() > 1 && bytes[bytes.len() - 1] == b'\'' {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    while i < end {
        if bytes[i] == b'\'' && i + 1 < end && bytes[i + 1] == b'\'' {
            map.push((i, i + 2));
            i += 2;
            continue;
        }
        let ch = raw[i..end].chars().next().unwrap_or('\0');
        let clen = ch.len_utf8();
        push_char_map(&mut map, ch, i, i + clen);
        i += clen;
    }
    let sentinel = end.min(raw.len());
    map.push((sentinel, sentinel));
    map
}

fn map_double_quoted_scalar(raw: &str) -> Vec<(usize, usize)> {
    let mut map = Vec::with_capacity(raw.len() + 1);
    let bytes = raw.as_bytes();
    let mut i = 1usize; // skip opening `"`
    let end = if bytes.len() > 1 && bytes[bytes.len() - 1] == b'"' {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    while i < end {
        if bytes[i] == b'\\' && i + 1 < end {
            let esc_start = i;
            let next = bytes[i + 1];
            match next {
                b'\n' => {
                    // Escaped line break swallows the newline and following indentation.
                    i += 2;
                    while i < end && matches!(bytes[i], b' ' | b'\t') {
                        i += 1;
                    }
                    continue;
                }
                b'\r' => {
                    i += 2;
                    if i < end && bytes[i] == b'\n' {
                        i += 1;
                    }
                    while i < end && matches!(bytes[i], b' ' | b'\t') {
                        i += 1;
                    }
                    continue;
                }
                b'x' if i + 4 <= end => {
                    let ch = parse_hex_escape(&raw[i + 2..i + 4]).unwrap_or('\u{FFFD}');
                    push_char_map(&mut map, ch, esc_start, i + 4);
                    i += 4;
                    continue;
                }
                b'u' if i + 6 <= end => {
                    let ch = parse_hex_escape(&raw[i + 2..i + 6]).unwrap_or('\u{FFFD}');
                    push_char_map(&mut map, ch, esc_start, i + 6);
                    i += 6;
                    continue;
                }
                b'U' if i + 10 <= end => {
                    let ch = parse_hex_escape(&raw[i + 2..i + 10]).unwrap_or('\u{FFFD}');
                    push_char_map(&mut map, ch, esc_start, i + 10);
                    i += 10;
                    continue;
                }
                _ => {
                    let decoded = match next {
                        b'0' => '\0',
                        b'a' => '\x07',
                        b'b' => '\x08',
                        b't' | b'\t' => '\t',
                        b'n' => '\n',
                        b'v' => '\x0B',
                        b'f' => '\x0C',
                        b'r' => '\r',
                        b'e' => '\x1B',
                        b' ' => ' ',
                        b'"' => '"',
                        b'/' => '/',
                        b'\\' => '\\',
                        _ => next as char,
                    };
                    push_char_map(&mut map, decoded, esc_start, i + 2);
                    i += 2;
                    continue;
                }
            }
        }
        let ch = raw[i..end].chars().next().unwrap_or('\0');
        let clen = ch.len_utf8();
        push_char_map(&mut map, ch, i, i + clen);
        i += clen;
    }
    let sentinel = end.min(raw.len());
    map.push((sentinel, sentinel));
    map
}

fn parse_hex_escape(hex: &str) -> Option<char> {
    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
}

fn map_block_scalar(raw: &str, raw_base: usize, full_source: &str) -> Vec<(usize, usize)> {
    let mut map = Vec::with_capacity(raw.len() + 1);
    let Some(header_nl) = raw.find('\n') else {
        return map;
    };
    let header = &raw[..header_nl];
    let body_start = header_nl + 1;

    // Optional explicit indentation indicator (1..=9) in the header line.
    let explicit_indent = header[1..]
        .bytes()
        .find(u8::is_ascii_digit)
        .map(|d| (d - b'0') as usize);

    // Collect body lines with relative start offsets.
    let mut lines: Vec<(usize, &str, bool)> = Vec::new();
    let mut pos = body_start;
    while pos < raw.len() {
        let nl_rel = raw[pos..].find('\n');
        let (line_end, has_nl) = match nl_rel {
            Some(off) => (pos + off, true),
            None => (raw.len(), false),
        };
        let line = &raw[pos..line_end];
        lines.push((pos, line, has_nl));
        pos = if has_nl { line_end + 1 } else { raw.len() };
    }

    // Determine content indentation matching YAML 1.2 block scalar rules.
    let indent = if let Some(explicit) = explicit_indent {
        // Explicit indicator is relative to parent block line indent (approximate from key line).
        let line_start = full_source[..raw_base].rfind('\n').map_or(0, |i| i + 1);
        let parent_indent = full_source[line_start..raw_base]
            .bytes()
            .take_while(|&b| b == b' ')
            .count();
        parent_indent + explicit
    } else {
        lines
            .iter()
            .filter_map(|(_, line, _)| {
                let spaces = line.bytes().take_while(|&b| b == b' ').count();
                if spaces < line.len() {
                    Some(spaces)
                } else {
                    None
                }
            })
            .next()
            .unwrap_or(0)
    };

    for (line_pos, line, has_nl) in lines {
        let strip = indent.min(line.len());
        let content = &line[strip..];
        let mut off = strip;
        for ch in content.chars() {
            let clen = ch.len_utf8();
            push_char_map(&mut map, ch, line_pos + off, line_pos + off + clen);
            off += clen;
        }
        if has_nl {
            let nl_pos = line_pos + line.len();
            map.push((nl_pos, nl_pos + 1));
        }
    }

    map.push((raw.len(), raw.len()));
    map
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
