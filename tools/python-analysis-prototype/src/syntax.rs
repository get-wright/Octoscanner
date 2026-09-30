//! THROWAWAY owned syntax and annotated pattern lowering, not a language adapter.
use serde::Serialize;
use std::collections::BTreeMap;
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}
impl Span {
    pub fn contains(self, other: Span) -> bool {
        self.start <= other.start && self.end >= other.end
    }
}
#[derive(Clone, Debug, Serialize)]
pub enum Hole {
    Meta(String),
    Ellipsis,
}
#[derive(Clone, Debug, Serialize)]
pub struct Syn {
    pub kind: String,
    pub text: String,
    pub span: Span,
    pub named: bool,
    pub field: Option<String>,
    pub hole: Option<Hole>,
    pub children: Vec<Syn>,
}
impl Syn {
    pub fn field(&self, name: &str) -> Option<&Syn> {
        self.children
            .iter()
            .find(|c| c.field.as_deref() == Some(name))
    }
    pub fn named(&self) -> Vec<&Syn> {
        self.children.iter().filter(|c| c.named).collect()
    }
    pub fn peel(&self) -> &Syn {
        if matches!(
            self.kind.as_str(),
            "expression_statement" | "parenthesized_expression"
        ) && self.named().len() == 1
        {
            self.named()[0].peel()
        } else {
            self
        }
    }
    pub fn gap(&self) -> bool {
        matches!(self.peel().hole, Some(Hole::Ellipsis))
    }
    pub fn walk<'a>(&'a self, out: &mut Vec<&'a Syn>) {
        out.push(self);
        for c in &self.children {
            c.walk(out);
        }
    }
    pub fn key(&self) -> String {
        let n = self.peel();
        if n.kind == "string" {
            return format!(
                "string:{}",
                plain_string(&n.text).unwrap_or_else(|| n.text.clone())
            );
        }
        if n.children.is_empty() {
            return format!("{}:{}", n.kind, n.text);
        }
        format!(
            "{}[{}]",
            n.kind,
            n.children
                .iter()
                .map(|c| c.key())
                .collect::<Vec<_>>()
                .join("|")
        )
    }
}
pub fn plain_string(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() >= 2
        && matches!(b[0], b'\'' | b'"')
        && b[b.len() - 1] == b[0]
        && !s.contains('\\')
        && !s.starts_with("\"\"\"")
        && !s.starts_with("'''")
    {
        Some(s[1..s.len() - 1].into())
    } else {
        None
    }
}
pub fn parse(text: &str, holes: &BTreeMap<Span, Hole>) -> Result<Syn, String> {
    if text.len() > 1_048_576 {
        return Err("prototype input limit is 1 MiB".into());
    }
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|e| e.to_string())?;
    let tree = parser.parse(text, None).ok_or("parser canceled")?;
    if tree.root_node().has_error() {
        return Err(format!(
            "Python syntax recovery: {}",
            tree.root_node().to_sexp()
        ));
    }
    fn own(
        n: Node<'_>,
        text: &str,
        holes: &BTreeMap<Span, Hole>,
        depth: usize,
        left: &mut usize,
    ) -> Result<Syn, String> {
        if depth > 256 || *left == 0 {
            return Err("prototype syntax depth/node budget exceeded".into());
        }
        *left -= 1;
        let span = Span {
            start: n.start_byte(),
            end: n.end_byte(),
        };
        let mut children = Vec::new();
        let mut cursor = n.walk();
        for (i, child) in n.children(&mut cursor).enumerate() {
            if child.kind() == "comment" {
                continue;
            }
            let mut owned = own(child, text, holes, depth + 1, left)?;
            owned.field = n.field_name_for_child(i as u32).map(str::to_owned);
            children.push(owned);
        }
        Ok(Syn {
            kind: n.kind().into(),
            text: text[span.start..span.end].into(),
            span,
            named: n.is_named(),
            field: None,
            hole: if n.kind() == "identifier" {
                holes.get(&span).cloned()
            } else {
                None
            },
            children,
        })
    }
    own(tree.root_node(), text, holes, 0, &mut 100_000)
}

// The annotation, not a marker spelling, makes a node a placeholder. Bytes in
// strings/comments are preserved. Parameter ellipses become ordinary identifiers.
pub fn pattern(input: &str) -> Result<Syn, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut map = Vec::new();
    let mut holes = BTreeMap::new();
    let mut i = 0;
    let mut quote: Option<(u8, bool)> = None;
    let mut comment = false;
    while i < bytes.len() {
        if comment {
            map.push(i);
            out.push(bytes[i]);
            if bytes[i] == b'\n' {
                comment = false;
            }
            i += 1;
            continue;
        }
        if let Some((q, triple)) = quote {
            if bytes[i] == b'$'
                && bytes
                    .get(i + 1)
                    .is_some_and(|b| b.is_ascii_uppercase() || *b == b'_')
            {
                return Err("metavariables inside string literals are unsupported".into());
            }
            if bytes[i] == b'\\' {
                for _ in 0..2 {
                    if i < bytes.len() {
                        map.push(i);
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                continue;
            }
            let close =
                bytes[i] == q && (!triple || bytes.get(i..i + 3).is_some_and(|s| s == [q, q, q]));
            let count = if close && triple { 3 } else { 1 };
            for _ in 0..count {
                map.push(i);
                out.push(bytes[i]);
                i += 1;
            }
            if close {
                quote = None;
            }
            continue;
        }
        if bytes[i] == b'#' {
            comment = true;
        }
        if matches!(bytes[i], b'\'' | b'"') {
            let q = bytes[i];
            let triple = bytes.get(i..i + 3).is_some_and(|s| s == [q, q, q]);
            quote = Some((q, triple));
            let count = if triple { 3 } else { 1 };
            for _ in 0..count {
                map.push(i);
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        let special = if bytes[i] == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let name = &input[start + 1..i];
            if name == "_" || (name.is_empty() && bytes.get(i..i + 3) == Some(b"...")) {
                return Err("anonymous and ellipsis metavariables are unsupported".into());
            }
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || !(name.as_bytes()[0].is_ascii_uppercase() || name.as_bytes()[0] == b'_')
            {
                return Err("use a named uppercase metavariable such as $VALUE".into());
            }
            Some((start, Hole::Meta(name.into())))
        } else if bytes.get(i..i + 3) == Some(b"...") {
            let start = i;
            i += 3;
            Some((start, Hole::Ellipsis))
        } else {
            None
        };
        if let Some((original, hole)) = special {
            let start = out.len();
            let marker = format!("__SAST_SLOT_{}", holes.len());
            out.extend(marker.as_bytes());
            map.extend(std::iter::repeat_n(original, marker.len()));
            holes.insert(
                Span {
                    start,
                    end: out.len(),
                },
                hole,
            );
        } else {
            map.push(i);
            out.push(bytes[i]);
            i += 1;
        }
    }
    map.push(input.len());
    let lowered = String::from_utf8(out).map_err(|e| e.to_string())?;
    let mut root = parse(&lowered, &holes)?;
    let mut nodes = Vec::new();
    root.walk(&mut nodes);
    const ALLOWED: &[&str] = &[
        "module",
        "block",
        "function_definition",
        "expression_statement",
        "assignment",
        "call",
        "argument_list",
        "keyword_argument",
        "attribute",
        "identifier",
        "parameters",
        "integer",
        "float",
        "true",
        "false",
        "none",
        "string",
        "string_start",
        "string_end",
        "string_content",
        "binary_operator",
        "parenthesized_expression",
    ];
    for n in nodes.iter().filter(|n| n.named) {
        if !ALLOWED.contains(&n.kind.as_str()) {
            return Err(format!("unsupported pattern form: {}", n.kind));
        }
        if n.kind == "string" && plain_string(&n.text).is_none() {
            return Err(
                "unsupported literal form: prototype patterns admit only plain, non-escaped string literals"
                    .into(),
            );
        }
    }
    fn remap(n: &mut Syn, map: &[usize]) {
        n.span = Span {
            start: map[n.span.start],
            end: map[n.span.end],
        };
        for c in &mut n.children {
            remap(c, map);
        }
    }
    remap(&mut root, &map);
    Ok(root)
}
