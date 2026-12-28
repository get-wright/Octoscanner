use crate::completeness::IncompleteCode;
use crate::ids::{AstNodeId, FileId, LanguageId};
use crate::names::ImportedNames;
use crate::span::{ByteSpan, OriginSpan, SpanMap};
use std::borrow::Cow;
use std::ops::Range;
use std::sync::Arc;

/// Compact `Copy` hole classification stored directly inside `NormalizedAst` pattern nodes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum HoleKind {
    Metavariable,
    Ellipsis,
    StatementEllipsis,
    ParameterEllipsis,
    ArgumentEllipsis,
    /// A string literal holding a whole metavariable (`"$KEY"`): binds the string's content.
    StringContent,
}

/// Typed literal subtype discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum LiteralKind {
    String,
    Number,
    Bool,
    None,
    Ellipsis,
}

/// Typed container subtype discriminator so `[x]`, `(x,)`, `{x}`, and `{k: v}` never conflate.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum ContainerKind {
    List,
    Tuple,
    Dict,
    Set,
    Pair,
    AsPattern,
    AsTarget,
    ListSplat,
    DictSplat,
    TypeAssertion,
    DeclPointer,
    DeclArray,
    DeclFn,
    DeclParen,
    StructField,
    /// A Go pointer, slice, array, map, channel or function type. Only punctuation and keywords
    /// tell these apart, which leave no node. Other types, such as `p.T`, `G[T]` and `struct{}`,
    /// are `Other`.
    PunctuatedType(TypeForm),
    Other,
}

/// The form of a punctuated type: `*T`, `[]T` and `chan T` all have the one child `T`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum TypeForm {
    Pointer,
    Slice,
    Array,
    Map,
    Channel,
    ReceiveChannel,
    SendChannel,
    Function,
}

/// Typed control-jump subtype discriminator so `pass`, `break`, and `continue` never conflate.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum JumpKind {
    Pass,
    Break,
    Continue,
    Global,
    Nonlocal,
    Fallthrough,
    Goto,
}

/// Typed loop subtype discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum LoopKind {
    For,
    While,
    DoWhile,
}

/// Typed conditional / comprehension clause discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum ClauseKind {
    Else,
    Elif,
    ForIn,
    IfFilter,
    Case,
    Default,
    Range,
}

/// Compact typed subtype/role discriminator replacing raw `u16` magic constants on [`AstNode`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum AstNodeDetail {
    #[default]
    None,
    Literal(LiteralKind),
    Container(ContainerKind),
    Jump(JumpKind),
    Loop(LoopKind),
    Clause(ClauseKind),
    Decorator,
    VarDecl,
    Spawn,
    /// Of an `Opaque`: Go's `c <- v`.
    Send,
    /// Of a `Switch`: Go's `select`, which waits for channels.
    Select,
}

/// Language-agnostic structural AST node kind (Public IR Seam #1 per ADR 0004).
///
/// Grammar-specific tree-sitter node kinds and `u16` IDs never appear here.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum AstNodeKind {
    Module,
    Block,
    FunctionDef,
    Parameters,
    Parameter,
    ClassDef,
    Decorated,
    Call,
    KeywordArg,
    Attribute,
    Subscript,
    Slice,
    Assign,
    AugAssign,
    Return,
    Raise,
    Assert,
    Delete,
    ControlJump,
    If,
    Else,
    Switch,
    Case,
    Defer,
    LabeledStmt,
    Declaration,
    /// Surface syntax that is ambiguous between a type conversion and a call without types
    /// (e.g., Go `T(x)` or generic call `G[T](x)`), resolved once symbols are available.
    AmbiguousCallOrCast,
    /// Surface syntax that is ambiguous between a function prototype declaration and a
    /// constructor invocation (e.g., C++ `Widget w(src);`), resolved against known project
    /// type names in scope before IL/CFG lowering.
    AmbiguousDeclOrCtor,
    Loop,
    Label,
    Goto,
    Cast,
    PreprocDirective,
    Try,
    Except,
    Finally,
    With,
    Import,
    ExprStmt,
    BinaryOp,
    UnaryOp,
    Compare,
    BoolOp,
    /// Leaf operator token preserving every operator inside chained comparisons (e.g., `a < b < c`).
    Operator,
    Conditional,
    NamedExpr,
    Await,
    Yield,
    Lambda,
    Comprehension,
    FormatString,
    FormatInterpolation,
    Identifier,
    Literal,
    Container,
    /// Placeholder inside a parsed rule pattern AST; `index` indexes `ParsedPattern::holes`.
    Hole {
        kind: HoleKind,
        index: u32,
    },
    /// Unmodeled construct or syntax error preserving child traversal and emitting completeness.
    Opaque(IncompleteCode),
}

impl AstNodeKind {
    /// Returns whether this node represents a statement-containing block scope.
    pub const fn is_block_scope(self) -> bool {
        matches!(self, Self::Module | Self::Block)
    }
}

/// Compact arena node referencing immutable `NormalizedAst::text` solely via `ByteSpan`.
///
/// Zero per-node `String` allocations and zero `tree-sitter` types.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct AstNode {
    pub kind: AstNodeKind,
    pub span: ByteSpan,
    pub parent: Option<AstNodeId>,
    pub child_start: u32,
    pub child_len: u32,
    /// Optional compact secondary span (e.g., operator token span inside `BinaryOp`/`UnaryOp`/`AugAssign`/`BoolOp`).
    pub op_span: ByteSpan,
    /// Typed language-agnostic role/subtype discriminator.
    pub detail: AstNodeDetail,
    /// What the grammar knows about the name here, where it is no value.
    pub name: NameKind,
}

/// What a name is, as far as the grammar says by the place it stands in. A name that is not
/// `Plain` stands for no value.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum NameKind {
    /// A value, or nothing that the lowerer knows better.
    #[default]
    Plain,
    Type,
    /// A field, a designator or the key of a struct literal.
    Member,
    /// A label, a package, a namespace or a name in an import.
    Place,
    /// The name of what is only declared: without a value, or with no part to have one.
    Declared,
}

impl AstNode {
    pub const fn new(
        kind: AstNodeKind,
        span: ByteSpan,
        parent: Option<AstNodeId>,
        child_start: u32,
        child_len: u32,
    ) -> Self {
        Self {
            kind,
            span,
            parent,
            child_start,
            child_len,
            op_span: ByteSpan::new(0, 0),
            detail: AstNodeDetail::None,
            name: NameKind::Plain,
        }
    }

    pub const fn child_range(&self) -> Range<usize> {
        let start = self.child_start as usize;
        let end = start + self.child_len as usize;
        start..end
    }
}

/// Immutable, `'static`, `Send + Sync`, `u32`-indexed flat AST arena (Public IR Seam #1).
///
/// Used identically for parsed source files and parsed rule patterns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedAst {
    pub file: FileId,
    pub language: LanguageId,
    pub text: Arc<str>,
    pub nodes: Vec<AstNode>,
    pub children: Vec<AstNodeId>,
    pub root: AstNodeId,
    /// Optional binary-searchable span mapping for bounded preprocessed views (C/C++).
    pub span_map: Option<Arc<SpanMap>>,
    /// What the names in the file mean according to its imports. Empty for a rule pattern.
    pub names: ImportedNames,
}

impl NormalizedAst {
    /// Creates a minimal empty module AST (useful for tests or empty files).
    pub fn empty(file: FileId, language: LanguageId, text: Arc<str>) -> Self {
        let len = text.len().min(u32::MAX as usize) as u32;
        let root_node = AstNode::new(AstNodeKind::Module, ByteSpan::new(0, len), None, 0, 0);
        Self {
            file,
            language,
            text,
            nodes: vec![root_node],
            children: Vec::new(),
            root: AstNodeId(0),
            span_map: None,
            names: ImportedNames::default(),
        }
    }

    /// Returns a node by ID.
    #[inline]
    pub fn node(&self, id: AstNodeId) -> &AstNode {
        &self.nodes[id.0 as usize]
    }

    /// Returns the direct child IDs of `id`.
    #[inline]
    pub fn child_ids(&self, id: AstNodeId) -> &[AstNodeId] {
        let range = self.node(id).child_range();
        &self.children[range]
    }

    /// Slices the immutable source text for `span`, returning `""` if out of bounds.
    #[inline]
    pub fn slice(&self, span: ByteSpan) -> &str {
        let start = span.start as usize;
        let end = span.end as usize;
        if start <= end && end <= self.text.len() {
            &self.text[start..end]
        } else {
            ""
        }
    }

    /// Returns the source slice covered by `id`.
    #[inline]
    pub fn node_text(&self, id: AstNodeId) -> &str {
        self.slice(self.node(id).span)
    }

    /// Returns the operator token slice for `id`, if recorded.
    #[inline]
    pub fn op_text(&self, id: AstNodeId) -> &str {
        self.slice(self.node(id).op_span)
    }

    /// Resolves any byte span in `self.text` back to its original [`OriginSpan`].
    ///
    /// Zero overhead identity mapping when `self.span_map` is `None` (Python/Go/original views).
    #[inline]
    pub fn resolve_origin(&self, span: ByteSpan) -> OriginSpan {
        match &self.span_map {
            Some(map) => map.resolve_span(span, self.file),
            None => OriginSpan::direct(self.file, span),
        }
    }

    /// Returns the original [`OriginSpan`] for `id`.
    #[inline]
    pub fn origin_span(&self, id: AstNodeId) -> OriginSpan {
        self.resolve_origin(self.node(id).span)
    }
}

/// One quoted part of a string literal token; implicit concatenation yields several.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringPart<'a> {
    /// Letters before the opening quote (`rb`, `L`, `u8`, `R`), or empty.
    pub prefix: &'a str,
    /// Text between the quotes, with Python's simple escapes resolved.
    pub body: Cow<'a, str>,
}

/// Splits a string literal token into its quoted parts.
///
/// Returns `None` for anything that is not entirely a string literal, including C, C++ and Go
/// character literals.
pub fn string_literal_parts(language: LanguageId, text: &str) -> Option<Vec<StringPart<'_>>> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    let mut parts = Vec::new();
    loop {
        pos = skip_trivia(language, text, pos);
        if pos >= bytes.len() {
            break;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_alphanumeric() {
            pos += 1;
        }
        let prefix = &text[start..pos];
        let quote = *bytes.get(pos)?;
        let python = language == LanguageId::Python;
        let body = if quote == b'"' && language == LanguageId::Cpp && prefix.ends_with('R') {
            let open = pos + 1 + text[pos + 1..].find('(')?;
            let close = format!("){}\"", &text[pos + 1..open]);
            let end = open + 1 + text[open + 1..].find(&close)?;
            pos = end + close.len();
            Cow::Borrowed(&text[open + 1..end])
        } else if quote == b'"'
            || (python && quote == b'\'')
            || (language == LanguageId::Go && quote == b'`')
        {
            let width = if python && bytes[pos..].starts_with(&[quote; 3]) {
                3
            } else {
                1
            };
            let body_start = pos + width;
            let mut end = body_start;
            loop {
                if bytes.get(end..end + width)?.iter().all(|&b| b == quote) {
                    break;
                }
                end += if bytes[end] == b'\\' && quote != b'`' {
                    2
                } else {
                    1
                };
            }
            pos = end + width;
            let raw = text.get(body_start..end)?;
            if python && !prefix.contains(['r', 'R']) && raw.contains('\\') {
                Cow::Owned(unescape_python(raw))
            } else {
                Cow::Borrowed(raw)
            }
        } else {
            return None;
        };
        parts.push(StringPart { prefix, body });
    }
    (!parts.is_empty()).then_some(parts)
}

fn skip_trivia(language: LanguageId, text: &str, mut pos: usize) -> usize {
    loop {
        let rest = &text[pos..];
        let trimmed = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
        pos += rest.len() - trimmed.len();
        let line_comment = if language == LanguageId::Python {
            "#"
        } else {
            "//"
        };
        if trimmed.starts_with(line_comment) {
            pos += trimmed.find('\n').unwrap_or(trimmed.len());
        } else if language != LanguageId::Python && trimmed.starts_with("/*") {
            pos += trimmed.find("*/").map_or(trimmed.len(), |i| i + 2);
        } else {
            return pos;
        }
    }
}

fn unescape_python(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\n') => {}
            Some(e @ ('\\' | '\'' | '"')) => out.push(e),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn concat_bodies<'a>(parts: &'a [StringPart<'_>]) -> Cow<'a, str> {
    match parts {
        [one] => Cow::Borrowed(one.body.as_ref()),
        _ => Cow::Owned(parts.iter().map(|p| p.body.as_ref()).collect()),
    }
}

fn is_f_prefix(prefix: &str) -> bool {
    prefix.contains(['f', 'F'])
}

/// Whether the literal written in a rule matches a literal in the code, as in Semgrep 1.178.0.
///
/// `"..."` stands for any string. Quote style is irrelevant; a prefix written in the rule must be
/// present in the code, except in C and C++ where string prefixes are ignored.
pub fn literal_matches(language: LanguageId, pattern: &str, source: &str) -> bool {
    let (pattern, source) = (pattern.trim(), source.trim());
    let Some(wanted) = string_literal_parts(language, pattern) else {
        return pattern == source;
    };
    let c_like = matches!(language, LanguageId::C | LanguageId::Cpp);
    let any_string = |p: &StringPart<'_>| p.body == "..." && (c_like || p.prefix.is_empty());
    let found = string_literal_parts(language, source);
    let Some(found) = found else {
        // A C concatenation through a macro (`"a" PRIx64`) is still a string.
        let unprefixed = source.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
        return wanted.len() == 1 && any_string(&wanted[0]) && !unprefixed.starts_with('\'');
    };
    let part_matches = |p: &StringPart<'_>, parts: &[StringPart<'_>]| {
        if any_string(p) {
            return true;
        }
        if language == LanguageId::Cpp {
            // A raw string only equals a raw string.
            if p.prefix.ends_with('R') != parts.iter().any(|s| s.prefix.ends_with('R')) {
                return false;
            }
        } else if !c_like && !p.prefix.is_empty() {
            if p.body == "..." && is_f_prefix(p.prefix) {
                return parts.iter().any(|s| is_f_prefix(s.prefix));
            }
            if parts[0].prefix != p.prefix {
                return false;
            }
            if p.body == "..." {
                return true;
            }
        }
        p.body == concat_bodies(parts)
    };
    match wanted.as_slice() {
        [one] => part_matches(one, &found),
        several => {
            several.len() == found.len()
                && several
                    .iter()
                    .zip(&found)
                    .all(|(p, s)| part_matches(p, std::slice::from_ref(s)))
        }
    }
}

/// Whether two literals in the code are the same value, for metavariable unification.
pub fn literal_equal(language: LanguageId, a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    match (
        string_literal_parts(language, a),
        string_literal_parts(language, b),
    ) {
        (Some(x), Some(y)) => x[0].prefix == y[0].prefix && concat_bodies(&x) == concat_bodies(&y),
        _ => a == b,
    }
}
