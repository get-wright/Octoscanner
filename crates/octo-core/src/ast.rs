use crate::completeness::IncompleteCode;
use crate::ids::{AstNodeId, FileId, LanguageId};
use crate::span::{ByteSpan, ExpansionTable, OriginSpan, SpanMap};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::sync::Arc;

/// Compact `Copy` hole classification stored directly inside `NormalizedAst` pattern nodes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum HoleKind {
    Metavariable,
    Ellipsis,
    StatementEllipsis,
    ParameterEllipsis,
    ArgumentEllipsis,
}

/// Typed literal subtype discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum LiteralKind {
    String,
    Number,
    Bool,
    None,
    Ellipsis,
}

/// Typed container subtype discriminator so `[x]`, `(x,)`, `{x}`, and `{k: v}` never conflate.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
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
    Other,
}

/// Typed control-jump subtype discriminator so `pass`, `break`, and `continue` never conflate.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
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
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum LoopKind {
    For,
    While,
    DoWhile,
}

/// Typed conditional / comprehension clause discriminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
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
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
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
}

/// Language-agnostic structural AST node kind (Public IR Seam #1 per ADR 0004).
///
/// Grammar-specific tree-sitter node kinds and `u16` IDs never appear here.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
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
    /// Optional macro expansion provenance table referenced by [`OriginSpan::expansion`].
    pub expansions: Option<Arc<ExpansionTable>>,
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
            expansions: None,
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

    /// Returns the number of nodes in the arena.
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns whether the arena contains zero nodes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}
