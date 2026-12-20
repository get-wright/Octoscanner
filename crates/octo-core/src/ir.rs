//! Public IR Seam #2 per ADR 0004: immutable `FileSymbols` side-table overlay
//! and per-callable `FunctionCfg` of linearized 3-address-code `IlInstr`s.

use crate::completeness::{IncompleteCode, IncompleteSiteKey};
use crate::ids::{
    AstNodeId, BasicBlockId, CallableId, FileId, IlNodeId, RuleId, ScopeId, SymbolId, TempId,
};
use crate::rule::TaintClauseKind;
use crate::span::{ByteSpan, OriginSpan};
use rustc_hash::FxHashMap;

/// Resolved lexical symbol metadata stored inside [`FileSymbols`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SymbolInfo {
    pub id: SymbolId,
    pub name: String,
    pub scope: ScopeId,
    pub is_param: bool,
    pub is_global: bool,
    pub def_span: ByteSpan,
}

/// Lexical scope metadata inside [`FileSymbols`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeInfo {
    pub id: ScopeId,
    pub parent: Option<ScopeId>,
    pub is_module: bool,
    pub callable: Option<CallableId>,
}

/// Immutable side-table overlay mapping identifier `AstNodeId`s to resolved `SymbolId`s
/// (ADR 0004 — avoids cloning `NormalizedAst` into a separate `NamedAst` tree).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileSymbols {
    pub file: FileId,
    pub scopes: Vec<ScopeInfo>,
    pub symbols: Vec<SymbolInfo>,
    pub node_symbols: FxHashMap<AstNodeId, SymbolId>,
    pub callable_params: FxHashMap<CallableId, Vec<SymbolId>>,
}

impl FileSymbols {
    /// Looks up the symbol resolved for an identifier AST node.
    #[inline]
    pub fn symbol_for_node(&self, node: AstNodeId) -> Option<SymbolId> {
        self.node_symbols.get(&node).copied()
    }

    /// Returns symbol metadata by [`SymbolId`].
    #[inline]
    pub fn symbol(&self, id: SymbolId) -> &SymbolInfo {
        &self.symbols[id.0 as usize]
    }
}

/// Typed control-flow edge between basic blocks inside a [`FunctionCfg`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum EdgeKind {
    Normal,
    BranchTrue,
    BranchFalse,
    Exception,
    BackEdge,
}

/// Variable base for a 3-address l-value.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum VarBase {
    Local(SymbolId),
    Temp(TempId),
    Global(SymbolId),
}

/// Single field or container-level offset step on an [`Lval`].
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum LvalOffset {
    /// Named attribute/field access (e.g., `req.body`, `self.name`).
    Field(String),
    /// Dynamic subscript or container element access (container-level, not index-specific).
    DynamicIndex,
}

/// Explicit assignable location: base variable plus zero or more field/index offsets.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Lval {
    pub base: VarBase,
    pub offsets: Vec<LvalOffset>,
    pub origin_ast: Option<AstNodeId>,
    pub origin: OriginSpan,
}

impl Lval {
    pub fn local(sym: SymbolId, origin_ast: Option<AstNodeId>, origin: OriginSpan) -> Self {
        Self {
            base: VarBase::Local(sym),
            offsets: Vec::new(),
            origin_ast,
            origin,
        }
    }

    pub fn global(sym: SymbolId, origin_ast: Option<AstNodeId>, origin: OriginSpan) -> Self {
        Self {
            base: VarBase::Global(sym),
            offsets: Vec::new(),
            origin_ast,
            origin,
        }
    }

    pub fn temp(temp: TempId, origin_ast: Option<AstNodeId>, origin: OriginSpan) -> Self {
        Self {
            base: VarBase::Temp(temp),
            offsets: Vec::new(),
            origin_ast,
            origin,
        }
    }
}

/// Side-effect-free right-hand-side expression in 3-address IL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rval {
    pub origin_ast: Option<AstNodeId>,
    pub origin: OriginSpan,
    pub kind: RvalKind,
}

impl Rval {
    pub fn new(origin_ast: Option<AstNodeId>, origin: OriginSpan, kind: RvalKind) -> Self {
        Self {
            origin_ast,
            origin,
            kind,
        }
    }
}

/// Side-effect-free expression payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RvalKind {
    Var(Lval),
    Literal,
    Unary(Box<Rval>),
    Binary(Box<Rval>, Box<Rval>),
    Container(Vec<Rval>),
    Format(Vec<Rval>),
}

/// Call target inside [`IlInstrKind::Call`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallTarget {
    /// Direct function/method name (e.g., `eval`, `subprocess.Popen`, `re.sub`).
    Direct {
        name: String,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
    },
    /// Dynamically computed callee expression.
    Dynamic(Rval),
}

/// Linearized 3-address instruction payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IlInstrKind {
    Assign {
        dst: Lval,
        src: Rval,
    },
    Call {
        dst: Option<Lval>,
        callee: CallTarget,
        receiver: Option<Rval>,
        args: Vec<Rval>,
        kwargs: Vec<(String, Rval)>,
    },
    Opaque {
        code: IncompleteCode,
        inputs: Vec<Rval>,
        dst: Option<Lval>,
    },
}

/// Single linearized 3-address IL instruction carrying source provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IlInstr {
    pub id: IlNodeId,
    pub origin_ast: Option<AstNodeId>,
    pub origin: OriginSpan,
    /// True when this instruction represents a user-visible statement/binding step for collapsed traces.
    pub is_statement_step: bool,
    /// True when generated synthetically during desugaring (excluded from `exact: true` spec binding).
    pub is_synthetic: bool,
    pub kind: IlInstrKind,
}

/// Block terminator expression/transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Terminator {
    Goto(BasicBlockId),
    Branch {
        cond: Rval,
        then_bb: BasicBlockId,
        else_bb: BasicBlockId,
    },
    Return(Option<Rval>),
    Throw(Option<Rval>),
    Unreachable,
}

/// Single basic block inside a [`FunctionCfg`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    pub id: BasicBlockId,
    pub instrs: Vec<IlInstr>,
    pub terminator: Terminator,
}

/// Per-callable control-flow graph of linearized 3-address `IlInstr`s (Public IR Seam #2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionCfg {
    pub callable: CallableId,
    pub file: FileId,
    pub name: Option<String>,
    pub origin: OriginSpan,
    pub origin_ast: Option<AstNodeId>,
    pub params: Vec<SymbolId>,
    pub entry: BasicBlockId,
    pub exit: BasicBlockId,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    pub temp_count: u32,
    /// Precomputed backward temporary liveness bitsets indexed by `BasicBlockId`.
    pub live_out: Vec<Vec<u64>>,
    /// Locally resolved indirect function-pointer / struct-field call targets per `IlNodeId`.
    pub indirect_call_targets: std::collections::BTreeMap<IlNodeId, Vec<String>>,
}

impl FunctionCfg {
    /// Returns a basic block by ID.
    #[inline]
    pub fn block(&self, id: BasicBlockId) -> &BasicBlock {
        &self.blocks[id.0 as usize]
    }

    /// Remaps `OriginSpan.file` inside this CFG (for `#include`d header provenance) to
    /// canonical project [`FileId`]s while preserving `self.file` as the owning TU [`FileId`].
    pub fn remap_origin_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        self.origin.file = map_file(self.origin.file);
        for bb in &mut self.blocks {
            for instr in &mut bb.instrs {
                instr.origin.file = map_file(instr.origin.file);
                match &mut instr.kind {
                    IlInstrKind::Assign { dst, src } => {
                        dst.origin.file = map_file(dst.origin.file);
                        remap_rval_files(src, &map_file);
                    }
                    IlInstrKind::Call {
                        dst,
                        callee,
                        receiver,
                        args,
                        kwargs,
                    } => {
                        if let Some(d) = dst {
                            d.origin.file = map_file(d.origin.file);
                        }
                        match callee {
                            CallTarget::Direct { origin, .. } => {
                                origin.file = map_file(origin.file);
                            }
                            CallTarget::Dynamic(rv) => remap_rval_files(rv, &map_file),
                        }
                        if let Some(r) = receiver {
                            remap_rval_files(r, &map_file);
                        }
                        for a in args {
                            remap_rval_files(a, &map_file);
                        }
                        for (_, v) in kwargs {
                            remap_rval_files(v, &map_file);
                        }
                    }
                    IlInstrKind::Opaque { inputs, dst, .. } => {
                        for inp in inputs {
                            remap_rval_files(inp, &map_file);
                        }
                        if let Some(d) = dst {
                            d.origin.file = map_file(d.origin.file);
                        }
                    }
                }
            }
            match &mut bb.terminator {
                Terminator::Branch { cond, .. }
                | Terminator::Return(Some(cond))
                | Terminator::Throw(Some(cond)) => remap_rval_files(cond, &map_file),
                _ => {}
            }
        }
    }
}

fn remap_rval_files(rv: &mut Rval, map_file: &impl Fn(FileId) -> FileId) {
    rv.origin.file = map_file(rv.origin.file);
    match &mut rv.kind {
        RvalKind::Var(lv) => lv.origin.file = map_file(lv.origin.file),
        RvalKind::Literal => {}
        RvalKind::Unary(inner) => remap_rval_files(inner, map_file),
        RvalKind::Binary(l, r) => {
            remap_rval_files(l, map_file);
            remap_rval_files(r, map_file);
        }
        RvalKind::Container(items) | RvalKind::Format(items) => {
            for item in items {
                remap_rval_files(item, map_file);
            }
        }
    }
}

/// Output of lowering one file's module top-level and function bodies into CFGs.
#[derive(Clone, Debug, Default)]
pub struct FileCfgs {
    pub file: FileId,
    pub symbols: FileSymbols,
    pub cfgs: Vec<FunctionCfg>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

/// Focused sub-target produced by `focus-metavariable`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FocusTarget {
    pub node: AstNodeId,
    pub span: ByteSpan,
}

/// Raw taint specification match emitted by `octo-match` for a `mode: taint` rule.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct RawSpecMatch {
    pub rule_id: RuleId,
    pub role: TaintClauseKind,
    pub exact: bool,
    pub ast_node: AstNodeId,
    pub match_span: ByteSpan,
    pub focus: Option<FocusTarget>,
    pub report_span: ByteSpan,
}

/// Argument constraint for a direct-call sink hint used to match indirect function-pointer calls.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum IndirectArgConstraint {
    Any,
    Literal(String),
}

/// Extracted direct-call pattern constraint (`callee(arg0, ...)`).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct DirectCallPatternSpec {
    pub callee_name: String,
    pub args: Vec<IndirectArgConstraint>,
    pub has_arg_ellipsis: bool,
}

/// Extracted direct-call sink hint allowing local function-pointer bindings (e.g. C `fn = system; fn(x)`)
/// to match direct-call sink patterns such as `popen($CMD, "r")` without rewriting original ASTs.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct IndirectSinkHint {
    pub rule_id: RuleId,
    pub call: DirectCallPatternSpec,
    pub focus_arg_index: Option<usize>,
    pub exact: bool,
    pub excluded_calls: Vec<DirectCallPatternSpec>,
    /// When `true`, `inside_spans` must contain the call site (derived from `pattern-inside` clauses).
    pub requires_inside: bool,
    pub inside_spans: Vec<ByteSpan>,
}
