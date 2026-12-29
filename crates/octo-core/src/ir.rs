//! Public IR Seam #2 per ADR 0004: immutable `FileSymbols` side-table overlay
//! and per-callable `FunctionCfg` of linearized 3-address-code `IlInstr`s.

use crate::completeness::{IncompleteCode, IncompleteSiteKey};
use crate::ids::{
    AstNodeId, BasicBlockId, CallableId, FileId, IlNodeId, RuleId, ScopeId, SymbolId, TempId,
};
use crate::rule::TaintClauseKind;
use crate::span::{ByteSpan, OriginSpan};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

/// Resolved lexical symbol metadata stored inside [`FileSymbols`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SymbolInfo {
    pub name: String,
    pub scope: ScopeId,
    pub is_global: bool,
    pub def_span: ByteSpan,
}

/// Lexical scope metadata inside [`FileSymbols`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeInfo {
    pub parent: Option<ScopeId>,
    pub is_module: bool,
    pub callable: Option<CallableId>,
}

/// Immutable side-table overlay mapping identifier `AstNodeId`s to resolved `SymbolId`s
/// (ADR 0004 — avoids cloning `NormalizedAst` into a separate `NamedAst` tree).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileSymbols {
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
    /// One or more of these steps in any order, for a path a loop or recursion walks. Only the
    /// taint solver's parameter paths contain it, never lowered code.
    Repeat(Box<[LvalOffset]>),
}

/// No supported language allows this in a field name.
const RESULT_NUMBER: char = '#';

impl LvalOffset {
    /// The step from what a call returns to result `idx`, if the function has several.
    pub fn result(idx: usize) -> Self {
        Self::Field(format!("{RESULT_NUMBER}{idx}"))
    }
}

/// Whether `field` is the name of a [`LvalOffset::result`].
pub fn is_result_number(field: &str) -> bool {
    field.starts_with(RESULT_NUMBER)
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

impl Rval {
    /// The expressions that this one is made of.
    pub fn parts(&self) -> impl Iterator<Item = &Rval> {
        let (two, many): ([Option<&Rval>; 2], &[Rval]) = match &self.kind {
            RvalKind::Var(_) | RvalKind::Literal => ([None, None], &[]),
            RvalKind::Unary(inner) => ([Some(inner), None], &[]),
            RvalKind::Binary(l, r) => ([Some(l), Some(r)], &[]),
            RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
                ([None, None], items)
            }
        };
        two.into_iter().flatten().chain(many)
    }

    /// Calls `visit` with every variable read in the expression.
    pub fn for_each_var<'a>(&'a self, visit: &mut impl FnMut(&'a Rval, &'a Lval)) {
        match &self.kind {
            RvalKind::Var(lval) => visit(self, lval),
            RvalKind::Literal => {}
            RvalKind::Unary(inner) => inner.for_each_var(visit),
            RvalKind::Binary(left, right) => {
                left.for_each_var(visit);
                right.for_each_var(visit);
            }
            RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
                items.iter().for_each(|item| item.for_each_var(visit));
            }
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
    /// What a function with several results returns, each apart from the others.
    /// [`LvalOffset::result`] reads one of them.
    Results(Vec<Rval>),
}

/// Keyword name marking a call with `*`/`**` argument unpacking. Its value is a literal: the
/// unpacked expressions stay in [`CallInstr::args`].
pub const UNPACKED_ARGS_MARKER: &str = "*";

/// Like [`UNPACKED_ARGS_MARKER`], for `xs...` of C++ and Go: one for each in the call. It only says
/// that the number of arguments is not the number written.
pub const PACK_MARKER: &str = "...";

/// Call target inside [`CallInstr`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallTarget {
    /// Direct function/method name (e.g., `eval`, `subprocess.Popen`, `re.sub`).
    ///
    /// A Go function of an imported package is named by the quoted import path, as in
    /// `"net/http".Get`, whatever the file calls the package.
    Direct {
        name: String,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
    },
    /// Dynamically computed callee expression.
    Dynamic(Box<Rval>),
    /// Creates the inner function defined at this node: the result is the function's value. What
    /// [`Nesting::runs`] says about the instruction is what may run at any time from here on.
    /// Without a result, a call before it created the function and has already run it.
    Inner {
        func: AstNodeId,
        /// Whether something may run the function that does not show in the lowered code.
        escapes: bool,
    },
}

/// `name` without the `::` and `std::` that C++ may write before it.
pub fn without_std_prefix(name: &str) -> &str {
    let name = name.trim_start_matches("::");
    name.strip_prefix("std::").unwrap_or(name)
}

impl IlInstrKind {
    /// Creates the inner function defined at `func` and stores it in `dst`. See
    /// [`CallTarget::Inner`].
    pub fn inner_function(dst: Lval, func: AstNodeId, escapes: bool) -> Self {
        Self::Call(Box::new(CallInstr {
            dst: Some(dst),
            callee: CallTarget::Inner { func, escapes },
            receiver: None,
            args: Vec::new(),
            kwargs: Vec::new(),
        }))
    }

    /// Visits every variable this reads, with the `Rval` that reads it.
    pub fn for_each_read<'a>(&'a self, visit: &mut impl FnMut(&'a Rval, &'a Lval)) {
        match self {
            Self::Assign { src, .. } => src.for_each_var(visit),
            Self::Call(call) => {
                if let CallTarget::Dynamic(rv) = &call.callee {
                    rv.for_each_var(visit);
                }
                let kwargs = call.kwargs.iter().map(|(_, v)| v);
                for rv in call.receiver.iter().chain(&call.args).chain(kwargs) {
                    rv.for_each_var(visit);
                }
            }
            Self::Opaque { inputs, .. } => inputs.iter().for_each(|rv| rv.for_each_var(visit)),
        }
    }
}

/// Heap-boxed payload of [`IlInstrKind::Call`] to keep [`IlInstr`] compact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallInstr {
    pub dst: Option<Lval>,
    pub callee: CallTarget,
    pub receiver: Option<Rval>,
    pub args: Vec<Rval>,
    pub kwargs: Vec<(String, Rval)>,
}

impl CallInstr {
    /// How many of the arguments are a C++ pack, `xs...`.
    pub fn packs(&self) -> usize {
        let marks = self.kwargs.iter().filter(|(name, _)| name == PACK_MARKER);
        marks.count()
    }

    /// Whether the call unpacks arguments, as `*xs` and `**kw` of Python do.
    pub fn unpacks_arguments(&self) -> bool {
        let mut names = self.kwargs.iter().map(|(name, _)| name);
        names.any(|name| name == UNPACKED_ARGS_MARKER)
    }

    /// Whether `input` may stand for several arguments: `*xs`, `**kw` or `xs...`. Which argument
    /// of a Python call is unpacked is not kept, so each may be.
    pub fn may_be_unpacked(&self, input: Input) -> bool {
        let is_last = |at| at + 1 == self.args.len();
        self.unpacks_arguments()
            || self.packs() > 0 && matches!(input, Input::Arg(at) if is_last(at))
    }
}

/// One value a call passes, by its place in the [`CallInstr`].
#[derive(Copy, Clone, Debug)]
pub enum Input {
    Receiver,
    Arg(usize),
    Kwarg(usize),
}

impl Input {
    pub fn rval(self, call: &CallInstr) -> Option<&Rval> {
        match self {
            Self::Receiver => call.receiver.as_ref(),
            Self::Arg(i) => call.args.get(i),
            Self::Kwarg(i) => call.kwargs.get(i).map(|(_, value)| value),
        }
    }
}

/// The base buffer of a variable, of a cast or address-of expression, or of pointer arithmetic
/// (`buf + offset`, `(char *)(buf + len)`).
pub fn extract_buffer_lval(rv: &Rval) -> Option<Lval> {
    match &rv.kind {
        RvalKind::Var(lv) => Some(lv.clone()),
        RvalKind::Unary(inner) => extract_buffer_lval(inner),
        RvalKind::Binary(lhs, _) => extract_buffer_lval(lhs),
        _ => None,
    }
}

/// Linearized 3-address instruction payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IlInstrKind {
    Assign {
        dst: Lval,
        src: Rval,
    },
    Call(Box<CallInstr>),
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
        cond: Box<Rval>,
        then_bb: BasicBlockId,
        else_bb: BasicBlockId,
    },
    Return(Option<Box<Rval>>),
    Throw(Option<Box<Rval>>),
    Unreachable,
}

/// Single basic block inside a [`FunctionCfg`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    pub id: BasicBlockId,
    pub instrs: Vec<IlInstr>,
    pub terminator: Terminator,
}

/// What imports say about the object `a` of a call `a.f(x)` of Python. An entry for a method is
/// found by the name `f` alone, and a module may have a function of that name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ImportedReceiver {
    /// Only a module, as `np` after `import numpy as np`. A function in it is called, so no entry
    /// of a method applies.
    Module,
    /// A module or an object, as after `from a import b`. The entry of `f` says what is stored in
    /// the object, and the result is guessed, as for a function.
    ModuleOrObject,
}

/// See [`FunctionCfg::second_names`].
pub type SecondNames = BTreeMap<VarBase, BTreeSet<VarBase>>;

/// A library call resolved from imports or the type of its receiver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LibraryName {
    Imported(Box<str>),
    Method(Box<LibraryMethod>),
}

/// Keep a method distinct from a function in a submodule of the same name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LibraryMethod {
    pub package: Box<str>,
    pub name: Box<str>,
    /// The packages whose non-overriding `returns` entries establish the receiver type.
    pub factories: Vec<Box<str>>,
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
    /// Where each of `params` is declared, so a source can match the parameter itself.
    pub param_spans: Vec<ByteSpan>,
    pub entry: BasicBlockId,
    pub exit: BasicBlockId,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    /// Number of `u64` words per basic block in the flattened [`Self::live_out`] bitset.
    pub live_out_words: usize,
    /// Flattened backward temporary liveness bitsets (`blocks.len() * live_out_words` entries).
    pub live_out: Vec<u64>,
    /// Locally resolved indirect function-pointer / struct-field call targets per `IlNodeId`.
    pub indirect_call_targets: std::collections::BTreeMap<IlNodeId, Vec<String>>,
    /// What calls surely call by their full names, by the node of the callee, where the name of the
    /// call does not say it: for imports, and for methods of a known library type. Read it
    /// with [`Self::full_name`].
    pub full_names: std::collections::BTreeMap<AstNodeId, LibraryName>,
    /// `chain node -> (base node, base span)` for every field, subscript and dereference read,
    /// so a spec matching a base expression still binds after the chain collapses into one [`Lval`].
    pub chain_bases: FxHashMap<AstNodeId, (AstNodeId, ByteSpan)>,
    /// The indexes of the elements that are read or written, by the node of the element: `i` of
    /// `t[i]`. An element is not tainted by its index, but a sink that reads it sees the index.
    pub indexes: FxHashMap<AstNodeId, Vec<Rval>>,
    /// The temporaries that hold a value for later, such as an argument of a Go `defer`. They are
    /// read without the indexes of the element that they were copied from: an index counts where the
    /// element is read, with its value there.
    pub staged: FxHashSet<TempId>,
    /// The chain nodes in [`Self::chain_bases`] whose value may have changed since the base was
    /// evaluated: a sanitizer that matches the base does not clean them.
    pub changed_since_base: FxHashSet<AstNodeId>,
    /// For a call, the other names of the places that it may write to, such as a pointer to `x` for
    /// `x`: what the call writes to a variable, it also writes to these.
    pub second_names: FxHashMap<IlNodeId, SecondNames>,
    /// For a call of Go, what the pointers may point to whose address it gets: `x` for `p` in
    /// `f(&p)` after `p := &x`. A function that [writes through both](Self::written_deeper) changes
    /// that.
    pub pointees: FxHashMap<IlNodeId, SecondNames>,
    /// Calls that have a [full name](Self::full_name), by their callees, in which at most one of
    /// the values written as arguments is not a literal.
    pub one_value_calls: FxHashSet<AstNodeId>,
    /// Call arguments of Go that are an address, `&x`, or a pointer that surely has the address of
    /// something that this callable made. A call that cannot be followed may write there.
    pub address_args: FxHashSet<AstNodeId>,
    /// The calls of Python `a.f(x)` and `a.b.f(x)` where an import binds `a`, each with what that
    /// says about the object of the call.
    pub imported_receivers: FxHashMap<IlNodeId, ImportedReceiver>,
    /// Symbols whose writes reach the caller when they are parameters: C++ reference parameters
    /// and pointers assigned through (`*p = v`).
    pub written_through: BTreeSet<SymbolId>,
    /// Symbols of Go that are written through two pointers, as in `**q = v` and `(*q).v = v`.
    pub written_deeper: BTreeSet<SymbolId>,
    /// Call arguments that name a whole value. A write that goes there and ends the value leaves
    /// nothing of the old one. In C and C++: an array, or a pointer that cannot have moved from
    /// where it first pointed. In Python and Go: a variable, or its address, passed to a call
    /// that has a full name and surely runs before what follows it.
    pub whole_args: FxHashSet<AstNodeId>,
    /// Variables of this callable that no flow is followed through, with the place that shows it:
    /// another callable in the file reads a module variable, or a pointer to the variable.
    pub unfollowed: BTreeMap<VarBase, ByteSpan>,
    /// Statements left out because control never reaches them, such as those after a `return`.
    /// The spans are those of the AST nodes.
    pub unreached: Vec<ByteSpan>,
    pub nesting: Nesting,
}

impl FunctionCfg {
    /// The package and the name of the function that `call` surely calls, as far as the file
    /// tells.
    pub fn full_name<'a>(&'a self, call: &'a CallInstr) -> Option<(&'a str, &'a str)> {
        let CallTarget::Direct {
            name, origin_ast, ..
        } = &call.callee
        else {
            return None;
        };
        // Go package calls carry their import path directly in the callee.
        let name = if name.starts_with('"') {
            name.as_str()
        } else {
            match self.full_names.get(&(*origin_ast)?)? {
                LibraryName::Imported(name) => name,
                LibraryName::Method(method) => return Some((&method.package, &method.name)),
            }
        };
        let (package, function) = name.rsplit_once('.')?;
        Some((package.trim_matches('"'), function))
    }

    /// The called package, then the factories whose return types depend on external code.
    pub fn library_packages<'a>(&'a self, call: &'a CallInstr) -> impl Iterator<Item = &'a str> {
        let package = self.full_name(call).map(|(package, _)| package);
        package
            .into_iter()
            .chain(self.factory_packages(call).iter().map(AsRef::as_ref))
    }

    fn factory_packages(&self, call: &CallInstr) -> &[Box<str>] {
        if let CallTarget::Direct {
            origin_ast: Some(id),
            ..
        } = &call.callee
            && let Some(LibraryName::Method(method)) = self.full_names.get(id)
        {
            return &method.factories;
        }
        &[]
    }
}

/// What links a callable to the functions around and inside it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Nesting {
    /// The variables of the functions around this one that it uses, or that an inner function
    /// uses which it creates or calls. They act as further parameters passed by reference
    /// ([`ParamRef::Captured`]), and go by the same [`SymbolId`] in every function of the file.
    pub captures: Vec<CapturedVar>,
    /// Those of `captures` that an inner function created elsewhere, which may run at any time,
    /// uses as well. It may see a value that is replaced before this function ends.
    pub shared: BTreeSet<SymbolId>,
    /// The inner functions of the file that a call may run.
    pub runs: BTreeMap<IlNodeId, Vec<CallableId>>,
    /// The variable a call by name goes through, if it is not known what that holds, or if the
    /// function in it captures variables that no longer exist where it is called. What the call
    /// returns comes from the value of the variable.
    pub called: BTreeMap<IlNodeId, SymbolId>,
    /// The copies that inner functions of this one capture and cannot change, each with what was
    /// copied. If such a function writes to one, the copy is a pointer, and what is written goes
    /// to the object that both point to.
    pub copied: BTreeMap<SymbolId, Lval>,
    /// Variables that may point to the same object as a variable of another function, from a place
    /// in the code on. What this function writes to the object after that is not followed.
    pub parted: BTreeMap<SymbolId, ByteSpan>,
    /// Whether what is passed to this function is expected in its result where the body gives it
    /// to unknown code: it is a function literal, or a Python function with `nonlocal` or `global`.
    pub returns_unfollowed: bool,
}

/// A parameter of a function: a declared one, or a variable it captures, which acts as one.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum ParamRef {
    /// By its place in [`FunctionCfg::params`].
    Declared(u32),
    /// By its place in [`Nesting::captures`].
    Captured(u32),
}

impl From<u32> for ParamRef {
    fn from(declared: u32) -> Self {
        Self::Declared(declared)
    }
}

/// A variable of an enclosing function.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedVar {
    pub symbol: SymbolId,
    pub name: String,
    /// Where the inner function first uses it.
    pub origin: OriginSpan,
}

impl IlInstr {
    /// Where the instruction puts its result.
    pub fn dst(&self) -> Option<&Lval> {
        match &self.kind {
            IlInstrKind::Assign { dst, .. } => Some(dst),
            IlInstrKind::Call(call) => call.dst.as_ref(),
            IlInstrKind::Opaque { dst, .. } => dst.as_ref(),
        }
    }
}

impl FunctionCfg {
    /// Returns a basic block by ID.
    #[inline]
    pub fn block(&self, id: BasicBlockId) -> &BasicBlock {
        &self.blocks[id.0 as usize]
    }

    /// Calls `visit` with every variable read in the function.
    pub fn for_each_read<'a>(&'a self, mut visit: impl FnMut(&'a Rval, &'a Lval)) {
        for bb in &self.blocks {
            for instr in &bb.instrs {
                instr.kind.for_each_read(&mut visit);
            }
            match &bb.terminator {
                Terminator::Branch { cond: rv, .. }
                | Terminator::Return(Some(rv))
                | Terminator::Throw(Some(rv)) => rv.for_each_var(&mut visit),
                _ => {}
            }
        }
        for index in self.indexes.values().flatten() {
            index.for_each_var(&mut visit);
        }
    }

    /// The indexes on the way to what `read` reads: `i` and `j` of `t[i].a[j]`.
    pub fn indexes_of(&self, read: &Rval) -> impl Iterator<Item = &Rval> {
        let is_staged = matches!(&read.kind, RvalKind::Var(Lval { base: VarBase::Temp(temp), offsets, .. })
            if offsets.is_empty() && self.staged.contains(temp));
        let from = read.origin_ast.filter(|_| !is_staged);
        let chain = std::iter::successors(from, |id| Some(self.chain_bases.get(id)?.0));
        chain.filter_map(|node| self.indexes.get(&node)).flatten()
    }

    /// The declared parameters and the captured variables.
    pub fn all_params(&self) -> impl Iterator<Item = (ParamRef, SymbolId)> {
        let declared = (0..)
            .map(ParamRef::Declared)
            .zip(self.params.iter().copied());
        let captured = self.nesting.captures.iter().map(|var| var.symbol);
        declared.chain((0..).map(ParamRef::Captured).zip(captured))
    }

    /// The parameter or captured variable that `var` is.
    pub fn param_of(&self, var: VarBase) -> Option<ParamRef> {
        let mut params = self.all_params();
        let found = params.find(|&(_, symbol)| VarBase::Local(symbol) == var);
        found.map(|(param, _)| param)
    }

    /// Returns the backward temporary liveness bitset for basic block index `bb_idx`,
    /// or `None` when no temporaries are tracked (`live_out_words == 0`) or out of bounds.
    #[inline]
    pub fn live_out_for_block(&self, bb_idx: usize) -> Option<&[u64]> {
        if self.live_out_words == 0 {
            return None;
        }
        let start = bb_idx.checked_mul(self.live_out_words)?;
        let end = start.checked_add(self.live_out_words)?;
        self.live_out.get(start..end)
    }

    /// Remaps `OriginSpan.file` inside this CFG (for `#include`d header provenance) to
    /// canonical project [`FileId`]s while preserving `self.file` as the owning TU [`FileId`].
    pub fn remap_origin_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        self.origin.file = map_file(self.origin.file);
        for var in &mut self.nesting.captures {
            var.origin.file = map_file(var.origin.file);
        }
        for place in self.nesting.copied.values_mut() {
            place.origin.file = map_file(place.origin.file);
        }
        for bb in &mut self.blocks {
            for instr in &mut bb.instrs {
                instr.origin.file = map_file(instr.origin.file);
                match &mut instr.kind {
                    IlInstrKind::Assign { dst, src } => {
                        dst.origin.file = map_file(dst.origin.file);
                        remap_rval_files(src, &map_file);
                    }
                    IlInstrKind::Call(call) => {
                        if let Some(d) = &mut call.dst {
                            d.origin.file = map_file(d.origin.file);
                        }
                        match &mut call.callee {
                            CallTarget::Direct { origin, .. } => {
                                origin.file = map_file(origin.file);
                            }
                            CallTarget::Dynamic(rv) => remap_rval_files(rv, &map_file),
                            CallTarget::Inner { .. } => {}
                        }
                        if let Some(r) = &mut call.receiver {
                            remap_rval_files(r, &map_file);
                        }
                        for a in &mut call.args {
                            remap_rval_files(a, &map_file);
                        }
                        for (_, v) in &mut call.kwargs {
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
        for index in self.indexes.values_mut().flatten() {
            remap_rval_files(index, &map_file);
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
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            for item in items {
                remap_rval_files(item, map_file);
            }
        }
    }
}

/// Output of lowering one file's module top-level and function bodies into CFGs.
#[derive(Clone, Debug, Default)]
pub struct FileCfgs {
    pub symbols: FileSymbols,
    pub cfgs: Vec<FunctionCfg>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl FileCfgs {
    /// Frees the lexical symbol side-table once index summary extraction has completed.
    /// `octo-taint` never reads `FileCfgs.symbols`.
    pub fn drop_symbols(&mut self) {
        self.symbols = FileSymbols::default();
    }

    /// Estimates owned heap memory usage of this [`FileCfgs`] for bounded cache eviction.
    pub fn estimated_heap_bytes(&self) -> usize {
        use std::mem::size_of;

        let mut bytes = size_of::<Self>();

        // FileSymbols heap allocations.
        bytes = bytes.saturating_add(
            self.symbols
                .scopes
                .capacity()
                .saturating_mul(size_of::<ScopeInfo>()),
        );
        bytes = bytes.saturating_add(
            self.symbols
                .symbols
                .capacity()
                .saturating_mul(size_of::<SymbolInfo>()),
        );
        for sym in &self.symbols.symbols {
            bytes = bytes.saturating_add(sym.name.capacity());
        }
        // FxHashMap table overhead (bucket + 1-byte ctrl slot) with conservative load factor.
        bytes = bytes.saturating_add(
            self.symbols
                .node_symbols
                .capacity()
                .saturating_mul(size_of::<(AstNodeId, SymbolId)>().saturating_add(1)),
        );
        bytes = bytes.saturating_add(
            self.symbols
                .callable_params
                .capacity()
                .saturating_mul(size_of::<(CallableId, Vec<SymbolId>)>().saturating_add(1)),
        );
        for params in self.symbols.callable_params.values() {
            bytes = bytes.saturating_add(params.capacity().saturating_mul(size_of::<SymbolId>()));
        }

        // FunctionCfg heap allocations.
        bytes = bytes.saturating_add(
            self.cfgs
                .capacity()
                .saturating_mul(size_of::<FunctionCfg>()),
        );
        for cfg in &self.cfgs {
            if let Some(name) = &cfg.name {
                bytes = bytes.saturating_add(name.capacity());
            }
            bytes =
                bytes.saturating_add(cfg.params.capacity().saturating_mul(size_of::<SymbolId>()));
            bytes = bytes.saturating_add(cfg.edges.capacity().saturating_mul(size_of::<(
                BasicBlockId,
                BasicBlockId,
                EdgeKind,
            )>()));
            bytes = bytes.saturating_add(cfg.live_out.capacity().saturating_mul(size_of::<u64>()));
            bytes = bytes.saturating_add(
                cfg.blocks
                    .capacity()
                    .saturating_mul(size_of::<BasicBlock>()),
            );
            for bb in &cfg.blocks {
                bytes =
                    bytes.saturating_add(bb.instrs.capacity().saturating_mul(size_of::<IlInstr>()));
                for instr in &bb.instrs {
                    bytes = bytes.saturating_add(il_instr_extra_heap_bytes(instr));
                }
                match &bb.terminator {
                    Terminator::Branch { cond, .. }
                    | Terminator::Return(Some(cond))
                    | Terminator::Throw(Some(cond)) => {
                        bytes = bytes
                            .saturating_add(size_of::<Rval>())
                            .saturating_add(rval_extra_heap_bytes(cond));
                    }
                    Terminator::Goto(_)
                    | Terminator::Return(None)
                    | Terminator::Throw(None)
                    | Terminator::Unreachable => {}
                }
            }
            bytes =
                bytes.saturating_add(cfg.chain_bases.capacity().saturating_mul(
                    size_of::<(AstNodeId, (AstNodeId, ByteSpan))>().saturating_add(1),
                ));
            for index in cfg.indexes.values().flatten() {
                bytes = bytes
                    .saturating_add(size_of::<(AstNodeId, Rval)>())
                    .saturating_add(rval_extra_heap_bytes(index));
            }
            bytes = bytes.saturating_add(
                (cfg.whole_args.capacity())
                    .saturating_add(cfg.address_args.capacity())
                    .saturating_add(cfg.one_value_calls.capacity())
                    .saturating_add(cfg.changed_since_base.capacity())
                    .saturating_add(cfg.staged.capacity())
                    .saturating_add(cfg.imported_receivers.capacity())
                    .saturating_mul(size_of::<AstNodeId>().saturating_add(1)),
            );
            let names = cfg.second_names.values().chain(cfg.pointees.values());
            for names in names.flat_map(BTreeMap::values) {
                bytes = bytes.saturating_add(names.len().saturating_mul(16).saturating_add(64));
            }
            let written = cfg.written_through.len() + cfg.written_deeper.len();
            bytes = bytes.saturating_add(written.saturating_mul(16));
            bytes = bytes.saturating_add(cfg.unfollowed.len().saturating_mul(32));
            for var in &cfg.nesting.captures {
                bytes = bytes
                    .saturating_add(size_of::<CapturedVar>())
                    .saturating_add(var.name.capacity());
            }
            bytes = bytes.saturating_add(cfg.nesting.runs.len().saturating_mul(64));
            bytes = bytes.saturating_add(cfg.nesting.called.len().saturating_mul(16));
            let copied = cfg.nesting.copied.len().saturating_mul(size_of::<Lval>());
            bytes = bytes.saturating_add(copied);
            bytes = bytes.saturating_add(cfg.nesting.parted.len().saturating_mul(16));
            bytes = bytes.saturating_add(
                cfg.unreached
                    .capacity()
                    .saturating_mul(size_of::<ByteSpan>()),
            );
            for name in cfg.full_names.values() {
                let size = match name {
                    LibraryName::Imported(name) => name.len(),
                    LibraryName::Method(m) => {
                        size_of::<LibraryMethod>()
                            + m.package.len()
                            + m.name.len()
                            + m.factories
                                .iter()
                                .map(|p| p.len() + size_of::<Box<str>>())
                                .sum::<usize>()
                    }
                };
                bytes = bytes.saturating_add(size.saturating_add(32));
            }
            // BTreeMap node overhead approximation (~64 B per entry plus key/value Vec).
            for targets in cfg.indirect_call_targets.values() {
                bytes = bytes
                    .saturating_add(64)
                    .saturating_add(targets.capacity().saturating_mul(size_of::<String>()));
                for t in targets {
                    bytes = bytes.saturating_add(t.capacity());
                }
            }
        }

        bytes.saturating_add(
            self.incomplete
                .capacity()
                .saturating_mul(size_of::<IncompleteSiteKey>()),
        )
    }
}

fn lval_extra_heap_bytes(lv: &Lval) -> usize {
    let mut bytes = lv
        .offsets
        .capacity()
        .saturating_mul(std::mem::size_of::<LvalOffset>());
    for off in &lv.offsets {
        if let LvalOffset::Field(name) = off {
            bytes = bytes.saturating_add(name.capacity());
        }
    }
    bytes
}

fn rval_extra_heap_bytes(rv: &Rval) -> usize {
    match &rv.kind {
        RvalKind::Var(lv) => lval_extra_heap_bytes(lv),
        RvalKind::Literal => 0,
        RvalKind::Unary(inner) => {
            std::mem::size_of::<Rval>().saturating_add(rval_extra_heap_bytes(inner))
        }
        RvalKind::Binary(l, r) => std::mem::size_of::<Rval>()
            .saturating_mul(2)
            .saturating_add(rval_extra_heap_bytes(l))
            .saturating_add(rval_extra_heap_bytes(r)),
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            let mut bytes = items.capacity().saturating_mul(std::mem::size_of::<Rval>());
            for item in items {
                bytes = bytes.saturating_add(rval_extra_heap_bytes(item));
            }
            bytes
        }
    }
}

fn il_instr_extra_heap_bytes(instr: &IlInstr) -> usize {
    use std::mem::size_of;

    match &instr.kind {
        IlInstrKind::Assign { dst, src } => {
            lval_extra_heap_bytes(dst).saturating_add(rval_extra_heap_bytes(src))
        }
        IlInstrKind::Call(call) => {
            let mut bytes = size_of::<CallInstr>();
            if let Some(d) = &call.dst {
                bytes = bytes.saturating_add(lval_extra_heap_bytes(d));
            }
            match &call.callee {
                CallTarget::Direct { name, .. } => bytes = bytes.saturating_add(name.capacity()),
                CallTarget::Dynamic(rv) => {
                    bytes = bytes
                        .saturating_add(size_of::<Rval>())
                        .saturating_add(rval_extra_heap_bytes(rv));
                }
                CallTarget::Inner { .. } => {}
            }
            if let Some(r) = &call.receiver {
                bytes = bytes.saturating_add(rval_extra_heap_bytes(r));
            }
            bytes = bytes.saturating_add(call.args.capacity().saturating_mul(size_of::<Rval>()));
            for a in &call.args {
                bytes = bytes.saturating_add(rval_extra_heap_bytes(a));
            }
            bytes = bytes.saturating_add(
                call.kwargs
                    .capacity()
                    .saturating_mul(size_of::<(String, Rval)>()),
            );
            for (k, v) in &call.kwargs {
                bytes = bytes
                    .saturating_add(k.capacity())
                    .saturating_add(rval_extra_heap_bytes(v));
            }
            bytes
        }
        IlInstrKind::Opaque { inputs, dst, .. } => {
            let mut bytes = inputs.capacity().saturating_mul(size_of::<Rval>());
            for inp in inputs {
                bytes = bytes.saturating_add(rval_extra_heap_bytes(inp));
            }
            if let Some(d) = dst {
                bytes = bytes.saturating_add(lval_extra_heap_bytes(d));
            }
            bytes
        }
    }
}

/// The part of a match that a clause is about: what `focus-metavariable` names, and for a sink also
/// the metavariable that stands for all of the match, as `$Y` with `pattern: $Y`.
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
    /// The code that the clause stands for: the focus, or else the whole match.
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
    pub excluded_calls: Vec<DirectCallPatternSpec>,
    /// When `true`, `inside_spans` must contain the call site (derived from `pattern-inside` clauses).
    pub requires_inside: bool,
    pub inside_spans: Vec<ByteSpan>,
}
