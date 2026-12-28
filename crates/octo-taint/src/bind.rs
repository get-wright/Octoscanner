//! One-shot `bind_taint_specs` mapping matcher `RawSpecMatch`es onto `FunctionCfg`
//! `IlNodeId`s, contained non-synthetic `Rval` expressions, and `Terminator`s.
//!
//! Enforces ADR 0001 exactness semantics by construction using `AstNodeId` correspondence
//! plus largest-contained-non-synthetic-node selection when `exact == true`.

use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlockId, ByteSpan, CallTarget, ContainerKind,
    DirectCallPatternSpec, FileCfgs, FileId, FocusTarget, FunctionCfg, IlInstrKind, IlNodeId,
    IncompleteCode, IncompleteSiteKey, IndirectArgConstraint, IndirectSinkHint, LanguageId,
    NormalizedAst, RawSpecMatch, RuleId, Rval, RvalKind, TaintClauseKind, Terminator,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

/// Bound sink requirement attached to one [`IlNodeId`] or [`BasicBlockId`] terminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSink {
    /// The value to check. Without it, everything that the instruction takes is checked.
    pub focus: Option<FocusTarget>,
    pub report_file: FileId,
    pub report_span: ByteSpan,
}

/// Bound source attached to one [`IlNodeId`] or non-call [`Rval`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSource {
    pub file: FileId,
    pub span: ByteSpan,
}

/// Key identifying a specific non-synthetic `Rval` expression node.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct RvalKey {
    pub origin_ast: Option<AstNodeId>,
    pub span: ByteSpan,
}

/// Result of binding all `RawSpecMatch`es for one `(FunctionCfg, RuleId)`.
#[derive(Clone, Debug, Default)]
pub struct BoundTaintSpecs {
    pub sources: BTreeMap<IlNodeId, Vec<BoundSource>>,
    /// Sources matching a parameter's declaration, by parameter index.
    pub param_sources: BTreeMap<usize, Vec<BoundSource>>,
    pub sanitizers: BTreeSet<IlNodeId>,
    /// Instructions strictly inside a `nonexact` (`exact: false`) sanitizer span.
    pub nonexact_sanitized_instrs: BTreeSet<IlNodeId>,
    /// Sinks by the instruction that takes the value to check: what the sink matched, or the part
    /// of it that its focus names, which may belong to a call inside.
    pub sinks: BTreeMap<IlNodeId, Vec<BoundSink>>,
    /// Sinks bound directly to a `Terminator::Return`/`Throw`/`Branch` expression.
    pub term_sinks: BTreeMap<BasicBlockId, Vec<BoundSink>>,
    /// Sources bound directly to pure non-call `Rval`s (exact or resolved-origin non-exact).
    pub rval_sources: BTreeMap<RvalKey, Vec<BoundSource>>,
    /// Sanitizers bound directly to pure non-call `Rval`s (exact or resolved-origin non-exact).
    pub rval_sanitizers: BTreeSet<RvalKey>,
    /// Source spans with `exact: false` so contained subexpression `Rval`s receive taint.
    pub nonexact_source_spans: Vec<ByteSpan>,
    /// Sanitizer spans with `exact: false` so contained subexpression `Rval`s are sanitized.
    pub nonexact_sanitizer_spans: Vec<ByteSpan>,
    /// Chain reads whose base is sanitized: the value read from the environment is clean, while
    /// sources bound to a longer part of the chain still apply.
    pub rval_base_cleared: BTreeSet<RvalKey>,
    /// Matched source expressions. Calls inside one are described by the rule, not unresolved.
    pub source_matches: BTreeSet<(FileId, ByteSpan)>,
    /// The instructions that a sink matched, or that take the value it matched, wherever the value
    /// to check is. The rule describes a call among them, so it is not unresolved.
    pub sink_matches: BTreeSet<IlNodeId>,
}

impl BoundTaintSpecs {
    /// Returns true when no sources, sinks, or sanitizers are bound.
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
            && self.param_sources.is_empty()
            && self.rval_sources.is_empty()
            && self.nonexact_source_spans.is_empty()
            && self.sinks.is_empty()
            && self.term_sinks.is_empty()
            && self.sink_matches.is_empty()
            && self.sanitizers.is_empty()
            && self.rval_sanitizers.is_empty()
            && self.nonexact_sanitizer_spans.is_empty()
            && self.rval_base_cleared.is_empty()
    }

    /// Returns true when at least one source (instruction, `Rval`, or non-exact span) is bound.
    #[inline]
    pub fn has_source(&self) -> bool {
        !self.sources.is_empty()
            || !self.param_sources.is_empty()
            || !self.rval_sources.is_empty()
            || !self.nonexact_source_spans.is_empty()
    }

    /// Returns true when at least one sink matches, even if there is no value to check.
    #[inline]
    pub fn has_sink(&self) -> bool {
        !self.sinks.is_empty() || !self.term_sinks.is_empty() || !self.sink_matches.is_empty()
    }

    /// Whether the rule already describes the call in `instr`: it is a sink or sanitizer, or
    /// part of a matched source expression.
    pub fn covers_call(&self, id: IlNodeId, file: FileId, span: ByteSpan) -> bool {
        self.sink_matches.contains(&id)
            || self.sanitizers.contains(&id)
            || self
                .source_matches
                .iter()
                .any(|&(f, s)| f == file && span_contains(s, span))
    }

    /// Checks if `span` lies strictly within any `nonexact` source span and returns that origin span.
    pub fn enclosing_nonexact_source(&self, span: ByteSpan) -> Option<ByteSpan> {
        self.nonexact_source_spans
            .iter()
            .copied()
            .find(|&s| span_contains(s, span))
    }

    /// Checks if `span` lies strictly within any `nonexact` sanitizer span.
    pub fn is_in_nonexact_sanitizer(&self, span: ByteSpan) -> bool {
        self.nonexact_sanitizer_spans
            .iter()
            .any(|&s| span_contains(s, span))
    }

    /// Checks whether a specific `Rval` is hit by a bound source.
    pub fn sources_for_rval(&self, rv: &Rval, ast_span: ByteSpan) -> Option<&[BoundSource]> {
        let key = RvalKey {
            origin_ast: rv.origin_ast,
            span: ast_span,
        };
        self.rval_sources.get(&key).map(Vec::as_slice)
    }

    /// Checks whether a specific `Rval` is hit by a bound sanitizer.
    pub fn is_rval_sanitized(&self, rv: &Rval, ast_span: ByteSpan) -> bool {
        self.rval_sanitizers.contains(&RvalKey {
            origin_ast: rv.origin_ast,
            span: ast_span,
        })
    }

    /// Checks whether the base of a specific chain read is sanitized.
    pub fn is_base_cleared(&self, rv: &Rval, ast_span: ByteSpan) -> bool {
        self.rval_base_cleared.contains(&RvalKey {
            origin_ast: rv.origin_ast,
            span: ast_span,
        })
    }

    /// Where the bound sources and sinks are reported.
    pub fn places(&self) -> impl Iterator<Item = (TaintClauseKind, FileId, ByteSpan)> {
        let sources = (self.sources.values())
            .chain(self.param_sources.values())
            .chain(self.rval_sources.values());
        let sinks = self.sinks.values().chain(self.term_sinks.values());
        sources
            .flatten()
            .map(|s| (TaintClauseKind::Source, s.file, s.span))
            .chain(
                sinks
                    .flatten()
                    .map(|s| (TaintClauseKind::Sink, s.report_file, s.report_span)),
            )
    }

    /// Remaps embedded header [`FileId`]s inside bound sources and sinks to canonical project [`FileId`]s.
    pub fn remap_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        for srcs in self.sources.values_mut() {
            for s in srcs {
                s.file = map_file(s.file);
            }
        }
        for srcs in self.param_sources.values_mut() {
            for s in srcs {
                s.file = map_file(s.file);
            }
        }
        for srcs in self.rval_sources.values_mut() {
            for s in srcs {
                s.file = map_file(s.file);
            }
        }
        self.source_matches = std::mem::take(&mut self.source_matches)
            .into_iter()
            .map(|(file, span)| (map_file(file), span))
            .collect();
        for sinks in self.sinks.values_mut() {
            for k in sinks {
                k.report_file = map_file(k.report_file);
            }
        }
        for sinks in self.term_sinks.values_mut() {
            for k in sinks {
                k.report_file = map_file(k.report_file);
            }
        }
    }
}

/// Returns the coordinate-space byte span matching `NormalizedAst` / `RawSpecMatch`.
///
/// For preprocessed C/C++ CFGs whose `origin` already carries resolved original UTF-8 spans,
/// uses `ast.node(origin_ast).span` so containment matches stay in one consistent space.
#[inline]
pub(crate) fn ast_span_of(
    ast: Option<&NormalizedAst>,
    origin_ast: Option<AstNodeId>,
    origin_range: ByteSpan,
) -> ByteSpan {
    if let (Some(a), Some(nid)) = (ast, origin_ast)
        && let Some(node) = a.nodes.get(nid.0 as usize)
    {
        return node.span;
    }
    origin_range
}

/// The instructions or the reads of a function. A match looks for its own by node or by place, and
/// a file can have thousands of matches, so both are indexed when a match first asks.
struct Sites<T> {
    all: Vec<T>,
    by_node: OnceCell<FxHashMap<AstNodeId, Vec<usize>>>,
    by_start: OnceCell<Vec<usize>>,
}

trait Site {
    fn node(&self) -> Option<AstNodeId>;
    fn span(&self) -> ByteSpan;
}

impl<T: Site> Sites<T> {
    fn new(all: Vec<T>) -> Self {
        Self {
            all,
            by_node: OnceCell::new(),
            by_start: OnceCell::new(),
        }
    }

    /// Those of `node`, in the order of `all`.
    fn of(&self, node: AstNodeId) -> impl Iterator<Item = &T> {
        let by_node = self.by_node.get_or_init(|| {
            let mut by_node = FxHashMap::<AstNodeId, Vec<usize>>::default();
            for (at, site) in self.all.iter().enumerate() {
                if let Some(node) = site.node() {
                    by_node.entry(node).or_default().push(at);
                }
            }
            by_node
        });
        let found = by_node.get(&node).into_iter().flatten();
        found.map(|&at| &self.all[at])
    }

    /// Those that lie in `span`, in the order of `all`.
    fn inside(&self, span: ByteSpan) -> impl Iterator<Item = &T> {
        let start = |at: &usize| self.all[*at].span().start;
        let by_start = self.by_start.get_or_init(|| {
            let mut by_start: Vec<usize> = (0..self.all.len()).collect();
            by_start.sort_by_key(start);
            by_start
        });
        let from = by_start.partition_point(|at| start(at) < span.start);
        let starting = by_start[from..].iter().copied();
        let mut found: Vec<usize> = starting
            .take_while(|at| start(at) <= span.end)
            .filter(|&at| self.all[at].span().end <= span.end)
            .collect();
        found.sort_unstable();
        found.into_iter().map(|at| &self.all[at])
    }
}

impl Site for InstrSite {
    fn node(&self) -> Option<AstNodeId> {
        self.origin_ast
    }
    fn span(&self) -> ByteSpan {
        self.span
    }
}

impl Site for RvalSite {
    fn node(&self) -> Option<AstNodeId> {
        self.origin_ast
    }
    fn span(&self) -> ByteSpan {
        self.span
    }
}

struct InstrSite {
    block: BasicBlockId,
    id: IlNodeId,
    /// Known only as a whole: its inputs do not tell which part of the code they are.
    is_opaque: bool,
    origin_ast: Option<AstNodeId>,
    span: ByteSpan,
}

#[derive(Copy, Clone)]
enum RvalOwner {
    Instr(IlNodeId),
    Terminator(BasicBlockId),
}

struct RvalSite {
    owner: RvalOwner,
    origin_ast: Option<AstNodeId>,
    span: ByteSpan,
    origin_range: ByteSpan,
    /// A variable read, possibly through fields, subscripts or dereferences.
    is_var: bool,
    /// The index that an element is read with.
    is_index: bool,
    /// That index or a part of it. It stands for a focus only where it is the focus. A source
    /// here is noted as not analyzed: the element that is read is not tainted by its index.
    in_index: bool,
    /// The callee of the call that this is the receiver of, or a part of it: `x.run`, in C++ only
    /// `run`.
    callee: Option<ByteSpan>,
    /// Of an index, the smallest test around it that gives no value, as the `b[i]` of
    /// `1 if b[i] else 2`.
    test: Option<ByteSpan>,
}

#[inline]
pub(crate) fn span_contains(outer: ByteSpan, inner: ByteSpan) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn collect_rval_sites(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    owner: RvalOwner,
    rv: &Rval,
    out: &mut Vec<RvalSite>,
) {
    // Without a node only the place in the file is known, and matches are places in the
    // preprocessed text.
    let is_comparable = rv.origin_ast.is_some() || ast.is_none_or(|ast| ast.span_map.is_none());
    if is_comparable {
        out.push(RvalSite {
            owner,
            origin_ast: rv.origin_ast,
            span: ast_span_of(ast, rv.origin_ast, rv.origin.range),
            origin_range: rv.origin.range,
            is_var: matches!(rv.kind, RvalKind::Var(_)),
            is_index: false,
            in_index: false,
            callee: None,
            test: None,
        });
    }
    for part in rv.parts() {
        collect_rval_sites(cfg, ast, owner, part, out);
    }
    // An index is read with its element, so a sink, a source or a focus can be on it.
    for index in cfg.indexes_of(rv) {
        let at = out.len();
        collect_rval_sites(cfg, ast, owner, index, out);
        for site in &mut out[at..] {
            site.in_index = true;
        }
        if let Some(site) = out.get_mut(at) {
            site.is_index = true;
        }
    }
}

fn direct_call_spec_matches(
    spec: &DirectCallPatternSpec,
    callee_name: &str,
    args: &[Rval],
    ast: Option<&NormalizedAst>,
) -> bool {
    if spec.callee_name != callee_name {
        return false;
    }
    if spec.has_arg_ellipsis {
        if args.len() < spec.args.len() {
            return false;
        }
    } else if args.len() != spec.args.len() {
        return false;
    }
    for (constraint, arg) in spec.args.iter().zip(args.iter()) {
        if let IndirectArgConstraint::Literal(expected) = constraint {
            if !matches!(arg.kind, RvalKind::Literal) {
                return false;
            }
            let Some(a) = ast else {
                return false;
            };
            let arg_span = ast_span_of(Some(a), arg.origin_ast, arg.origin.range);
            if !octo_core::literal_matches(a.language, expected, a.slice(arg_span)) {
                return false;
            }
        }
    }
    true
}

/// Binds `RawSpecMatch`es for `rule_id` onto `cfg`'s non-synthetic `IlNodeId`s,
/// pure `Rval` expressions, and block terminators.
pub fn bind_taint_specs(
    cfg: &FunctionCfg,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
) -> BoundTaintSpecs {
    bind_taint_specs_inner(cfg, None, specs, rule_id, &[])
}

/// Binds `RawSpecMatch`es and indirect function-pointer sink hints against `ast`, then
/// resolves every bound source/sink/Rval span through `ast`'s `SpanMap` back to original
/// UTF-8 `(FileId, ByteSpan)` coordinates so `ast` can be dropped immediately before
/// interprocedural solving (ADR 0004 & ADR 0005).
pub fn bind_taint_specs_resolved(
    cfg: &FunctionCfg,
    ast: &NormalizedAst,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    indirect_sink_hints: &[IndirectSinkHint],
) -> BoundTaintSpecs {
    bind_taint_specs_inner(cfg, Some(ast), specs, rule_id, indirect_sink_hints)
}

/// The instructions and expressions of `cfg` that a match can belong to.
fn collect_sites(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
) -> (Sites<InstrSite>, Sites<RvalSite>) {
    let mut sites: Vec<InstrSite> = Vec::new();
    let mut rval_sites: Vec<RvalSite> = Vec::new();

    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            if !instr.is_synthetic {
                sites.push(InstrSite {
                    block: bb.id,
                    id: instr.id,
                    is_opaque: matches!(instr.kind, IlInstrKind::Opaque { .. }),
                    origin_ast: instr.origin_ast,
                    span: ast_span_of(ast, instr.origin_ast, instr.origin.range),
                });
            }
            let owner = RvalOwner::Instr(instr.id);
            match &instr.kind {
                IlInstrKind::Assign { src, .. } => {
                    collect_rval_sites(cfg, ast, owner, src, &mut rval_sites)
                }
                IlInstrKind::Call(call) => {
                    if let CallTarget::Dynamic(rv) = &call.callee {
                        collect_rval_sites(cfg, ast, owner, rv, &mut rval_sites);
                    }
                    let callee = match &call.callee {
                        CallTarget::Direct {
                            origin_ast, origin, ..
                        } => Some(ast_span_of(ast, *origin_ast, origin.range)),
                        _ => None,
                    };
                    // `run()` for `this->run()` leaves the receiver out, which then has the place
                    // of the name. A pattern only names what is written.
                    let is_written = |receiver: &&Rval| {
                        let place = ast_span_of(ast, receiver.origin_ast, receiver.origin.range);
                        callee != Some(place)
                    };
                    if let Some(recv) = call.receiver.as_ref().filter(is_written) {
                        let receiver = rval_sites.len();
                        collect_rval_sites(cfg, ast, owner, recv, &mut rval_sites);
                        for part in &mut rval_sites[receiver..] {
                            part.callee = callee;
                        }
                    }
                    for a in &call.args {
                        collect_rval_sites(cfg, ast, owner, a, &mut rval_sites);
                    }
                    for (_, v) in &call.kwargs {
                        collect_rval_sites(cfg, ast, owner, v, &mut rval_sites);
                    }
                }
                IlInstrKind::Opaque { inputs, .. } => {
                    for inp in inputs {
                        collect_rval_sites(cfg, ast, owner, inp, &mut rval_sites);
                    }
                }
            }
        }
        let term_owner = RvalOwner::Terminator(bb.id);
        match &bb.terminator {
            Terminator::Branch { cond, .. } => {
                collect_rval_sites(cfg, ast, term_owner, cond, &mut rval_sites)
            }
            Terminator::Return(Some(rv)) | Terminator::Throw(Some(rv)) => {
                collect_rval_sites(cfg, ast, term_owner, rv, &mut rval_sites);
            }
            _ => {}
        }
    }
    mark_tests(cfg, ast, &mut rval_sites);
    (Sites::new(sites), Sites::new(rval_sites))
}

/// Sets [`RvalSite::test`]. The test of a branch that an instruction also reads is a value, as the
/// left operand of an `or` that assigns, or of `a ?: b`.
fn mark_tests(cfg: &FunctionCfg, ast: Option<&NormalizedAst>, rval_sites: &mut [RvalSite]) {
    let read: FxHashSet<ByteSpan> = rval_sites
        .iter()
        .filter(|value| value.is_var && matches!(value.owner, RvalOwner::Instr(_)))
        .map(|value| value.span)
        .collect();
    let tests = cfg.blocks.iter().filter_map(|bb| match &bb.terminator {
        Terminator::Branch { cond, .. } => {
            Some(ast_span_of(ast, cond.origin_ast, cond.origin.range))
        }
        _ => None,
    });
    let tests: Vec<ByteSpan> = tests.filter(|span| !read.contains(span)).collect();
    for index in rval_sites.iter_mut().filter(|value| value.is_index) {
        let around = tests.iter().filter(|&&t| span_contains(t, index.span));
        index.test = around.min_by_key(|t| t.end - t.start).copied();
    }
}

fn bind_taint_specs_inner(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    indirect_sink_hints: &[IndirectSinkHint],
) -> BoundTaintSpecs {
    let resolve_origins = ast.is_some();
    let mut bound = BoundTaintSpecs::default();
    let cfg_span = ast_span_of(ast, cfg.origin_ast, cfg.origin.range);
    let resolve_span = |sp: ByteSpan| -> (FileId, ByteSpan) {
        if let Some(a) = ast {
            let orig = a.resolve_origin(sp);
            (orig.file, orig.range)
        } else {
            (cfg.origin.file, sp)
        }
    };

    let (sites, rval_sites) = collect_sites(cfg, ast);

    for spec in specs {
        if spec.rule_id != rule_id {
            continue;
        }
        // Checked before containment: a matched definition can be wider than the callable
        // (decorators, templates), while a parameter's span belongs to one callable only. The
        // target is the parameter's name, or its declaration where that starts with the name
        // (`x: str`, `x=None`). Only a focus picks out a declaration: a plain `x` pattern is a
        // source wherever `x` is read, and would report the same flow twice.
        if spec.role == TaintClauseKind::Source
            && let Some(focus) = spec.focus
        {
            let target_span = focus.span;
            for (index, &param_span) in cfg.param_spans.iter().enumerate() {
                if target_span.start == param_span.start && target_span.end >= param_span.end {
                    let (file, span) = resolve_span(target_span);
                    bound
                        .param_sources
                        .entry(index)
                        .or_default()
                        .push(BoundSource { file, span });
                }
            }
        }
        if !is_in_function(cfg, cfg_span, spec) {
            continue;
        }

        let (target_ast, target_span) = bound_part(spec);
        match spec.role {
            TaintClauseKind::Source => {
                let (src_file, src_span) = resolve_span(target_span);
                bound.source_matches.insert((src_file, src_span));
                if spec.exact {
                    let instrs = select_exact_instrs(&sites, target_ast, target_span);
                    for &il_id in &instrs {
                        bound.sources.entry(il_id).or_default().push(BoundSource {
                            file: src_file,
                            span: src_span,
                        });
                    }
                    if instrs.is_empty()
                        && let Some(rs) = select_exact_rval(&rval_sites, target_ast, target_span)
                    {
                        let rval_span = if resolve_origins {
                            rs.origin_range
                        } else {
                            rs.span
                        };
                        bound
                            .rval_sources
                            .entry(RvalKey {
                                origin_ast: rs.origin_ast,
                                span: rval_span,
                            })
                            .or_default()
                            .push(BoundSource {
                                file: src_file,
                                span: src_span,
                            });
                    }
                } else {
                    if resolve_origins {
                        for rs in rval_sites.inside(target_span) {
                            bound
                                .rval_sources
                                .entry(RvalKey {
                                    origin_ast: rs.origin_ast,
                                    span: rs.origin_range,
                                })
                                .or_default()
                                .push(BoundSource {
                                    file: src_file,
                                    span: src_span,
                                });
                        }
                    } else {
                        bound.nonexact_source_spans.push(target_span);
                    }
                    for site in sites.inside(target_span) {
                        bound.sources.entry(site.id).or_default().push(BoundSource {
                            file: src_file,
                            span: src_span,
                        });
                    }
                }
            }
            TaintClauseKind::Sanitizer => {
                if spec.exact {
                    let instrs = select_exact_instrs(&sites, target_ast, target_span);
                    bound.sanitizers.extend(&instrs);
                    if instrs.is_empty()
                        && let Some(rs) = select_exact_rval(&rval_sites, target_ast, target_span)
                    {
                        let rval_span = if resolve_origins {
                            rs.origin_range
                        } else {
                            rs.span
                        };
                        bound.rval_sanitizers.insert(RvalKey {
                            origin_ast: rs.origin_ast,
                            span: rval_span,
                        });
                    }
                } else {
                    if resolve_origins {
                        for rs in rval_sites.inside(target_span) {
                            bound.rval_sanitizers.insert(RvalKey {
                                origin_ast: rs.origin_ast,
                                span: rs.origin_range,
                            });
                        }
                    } else {
                        bound.nonexact_sanitizer_spans.push(target_span);
                    }
                    for site in sites.inside(target_span) {
                        bound.sanitizers.insert(site.id);
                        bound.nonexact_sanitized_instrs.insert(site.id);
                    }
                }
            }
            TaintClauseKind::Sink => {
                let (report_file, report_span) = resolve_span(spec.report_span);
                let places = sink_places(cfg, ast, &sites, &rval_sites, specs, spec);
                for (owner, focus) in places.checked.into_iter().chain(places.indexes) {
                    let sink = BoundSink {
                        focus,
                        report_file,
                        report_span,
                    };
                    match owner {
                        RvalOwner::Instr(id) => bound.sinks.entry(id).or_default().push(sink),
                        RvalOwner::Terminator(id) => {
                            bound.term_sinks.entry(id).or_default().push(sink);
                        }
                    }
                }
                // A match that reaches around the function describes none of the calls in it.
                let is_whole = span_contains(cfg_span, spec.match_span);
                for owner in places.matched {
                    if let RvalOwner::Instr(id) = owner
                        && is_whole
                    {
                        bound.sink_matches.insert(id);
                    }
                }
            }
        }
    }

    bind_chain_bases(
        cfg,
        ast,
        specs,
        rule_id,
        &rval_sites.all,
        &resolve_span,
        resolve_origins,
        &mut bound,
    );

    // Bind locally resolved indirect function-pointer calls (e.g. C `fn = popen; fn(user, "r");`)
    // against direct-call sink hints while honoring arity, literal args, `pattern-not`, and `pattern-inside`.
    if !cfg.indirect_call_targets.is_empty() && !indirect_sink_hints.is_empty() {
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                let Some(targets) = cfg.indirect_call_targets.get(&instr.id) else {
                    continue;
                };
                let IlInstrKind::Call(call) = &instr.kind else {
                    continue;
                };
                let args = &call.args;
                let call_ast_span = ast_span_of(ast, instr.origin_ast, instr.origin.range);
                for hint in indirect_sink_hints {
                    if hint.rule_id != rule_id {
                        continue;
                    }
                    if hint.requires_inside
                        && !hint
                            .inside_spans
                            .iter()
                            .any(|&s| span_contains(s, call_ast_span))
                    {
                        continue;
                    }
                    let matched_target = targets.iter().find(|t| {
                        direct_call_spec_matches(&hint.call, t, args, ast)
                            && !hint
                                .excluded_calls
                                .iter()
                                .any(|ex| direct_call_spec_matches(ex, t, args, ast))
                    });
                    if matched_target.is_none() {
                        continue;
                    }
                    let (focus, report_file, report_span) = if let Some(idx) = hint.focus_arg_index
                    {
                        if let Some(arg) = args.get(idx) {
                            let arg_span = ast_span_of(ast, arg.origin_ast, arg.origin.range);
                            let (rfile, rspan) = resolve_span(arg_span);
                            let ft = FocusTarget {
                                node: arg.origin_ast.unwrap_or(AstNodeId(0)),
                                span: rspan,
                            };
                            (Some(ft), rfile, rspan)
                        } else {
                            continue;
                        }
                    } else {
                        let (rfile, rspan) = resolve_span(call_ast_span);
                        (None, rfile, rspan)
                    };
                    bound.sinks.entry(instr.id).or_default().push(BoundSink {
                        focus,
                        report_file,
                        report_span,
                    });
                    bound.sink_matches.insert(instr.id);
                }
            }
        }
    }

    bound
}

/// The part of a match that is bound: its focus if it has one.
fn bound_part(spec: &RawSpecMatch) -> (AstNodeId, ByteSpan) {
    match spec.focus {
        Some(focus) => (focus.node, focus.span),
        None => (spec.ast_node, spec.match_span),
    }
}

/// Whether what a clause stands for is in the function. The match itself can reach around it. A
/// function that is the focus is a value of the code around it, and only a clause that is not exact
/// also means what is inside.
fn is_in_function(cfg: &FunctionCfg, cfg_span: ByteSpan, spec: &RawSpecMatch) -> bool {
    let is_focus = |focus: FocusTarget| cfg.origin_ast == Some(focus.node);
    span_contains(cfg_span, spec.report_span) && !(spec.exact && spec.focus.is_some_and(is_focus))
}

/// Where a sink is in the code of a function.
struct SinkPlaces {
    /// The instructions and terminators that the sink matches, or that take the value it matches.
    matched: Vec<RvalOwner>,
    /// Where a value is checked, and which one. Without a focus, everything that a matched place
    /// takes. With one, the values at the focus. The program may have none there, as at the name of
    /// a method or at what is assigned to. Then the matched places are checked as a whole if the
    /// focus is all of the match or the place is not followed, and nothing is checked otherwise.
    checked: Vec<(RvalOwner, Option<FocusTarget>)>,
    /// The indexes in a sink that is a value, which are checked as well.
    indexes: Vec<(RvalOwner, Option<FocusTarget>)>,
}

fn sink_places(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    sites: &Sites<InstrSite>,
    rval_sites: &Sites<RvalSite>,
    specs: &[RawSpecMatch],
    spec: &RawSpecMatch,
) -> SinkPlaces {
    let matched = matched_by_sink(cfg, ast, sites, rval_sites, spec);
    let whole = |&owner: &RvalOwner| (owner, None);
    let Some(focus) = spec.focus.or_else(|| value_only(sites, rval_sites, spec)) else {
        let checked = matched.iter().map(whole).collect();
        let indexes = Vec::new();
        return SinkPlaces {
            matched,
            checked,
            indexes,
        };
    };
    let values = focused_values(cfg, ast, rval_sites, focus, spec.exact);
    let mut checked: Vec<_> = values.iter().map(|v| value_check(v, focus)).collect();
    // What an expression that is not followed, as `co_await a`, is made of is in its instruction.
    let is_unfollowed = sites.of(focus.node).any(|site| site.is_opaque);
    if checked.is_empty() || is_unfollowed {
        let opaque = sites.all.iter().filter(|site| site.is_opaque);
        let opaque: BTreeSet<IlNodeId> = opaque.map(|site| site.id).collect();
        let is_opaque =
            |owner: &&RvalOwner| matches!(owner, RvalOwner::Instr(id) if opaque.contains(id));
        // A metavariable can also stand for a statement, such as a call whose result nothing takes.
        // It has no value, so it is checked as a whole.
        let is_whole_match = focus.span == spec.match_span;
        let is_checked = |owner: &&RvalOwner| is_whole_match || is_opaque(owner);
        checked.extend(matched.iter().filter(is_checked).map(whole));
    }
    SinkPlaces {
        indexes: checked_indexes(rval_sites, specs, spec.rule_id, focus),
        matched,
        checked,
    }
}

/// The check of `value`, found at `focus`.
fn value_check(value: &RvalSite, focus: FocusTarget) -> (RvalOwner, Option<FocusTarget>) {
    let target = FocusTarget {
        node: value.origin_ast.unwrap_or(focus.node),
        span: value.origin_range,
    };
    (value.owner, Some(target))
}

/// An element is not tainted by its index, but a sink that is a value sees the indexes in it.
fn checked_indexes(
    rval_sites: &Sites<RvalSite>,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    focus: FocusTarget,
) -> Vec<(RvalOwner, Option<FocusTarget>)> {
    // Only a sanitizer of the same rule cleans, in the range that it cleans. An exact one cleans
    // what it returns, which does not reach into a sink that stands inside its arguments.
    let is_clean = |span| {
        let mut sanitizers = specs
            .iter()
            .filter(|s| s.rule_id == rule_id && s.role == TaintClauseKind::Sanitizer);
        sanitizers.any(|s| {
            let cleaned = bound_part(s).1;
            span_contains(cleaned, span)
                && (!s.exact || cleaned == span || span_contains(focus.span, cleaned))
        })
    };
    // A test within the focus gives the value nothing.
    let is_in_test = |test: Option<ByteSpan>| {
        test.is_some_and(|test| test != focus.span && span_contains(focus.span, test))
    };
    let indexes = rval_sites
        .inside(focus.span)
        .filter(|value| value.is_index && !is_in_test(value.test) && !is_clean(value.span));
    indexes.map(|v| value_check(v, focus)).collect()
}

/// The match as a focus, where the program reads it as a value and no instruction computes it:
/// `$X.name` or `"k"` in a call, `a * b` in `foo(x, a * b)`. That value is the sink, not the
/// instruction that reads it. A match that is computed, which means that it has an instruction of its
/// own, such as a call, is left to stand for that instruction.
fn value_only(
    sites: &Sites<InstrSite>,
    rval_sites: &Sites<RvalSite>,
    spec: &RawSpecMatch,
) -> Option<FocusTarget> {
    let (node, span) = (spec.ast_node, spec.match_span);
    let is_read = rval_sites.of(node).next().is_some();
    let is_computed = sites.of(node).next().is_some();
    (is_read && !is_computed).then_some(FocusTarget { node, span })
}

/// The instructions and terminators that a sink matches, or that take the value it matches.
fn matched_by_sink(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    sites: &Sites<InstrSite>,
    rval_sites: &Sites<RvalSite>,
    spec: &RawSpecMatch,
) -> Vec<RvalOwner> {
    // Of a match that reaches around the function, only the focus says what is meant in it.
    let cfg_span = ast_span_of(ast, cfg.origin_ast, cfg.origin.range);
    let (node, span) = if span_contains(cfg_span, spec.match_span) {
        (spec.ast_node, spec.match_span)
    } else {
        bound_part(spec)
    };
    if spec.exact {
        let instrs = select_exact_instrs(sites, node, span);
        if !instrs.is_empty() {
            return instrs.into_iter().map(RvalOwner::Instr).collect();
        }
        let Some(value) = select_exact_rval(rval_sites, node, span) else {
            return Vec::new();
        };
        // The value is read once in every copy of a `finally`.
        return match value.origin_ast {
            Some(node) => rval_sites.of(node).map(|site| site.owner).collect(),
            None => vec![value.owner],
        };
    }
    let is_inside = |part| span_contains(span, part);
    let instrs = sites.inside(span).map(|site| RvalOwner::Instr(site.id));
    // `return ...` and `raise ...` wrap the expression of a terminator.
    let terminators = cfg.blocks.iter().filter_map(|bb| match &bb.terminator {
        Terminator::Return(Some(rv))
        | Terminator::Throw(Some(rv))
        | Terminator::Branch { cond: rv, .. } => {
            is_inside(ast_span_of(ast, rv.origin_ast, rv.origin.range))
                .then_some(RvalOwner::Terminator(bb.id))
        }
        _ => None,
    });
    instrs.chain(terminators).collect()
}

/// The reads of the expression that `focus` names, wherever in the match it is computed. A value can
/// be read more than once: a comprehension reads its own while building it.
fn focused_values<'a>(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    rval_sites: &'a Sites<RvalSite>,
    focus: FocusTarget,
    exact: bool,
) -> Vec<&'a RvalSite> {
    let is_inside = |span| span_contains(focus.span, span);
    let mut named: Vec<&RvalSite> = rval_sites.of(focus.node).collect();
    if !exact {
        let others = rval_sites.inside(focus.span);
        named.extend(others.filter(|v| !v.in_index && v.origin_ast != Some(focus.node)));
        // Back in the order in which the function reads them.
        named.sort_unstable_by_key(|&value| std::ptr::from_ref(value));
    }
    if !named.is_empty() {
        return named;
    }
    // `x` in `x.name` is only read as a part of that.
    let is_part = |value: &&RvalSite| chain_of(cfg, value).any(|part| part == focus.node);
    let read_through: Vec<_> = rval_sites.all.iter().filter(is_part).collect();
    if !read_through.is_empty() {
        return read_through;
    }
    // Of the cast `(T)x`, only `x` is kept. What a call inside the focus takes is not its value,
    // and neither is the receiver `x` that of the method `x.run`.
    let instrs = cfg.blocks.iter().flat_map(|bb| &bb.instrs);
    let inner: FxHashSet<IlNodeId> = instrs
        .filter(|instr| is_inside(ast_span_of(ast, instr.origin_ast, instr.origin.range)))
        .map(|instr| instr.id)
        .collect();
    let is_taken = |value: &&RvalSite| {
        !value.in_index
            && !value.callee.is_some_and(is_inside)
            && !matches!(value.owner, RvalOwner::Instr(id) if inner.contains(&id))
    };
    let parts: Vec<_> = rval_sites.inside(focus.span).filter(is_taken).collect();
    let largest = parts.iter().map(|part| part.span.len()).max();
    let is_largest = |part: &&RvalSite| Some(part.span.len()) == largest;
    parts.into_iter().filter(is_largest).collect()
}

/// The expression that `value` reads and the ones it reads through: `x.a.b`, `x.a` and `x`.
fn chain_of(cfg: &FunctionCfg, value: &RvalSite) -> impl Iterator<Item = AstNodeId> {
    std::iter::successors(value.origin_ast, |id| Some(cfg.chain_bases.get(id)?.0))
}

/// Reports the source and sink matches that no function of the file takes up: the code they are in
/// was not lowered, or the focus is no value that the analysis sees. Code that is never reached is left out on purpose, so a match there
/// is no loss. Nor is a sanitizer, which cannot hide a finding.
pub fn unanalyzed_matches(
    file_cfgs: &FileCfgs,
    ast: &NormalizedAst,
    specs: &[RawSpecMatch],
) -> Vec<IncompleteSiteKey> {
    let matches = unanalyzed_matches_by_role(file_cfgs, ast, specs);
    matches.into_iter().map(|(_, site)| site).collect()
}

/// As [`unanalyzed_matches`]. A source and a sink can be at the same place.
pub fn unanalyzed_matches_by_role(
    file_cfgs: &FileCfgs,
    ast: &NormalizedAst,
    specs: &[RawSpecMatch],
) -> Vec<(TaintClauseKind, IncompleteSiteKey)> {
    let mut lost: Vec<&RawSpecMatch> = specs
        .iter()
        .filter(|s| match s.role {
            TaintClauseKind::Source => has_value(ast, bound_part(s).0),
            TaintClauseKind::Sanitizer => false,
            TaintClauseKind::Sink => has_value(ast, s.ast_node) || has_value(ast, bound_part(s).0),
        })
        .collect();
    for cfg in &file_cfgs.cfgs {
        let cfg_span = ast_span_of(Some(ast), cfg.origin_ast, cfg.origin.range);
        let is_inside = |spec: &RawSpecMatch| is_in_function(cfg, cfg_span, spec);
        lost.retain(|spec| {
            let (_, span) = bound_part(spec);
            !cfg.unreached.iter().any(|&dead| span_contains(dead, span))
        });
        if !lost.iter().any(|spec| is_inside(spec)) {
            continue;
        }
        let (instrs, rvals) = collect_sites(cfg, Some(ast));
        // A source also binds to what is read through it.
        let bases: FxHashSet<AstNodeId> = rvals
            .all
            .iter()
            .filter(|s| s.is_var && !s.in_index)
            .flat_map(|s| chain_of(cfg, s))
            .collect();
        lost.retain(|spec| {
            let (node, span) = bound_part(spec);
            let is_bound = if spec.role == TaintClauseKind::Sink {
                let places = sink_places(cfg, Some(ast), &instrs, &rvals, specs, spec);
                // Where the program has no value at the focus, it is enough to know the match.
                let is_checked = !places.checked.is_empty();
                is_checked || (!has_value(ast, node) && !places.matched.is_empty())
            } else {
                let is_read = |value: &RvalSite| !value.in_index;
                bases.contains(&node)
                    || instrs.of(node).next().is_some()
                    || instrs.inside(span).next().is_some()
                    || rvals.of(node).any(is_read)
                    || rvals.inside(span).any(is_read)
            };
            !(is_inside(spec) && is_bound)
        });
    }
    let report = |spec: &&RawSpecMatch| {
        // Where a finding would be, or where its trace would start.
        let place = match spec.role {
            TaintClauseKind::Sink => spec.report_span,
            _ => bound_part(spec).1,
        };
        let origin = ast.resolve_origin(place);
        let code = IncompleteCode::UnsupportedLanguageConstruct;
        let site = IncompleteSiteKey::new(origin.file, origin.range, code, Some(spec.rule_id));
        (spec.role, site)
    };
    lost.iter().map(report).collect()
}

/// Whether the program uses a value at `id`. A name, a field, an element or a literal can also
/// stand where there is none: in a declaration, a type or an import, or as what is assigned to.
/// Every other expression has a value, except in an operand that is not evaluated.
fn has_value(ast: &NormalizedAst, mut id: AstNodeId) -> bool {
    use AstNodeKind as Kind;
    use ContainerKind::{Dict, DictSplat, List, ListSplat, Pair, Set, Tuple};
    let parent_of = |id: &AstNodeId| ast.node(*id).parent;
    let is_subscript = |id: AstNodeId| ast.node(id).kind == Kind::Subscript;
    if std::iter::successors(Some(id), parent_of).any(|id| is_not_evaluated(ast, id)) {
        return false;
    }
    match ast.node(id).kind {
        Kind::Identifier | Kind::Attribute | Kind::Subscript | Kind::UnaryOp | Kind::Literal => {}
        Kind::FunctionDef | Kind::ClassDef | Kind::Decorated | Kind::Import => {
            return false;
        }
        _ => return true,
    }
    while let Some(parent) = ast.node(id).parent {
        let siblings = ast.child_ids(parent);
        let is_first = siblings.first() == Some(&id);
        let is_last = siblings.last() == Some(&id);
        match (ast.node(parent).kind, ast.node(parent).detail) {
            // Only part of what is used or assigned to: `x.a`, `x[i]`, `(x, y)`, `*x`, `x + y`.
            (Kind::Attribute, _) if !is_first => return false,
            (Kind::Subscript, _) if !is_first => return true,
            (Kind::Attribute | Kind::Subscript, _) => {}
            // The index in C++.
            (Kind::Container, _) if parent_of(&parent).is_some_and(is_subscript) => {}
            (
                Kind::Container,
                AstNodeDetail::Container(List | Tuple | Dict | Set | ListSplat | DictSplat),
            ) => {}
            (Kind::Container, AstNodeDetail::Container(Pair)) | (Kind::Cast, _) if is_last => {}
            // What a Python lambda returns. Its parameters are a node of the same kind before that.
            (Kind::Lambda, _) if is_last && ast.language == LanguageId::Python => {
                let has_parameters = |lambda| {
                    ast.node(lambda).kind == Kind::Lambda
                        && matches!(*ast.child_ids(lambda), [first, _] if first == parent)
                };
                return !parent_of(&parent).is_some_and(has_parameters);
            }
            (Kind::Assign | Kind::NamedExpr | Kind::KeywordArg, _) => return is_last && !is_first,
            (Kind::AugAssign | Kind::Loop, _) => return !is_first,
            (Kind::Call | Kind::AmbiguousCallOrCast, _) => {
                return !is_first || ast.node(id).kind != Kind::Identifier;
            }
            (Kind::UnaryOp | Kind::BinaryOp | Kind::BoolOp | Kind::Compare, _) => {}
            (Kind::FormatInterpolation | Kind::FormatString, _) => {}
            // `x ? y : z` is analyzed, but the value of `x` goes nowhere. Python has it second.
            (Kind::Conditional, _) => {
                return !is_first || siblings.len() < 3 || ast.language == LanguageId::Python;
            }
            // `out << x` in C++. Other values that nothing takes are dropped.
            (Kind::ExprStmt, _) => return ast.node(id).kind == Kind::BinaryOp,
            (kind, _) => {
                return matches!(
                    kind,
                    Kind::Slice | Kind::Return | Kind::Raise | Kind::Yield | Kind::Await
                );
            }
        }
        id = parent;
    }
    false
}

/// Whether `id` is `sizeof` and the like, what `_Generic` chooses by, or `decltype`, `noexcept` or
/// `requires` in C++. They run nothing.
fn is_not_evaluated(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let keyword = |id| {
        let text = ast.node_text(id);
        text.split(|c: char| !c.is_alphanumeric() && c != '_')
            .next()
    };
    let is_cpp = ast.language == LanguageId::Cpp;
    let chooses = |parent| {
        matches!(ast.node(parent).kind, AstNodeKind::Opaque(_))
            && keyword(parent) == Some("_Generic")
            && ast.child_ids(parent).first() == Some(&id)
    };
    if ast.node(id).parent.is_some_and(chooses) {
        return true;
    }
    match ast.node(id).kind {
        // The only unary operators without an operator token.
        AstNodeKind::UnaryOp => ast.op_text(id).is_empty(),
        AstNodeKind::Call | AstNodeKind::Container => is_cpp && keyword(id) == Some("noexcept"),
        AstNodeKind::Opaque(_) => is_cpp && matches!(keyword(id), Some("decltype" | "requires")),
        _ => false,
    }
}

/// Binds sources and sanitizers that match a base expression of a chain read (`event` or
/// `request.args` in `request.args["a"]`) onto the whole read. A source on the base taints every
/// value read through it, and a sanitizer on the base cleans it (ADR 0001 exactness only decides
/// what counts as a match). A source matching closer to the whole read wins over the sanitizer.
#[allow(clippy::too_many_arguments)]
fn bind_chain_bases(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    rval_sites: &[RvalSite],
    resolve_span: &impl Fn(ByteSpan) -> (FileId, ByteSpan),
    resolve_origins: bool,
    bound: &mut BoundTaintSpecs,
) {
    let cfg_span = ast_span_of(ast, cfg.origin_ast, cfg.origin.range);
    let specs: Vec<(&RawSpecMatch, AstNodeId, ByteSpan)> = specs
        .iter()
        .filter(|s| {
            s.rule_id == rule_id
                && s.role != TaintClauseKind::Sink
                && is_in_function(cfg, cfg_span, s)
        })
        .map(|s| {
            let (node, span) = bound_part(s);
            (s, node, span)
        })
        .collect();
    if specs.is_empty() {
        return;
    }
    for rs in rval_sites.iter().filter(|rs| rs.is_var) {
        let Some(mut node) = rs.origin_ast else {
            continue;
        };
        let key = RvalKey {
            origin_ast: rs.origin_ast,
            span: if resolve_origins {
                rs.origin_range
            } else {
                rs.span
            },
        };
        let mut is_changed = false;
        // Walk from the whole read towards its base and stop at the first sanitized part.
        while let Some(&(base, base_range)) = cfg.chain_bases.get(&node) {
            is_changed |= cfg.changed_since_base.contains(&node);
            node = base;
            let base_span = ast_span_of(ast, Some(base), base_range);
            let matching = specs.iter().filter(|&&(spec, target_ast, target_span)| {
                if is_changed && spec.role == TaintClauseKind::Sanitizer {
                    false
                } else if spec.exact {
                    target_ast == base || target_span == base_span
                } else {
                    span_contains(target_span, base_span)
                }
            });
            if matching
                .clone()
                .any(|(spec, ..)| spec.role == TaintClauseKind::Sanitizer)
            {
                bound.rval_base_cleared.insert(key);
                break;
            }
            for &(_, _, target_span) in matching {
                let (file, span) = resolve_span(target_span);
                let source = BoundSource { file, span };
                let sources = bound.rval_sources.entry(key).or_default();
                if !sources.contains(&source) {
                    sources.push(source);
                }
            }
        }
    }
}

/// Selects the matching non-synthetic instruction for an `exact: true` spec:
/// 1. Prefer exact `AstNodeId` correspondence (`origin_ast == Some(target_ast)`).
/// 2. Fall back to the largest non-synthetic `IlNodeId` strictly contained in `target_span`.
///
/// Code that is reached in several ways, such as a `finally`, is in several blocks, and then the
/// instruction is selected in each of them.
fn select_exact_instrs(
    sites: &Sites<InstrSite>,
    target_ast: AstNodeId,
    target_span: ByteSpan,
) -> Vec<IlNodeId> {
    let same_node = sites.of(target_ast).next();
    let selected = same_node.or_else(|| {
        let inside = sites.inside(target_span);
        inside.max_by_key(|s| (s.span.len(), s.id.0))
    });
    let Some(selected) = selected else {
        return Vec::new();
    };
    let same = selected
        .origin_ast
        .into_iter()
        .flat_map(|node| sites.of(node));
    let copies = same.filter(|s| s.block != selected.block);
    std::iter::once(selected)
        .chain(copies)
        .map(|s| s.id)
        .collect()
}

/// Selects the matching non-synthetic `Rval` site for an `exact: true` non-call spec.
fn select_exact_rval(
    sites: &Sites<RvalSite>,
    target_ast: AstNodeId,
    target_span: ByteSpan,
) -> Option<&RvalSite> {
    if let Some(site) = sites.of(target_ast).next() {
        return Some(site);
    }
    sites
        .inside(target_span)
        // An index inside the match is not the match.
        .filter(|s| !s.in_index || s.span == target_span)
        .max_by_key(|s| s.span.len())
}
