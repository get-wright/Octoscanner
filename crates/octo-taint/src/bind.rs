//! One-shot `bind_taint_specs` mapping matcher `RawSpecMatch`es onto `FunctionCfg`
//! `IlNodeId`s, contained non-synthetic `Rval` expressions, and `Terminator`s.
//!
//! Enforces ADR 0001 exactness semantics by construction using `AstNodeId` correspondence
//! plus largest-contained-non-synthetic-node selection when `exact == true`.

use octo_core::{
    AstNodeId, BasicBlockId, ByteSpan, CallTarget, DirectCallPatternSpec, FileId, FocusTarget,
    FunctionCfg, IlInstrKind, IlNodeId, IndirectArgConstraint, IndirectSinkHint, NormalizedAst,
    RawSpecMatch, RuleId, Rval, RvalKind, TaintClauseKind, Terminator,
};
use std::collections::{BTreeMap, BTreeSet};

/// Bound sink requirement attached to one [`IlNodeId`] or [`BasicBlockId`] terminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSink {
    pub rule_id: RuleId,
    pub focus: Option<FocusTarget>,
    pub report_file: FileId,
    pub report_span: ByteSpan,
    pub exact: bool,
}

/// Bound source attached to one [`IlNodeId`] or non-call [`Rval`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSource {
    pub rule_id: RuleId,
    pub file: FileId,
    pub span: ByteSpan,
    pub exact: bool,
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
    pub sanitizers: BTreeSet<IlNodeId>,
    /// Instructions strictly inside a `nonexact` (`exact: false`) sanitizer span.
    pub nonexact_sanitized_instrs: BTreeSet<IlNodeId>,
    pub sinks: BTreeMap<IlNodeId, Vec<BoundSink>>,
    /// Sinks bound directly to a `Terminator::Return`/`Throw`/`Branch` expression.
    pub term_sinks: BTreeMap<BasicBlockId, Vec<BoundSink>>,
    /// Exact sources bound to pure non-call `Rval`s (e.g., `request.GET`, `d[k]`, identifiers).
    pub exact_rval_sources: BTreeMap<RvalKey, Vec<BoundSource>>,
    /// Exact sanitizers bound to pure non-call `Rval`s.
    pub exact_rval_sanitizers: BTreeSet<RvalKey>,
    /// Source spans with `exact: false` so contained subexpression `Rval`s receive taint.
    pub nonexact_source_spans: Vec<ByteSpan>,
    /// Sanitizer spans with `exact: false` so contained subexpression `Rval`s are sanitized.
    pub nonexact_sanitizer_spans: Vec<ByteSpan>,
}

impl BoundTaintSpecs {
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

    /// Checks whether a specific `Rval` is hit by an `exact: true` source.
    pub fn exact_sources_for_rval(&self, rv: &Rval, ast_span: ByteSpan) -> Option<&[BoundSource]> {
        let key = RvalKey {
            origin_ast: rv.origin_ast,
            span: ast_span,
        };
        self.exact_rval_sources.get(&key).map(Vec::as_slice)
    }

    /// Checks whether a specific `Rval` is hit by an `exact: true` sanitizer.
    pub fn is_exact_rval_sanitized(&self, rv: &Rval, ast_span: ByteSpan) -> bool {
        self.exact_rval_sanitizers.contains(&RvalKey {
            origin_ast: rv.origin_ast,
            span: ast_span,
        })
    }

    /// Remaps embedded header [`FileId`]s inside bound sources and sinks to canonical project [`FileId`]s.
    pub fn remap_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        for srcs in self.sources.values_mut() {
            for s in srcs {
                s.file = map_file(s.file);
            }
        }
        for srcs in self.exact_rval_sources.values_mut() {
            for s in srcs {
                s.file = map_file(s.file);
            }
        }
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

/// Remaps `OriginSpan.file` inside a [`FunctionCfg`] (for `#include`d header provenance) to
/// canonical project [`FileId`]s while preserving `cfg.file` as the owning TU [`FileId`].
pub fn remap_cfg_origin_files(cfg: &mut FunctionCfg, map_file: impl Fn(FileId) -> FileId) {
    cfg.origin.file = map_file(cfg.origin.file);
    for bb in &mut cfg.blocks {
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

struct InstrSite {
    id: IlNodeId,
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
}

#[inline]
fn span_contains(outer: ByteSpan, inner: ByteSpan) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn collect_rval_sites(
    ast: Option<&NormalizedAst>,
    owner: RvalOwner,
    rv: &Rval,
    out: &mut Vec<RvalSite>,
) {
    out.push(RvalSite {
        owner,
        origin_ast: rv.origin_ast,
        span: ast_span_of(ast, rv.origin_ast, rv.origin.range),
        origin_range: rv.origin.range,
    });
    match &rv.kind {
        RvalKind::Var(_) | RvalKind::Literal => {}
        RvalKind::Unary(inner) => collect_rval_sites(ast, owner, inner, out),
        RvalKind::Binary(l, r) => {
            collect_rval_sites(ast, owner, l, out);
            collect_rval_sites(ast, owner, r, out);
        }
        RvalKind::Container(items) | RvalKind::Format(items) => {
            for item in items {
                collect_rval_sites(ast, owner, item, out);
            }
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
            if a.slice(arg_span).trim() != expected {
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
    bind_taint_specs_with_ast(cfg, None, specs, rule_id, &[])
}

/// Binds `RawSpecMatch`es plus optional indirect function-pointer sink hints for `rule_id`.
pub fn bind_taint_specs_with_hints(
    cfg: &FunctionCfg,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    indirect_sink_hints: &[IndirectSinkHint],
) -> BoundTaintSpecs {
    bind_taint_specs_with_ast(cfg, None, specs, rule_id, indirect_sink_hints)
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
    bind_taint_specs_inner(cfg, Some(ast), specs, rule_id, indirect_sink_hints, true)
}

/// Binds `RawSpecMatch`es using `ast` node spans when `cfg` carries resolved `OriginSpan`s
/// (preprocessed C/C++ dual view).
pub fn bind_taint_specs_with_ast(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    indirect_sink_hints: &[IndirectSinkHint],
) -> BoundTaintSpecs {
    bind_taint_specs_inner(cfg, ast, specs, rule_id, indirect_sink_hints, false)
}

fn bind_taint_specs_inner(
    cfg: &FunctionCfg,
    ast: Option<&NormalizedAst>,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
    indirect_sink_hints: &[IndirectSinkHint],
    resolve_origins: bool,
) -> BoundTaintSpecs {
    let mut bound = BoundTaintSpecs::default();
    let cfg_span = ast_span_of(ast, cfg.origin_ast, cfg.origin.range);
    let resolve_span = |sp: ByteSpan| -> (FileId, ByteSpan) {
        if resolve_origins && let Some(a) = ast {
            let orig = a.resolve_origin(sp);
            (orig.file, orig.range)
        } else {
            (cfg.origin.file, sp)
        }
    };

    let mut sites: Vec<InstrSite> = Vec::new();
    let mut rval_sites: Vec<RvalSite> = Vec::new();

    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            if !instr.is_synthetic {
                sites.push(InstrSite {
                    id: instr.id,
                    origin_ast: instr.origin_ast,
                    span: ast_span_of(ast, instr.origin_ast, instr.origin.range),
                });
            }
            let owner = RvalOwner::Instr(instr.id);
            match &instr.kind {
                IlInstrKind::Assign { src, .. } => {
                    collect_rval_sites(ast, owner, src, &mut rval_sites)
                }
                IlInstrKind::Call {
                    callee,
                    receiver,
                    args,
                    kwargs,
                    ..
                } => {
                    if let CallTarget::Dynamic(rv) = callee {
                        collect_rval_sites(ast, owner, rv, &mut rval_sites);
                    }
                    if let Some(recv) = receiver {
                        collect_rval_sites(ast, owner, recv, &mut rval_sites);
                    }
                    for a in args {
                        collect_rval_sites(ast, owner, a, &mut rval_sites);
                    }
                    for (_, v) in kwargs {
                        collect_rval_sites(ast, owner, v, &mut rval_sites);
                    }
                }
                IlInstrKind::Opaque { inputs, .. } => {
                    for inp in inputs {
                        collect_rval_sites(ast, owner, inp, &mut rval_sites);
                    }
                }
            }
        }
        let term_owner = RvalOwner::Terminator(bb.id);
        match &bb.terminator {
            Terminator::Branch { cond, .. } => {
                collect_rval_sites(ast, term_owner, cond, &mut rval_sites)
            }
            Terminator::Return(Some(rv)) | Terminator::Throw(Some(rv)) => {
                collect_rval_sites(ast, term_owner, rv, &mut rval_sites);
            }
            _ => {}
        }
    }

    for spec in specs {
        if spec.rule_id != rule_id {
            continue;
        }
        if !span_contains(cfg_span, spec.match_span) {
            continue;
        }

        match spec.role {
            TaintClauseKind::Source => {
                let (target_ast, target_span) = match spec.focus {
                    Some(f) => (f.node, f.span),
                    None => (spec.ast_node, spec.match_span),
                };
                let (src_file, src_span) = resolve_span(target_span);
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, target_ast, target_span) {
                        bound.sources.entry(il_id).or_default().push(BoundSource {
                            rule_id,
                            file: src_file,
                            span: src_span,
                            exact: true,
                        });
                    } else if let Some(rs) = select_exact_rval(&rval_sites, target_ast, target_span)
                    {
                        let rval_span = if resolve_origins {
                            rs.origin_range
                        } else {
                            rs.span
                        };
                        bound
                            .exact_rval_sources
                            .entry(RvalKey {
                                origin_ast: rs.origin_ast,
                                span: rval_span,
                            })
                            .or_default()
                            .push(BoundSource {
                                rule_id,
                                file: src_file,
                                span: src_span,
                                exact: true,
                            });
                    }
                } else {
                    if resolve_origins {
                        for rs in &rval_sites {
                            if span_contains(target_span, rs.span) {
                                bound
                                    .exact_rval_sources
                                    .entry(RvalKey {
                                        origin_ast: rs.origin_ast,
                                        span: rs.origin_range,
                                    })
                                    .or_default()
                                    .push(BoundSource {
                                        rule_id,
                                        file: src_file,
                                        span: src_span,
                                        exact: false,
                                    });
                            }
                        }
                    } else {
                        bound.nonexact_source_spans.push(target_span);
                    }
                    for site in &sites {
                        if span_contains(target_span, site.span) {
                            bound.sources.entry(site.id).or_default().push(BoundSource {
                                rule_id,
                                file: src_file,
                                span: src_span,
                                exact: false,
                            });
                        }
                    }
                }
            }
            TaintClauseKind::Sanitizer => {
                let (target_ast, target_span) = match spec.focus {
                    Some(f) => (f.node, f.span),
                    None => (spec.ast_node, spec.match_span),
                };
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, target_ast, target_span) {
                        bound.sanitizers.insert(il_id);
                    } else if let Some(rs) = select_exact_rval(&rval_sites, target_ast, target_span)
                    {
                        let rval_span = if resolve_origins {
                            rs.origin_range
                        } else {
                            rs.span
                        };
                        bound.exact_rval_sanitizers.insert(RvalKey {
                            origin_ast: rs.origin_ast,
                            span: rval_span,
                        });
                    }
                } else {
                    if resolve_origins {
                        for rs in &rval_sites {
                            if span_contains(target_span, rs.span) {
                                bound.exact_rval_sanitizers.insert(RvalKey {
                                    origin_ast: rs.origin_ast,
                                    span: rs.origin_range,
                                });
                            }
                        }
                    } else {
                        bound.nonexact_sanitizer_spans.push(target_span);
                    }
                    for site in &sites {
                        if span_contains(target_span, site.span) {
                            bound.sanitizers.insert(site.id);
                            bound.nonexact_sanitized_instrs.insert(site.id);
                        }
                    }
                }
            }
            TaintClauseKind::Sink => {
                let (report_file, report_span) = resolve_span(spec.report_span);
                let focus = spec.focus.map(|f| {
                    let (_, fspan) = resolve_span(f.span);
                    FocusTarget {
                        node: f.node,
                        span: fspan,
                    }
                });
                let entry = BoundSink {
                    rule_id,
                    focus,
                    report_file,
                    report_span,
                    exact: spec.exact,
                };
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, spec.ast_node, spec.match_span)
                    {
                        bound.sinks.entry(il_id).or_default().push(entry);
                    } else if let Some(rs) =
                        select_exact_rval(&rval_sites, spec.ast_node, spec.match_span)
                    {
                        match rs.owner {
                            RvalOwner::Instr(il_id) => {
                                bound.sinks.entry(il_id).or_default().push(entry);
                            }
                            RvalOwner::Terminator(bb_id) => {
                                bound.term_sinks.entry(bb_id).or_default().push(entry);
                            }
                        }
                    } else {
                        // Fallback for statement-level `return ...` / `raise ...` terminators
                        // whose AST node itself wraps a terminator expression.
                        for bb in &cfg.blocks {
                            let term_span = match &bb.terminator {
                                Terminator::Return(Some(rv))
                                | Terminator::Throw(Some(rv))
                                | Terminator::Branch { cond: rv, .. } => {
                                    Some(ast_span_of(ast, rv.origin_ast, rv.origin.range))
                                }
                                _ => None,
                            };
                            if let Some(ts) = term_span
                                && span_contains(spec.match_span, ts)
                            {
                                bound.term_sinks.entry(bb.id).or_default().push(entry);
                            }
                        }
                    }
                } else {
                    for site in &sites {
                        if span_contains(spec.match_span, site.span) {
                            bound.sinks.entry(site.id).or_default().push(entry);
                        }
                    }
                    for bb in &cfg.blocks {
                        let term_span = match &bb.terminator {
                            Terminator::Return(Some(rv))
                            | Terminator::Throw(Some(rv))
                            | Terminator::Branch { cond: rv, .. } => {
                                Some(ast_span_of(ast, rv.origin_ast, rv.origin.range))
                            }
                            _ => None,
                        };
                        if let Some(ts) = term_span
                            && span_contains(spec.match_span, ts)
                        {
                            bound.term_sinks.entry(bb.id).or_default().push(entry);
                        }
                    }
                }
            }
        }
    }

    // Bind locally resolved indirect function-pointer calls (e.g. C `fn = popen; fn(user, "r");`)
    // against direct-call sink hints while honoring arity, literal args, `pattern-not`, and `pattern-inside`.
    if !cfg.indirect_call_targets.is_empty() && !indirect_sink_hints.is_empty() {
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                let Some(targets) = cfg.indirect_call_targets.get(&instr.id) else {
                    continue;
                };
                let IlInstrKind::Call { args, .. } = &instr.kind else {
                    continue;
                };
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
                        rule_id,
                        focus,
                        report_file,
                        report_span,
                        exact: hint.exact,
                    });
                }
            }
        }
    }

    bound
}

/// Selects the matching non-synthetic instruction for an `exact: true` spec:
/// 1. Prefer exact `AstNodeId` correspondence (`origin_ast == Some(target_ast)`).
/// 2. Fall back to the largest non-synthetic `IlNodeId` strictly contained in `target_span`.
fn select_exact_instr(
    sites: &[InstrSite],
    target_ast: AstNodeId,
    target_span: ByteSpan,
) -> Option<IlNodeId> {
    if let Some(site) = sites.iter().find(|s| s.origin_ast == Some(target_ast)) {
        return Some(site.id);
    }
    sites
        .iter()
        .filter(|s| span_contains(target_span, s.span))
        .max_by_key(|s| (s.span.len(), s.id.0))
        .map(|s| s.id)
}

/// Selects the matching non-synthetic `Rval` site for an `exact: true` non-call spec.
fn select_exact_rval(
    sites: &[RvalSite],
    target_ast: AstNodeId,
    target_span: ByteSpan,
) -> Option<&RvalSite> {
    if let Some(site) = sites.iter().find(|s| s.origin_ast == Some(target_ast)) {
        return Some(site);
    }
    sites
        .iter()
        .filter(|s| span_contains(target_span, s.span))
        .max_by_key(|s| s.span.len())
}
