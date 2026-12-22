//! Intraprocedural forward CFG worklist fixpoint with field/container taint shapes,
//! bounded loop convergence, ADR 0001 exactness, and collapsed statement-level traces.

use crate::bind::{BoundSink, BoundTaintSpecs, ast_span_of, bind_taint_specs_with_ast};
use crate::models::LibraryModelCatalog;
use crate::shape::{TaintOrigin, TaintSet, TaintShape, TraceStepEntry};
use octo_core::{
    BasicBlockId, ByteSpan, CallTarget, FileCfgs, FileId, FocusTarget, FunctionCfg, IlInstr,
    IlInstrKind, IncompleteCode, IncompleteSiteKey, IndirectSinkHint, NormalizedAst, RawSpecMatch,
    RuleId, Terminator, TraceStepKind, VarBase,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Resource limits controlling intraprocedural and interprocedural taint solving.
#[derive(Copy, Clone, Debug)]
pub struct TaintLimits<'a> {
    /// Maximum times any basic block may be processed during CFG fixpoint (default `100`).
    pub max_cfg_iters: u32,
    /// Maximum fixed-point rounds for cyclic/mutually recursive SCCs (default `16`).
    pub max_scc_rounds: u32,
    /// Maximum recursive field/container taint shape depth (default `8`).
    pub max_shape_depth: u32,
    /// Maximum targets joined at a polymorphic call site (default `32`).
    pub max_polymorphic_targets: u32,
    /// Maximum trace steps retained per taint origin (default `32`).
    pub max_trace_hops: u32,
    /// Instant after which the cross-file solve stops, keeping what it found (default none).
    pub deadline: Option<Instant>,
    /// Flag that stops the cross-file solve when set (default none).
    pub cancel: Option<&'a AtomicBool>,
}

impl TaintLimits<'_> {
    /// Whether the deadline has passed or cancellation was requested.
    pub(crate) fn should_stop(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
            || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl Default for TaintLimits<'_> {
    fn default() -> Self {
        Self {
            max_cfg_iters: 100,
            max_scc_rounds: 16,
            max_shape_depth: 8,
            max_polymorphic_targets: 32,
            max_trace_hops: 32,
            deadline: None,
            cancel: None,
        }
    }
}

/// Unformatted trace step emitted by `octo-taint`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct TaintTraceStep {
    pub kind: TraceStepKind,
    pub file: FileId,
    pub span: ByteSpan,
    pub message: String,
}

/// Deduplicated local taint finding keyed by `(rule_id, source_span, sink_span)`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TaintFinding {
    pub rule_id: RuleId,
    pub file: FileId,
    pub source_span: ByteSpan,
    pub sink_span: ByteSpan,
    pub trace: Vec<TaintTraceStep>,
}

/// Output of running local taint analysis on a file or single callable.
#[derive(Clone, Debug, Default)]
pub struct LocalTaintOutput {
    pub findings: Vec<TaintFinding>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

type Env = FxHashMap<VarBase, TaintShape>;

/// Runs intraprocedural taint analysis across all callables in `file_cfgs` for every
/// rule present in `raw_specs`.
pub fn analyze_local_taint(
    file_cfgs: &FileCfgs,
    ast: &NormalizedAst,
    raw_specs: &[RawSpecMatch],
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
) -> LocalTaintOutput {
    analyze_local_taint_with_hints(file_cfgs, ast, raw_specs, &[], library_models, limits)
}

/// Runs intraprocedural taint analysis across all callables in `file_cfgs` with optional
/// indirect function-pointer sink hints (used for C local function-pointer bindings).
pub fn analyze_local_taint_with_hints(
    file_cfgs: &FileCfgs,
    ast: &NormalizedAst,
    raw_specs: &[RawSpecMatch],
    indirect_sink_hints: &[IndirectSinkHint],
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
) -> LocalTaintOutput {
    let mut output = LocalTaintOutput {
        findings: Vec::new(),
        incomplete: file_cfgs.incomplete.clone(),
    };
    if raw_specs.is_empty() && indirect_sink_hints.is_empty() {
        return output;
    }

    let mut rule_ids: BTreeSet<RuleId> = BTreeSet::new();
    for spec in raw_specs {
        rule_ids.insert(spec.rule_id);
    }
    for hint in indirect_sink_hints {
        rule_ids.insert(hint.rule_id);
    }

    let mut dedup: BTreeMap<(RuleId, ByteSpan, ByteSpan), TaintFinding> = BTreeMap::new();

    for rule_id in rule_ids {
        for cfg in &file_cfgs.cfgs {
            let res = analyze_local_taint_with_rule_and_hints(
                cfg,
                ast,
                rule_id,
                raw_specs,
                indirect_sink_hints,
                library_models,
                limits,
            );
            output.incomplete.extend(res.incomplete);
            for finding in res.findings {
                insert_shortest_finding(&mut dedup, finding);
            }
        }
    }

    output.findings = dedup.into_values().collect();
    output
}

/// Runs intraprocedural taint analysis on a single [`FunctionCfg`] for one `rule_id`.
pub fn analyze_local_taint_with_rule(
    cfg: &FunctionCfg,
    ast: &NormalizedAst,
    rule_id: RuleId,
    raw_specs: &[RawSpecMatch],
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
) -> LocalTaintOutput {
    analyze_local_taint_with_rule_and_hints(
        cfg,
        ast,
        rule_id,
        raw_specs,
        &[],
        library_models,
        limits,
    )
}

fn analyze_local_taint_with_rule_and_hints(
    cfg: &FunctionCfg,
    ast: &NormalizedAst,
    rule_id: RuleId,
    raw_specs: &[RawSpecMatch],
    indirect_sink_hints: &[IndirectSinkHint],
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
) -> LocalTaintOutput {
    let specs = bind_taint_specs_with_ast(cfg, Some(ast), raw_specs, rule_id, indirect_sink_hints);
    if specs.sources.is_empty()
        && specs.rval_sources.is_empty()
        && specs.nonexact_source_spans.is_empty()
    {
        return LocalTaintOutput::default();
    }
    if specs.sinks.is_empty() && specs.term_sinks.is_empty() {
        return LocalTaintOutput::default();
    }

    let n = cfg.blocks.len();
    let mut in_envs: Vec<Option<Env>> = vec![None; n];
    in_envs[cfg.entry.0 as usize] = Some(Env::default());

    let mut succs: Vec<Vec<BasicBlockId>> = vec![Vec::new(); n];
    for &(from, to, _) in &cfg.edges {
        let list = &mut succs[from.0 as usize];
        if !list.contains(&to) {
            list.push(to);
        }
    }

    let mut worklist: VecDeque<BasicBlockId> = VecDeque::new();
    let mut in_queue: Vec<bool> = vec![false; n];
    worklist.push_back(cfg.entry);
    in_queue[cfg.entry.0 as usize] = true;

    let mut visits: Vec<u32> = vec![0; n];
    let mut budget_exceeded = false;
    let mut findings: BTreeMap<(RuleId, ByteSpan, ByteSpan), TaintFinding> = BTreeMap::new();

    let mut ctx = TransferCtx {
        ast,
        rule_id,
        file_id: cfg.file,
        specs: &specs,
        library_models,
        max_shape_depth: limits.max_shape_depth as usize,
        max_trace_hops: limits.max_trace_hops as usize,
        findings: &mut findings,
    };

    while let Some(bb_id) = worklist.pop_front() {
        let bi = bb_id.0 as usize;
        in_queue[bi] = false;

        if visits[bi] >= limits.max_cfg_iters {
            budget_exceeded = true;
            continue;
        }
        visits[bi] += 1;

        let Some(mut env) = in_envs[bi].clone() else {
            continue;
        };

        let block = cfg.block(bb_id);
        for instr in &block.instrs {
            ctx.transfer_instr(instr, &mut env);
        }

        // Check return/throw/branch terminators for side-effect expressions and terminator sinks.
        match &block.terminator {
            Terminator::Branch { cond, .. }
            | Terminator::Return(Some(cond))
            | Terminator::Throw(Some(cond)) => {
                ctx.check_term_sinks(bb_id, cond, &env);
            }
            _ => {}
        }

        // Prune dead temporary variables using precomputed backward liveness bitsets.
        if let Some(live_bits) = cfg.live_out_for_block(bi) {
            env.retain(|base, _| match *base {
                VarBase::Temp(t) => {
                    let idx = t.0 as usize;
                    let word = idx / 64;
                    word < live_bits.len() && (live_bits[word] & (1u64 << (idx % 64))) != 0
                }
                VarBase::Local(_) | VarBase::Global(_) => true,
            });
        }

        for &succ_id in &succs[bi] {
            let si = succ_id.0 as usize;
            let changed = match &mut in_envs[si] {
                None => {
                    in_envs[si] = Some(env.clone());
                    true
                }
                Some(existing) => join_env(existing, &env, ctx.max_shape_depth),
            };
            if changed && !in_queue[si] {
                if visits[si] >= limits.max_cfg_iters {
                    budget_exceeded = true;
                } else {
                    worklist.push_back(succ_id);
                    in_queue[si] = true;
                }
            }
        }
    }

    let mut incomplete = Vec::new();
    if budget_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.origin.file,
            cfg.origin.range,
            IncompleteCode::LocalFixpointBudgetExceeded,
            Some(rule_id),
        ));
    }

    // Resolve expanded-view spans back to original UTF-8 OriginSpans when a SpanMap is present.
    let resolved_findings = if ast.span_map.is_some() {
        let mut dedup: BTreeMap<(RuleId, ByteSpan, ByteSpan), TaintFinding> = BTreeMap::new();
        for mut finding in findings.into_values() {
            let src_origin = ast.resolve_origin(finding.source_span);
            let sink_origin = ast.resolve_origin(finding.sink_span);
            finding.file = sink_origin.file;
            finding.source_span = src_origin.range;
            finding.sink_span = sink_origin.range;
            for step in &mut finding.trace {
                let step_origin = ast.resolve_origin(step.span);
                step.file = step_origin.file;
                step.span = step_origin.range;
            }
            insert_shortest_finding(&mut dedup, finding);
        }
        dedup.into_values().collect()
    } else {
        findings.into_values().collect()
    };

    LocalTaintOutput {
        findings: resolved_findings,
        incomplete,
    }
}

fn insert_shortest_finding(
    map: &mut BTreeMap<(RuleId, ByteSpan, ByteSpan), TaintFinding>,
    finding: TaintFinding,
) {
    let key = (finding.rule_id, finding.source_span, finding.sink_span);
    match map.get_mut(&key) {
        None => {
            map.insert(key, finding);
        }
        Some(existing) => {
            if finding.trace.len() < existing.trace.len() {
                *existing = finding;
            }
        }
    }
}

fn join_env(dst: &mut Env, src: &Env, max_depth: usize) -> bool {
    let mut changed = false;
    for (&var, shape) in src {
        if shape.is_empty() {
            continue;
        }
        match dst.get_mut(&var) {
            None => {
                dst.insert(var, shape.clone());
                changed = true;
            }
            Some(existing) => {
                changed |= existing.join(shape, max_depth);
            }
        }
    }
    changed
}

struct TransferCtx<'a> {
    ast: &'a NormalizedAst,
    rule_id: RuleId,
    file_id: FileId,
    specs: &'a BoundTaintSpecs,
    library_models: &'a LibraryModelCatalog,
    max_shape_depth: usize,
    max_trace_hops: usize,
    findings: &'a mut BTreeMap<(RuleId, ByteSpan, ByteSpan), TaintFinding>,
}

impl<'a> TransferCtx<'a> {
    fn snippet(&self, span: ByteSpan) -> String {
        let raw = self.ast.slice(span);
        let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.len() > 80 {
            let mut end = 77;
            while end > 0 && !collapsed.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &collapsed[..end])
        } else {
            collapsed
        }
    }

    fn make_source_shape(&self, source_span: ByteSpan) -> TaintShape {
        let origin = TaintOrigin::new(source_span);
        let step = TraceStepEntry {
            kind: TraceStepKind::Source,
            span: source_span,
            message: self.snippet(source_span),
        };
        TaintShape::from_set(TaintSet::single(origin, step))
    }

    fn eval_rval(&self, rv: &octo_core::Rval, env: &Env) -> TaintShape {
        let rv_ast_span = ast_span_of(Some(self.ast), rv.origin_ast, rv.origin.range);
        // Exact or nonexact sanitizer covering this expression suppresses taint.
        if self.specs.is_rval_sanitized(rv, rv_ast_span)
            || self.specs.is_in_nonexact_sanitizer(rv_ast_span)
        {
            return TaintShape::bot();
        }

        let mut shape = match &rv.kind {
            octo_core::RvalKind::Var(lval) => {
                env.get(&lval.base).map_or_else(TaintShape::bot, |s| {
                    s.read_shape(&lval.offsets, self.max_shape_depth)
                })
            }
            octo_core::RvalKind::Literal => TaintShape::bot(),
            octo_core::RvalKind::Unary(inner) => self.eval_rval(inner, env),
            octo_core::RvalKind::Binary(l, r) => {
                let mut acc = self.eval_rval(l, env);
                let rhs = self.eval_rval(r, env);
                acc.join(&rhs, self.max_shape_depth);
                acc
            }
            octo_core::RvalKind::Container(items) | octo_core::RvalKind::Format(items) => {
                let mut acc = TaintShape::bot();
                for item in items {
                    let s = self.eval_rval(item, env);
                    acc.join(&s, self.max_shape_depth);
                }
                acc
            }
        };

        // Bound non-call source directly on this Rval (e.g., `request.GET`, `d[k]`).
        if let Some(srcs) = self.specs.sources_for_rval(rv, rv_ast_span) {
            for s in srcs {
                shape.join(&self.make_source_shape(s.span), self.max_shape_depth);
            }
        }

        // Nonexact source covering this subexpression adds its source taint.
        if let Some(src_span) = self.specs.enclosing_nonexact_source(rv_ast_span) {
            shape.join(&self.make_source_shape(src_span), self.max_shape_depth);
        }

        shape
    }

    fn eval_focused_in_rval(
        &self,
        rv: &octo_core::Rval,
        focus: FocusTarget,
        env: &Env,
    ) -> Option<TaintSet> {
        let rv_ast_span = ast_span_of(Some(self.ast), rv.origin_ast, rv.origin.range);
        if rv.origin_ast == Some(focus.node) || rv_ast_span == focus.span {
            return Some(self.eval_rval(rv, env).flatten_all());
        }
        match &rv.kind {
            octo_core::RvalKind::Unary(inner) => self.eval_focused_in_rval(inner, focus, env),
            octo_core::RvalKind::Binary(l, r) => self
                .eval_focused_in_rval(l, focus, env)
                .or_else(|| self.eval_focused_in_rval(r, focus, env)),
            octo_core::RvalKind::Container(items) | octo_core::RvalKind::Format(items) => {
                for item in items {
                    if let Some(hit) = self.eval_focused_in_rval(item, focus, env) {
                        return Some(hit);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn record_sink_findings(&mut self, sink: &BoundSink, taint: &TaintSet) {
        if taint.is_empty() {
            return;
        }
        for (&origin, steps) in &taint.origins {
            let mut trace: Vec<TaintTraceStep> = steps
                .iter()
                .map(|s| TaintTraceStep {
                    kind: s.kind,
                    file: self.file_id,
                    span: s.span,
                    message: s.message.clone(),
                })
                .collect();
            trace.push(TaintTraceStep {
                kind: TraceStepKind::Sink,
                file: self.file_id,
                span: sink.report_span,
                message: self.snippet(sink.report_span),
            });
            insert_shortest_finding(
                self.findings,
                TaintFinding {
                    rule_id: self.rule_id,
                    file: self.file_id,
                    source_span: origin.span,
                    sink_span: sink.report_span,
                    trace,
                },
            );
        }
    }

    fn check_term_sinks(&mut self, bb_id: BasicBlockId, rv: &octo_core::Rval, env: &Env) {
        let Some(sinks) = self.specs.term_sinks.get(&bb_id) else {
            return;
        };
        let sinks_cloned = sinks.clone();
        for sink in &sinks_cloned {
            let rv_ast_span = ast_span_of(Some(self.ast), rv.origin_ast, rv.origin.range);
            if self.specs.is_in_nonexact_sanitizer(rv_ast_span) {
                continue;
            }
            let taint = if let Some(focus) = sink.focus {
                self.eval_focused_in_rval(rv, focus, env)
                    .unwrap_or_else(|| self.eval_rval(rv, env).flatten_all())
            } else {
                self.eval_rval(rv, env).flatten_all()
            };
            self.record_sink_findings(sink, &taint);
        }
    }

    fn check_instr_sinks(&mut self, instr: &IlInstr, env: &Env) {
        let Some(sinks) = self.specs.sinks.get(&instr.id) else {
            return;
        };
        // Nonexact sanitizer enclosing this sink instruction suppresses the sink.
        if self.specs.nonexact_sanitized_instrs.contains(&instr.id) {
            return;
        }

        let sinks_cloned = sinks.clone();
        for sink in &sinks_cloned {
            let taint = match &instr.kind {
                IlInstrKind::Call(call) => {
                    let receiver = &call.receiver;
                    let args = &call.args;
                    let kwargs = &call.kwargs;
                    let callee = &call.callee;
                    if let Some(focus) = sink.focus {
                        let mut found = receiver
                            .as_ref()
                            .and_then(|recv| self.eval_focused_in_rval(recv, focus, env));
                        if found.is_none() {
                            for arg in args {
                                if let Some(hit) = self.eval_focused_in_rval(arg, focus, env) {
                                    found = Some(hit);
                                    break;
                                }
                            }
                        }
                        if found.is_none() {
                            for (_, val) in kwargs {
                                if let Some(hit) = self.eval_focused_in_rval(val, focus, env) {
                                    found = Some(hit);
                                    break;
                                }
                            }
                        }
                        if found.is_none()
                            && let CallTarget::Dynamic(rv) = callee
                        {
                            found = self.eval_focused_in_rval(rv, focus, env);
                        }
                        found.unwrap_or_default()
                    } else {
                        let mut all = TaintSet::empty();
                        if let Some(recv) = receiver {
                            all.union_from(&self.eval_rval(recv, env).flatten_all());
                        }
                        for arg in args {
                            all.union_from(&self.eval_rval(arg, env).flatten_all());
                        }
                        for (_, val) in kwargs {
                            all.union_from(&self.eval_rval(val, env).flatten_all());
                        }
                        all
                    }
                }
                IlInstrKind::Assign { src, .. } => {
                    if let Some(focus) = sink.focus {
                        self.eval_focused_in_rval(src, focus, env)
                            .unwrap_or_else(|| self.eval_rval(src, env).flatten_all())
                    } else {
                        self.eval_rval(src, env).flatten_all()
                    }
                }
                IlInstrKind::Opaque { inputs, .. } => {
                    let mut all = TaintSet::empty();
                    for inp in inputs {
                        all.union_from(&self.eval_rval(inp, env).flatten_all());
                    }
                    all
                }
            };
            self.record_sink_findings(sink, &taint);
        }
    }

    fn transfer_instr(&mut self, instr: &IlInstr, env: &mut Env) {
        let is_sanitized = self.specs.sanitizers.contains(&instr.id);

        // 1. Evaluate sinks before sanitizing this instruction's own return value
        // (ADR 0001: exact sanitizer cleans returned value without hiding nested sinks in args).
        self.check_instr_sinks(instr, env);

        match &instr.kind {
            IlInstrKind::Assign { dst, src } => {
                let mut val = if is_sanitized {
                    TaintShape::bot()
                } else {
                    let mut v = self.eval_rval(src, env);
                    if let Some(srcs) = self.specs.sources.get(&instr.id) {
                        for s in srcs {
                            v.join(&self.make_source_shape(s.span), self.max_shape_depth);
                        }
                    }
                    v
                };

                if instr.is_statement_step && !instr.is_synthetic && !val.is_empty() {
                    let instr_ast_span =
                        ast_span_of(Some(self.ast), instr.origin_ast, instr.origin.range);
                    let step = TraceStepEntry {
                        kind: TraceStepKind::Propagation,
                        span: instr_ast_span,
                        message: self.snippet(instr_ast_span),
                    };
                    // Avoid redundant propagation step when the statement IS the exact source span.
                    let is_same_as_source = self
                        .specs
                        .sources
                        .get(&instr.id)
                        .is_some_and(|s| s.iter().any(|b| b.span == instr_ast_span));
                    if !is_same_as_source {
                        val = val.with_step(&step, self.max_trace_hops);
                    }
                }

                let entry = env.entry(dst.base).or_insert_with(TaintShape::bot);
                entry.write(&dst.offsets, val, self.max_shape_depth);
            }
            IlInstrKind::Call(call) => {
                let dst = &call.dst;
                let callee = &call.callee;
                let receiver = &call.receiver;
                let args = &call.args;
                let kwargs = &call.kwargs;
                // Collect arg/kwarg taint (respecting nonexact spans inside args).
                let mut arg_shape = TaintShape::bot();
                for arg in args {
                    arg_shape.join(&self.eval_rval(arg, env), self.max_shape_depth);
                }
                for (_, val) in kwargs {
                    arg_shape.join(&self.eval_rval(val, env), self.max_shape_depth);
                }

                let call_model = match callee {
                    CallTarget::Direct { name, .. } => self.library_models.model_for(name),
                    CallTarget::Dynamic(_) => None,
                };

                // Mutating receiver method (e.g., `lst.append(src)`):
                // taint receiver at container level ONLY — never contaminate unrelated locals.
                if !is_sanitized
                    && call_model.is_some_and(|m| m.mutates_receiver)
                    && let Some(octo_core::Rval {
                        kind: octo_core::RvalKind::Var(recv_lval),
                        ..
                    }) = receiver
                    && !matches!(recv_lval.base, VarBase::Temp(_))
                {
                    let flat_args = arg_shape.flatten_all();
                    if !flat_args.is_empty() {
                        let entry = env.entry(recv_lval.base).or_insert_with(TaintShape::bot);
                        if recv_lval.offsets.is_empty() {
                            entry.taint_container(&flat_args, self.max_shape_depth);
                        } else {
                            let mut sub =
                                entry.read_shape(&recv_lval.offsets, self.max_shape_depth);
                            sub.taint_container(&flat_args, self.max_shape_depth);
                            entry.write(&recv_lval.offsets, sub, self.max_shape_depth);
                        }
                    }
                }

                // C string/memory-copy destination mutation (e.g., `strcpy(dst, src)`, `strncat(dst + off, src, n)`):
                // taint destination buffer at arg[0] from arguments `1..`.
                if !is_sanitized
                    && call_model.is_some_and(|m| m.mutates_arg0_from_rest)
                    && args.len() >= 2
                    && let Some(dst_lval) = crate::models::extract_buffer_lval(&args[0])
                    && !matches!(dst_lval.base, VarBase::Temp(_))
                {
                    let mut src_shape = TaintShape::bot();
                    for arg in &args[1..] {
                        src_shape.join(&self.eval_rval(arg, env), self.max_shape_depth);
                    }
                    if !src_shape.is_empty() {
                        let appends = call_model.is_some_and(|m| m.appends_arg0);
                        let entry = env.entry(dst_lval.base).or_insert_with(TaintShape::bot);
                        if appends {
                            let mut combined =
                                entry.read_shape(&dst_lval.offsets, self.max_shape_depth);
                            combined.join(&src_shape, self.max_shape_depth);
                            entry.write(&dst_lval.offsets, combined, self.max_shape_depth);
                        } else {
                            entry.write(&dst_lval.offsets, src_shape, self.max_shape_depth);
                        }
                    }
                }

                let ret_shape = if is_sanitized {
                    TaintShape::bot()
                } else if let Some(srcs) = self.specs.sources.get(&instr.id) {
                    let mut out = TaintShape::bot();
                    for s in srcs {
                        out.join(&self.make_source_shape(s.span), self.max_shape_depth);
                    }
                    if let Some(m) = call_model {
                        for arg in m.source_out_args.select(args) {
                            if let Some(buf_lval) = crate::models::extract_buffer_lval(arg)
                                && !matches!(buf_lval.base, VarBase::Temp(_))
                            {
                                let entry =
                                    env.entry(buf_lval.base).or_insert_with(TaintShape::bot);
                                entry.write(&buf_lval.offsets, out.clone(), self.max_shape_depth);
                            }
                        }
                    }
                    out
                } else if call_model.is_some_and(|m| !m.return_propagates) {
                    // Modeled library call returns a clean value (e.g., `list.append` -> None).
                    TaintShape::bot()
                } else {
                    // Conservative unknown-call propagation: receiver + args + kwargs -> return.
                    let mut out = arg_shape;
                    if let Some(recv) = receiver {
                        out.join(&self.eval_rval(recv, env), self.max_shape_depth);
                    }
                    if let CallTarget::Dynamic(rv) = callee {
                        out.join(&self.eval_rval(rv, env), self.max_shape_depth);
                    }
                    out
                };

                if let Some(d) = dst {
                    let entry = env.entry(d.base).or_insert_with(TaintShape::bot);
                    entry.write(&d.offsets, ret_shape, self.max_shape_depth);
                }
            }
            IlInstrKind::Opaque { inputs, dst, .. } => {
                if let Some(d) = dst {
                    let mut out = TaintShape::bot();
                    if !is_sanitized {
                        for inp in inputs {
                            out.join(&self.eval_rval(inp, env), self.max_shape_depth);
                        }
                    }
                    let entry = env.entry(d.base).or_insert_with(TaintShape::bot);
                    entry.write(&d.offsets, out, self.max_shape_depth);
                }
            }
        }
    }
}
