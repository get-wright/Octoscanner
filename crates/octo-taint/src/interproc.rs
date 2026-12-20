//! Shared context-sensitive, field-sensitive interprocedural SCC summary solver.
//!
//! Operates solely on `octo-core` types (`ProgramModel`, `FunctionCfg`, `RawSpecMatch`)
//! with zero dependency on `tree-sitter` or language adapters (ADR 0002, ADR 0004).
//!
//! `FunctionSummary` stores pure semantic transfer facts with ZERO raw byte offsets
//! so whitespace/body-span shifts never invalidate downstream callers (ADR 0005).

use crate::bind::{BoundSink, BoundTaintSpecs, bind_taint_specs};
use crate::models::LibraryModelCatalog;
use crate::solver::{TaintLimits, TaintTraceStep};
use octo_core::{
    BasicBlockId, ByteSpan, CallResolution, CallSiteKey, CallTarget, CallableId, FileCfgs, FileId,
    FocusTarget, FuncId, FunctionCfg, IlInstr, IlInstrKind, IncompleteCode, IncompleteSiteKey,
    LvalOffset, ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, Terminator, TraceStepKind,
    VarBase,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Semantic field/container path relative to a formal parameter or return value.
///
/// Strictly decoupled from source byte offsets (ADR 0005).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct AccessPath {
    pub param_idx: u32,
    pub offsets: Vec<LvalOffset>,
}

impl AccessPath {
    pub fn new(param_idx: u32, offsets: Vec<LvalOffset>) -> Self {
        Self { param_idx, offsets }
    }
}

/// Span-decoupled semantic summary of one callable for one rule.
///
/// Implements `Eq + PartialEq` without source byte offsets so whitespace or sibling
/// edits inside a callee stop caller cascades (ADR 0005 Early Cutoff #2).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FunctionSummary {
    /// Destination return offset -> set of parameter access paths flowing into it.
    pub param_to_return: BTreeMap<Vec<LvalOffset>, BTreeSet<AccessPath>>,
    /// `(return_offsets, local_source_id)` for rule sources created inside this callable/callees.
    pub internal_source_to_return: BTreeSet<(Vec<LvalOffset>, u32)>,
    /// `(param_path, sink_func, local_sink_id)` for parameter taint reaching an internal sink.
    pub param_to_sink: BTreeSet<(AccessPath, FuncId, u32)>,
    /// Direct mutations of receiver (`self`, param 0) or out-parameter fields/containers:
    /// `mutated_param_path -> set of source param paths`.
    pub param_to_param_mutation: BTreeMap<AccessPath, BTreeSet<AccessPath>>,
    /// `(mutated_param_path, local_source_id)` for internal sources written into a receiver/out-param.
    pub internal_source_to_param_mutation: BTreeSet<(AccessPath, u32)>,
}

impl FunctionSummary {
    /// Monotonically joins `other` into `self`.
    ///
    /// Returns `true` strictly when at least one new semantic transfer fact was added.
    pub fn join_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (dst_off, srcs) in &other.param_to_return {
            let entry = self.param_to_return.entry(dst_off.clone()).or_default();
            for s in srcs {
                changed |= entry.insert(s.clone());
            }
        }
        for item in &other.internal_source_to_return {
            changed |= self.internal_source_to_return.insert(item.clone());
        }
        for item in &other.param_to_sink {
            changed |= self.param_to_sink.insert(item.clone());
        }
        for (dst_p, srcs) in &other.param_to_param_mutation {
            let entry = self
                .param_to_param_mutation
                .entry(dst_p.clone())
                .or_default();
            for s in srcs {
                changed |= entry.insert(s.clone());
            }
        }
        for item in &other.internal_source_to_param_mutation {
            changed |= self.internal_source_to_param_mutation.insert(item.clone());
        }
        changed
    }

    /// Returns true if the summary carries no transfer facts.
    pub fn is_empty(&self) -> bool {
        self.param_to_return.is_empty()
            && self.internal_source_to_return.is_empty()
            && self.param_to_sink.is_empty()
            && self.param_to_param_mutation.is_empty()
            && self.internal_source_to_param_mutation.is_empty()
    }
}

/// Separate per-callable span/trace provenance table paired with [`FunctionSummary`].
#[derive(Clone, Debug, Default)]
struct SummaryTraceData {
    source_meta: Vec<(FileId, ByteSpan, String)>,
    sink_meta: Vec<(FileId, ByteSpan, String)>,
    source_id_by_loc: BTreeMap<(FileId, ByteSpan), u32>,
    sink_id_by_loc: BTreeMap<(FileId, ByteSpan), u32>,
    /// `(return_offsets, src_id) -> shortest trace steps from source to return`.
    internal_src_ret_traces: BTreeMap<(Vec<LvalOffset>, u32), Vec<TaintTraceStep>>,
    /// `(return_offsets, param_path) -> shortest trace steps from parameter to return`.
    param_ret_traces: BTreeMap<(Vec<LvalOffset>, AccessPath), Vec<TaintTraceStep>>,
    /// `(param_path, sink_func, sink_id) -> shortest trace steps from parameter to sink`.
    param_sink_traces: BTreeMap<(AccessPath, FuncId, u32), Vec<TaintTraceStep>>,
    /// `(mutated_path, src_id) -> shortest trace steps`.
    internal_src_mut_traces: BTreeMap<(AccessPath, u32), Vec<TaintTraceStep>>,
    /// `(mutated_path, src_param_path) -> shortest trace steps`.
    param_mut_traces: BTreeMap<(AccessPath, AccessPath), Vec<TaintTraceStep>>,
}

impl SummaryTraceData {
    fn intern_source(&mut self, file: FileId, span: ByteSpan, snippet: String) -> u32 {
        if let Some(&id) = self.source_id_by_loc.get(&(file, span)) {
            return id;
        }
        let id = self.source_meta.len() as u32;
        self.source_meta.push((file, span, snippet));
        self.source_id_by_loc.insert((file, span), id);
        id
    }

    fn intern_sink(&mut self, file: FileId, span: ByteSpan, snippet: String) -> u32 {
        if let Some(&id) = self.sink_id_by_loc.get(&(file, span)) {
            return id;
        }
        let id = self.sink_meta.len() as u32;
        self.sink_meta.push((file, span, snippet));
        self.sink_id_by_loc.insert((file, span), id);
        id
    }
}

/// Deduplicated cross-file taint finding keyed by
/// `(rule_id, source_file, source_span, sink_file, sink_span)`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct InterprocFinding {
    pub rule_id: RuleId,
    pub source_file: FileId,
    pub source_span: ByteSpan,
    pub sink_file: FileId,
    pub sink_span: ByteSpan,
    pub trace: Vec<TaintTraceStep>,
}

/// Output of running the shared interprocedural taint solver for a rule.
#[derive(Clone, Debug, Default)]
pub struct InterprocOutput {
    pub findings: Vec<InterprocFinding>,
    pub summaries: BTreeMap<FuncId, FunctionSummary>,
    pub incomplete: Vec<IncompleteSiteKey>,
    /// Deterministic callees-first Tarjan SCC order executed by the solver.
    pub scc_order: Vec<Vec<FuncId>>,
}

// =============================================================================
// Internal symbolic taint shape lattice
// =============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum SymOrigin {
    Source {
        file: FileId,
        span: ByteSpan,
    },
    Param {
        param_idx: u32,
        offsets: Vec<LvalOffset>,
    },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct SymTaintSet {
    origins: BTreeMap<SymOrigin, Vec<TaintTraceStep>>,
}

impl SymTaintSet {
    fn empty() -> Self {
        Self::default()
    }

    fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    fn single(origin: SymOrigin, steps: Vec<TaintTraceStep>) -> Self {
        let mut origins = BTreeMap::new();
        origins.insert(origin, steps);
        Self { origins }
    }

    /// Unions `other` into `self`. Returns `true` strictly when a new origin key is added.
    fn union_from(&mut self, other: &Self) -> bool {
        let mut new_origin = false;
        for (origin, steps) in &other.origins {
            match self.origins.get_mut(origin) {
                None => {
                    self.origins.insert(origin.clone(), steps.clone());
                    new_origin = true;
                }
                Some(existing) => {
                    if is_better_trace(steps, existing) {
                        *existing = steps.clone();
                    }
                }
            }
        }
        new_origin
    }

    fn with_step(
        &self,
        step: &TaintTraceStep,
        max_hops: usize,
        trace_truncated: &mut bool,
    ) -> Self {
        if self.is_empty() {
            return Self::empty();
        }
        let mut origins = BTreeMap::new();
        for (origin, steps) in &self.origins {
            origins.insert(
                origin.clone(),
                append_trace_step(steps, step, max_hops, trace_truncated),
            );
        }
        Self { origins }
    }

    fn with_steps(
        &self,
        extra: &[TaintTraceStep],
        max_hops: usize,
        trace_truncated: &mut bool,
    ) -> Self {
        if self.is_empty() {
            return Self::empty();
        }
        let mut origins = BTreeMap::new();
        for (origin, steps) in &self.origins {
            let mut next = steps.clone();
            for st in extra {
                next = append_trace_step(&next, st, max_hops, trace_truncated);
            }
            origins.insert(origin.clone(), next);
        }
        Self { origins }
    }

    /// Extends every symbolic `Param` origin by reading field/index offset `off`,
    /// folding at `max_depth` so recursive field reads (`f(x.next)`) always converge.
    fn project_offset(
        &self,
        off: &LvalOffset,
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        let mut origins = BTreeMap::new();
        for (origin, steps) in &self.origins {
            let projected = match origin {
                SymOrigin::Param { param_idx, offsets } => {
                    if offsets.len() >= max_depth {
                        *depth_exceeded = true;
                        origin.clone()
                    } else {
                        let mut next = offsets.clone();
                        next.push(off.clone());
                        SymOrigin::Param {
                            param_idx: *param_idx,
                            offsets: next,
                        }
                    }
                }
                SymOrigin::Source { .. } => origin.clone(),
            };
            match origins.get_mut(&projected) {
                None => {
                    origins.insert(projected, steps.clone());
                }
                Some(existing) => {
                    if is_better_trace(steps, existing) {
                        *existing = steps.clone();
                    }
                }
            }
        }
        Self { origins }
    }
}

fn is_better_trace(candidate: &[TaintTraceStep], existing: &[TaintTraceStep]) -> bool {
    candidate.len() < existing.len() || (candidate.len() == existing.len() && candidate < existing)
}

fn append_trace_step(
    base: &[TaintTraceStep],
    step: &TaintTraceStep,
    max_hops: usize,
    truncated: &mut bool,
) -> Vec<TaintTraceStep> {
    if let Some(last) = base.last()
        && last.kind == step.kind
        && last.file == step.file
        && last.span == step.span
    {
        return base.to_vec();
    }
    let mut out = base.to_vec();
    if max_hops == 0 {
        *truncated = true;
        return out;
    }
    // Reserve one slot for the eventual sink step when adding non-sink hops.
    let limit = if step.kind == TraceStepKind::Sink {
        max_hops
    } else {
        max_hops.saturating_sub(1).max(1)
    };
    if out.len() < limit {
        out.push(step.clone());
    } else {
        *truncated = true;
    }
    out
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum SymShape {
    #[default]
    Bot,
    Obj {
        own: SymTaintSet,
        fields: BTreeMap<String, SymShape>,
        dynamic_index: Option<Box<SymShape>>,
        clean_fields: BTreeSet<String>,
    },
}

impl SymShape {
    fn bot() -> Self {
        Self::Bot
    }

    fn from_set(set: SymTaintSet) -> Self {
        if set.is_empty() {
            Self::Bot
        } else {
            Self::Obj {
                own: set,
                fields: BTreeMap::new(),
                dynamic_index: None,
                clean_fields: BTreeSet::new(),
            }
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Bot => true,
            Self::Obj {
                own,
                fields,
                dynamic_index,
                ..
            } => {
                own.is_empty()
                    && fields.values().all(Self::is_empty)
                    && dynamic_index.as_deref().is_none_or(Self::is_empty)
            }
        }
    }

    fn flatten_all(&self) -> SymTaintSet {
        let mut out = SymTaintSet::empty();
        self.collect_all(&mut out);
        out
    }

    fn collect_all(&self, out: &mut SymTaintSet) {
        if let Self::Obj {
            own,
            fields,
            dynamic_index,
            ..
        } = self
        {
            out.union_from(own);
            for f in fields.values() {
                f.collect_all(out);
            }
            if let Some(d) = dynamic_index {
                d.collect_all(out);
            }
        }
    }

    fn read_shape(
        &self,
        offsets: &[LvalOffset],
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        match (self, offsets.split_first()) {
            (Self::Bot, _) => Self::Bot,
            (_, None) => self.clone(),
            (
                Self::Obj {
                    own,
                    fields,
                    dynamic_index,
                    clean_fields,
                },
                Some((head, tail)),
            ) => match head {
                LvalOffset::Field(name) => {
                    if let Some(fshape) = fields.get(name) {
                        fshape.read_shape(tail, max_depth, depth_exceeded)
                    } else if clean_fields.contains(name) {
                        Self::Bot
                    } else if own
                        .origins
                        .keys()
                        .any(|o| matches!(o, SymOrigin::Param { .. }))
                    {
                        // Reading a field off a symbolic parameter creates a field-specific symbolic path
                        // while preserving concrete `Source` taint on `own`.
                        let projected = own.project_offset(head, max_depth, depth_exceeded);
                        Self::from_set(projected).read_shape(tail, max_depth, depth_exceeded)
                    } else {
                        Self::from_set(own.clone())
                    }
                }
                LvalOffset::DynamicIndex => match dynamic_index {
                    Some(ds) => {
                        let mut s = ds.read_shape(tail, max_depth, depth_exceeded);
                        if !own.is_empty() {
                            let proj = if own
                                .origins
                                .keys()
                                .any(|o| matches!(o, SymOrigin::Param { .. }))
                            {
                                own.project_offset(head, max_depth, depth_exceeded)
                            } else {
                                own.clone()
                            };
                            s.join(&Self::from_set(proj), max_depth, depth_exceeded);
                        }
                        s
                    }
                    None => {
                        let proj = if own
                            .origins
                            .keys()
                            .any(|o| matches!(o, SymOrigin::Param { .. }))
                        {
                            own.project_offset(head, max_depth, depth_exceeded)
                        } else {
                            own.clone()
                        };
                        Self::from_set(proj).read_shape(tail, max_depth, depth_exceeded)
                    }
                },
            },
        }
    }

    fn write(
        &mut self,
        offsets: &[LvalOffset],
        val: Self,
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) {
        let Some((head, tail)) = offsets.split_first() else {
            *self = val;
            return;
        };
        if max_depth == 0 {
            *depth_exceeded = true;
            let flat = val.flatten_all();
            if !flat.is_empty()
                && let Self::Obj { own, .. } = self.ensure_obj()
            {
                own.union_from(&flat);
            }
            return;
        }
        let Self::Obj {
            fields,
            dynamic_index,
            clean_fields,
            ..
        } = self.ensure_obj()
        else {
            unreachable!()
        };
        match head {
            LvalOffset::Field(name) => {
                if tail.is_empty() && val.is_empty() {
                    fields.remove(name);
                    clean_fields.insert(name.clone());
                } else {
                    clean_fields.remove(name);
                    let entry = fields.entry(name.clone()).or_insert_with(Self::bot);
                    entry.write(tail, val, max_depth - 1, depth_exceeded);
                }
            }
            LvalOffset::DynamicIndex => {
                let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
                if tail.is_empty() {
                    slot.join(&val, max_depth - 1, depth_exceeded);
                } else {
                    let mut nested = Self::bot();
                    nested.write(tail, val, max_depth - 1, depth_exceeded);
                    slot.join(&nested, max_depth - 1, depth_exceeded);
                }
            }
        }
    }

    fn taint_container(&mut self, val: &SymTaintSet, max_depth: usize, depth_exceeded: &mut bool) {
        if val.is_empty() {
            return;
        }
        let Self::Obj { dynamic_index, .. } = self.ensure_obj() else {
            unreachable!()
        };
        let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
        if max_depth == 0 {
            *depth_exceeded = true;
            slot.join(&Self::from_set(val.clone()), 0, depth_exceeded);
        } else {
            slot.join(&Self::from_set(val.clone()), max_depth - 1, depth_exceeded);
        }
    }

    fn with_step(
        &self,
        step: &TaintTraceStep,
        max_hops: usize,
        trace_truncated: &mut bool,
    ) -> Self {
        match self {
            Self::Bot => Self::Bot,
            Self::Obj {
                own,
                fields,
                dynamic_index,
                clean_fields,
            } => Self::Obj {
                own: own.with_step(step, max_hops, trace_truncated),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.with_step(step, max_hops, trace_truncated)))
                    .collect(),
                dynamic_index: dynamic_index
                    .as_deref()
                    .map(|d| Box::new(d.with_step(step, max_hops, trace_truncated))),
                clean_fields: clean_fields.clone(),
            },
        }
    }

    /// Appends multiple trace steps recursively without flattening `fields` or `clean_fields`.
    fn with_steps(
        &self,
        extra: &[TaintTraceStep],
        max_hops: usize,
        trace_truncated: &mut bool,
    ) -> Self {
        match self {
            Self::Bot => Self::Bot,
            Self::Obj {
                own,
                fields,
                dynamic_index,
                clean_fields,
            } => Self::Obj {
                own: own.with_steps(extra, max_hops, trace_truncated),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.with_steps(extra, max_hops, trace_truncated)))
                    .collect(),
                dynamic_index: dynamic_index
                    .as_deref()
                    .map(|d| Box::new(d.with_steps(extra, max_hops, trace_truncated))),
                clean_fields: clean_fields.clone(),
            },
        }
    }

    fn join(&mut self, other: &Self, max_depth: usize, depth_exceeded: &mut bool) -> bool {
        if matches!(other, Self::Bot) {
            return false;
        }
        if max_depth == 0 {
            if !other.is_empty() {
                *depth_exceeded = true;
            }
            let flat = other.flatten_all();
            if flat.is_empty() {
                return false;
            }
            let Self::Obj { own, .. } = self.ensure_obj() else {
                unreachable!()
            };
            return own.union_from(&flat);
        }
        let Self::Obj {
            own: o_own,
            fields: o_fields,
            dynamic_index: o_dyn,
            clean_fields: o_clean,
        } = other
        else {
            return false;
        };

        if matches!(self, Self::Bot) {
            let mut next = other.clone();
            next.prune_empty();
            if matches!(next, Self::Bot) {
                return false;
            }
            *self = next;
            return true;
        }
        let Self::Obj {
            own,
            fields,
            dynamic_index,
            clean_fields,
        } = self
        else {
            unreachable!()
        };

        let mut changed = own.union_from(o_own);
        let before_clean = clean_fields.len();
        clean_fields.retain(|k| o_clean.contains(k) && !o_fields.contains_key(k));
        if clean_fields.len() != before_clean {
            changed = true;
        }

        for (k, v) in o_fields {
            if !v.is_empty() && clean_fields.remove(k) {
                changed = true;
            }
            let entry = fields.entry(k.clone()).or_insert_with(Self::bot);
            changed |= entry.join(v, max_depth - 1, depth_exceeded);
        }
        if let Some(od) = o_dyn {
            let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
            changed |= slot.join(od, max_depth - 1, depth_exceeded);
        }
        changed
    }

    fn ensure_obj(&mut self) -> &mut Self {
        if matches!(self, Self::Bot) {
            *self = Self::Obj {
                own: SymTaintSet::empty(),
                fields: BTreeMap::new(),
                dynamic_index: None,
                clean_fields: BTreeSet::new(),
            };
        }
        self
    }

    fn prune_empty(&mut self) {
        if self.is_empty() {
            *self = Self::Bot;
        }
    }

    /// Collects all `(offset_path, SymTaintSet)` entries up to `max_depth`, folding deeper paths.
    fn collect_paths(
        &self,
        prefix: &mut Vec<LvalOffset>,
        max_depth: usize,
        depth_exceeded: &mut bool,
        out: &mut Vec<(Vec<LvalOffset>, SymTaintSet)>,
    ) {
        let Self::Obj {
            own,
            fields,
            dynamic_index,
            ..
        } = self
        else {
            return;
        };
        if !own.is_empty() {
            out.push((prefix.clone(), own.clone()));
        }
        if max_depth == 0 {
            let mut folded = SymTaintSet::empty();
            for v in fields.values() {
                v.collect_all(&mut folded);
            }
            if let Some(d) = dynamic_index {
                d.collect_all(&mut folded);
            }
            if !folded.is_empty() {
                *depth_exceeded = true;
                out.push((prefix.clone(), folded));
            }
            return;
        }
        for (k, v) in fields {
            prefix.push(LvalOffset::Field(k.clone()));
            v.collect_paths(prefix, max_depth - 1, depth_exceeded, out);
            prefix.pop();
        }
        if let Some(d) = dynamic_index {
            prefix.push(LvalOffset::DynamicIndex);
            d.collect_paths(prefix, max_depth - 1, depth_exceeded, out);
            prefix.pop();
        }
    }
}

type SymEnv = BTreeMap<VarBase, SymShape>;

// =============================================================================
// Deterministic callees-first Tarjan SCC computation
// =============================================================================

/// Computes strongly connected components in deterministic callees-first order.
pub fn compute_tarjan_sccs(model: &ProgramModel) -> Vec<Vec<FuncId>> {
    let n = model.funcs.len();
    let mut index: u32 = 0;
    let mut indices: Vec<Option<u32>> = vec![None; n];
    let mut lowlink: Vec<u32> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<FuncId>> = Vec::new();

    struct Tarjan<'a> {
        model: &'a ProgramModel,
        index: &'a mut u32,
        indices: &'a mut [Option<u32>],
        lowlink: &'a mut [u32],
        on_stack: &'a mut [bool],
        stack: &'a mut Vec<usize>,
        sccs: &'a mut Vec<Vec<FuncId>>,
    }

    impl<'a> Tarjan<'a> {
        fn strongconnect(&mut self, v: usize) {
            self.indices[v] = Some(*self.index);
            self.lowlink[v] = *self.index;
            *self.index += 1;
            self.stack.push(v);
            self.on_stack[v] = true;

            for &callee in self.model.call_graph.callees_of(FuncId(v as u32)) {
                let w = callee.0 as usize;
                if w >= self.indices.len() {
                    continue;
                }
                if self.indices[w].is_none() {
                    self.strongconnect(w);
                    self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
                } else if self.on_stack[w]
                    && let Some(wi) = self.indices[w]
                {
                    self.lowlink[v] = self.lowlink[v].min(wi);
                }
            }

            if self.lowlink[v] == self.indices[v].unwrap() {
                let mut scc = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack[w] = false;
                    scc.push(FuncId(w as u32));
                    if w == v {
                        break;
                    }
                }
                scc.sort_unstable();
                self.sccs.push(scc);
            }
        }
    }

    let mut t = Tarjan {
        model,
        index: &mut index,
        indices: &mut indices,
        lowlink: &mut lowlink,
        on_stack: &mut on_stack,
        stack: &mut stack,
        sccs: &mut sccs,
    };

    for v in 0..n {
        if t.indices[v].is_none() {
            t.strongconnect(v);
        }
    }

    sccs
}

// =============================================================================
// Public solver entry point
// =============================================================================

/// Solves context-sensitive, field-sensitive interprocedural taint across `model`
/// for one `rule_id`.
///
/// Works identically on parsed Python CFGs and parser-free synthetic unit tests.
pub fn solve_taint_rule(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    file_texts: &BTreeMap<FileId, &str>,
    rule_id: RuleId,
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
) -> InterprocOutput {
    let scc_order = compute_tarjan_sccs(model);
    let mut summaries: BTreeMap<FuncId, FunctionSummary> = BTreeMap::new();
    let mut trace_data: BTreeMap<FuncId, SummaryTraceData> = BTreeMap::new();
    let mut findings: BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding> =
        BTreeMap::new();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    // Pre-bind taint specs once per callable (ADR 0001).
    let mut bound_specs: BTreeMap<FuncId, BoundTaintSpecs> = BTreeMap::new();
    for (&fid, &cfg) in cfgs {
        if let Some(specs) = raw_specs_by_file.get(&cfg.file) {
            bound_specs.insert(fid, bind_taint_specs(cfg, specs, rule_id));
        } else {
            bound_specs.insert(fid, BoundTaintSpecs::default());
        }
    }

    let max_scc_rounds = limits.max_scc_rounds.max(1);

    for scc in &scc_order {
        let is_cyclic = scc.len() > 1
            || scc
                .first()
                .is_some_and(|&fid| model.call_graph.callees_of(fid).contains(&fid));
        let round_cap = if is_cyclic { max_scc_rounds } else { 1 };
        let mut converged = false;

        for _round in 0..round_cap {
            let mut scc_changed = false;
            for &fid in scc {
                let Some(&cfg) = cfgs.get(&fid) else {
                    continue;
                };
                let specs = bound_specs
                    .get(&fid)
                    .expect("bound_specs populated for all cfgs");
                let env = FnSolveEnv {
                    model,
                    summaries: &summaries,
                    trace_data_map: &trace_data,
                    file_texts,
                    rule_id,
                    library_models,
                    limits,
                };
                let mut fn_res = analyze_function_summary(fid, cfg, specs, &env);
                for inc in fn_res.incomplete {
                    incomplete_set.insert(inc);
                }
                for finding in fn_res.findings {
                    insert_shortest_interproc_finding(&mut findings, finding);
                }

                // Remap `src_id`/`sink_id` into the merged `trace_data[fid]` ID space BEFORE
                // joining into `summaries[fid]` so summary and trace-data IDs never drift.
                let td = trace_data.entry(fid).or_default();
                let (src_remap, sink_remap) = merge_trace_data(fid, td, &mut fn_res.trace_data);
                let remapped_summary =
                    remap_summary_ids(fid, &fn_res.summary, &src_remap, &sink_remap);

                let existing = summaries.entry(fid).or_default();
                let changed = existing.join_from(&remapped_summary);
                scc_changed |= changed;
            }
            if !scc_changed {
                converged = true;
                break;
            }
        }

        if is_cyclic && !converged {
            for &fid in scc {
                let meta = model.func(fid);
                incomplete_set.insert(IncompleteSiteKey::new(
                    meta.file,
                    meta.origin.range,
                    IncompleteCode::SccFixpointBudgetExceeded,
                    Some(rule_id),
                ));
            }
        }
    }

    InterprocOutput {
        findings: findings.into_values().collect(),
        summaries,
        incomplete: incomplete_set.into_iter().collect(),
        scc_order,
    }
}

// =============================================================================
// Incremental summary solver with Early Cutoff #2 and FileSpanMap (ADR 0005)
// =============================================================================

/// Per-file span table mapping stable file-local IR keys to current UTF-8 [`ByteSpan`]s.
///
/// Paired with span-decoupled [`FunctionSummary`] equality so whitespace and sibling edits
/// halt caller re-solving cascades while Stage 5 materializes exact updated spans (ADR 0005).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileSpanMap {
    pub callable_spans: BTreeMap<CallableId, ByteSpan>,
    pub instr_spans: BTreeMap<(CallableId, octo_core::IlNodeId), ByteSpan>,
    pub term_spans: BTreeMap<(CallableId, BasicBlockId), ByteSpan>,
}

impl FileSpanMap {
    /// Builds a [`FileSpanMap`] directly from a file's lowered CFGs.
    pub fn from_file_cfgs(cfgs: &FileCfgs) -> Self {
        let mut map = Self::default();
        for cfg in &cfgs.cfgs {
            map.callable_spans.insert(cfg.callable, cfg.origin.range);
            for block in &cfg.blocks {
                if let Some(span) = terminator_span(&block.terminator) {
                    map.term_spans.insert((cfg.callable, block.id), span);
                }
                for instr in &block.instrs {
                    map.instr_spans
                        .insert((cfg.callable, instr.id), instr.origin.range);
                }
            }
        }
        map
    }

    /// Computes a best-effort `old_span -> new_span` map between two revisions of the same file.
    pub fn diff_spans(&self, next: &FileSpanMap, out: &mut BTreeMap<ByteSpan, ByteSpan>) {
        for (cid, &old_sp) in &self.callable_spans {
            if let Some(&new_sp) = next.callable_spans.get(cid)
                && old_sp != new_sp
            {
                out.insert(old_sp, new_sp);
            }
        }
        for (k, &old_sp) in &self.instr_spans {
            if let Some(&new_sp) = next.instr_spans.get(k)
                && old_sp != new_sp
            {
                out.insert(old_sp, new_sp);
            }
        }
        for (k, &old_sp) in &self.term_spans {
            if let Some(&new_sp) = next.term_spans.get(k)
                && old_sp != new_sp
            {
                out.insert(old_sp, new_sp);
            }
        }
    }
}

fn terminator_span(term: &Terminator) -> Option<ByteSpan> {
    match term {
        Terminator::Branch { cond, .. } => Some(cond.origin.range),
        Terminator::Return(Some(rv)) | Terminator::Throw(Some(rv)) => Some(rv.origin.range),
        _ => None,
    }
}

/// Observability counters returned by [`solve_taint_rule_incremental`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct IncrementalSolveStats {
    pub scc_solves: usize,
    pub functions_solved: usize,
    pub early_cutoffs: usize,
    pub spans_rematerialized: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CallResolutionKeys {
    Resolved(Vec<(FileId, CallableId)>),
    PolymorphicMayTaint(Vec<(FileId, CallableId)>),
    Unresolved(IncompleteCode),
}

/// Persistent per-rule cache enabling incremental SCC re-solving and Early Cutoff #2 (ADR 0005).
#[derive(Clone, Debug, Default)]
pub struct IncrementalRuleCache {
    initialized: bool,
    summaries: BTreeMap<(FileId, CallableId), FunctionSummary>,
    trace_data: BTreeMap<(FileId, CallableId), SummaryTraceData>,
    fn_findings: BTreeMap<(FileId, CallableId), Vec<InterprocFinding>>,
    fn_incomplete: BTreeMap<(FileId, CallableId), Vec<IncompleteSiteKey>>,
    scc_incomplete: BTreeMap<Vec<(FileId, CallableId)>, Vec<IncompleteSiteKey>>,
    prev_func_keys: BTreeMap<FuncId, (FileId, CallableId)>,
    prev_call_targets:
        BTreeMap<(FileId, CallableId), BTreeMap<octo_core::IlNodeId, (CallResolutionKeys, bool)>>,
    prev_param_names: BTreeMap<(FileId, CallableId), Vec<String>>,
    prev_is_cyclic: BTreeMap<(FileId, CallableId), bool>,
}

impl IncrementalRuleCache {
    /// Creates an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether the cache has been populated by at least one solve pass.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Clears all cached state so the next solve runs cold.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

fn translate_call_resolution(
    res: &CallResolution,
    cur_keys: &BTreeMap<FuncId, (FileId, CallableId)>,
) -> CallResolutionKeys {
    match res {
        CallResolution::Resolved(ts) => CallResolutionKeys::Resolved(
            ts.iter()
                .filter_map(|fid| cur_keys.get(fid).copied())
                .collect(),
        ),
        CallResolution::PolymorphicMayTaint(ts) => CallResolutionKeys::PolymorphicMayTaint(
            ts.iter()
                .filter_map(|fid| cur_keys.get(fid).copied())
                .collect(),
        ),
        CallResolution::Unresolved(code) => CallResolutionKeys::Unresolved(*code),
    }
}

fn remap_summary_fids(
    summary: &FunctionSummary,
    old_to_new: &BTreeMap<FuncId, FuncId>,
) -> Option<FunctionSummary> {
    let mut param_to_sink = BTreeSet::new();
    for (ap, old_sf, sink_id) in &summary.param_to_sink {
        let &new_sf = old_to_new.get(old_sf)?;
        param_to_sink.insert((ap.clone(), new_sf, *sink_id));
    }
    Some(FunctionSummary {
        param_to_return: summary.param_to_return.clone(),
        internal_source_to_return: summary.internal_source_to_return.clone(),
        param_to_sink,
        param_to_param_mutation: summary.param_to_param_mutation.clone(),
        internal_source_to_param_mutation: summary.internal_source_to_param_mutation.clone(),
    })
}

fn remap_trace_data_fids(
    td: &SummaryTraceData,
    old_to_new: &BTreeMap<FuncId, FuncId>,
) -> Option<SummaryTraceData> {
    let mut param_sink_traces = BTreeMap::new();
    for ((ap, old_sf, sink_id), steps) in &td.param_sink_traces {
        let &new_sf = old_to_new.get(old_sf)?;
        param_sink_traces.insert((ap.clone(), new_sf, *sink_id), steps.clone());
    }
    Some(SummaryTraceData {
        source_meta: td.source_meta.clone(),
        sink_meta: td.sink_meta.clone(),
        source_id_by_loc: td.source_id_by_loc.clone(),
        sink_id_by_loc: td.sink_id_by_loc.clone(),
        internal_src_ret_traces: td.internal_src_ret_traces.clone(),
        param_ret_traces: td.param_ret_traces.clone(),
        param_sink_traces,
        internal_src_mut_traces: td.internal_src_mut_traces.clone(),
        param_mut_traces: td.param_mut_traces.clone(),
    })
}

fn record_step_span_remaps(
    old_steps: &[TaintTraceStep],
    new_steps: &[TaintTraceStep],
    out: &mut BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> bool {
    if old_steps.len() != new_steps.len() {
        return false;
    }
    for (o, n) in old_steps.iter().zip(new_steps.iter()) {
        if o.file != n.file || o.kind != n.kind {
            return false;
        }
        if o.span != n.span {
            out.entry(o.file).or_default().insert(o.span, n.span);
        }
    }
    true
}

/// Computes `old_span -> new_span` mappings between two semantically equivalent revisions of a
/// callable's `SummaryTraceData`. Returns `None` if trace step structure or counts changed,
/// signaling that callers should be re-solved to keep stitched traces exact.
fn diff_trace_data_spans(
    old_td: &SummaryTraceData,
    new_td: &SummaryTraceData,
    out: &mut BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> bool {
    if old_td.source_meta.len() != new_td.source_meta.len()
        || old_td.sink_meta.len() != new_td.sink_meta.len()
        || old_td.internal_src_ret_traces.len() != new_td.internal_src_ret_traces.len()
        || old_td.param_ret_traces.len() != new_td.param_ret_traces.len()
        || old_td.param_sink_traces.len() != new_td.param_sink_traces.len()
        || old_td.internal_src_mut_traces.len() != new_td.internal_src_mut_traces.len()
        || old_td.param_mut_traces.len() != new_td.param_mut_traces.len()
    {
        return false;
    }
    for ((of, os, _), (nf, ns, _)) in old_td.source_meta.iter().zip(new_td.source_meta.iter()) {
        if of != nf {
            return false;
        }
        if os != ns {
            out.entry(*of).or_default().insert(*os, *ns);
        }
    }
    for ((of, os, _), (nf, ns, _)) in old_td.sink_meta.iter().zip(new_td.sink_meta.iter()) {
        if of != nf {
            return false;
        }
        if os != ns {
            out.entry(*of).or_default().insert(*os, *ns);
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .internal_src_ret_traces
        .iter()
        .zip(new_td.internal_src_ret_traces.iter())
    {
        if ok != nk || !record_step_span_remaps(ov, nv, out) {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .param_ret_traces
        .iter()
        .zip(new_td.param_ret_traces.iter())
    {
        if ok != nk || !record_step_span_remaps(ov, nv, out) {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .param_sink_traces
        .iter()
        .zip(new_td.param_sink_traces.iter())
    {
        if ok != nk || !record_step_span_remaps(ov, nv, out) {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .internal_src_mut_traces
        .iter()
        .zip(new_td.internal_src_mut_traces.iter())
    {
        if ok != nk || !record_step_span_remaps(ov, nv, out) {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .param_mut_traces
        .iter()
        .zip(new_td.param_mut_traces.iter())
    {
        if ok != nk || !record_step_span_remaps(ov, nv, out) {
            return false;
        }
    }
    true
}

fn remap_span(
    file: FileId,
    span: ByteSpan,
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> (ByteSpan, bool) {
    if let Some(fmap) = remaps.get(&file)
        && let Some(&next) = fmap.get(&span)
        && next != span
    {
        return (next, true);
    }
    (span, false)
}

fn apply_remaps_to_trace_data(
    td: &mut SummaryTraceData,
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> usize {
    let mut updated = 0usize;
    let mut rebuild_src_idx = false;
    for (file, span, _) in &mut td.source_meta {
        let (next, changed) = remap_span(*file, *span, remaps);
        if changed {
            *span = next;
            rebuild_src_idx = true;
            updated += 1;
        }
    }
    if rebuild_src_idx {
        td.source_id_by_loc.clear();
        for (idx, &(file, span, _)) in td.source_meta.iter().enumerate() {
            td.source_id_by_loc.insert((file, span), idx as u32);
        }
    }
    let mut rebuild_sink_idx = false;
    for (file, span, _) in &mut td.sink_meta {
        let (next, changed) = remap_span(*file, *span, remaps);
        if changed {
            *span = next;
            rebuild_sink_idx = true;
            updated += 1;
        }
    }
    if rebuild_sink_idx {
        td.sink_id_by_loc.clear();
        for (idx, &(file, span, _)) in td.sink_meta.iter().enumerate() {
            td.sink_id_by_loc.insert((file, span), idx as u32);
        }
    }
    for steps in td
        .internal_src_ret_traces
        .values_mut()
        .chain(td.param_ret_traces.values_mut())
        .chain(td.param_sink_traces.values_mut())
        .chain(td.internal_src_mut_traces.values_mut())
        .chain(td.param_mut_traces.values_mut())
    {
        for step in steps {
            let (next, changed) = remap_span(step.file, step.span, remaps);
            if changed {
                step.span = next;
                updated += 1;
            }
        }
    }
    updated
}

/// Incrementally solves context-sensitive interprocedural taint for one rule, reusing cached
/// span-decoupled [`FunctionSummary`]s across revisions and enforcing Early Cutoff #2 (ADR 0005).
///
/// Produces findings, summaries, and completeness diagnostics identical to [`solve_taint_rule`].
#[allow(clippy::too_many_arguments)]
pub fn solve_taint_rule_incremental(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    file_texts: &BTreeMap<FileId, &str>,
    rule_id: RuleId,
    library_models: &LibraryModelCatalog,
    limits: &TaintLimits,
    dirty_files: &BTreeSet<FileId>,
    cache: &mut IncrementalRuleCache,
) -> (InterprocOutput, IncrementalSolveStats) {
    let mut stats = IncrementalSolveStats::default();
    let scc_order = compute_tarjan_sccs(model);

    // Map current FuncId <-> stable (FileId, CallableId) keys.
    let mut cur_keys: BTreeMap<FuncId, (FileId, CallableId)> = BTreeMap::new();
    let mut key_to_cur_fid: BTreeMap<(FileId, CallableId), FuncId> = BTreeMap::new();
    for meta in &model.funcs {
        let key = (meta.file, meta.callable);
        cur_keys.insert(meta.id, key);
        key_to_cur_fid.insert(key, meta.id);
    }

    let mut old_to_new_fid: BTreeMap<FuncId, FuncId> = BTreeMap::new();
    if cache.initialized {
        for (&old_fid, &key) in &cache.prev_func_keys {
            if let Some(&new_fid) = key_to_cur_fid.get(&key) {
                old_to_new_fid.insert(old_fid, new_fid);
            }
        }
    }

    // Build current call-target snapshots per callable.
    let mut cur_call_targets: BTreeMap<
        (FileId, CallableId),
        BTreeMap<octo_core::IlNodeId, (CallResolutionKeys, bool)>,
    > = BTreeMap::new();
    for (site_key, site_meta) in &model.call_graph.sites {
        cur_call_targets
            .entry((site_key.file, site_key.callable))
            .or_default()
            .insert(
                site_key.instr,
                (
                    translate_call_resolution(&site_meta.resolution, &cur_keys),
                    site_meta.receiver_binds_self,
                ),
            );
    }

    // Determine reverse caller adjacency for Early Cutoff #2 propagation.
    let mut reverse_callers: BTreeMap<FuncId, Vec<FuncId>> = BTreeMap::new();
    for (&caller, callees) in &model.call_graph.caller_callees {
        for &callee in callees {
            let list = reverse_callers.entry(callee).or_default();
            if !list.contains(&caller) {
                list.push(caller);
            }
        }
    }

    // Identify cyclic SCC membership and seed active summaries/trace_data in the new FuncId space.
    let mut cur_is_cyclic: BTreeMap<(FileId, CallableId), bool> = BTreeMap::new();
    for scc in &scc_order {
        let is_cyclic = scc.len() > 1
            || scc
                .first()
                .is_some_and(|&fid| model.call_graph.callees_of(fid).contains(&fid));
        for &fid in scc {
            if let Some(&key) = cur_keys.get(&fid) {
                cur_is_cyclic.insert(key, is_cyclic);
            }
        }
    }

    let mut summaries: BTreeMap<FuncId, FunctionSummary> = BTreeMap::new();
    let mut trace_data: BTreeMap<FuncId, SummaryTraceData> = BTreeMap::new();
    let mut dirty_fids: BTreeSet<FuncId> = BTreeSet::new();

    for meta in &model.funcs {
        let key = (meta.file, meta.callable);
        let fid = meta.id;
        if !cache.initialized {
            dirty_fids.insert(fid);
            continue;
        }
        let mut needs_solve = dirty_files.contains(&meta.file);
        if !needs_solve {
            let same_params = cache
                .prev_param_names
                .get(&key)
                .is_some_and(|p| p == &meta.param_names);
            let same_calls = cache
                .prev_call_targets
                .get(&key)
                .unwrap_or(&BTreeMap::new())
                == cur_call_targets.get(&key).unwrap_or(&BTreeMap::new());
            let same_cyclic = cache.prev_is_cyclic.get(&key) == cur_is_cyclic.get(&key);
            if !same_params || !same_calls || !same_cyclic {
                needs_solve = true;
            }
        }
        if let Some(old_sum) = cache.summaries.get(&key)
            && let Some(remapped_sum) = remap_summary_fids(old_sum, &old_to_new_fid)
            && let Some(old_td) = cache.trace_data.get(&key)
            && let Some(remapped_td) = remap_trace_data_fids(old_td, &old_to_new_fid)
        {
            summaries.insert(fid, remapped_sum);
            trace_data.insert(fid, remapped_td);
        } else {
            needs_solve = true;
        }
        if needs_solve {
            dirty_fids.insert(fid);
        }
    }

    // Drop stale entries for removed files/callables.
    if cache.initialized {
        cache
            .summaries
            .retain(|k, _| key_to_cur_fid.contains_key(k));
        cache
            .trace_data
            .retain(|k, _| key_to_cur_fid.contains_key(k));
        cache
            .fn_findings
            .retain(|k, _| key_to_cur_fid.contains_key(k));
        cache
            .fn_incomplete
            .retain(|k, _| key_to_cur_fid.contains_key(k));
    } else {
        cache.clear();
    }

    let max_scc_rounds = limits.max_scc_rounds.max(1);
    let mut solved_fids: BTreeSet<FuncId> = BTreeSet::new();
    let mut file_span_remaps: BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>> = BTreeMap::new();
    let mut new_scc_incomplete: BTreeMap<Vec<(FileId, CallableId)>, Vec<IncompleteSiteKey>> =
        BTreeMap::new();

    for scc in &scc_order {
        let scc_keys: Vec<(FileId, CallableId)> = scc.iter().map(|fid| cur_keys[fid]).collect();
        let is_cyclic = scc.len() > 1
            || scc
                .first()
                .is_some_and(|&fid| model.call_graph.callees_of(fid).contains(&fid));
        let has_dirty = scc.iter().any(|fid| dirty_fids.contains(fid));
        let has_cached_scc_inc = !is_cyclic || cache.scc_incomplete.contains_key(&scc_keys);

        if !has_dirty && has_cached_scc_inc {
            for &fid in scc {
                let key = cur_keys[&fid];
                if let Some(s) = summaries.get(&fid) {
                    cache.summaries.insert(key, s.clone());
                }
                if let Some(td) = trace_data.get(&fid) {
                    cache.trace_data.insert(key, td.clone());
                }
            }
            if let Some(inc) = cache.scc_incomplete.get(&scc_keys) {
                new_scc_incomplete.insert(scc_keys, inc.clone());
            }
            continue;
        }

        stats.scc_solves += 1;

        // Pre-bind taint specs only for callables in this dirty SCC.
        let mut scc_bound_specs: BTreeMap<FuncId, BoundTaintSpecs> = BTreeMap::new();
        for &fid in scc {
            if let Some(&cfg) = cfgs.get(&fid) {
                let specs = raw_specs_by_file
                    .get(&cfg.file)
                    .map_or_else(BoundTaintSpecs::default, |s| {
                        bind_taint_specs(cfg, s, rule_id)
                    });
                scc_bound_specs.insert(fid, specs);
            }
        }

        // Snapshot previous summaries and trace data before solving this SCC from scratch
        // (so removed flows inside edited functions or cyclic SCCs are never retained).
        let mut old_summaries: BTreeMap<FuncId, FunctionSummary> = BTreeMap::new();
        let mut old_trace_data: BTreeMap<FuncId, SummaryTraceData> = BTreeMap::new();
        for &fid in scc {
            if let Some(s) = summaries.remove(&fid) {
                old_summaries.insert(fid, s);
            }
            if let Some(td) = trace_data.remove(&fid) {
                old_trace_data.insert(fid, td);
            }
        }

        let round_cap = if is_cyclic { max_scc_rounds } else { 1 };
        let mut converged = false;
        let mut scc_findings: BTreeMap<FuncId, Vec<InterprocFinding>> = BTreeMap::new();
        let mut scc_incomplete_map: BTreeMap<FuncId, Vec<IncompleteSiteKey>> = BTreeMap::new();

        for _round in 0..round_cap {
            let mut scc_changed = false;
            for &fid in scc {
                let Some(&cfg) = cfgs.get(&fid) else {
                    continue;
                };
                let specs = scc_bound_specs
                    .get(&fid)
                    .expect("bound specs populated for dirty SCC");
                let env = FnSolveEnv {
                    model,
                    summaries: &summaries,
                    trace_data_map: &trace_data,
                    file_texts,
                    rule_id,
                    library_models,
                    limits,
                };
                let mut fn_res = analyze_function_summary(fid, cfg, specs, &env);
                stats.functions_solved += 1;

                // Replace per-callable findings and incomplete diagnostics with latest round results
                // (retaining discovered findings across rounds for cyclic SCCs).
                let f_entry = scc_findings.entry(fid).or_default();
                let mut merged_findings: BTreeMap<
                    (RuleId, FileId, ByteSpan, FileId, ByteSpan),
                    InterprocFinding,
                > = f_entry
                    .drain(..)
                    .map(|f| {
                        (
                            (
                                f.rule_id,
                                f.source_file,
                                f.source_span,
                                f.sink_file,
                                f.sink_span,
                            ),
                            f,
                        )
                    })
                    .collect();
                for finding in fn_res.findings {
                    insert_shortest_interproc_finding(&mut merged_findings, finding);
                }
                *f_entry = merged_findings.into_values().collect();

                let inc_entry = scc_incomplete_map.entry(fid).or_default();
                let mut inc_set: BTreeSet<IncompleteSiteKey> = inc_entry.drain(..).collect();
                inc_set.extend(fn_res.incomplete);
                *inc_entry = inc_set.into_iter().collect();

                let td = trace_data.entry(fid).or_default();
                let (src_remap, sink_remap) = merge_trace_data(fid, td, &mut fn_res.trace_data);
                let remapped_summary =
                    remap_summary_ids(fid, &fn_res.summary, &src_remap, &sink_remap);

                let existing = summaries.entry(fid).or_default();
                let changed = existing.join_from(&remapped_summary);
                scc_changed |= changed;
            }
            if !scc_changed {
                converged = true;
                break;
            }
        }

        if is_cyclic && !converged {
            let mut inc = Vec::new();
            for &fid in scc {
                let meta = model.func(fid);
                inc.push(IncompleteSiteKey::new(
                    meta.file,
                    meta.origin.range,
                    IncompleteCode::SccFixpointBudgetExceeded,
                    Some(rule_id),
                ));
            }
            new_scc_incomplete.insert(scc_keys, inc);
        }

        // Apply Early Cutoff #2: compare new span-decoupled `FunctionSummary` against cached.
        let scc_set: BTreeSet<FuncId> = scc.iter().copied().collect();
        for &fid in scc {
            solved_fids.insert(fid);
            let key = cur_keys[&fid];
            let new_sum = summaries.get(&fid).cloned().unwrap_or_default();
            let new_td = trace_data.get(&fid).cloned().unwrap_or_default();

            let mut propagate_to_callers = true;
            if cache.initialized
                && let Some(old_sum) = old_summaries.get(&fid)
                && old_sum == &new_sum
            {
                let old_td = old_trace_data.get(&fid).cloned().unwrap_or_default();
                if diff_trace_data_spans(&old_td, &new_td, &mut file_span_remaps) {
                    propagate_to_callers = false;
                    stats.early_cutoffs += 1;
                }
            }

            if propagate_to_callers && let Some(callers) = reverse_callers.get(&fid) {
                for &caller in callers {
                    if !scc_set.contains(&caller) {
                        dirty_fids.insert(caller);
                    }
                }
            }

            cache.summaries.insert(key, new_sum);
            cache.trace_data.insert(key, new_td);
            cache
                .fn_findings
                .insert(key, scc_findings.remove(&fid).unwrap_or_default());
            cache
                .fn_incomplete
                .insert(key, scc_incomplete_map.remove(&fid).unwrap_or_default());
        }
    }

    // Materialize updated UTF-8 byte spans for un-solved cached callers via FileSpanMap remaps.
    if !file_span_remaps.is_empty() {
        for (&fid, &key) in &cur_keys {
            if solved_fids.contains(&fid) {
                continue;
            }
            if let Some(findings) = cache.fn_findings.get_mut(&key) {
                for f in findings.iter_mut() {
                    let (ns, c1) = remap_span(f.source_file, f.source_span, &file_span_remaps);
                    if c1 {
                        f.source_span = ns;
                        stats.spans_rematerialized += 1;
                    }
                    let (nk, c2) = remap_span(f.sink_file, f.sink_span, &file_span_remaps);
                    if c2 {
                        f.sink_span = nk;
                        stats.spans_rematerialized += 1;
                    }
                    for step in &mut f.trace {
                        let (ns, c) = remap_span(step.file, step.span, &file_span_remaps);
                        if c {
                            step.span = ns;
                            stats.spans_rematerialized += 1;
                        }
                    }
                }
            }
            if let Some(td) = cache.trace_data.get_mut(&key) {
                stats.spans_rematerialized += apply_remaps_to_trace_data(td, &file_span_remaps);
            }
        }
    }

    // Ensure rule_id on cached findings/incomplete matches the active compiled RuleId.
    let mut all_findings: BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding> =
        BTreeMap::new();
    let mut all_incomplete: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    for key in key_to_cur_fid.keys() {
        if let Some(findings) = cache.fn_findings.get_mut(key) {
            for f in findings.iter_mut() {
                f.rule_id = rule_id;
                insert_shortest_interproc_finding(&mut all_findings, f.clone());
            }
        }
        if let Some(incs) = cache.fn_incomplete.get_mut(key) {
            for inc in incs.iter_mut() {
                inc.rule = Some(rule_id);
                all_incomplete.insert(*inc);
            }
        }
    }
    for incs in new_scc_incomplete.values_mut() {
        for inc in incs.iter_mut() {
            inc.rule = Some(rule_id);
            all_incomplete.insert(*inc);
        }
    }

    // Update cache snapshots for the next revision.
    cache.initialized = true;
    cache.scc_incomplete = new_scc_incomplete;
    cache.prev_func_keys = cur_keys;
    cache.prev_call_targets = cur_call_targets;
    cache.prev_param_names = model
        .funcs
        .iter()
        .map(|m| ((m.file, m.callable), m.param_names.clone()))
        .collect();
    cache.prev_is_cyclic = cur_is_cyclic;

    (
        InterprocOutput {
            findings: all_findings.into_values().collect(),
            summaries,
            incomplete: all_incomplete.into_iter().collect(),
            scc_order,
        },
        stats,
    )
}

fn insert_shortest_interproc_finding(
    map: &mut BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding>,
    finding: InterprocFinding,
) {
    let key = (
        finding.rule_id,
        finding.source_file,
        finding.source_span,
        finding.sink_file,
        finding.sink_span,
    );
    match map.get_mut(&key) {
        None => {
            map.insert(key, finding);
        }
        Some(existing) => {
            if is_better_trace(&finding.trace, &existing.trace) {
                *existing = finding;
            }
        }
    }
}

fn upsert_shortest_trace<K: Ord>(
    map: &mut BTreeMap<K, Vec<TaintTraceStep>>,
    key: K,
    steps: Vec<TaintTraceStep>,
) {
    match map.entry(key) {
        std::collections::btree_map::Entry::Vacant(v) => {
            v.insert(steps);
        }
        std::collections::btree_map::Entry::Occupied(mut o) => {
            if is_better_trace(&steps, o.get()) {
                o.insert(steps);
            }
        }
    }
}

fn remap_summary_ids(
    owner_fid: FuncId,
    summary: &FunctionSummary,
    src_remap: &BTreeMap<u32, u32>,
    sink_remap: &BTreeMap<u32, u32>,
) -> FunctionSummary {
    let internal_source_to_return = summary
        .internal_source_to_return
        .iter()
        .map(|(off, old_sid)| (off.clone(), *src_remap.get(old_sid).unwrap_or(old_sid)))
        .collect();
    let param_to_sink = summary
        .param_to_sink
        .iter()
        .map(|(ap, sf, old_kid)| {
            let new_kid = if *sf == owner_fid {
                *sink_remap.get(old_kid).unwrap_or(old_kid)
            } else {
                *old_kid
            };
            (ap.clone(), *sf, new_kid)
        })
        .collect();
    let internal_source_to_param_mutation = summary
        .internal_source_to_param_mutation
        .iter()
        .map(|(ap, old_sid)| (ap.clone(), *src_remap.get(old_sid).unwrap_or(old_sid)))
        .collect();
    FunctionSummary {
        param_to_return: summary.param_to_return.clone(),
        internal_source_to_return,
        param_to_sink,
        param_to_param_mutation: summary.param_to_param_mutation.clone(),
        internal_source_to_param_mutation,
    }
}

fn merge_trace_data(
    owner_fid: FuncId,
    dst: &mut SummaryTraceData,
    src: &mut SummaryTraceData,
) -> (BTreeMap<u32, u32>, BTreeMap<u32, u32>) {
    let mut src_remap: BTreeMap<u32, u32> = BTreeMap::new();
    for (old_id, (file, span, snip)) in src.source_meta.drain(..).enumerate() {
        let new_id = dst.intern_source(file, span, snip);
        src_remap.insert(old_id as u32, new_id);
    }
    let mut sink_remap: BTreeMap<u32, u32> = BTreeMap::new();
    for (old_id, (file, span, snip)) in src.sink_meta.drain(..).enumerate() {
        let new_id = dst.intern_sink(file, span, snip);
        sink_remap.insert(old_id as u32, new_id);
    }

    for ((off, old_sid), steps) in std::mem::take(&mut src.internal_src_ret_traces) {
        let new_sid = *src_remap.get(&old_sid).unwrap_or(&old_sid);
        upsert_shortest_trace(&mut dst.internal_src_ret_traces, (off, new_sid), steps);
    }
    for (k, steps) in std::mem::take(&mut src.param_ret_traces) {
        upsert_shortest_trace(&mut dst.param_ret_traces, k, steps);
    }
    for ((p, sf, old_kid), steps) in std::mem::take(&mut src.param_sink_traces) {
        let new_kid = if sf == owner_fid {
            *sink_remap.get(&old_kid).unwrap_or(&old_kid)
        } else {
            old_kid
        };
        upsert_shortest_trace(&mut dst.param_sink_traces, (p, sf, new_kid), steps);
    }
    for ((mp, old_sid), steps) in std::mem::take(&mut src.internal_src_mut_traces) {
        let new_sid = *src_remap.get(&old_sid).unwrap_or(&old_sid);
        upsert_shortest_trace(&mut dst.internal_src_mut_traces, (mp, new_sid), steps);
    }
    for (k, steps) in std::mem::take(&mut src.param_mut_traces) {
        upsert_shortest_trace(&mut dst.param_mut_traces, k, steps);
    }
    (src_remap, sink_remap)
}

struct FnSolveEnv<'a> {
    model: &'a ProgramModel,
    summaries: &'a BTreeMap<FuncId, FunctionSummary>,
    trace_data_map: &'a BTreeMap<FuncId, SummaryTraceData>,
    file_texts: &'a BTreeMap<FileId, &'a str>,
    rule_id: RuleId,
    library_models: &'a LibraryModelCatalog,
    limits: &'a TaintLimits,
}

struct FnSummaryResult {
    summary: FunctionSummary,
    trace_data: SummaryTraceData,
    findings: Vec<InterprocFinding>,
    incomplete: Vec<IncompleteSiteKey>,
}

fn analyze_function_summary(
    func_id: FuncId,
    cfg: &FunctionCfg,
    specs: &BoundTaintSpecs,
    solve_env: &FnSolveEnv<'_>,
) -> FnSummaryResult {
    let model = solve_env.model;
    let summaries = solve_env.summaries;
    let trace_data_map = solve_env.trace_data_map;
    let file_texts = solve_env.file_texts;
    let rule_id = solve_env.rule_id;
    let library_models = solve_env.library_models;
    let limits = solve_env.limits;

    let n = cfg.blocks.len();
    let max_shape_depth = limits.max_shape_depth as usize;
    let max_trace_hops = limits.max_trace_hops as usize;
    let max_poly = limits.max_polymorphic_targets.max(1) as usize;

    // Initialize formal parameters with symbolic taint origins.
    let mut entry_env = SymEnv::new();
    for (idx, &sym) in cfg.params.iter().enumerate() {
        let origin = SymOrigin::Param {
            param_idx: idx as u32,
            offsets: Vec::new(),
        };
        let step = TaintTraceStep {
            kind: TraceStepKind::Parameter,
            file: cfg.file,
            span: cfg.origin.range,
            message: format!("parameter #{idx}"),
        };
        entry_env.insert(
            VarBase::Local(sym),
            SymShape::from_set(SymTaintSet::single(origin, vec![step])),
        );
    }

    let mut in_envs: Vec<Option<SymEnv>> = vec![None; n];
    in_envs[cfg.entry.0 as usize] = Some(entry_env);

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
    let mut cfg_budget_exceeded = false;
    let mut depth_exceeded = false;
    let mut trace_truncated = false;
    let mut poly_exceeded: Vec<ByteSpan> = Vec::new();

    let mut summary = FunctionSummary::default();
    let mut local_td = SummaryTraceData::default();
    let mut findings: BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding> =
        BTreeMap::new();
    let mut ret_shape = SymShape::bot();

    let mut ctx = InterprocTransferCtx {
        func_id,
        cfg,
        model,
        specs,
        summaries,
        trace_data_map,
        file_texts,
        rule_id,
        library_models,
        max_shape_depth,
        max_trace_hops,
        max_poly,
        depth_exceeded: &mut depth_exceeded,
        trace_truncated: &mut trace_truncated,
        poly_exceeded: &mut poly_exceeded,
        summary: &mut summary,
        local_td: &mut local_td,
        findings: &mut findings,
    };

    while let Some(bb_id) = worklist.pop_front() {
        let bi = bb_id.0 as usize;
        in_queue[bi] = false;
        if visits[bi] >= limits.max_cfg_iters {
            cfg_budget_exceeded = true;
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

        match &block.terminator {
            Terminator::Branch { cond, .. } => {
                ctx.check_term_sinks(bb_id, cond, &env);
            }
            Terminator::Throw(Some(rv)) => {
                ctx.check_term_sinks(bb_id, rv, &env);
            }
            Terminator::Return(Some(rv)) => {
                ctx.check_term_sinks(bb_id, rv, &env);
                let mut rv_shape = ctx.eval_rval(rv, &env);
                if !rv_shape.is_empty() {
                    let ret_step = TaintTraceStep {
                        kind: TraceStepKind::Return,
                        file: cfg.file,
                        span: rv.origin.range,
                        message: format!("return {}", ctx.snippet(cfg.file, rv.origin.range)),
                    };
                    rv_shape =
                        rv_shape.with_step(&ret_step, ctx.max_trace_hops, ctx.trace_truncated);
                    ret_shape.join(&rv_shape, ctx.max_shape_depth, ctx.depth_exceeded);
                }
            }
            _ => {}
        }

        // Capture receiver / out-parameter mutations at exit-reaching blocks.
        if matches!(
            block.terminator,
            Terminator::Return(_) | Terminator::Throw(_)
        ) {
            ctx.record_param_mutations(&env);
        }

        // Prune dead temporary variables.
        if let Some(live_bits) = cfg.live_out.get(bi)
            && !live_bits.is_empty()
        {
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
                Some(existing) => {
                    join_sym_env(existing, &env, ctx.max_shape_depth, ctx.depth_exceeded)
                }
            };
            if changed && !in_queue[si] {
                if visits[si] >= limits.max_cfg_iters {
                    cfg_budget_exceeded = true;
                } else {
                    worklist.push_back(succ_id);
                    in_queue[si] = true;
                }
            }
        }
    }

    // Also inspect `exit` block in case it was reached via exception edge without Return terminator.
    if let Some(exit_env) = &in_envs[cfg.exit.0 as usize] {
        ctx.record_param_mutations(exit_env);
    }

    // Finalize `param_to_return` and `internal_source_to_return` from joined `ret_shape`.
    if !ret_shape.is_empty() {
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        ret_shape.collect_paths(
            &mut prefix,
            max_shape_depth,
            &mut depth_exceeded,
            &mut paths,
        );
        for (dst_off, taint_set) in paths {
            for (origin, steps) in taint_set.origins {
                match origin {
                    SymOrigin::Param { param_idx, offsets } => {
                        let ap = AccessPath::new(param_idx, offsets);
                        summary
                            .param_to_return
                            .entry(dst_off.clone())
                            .or_default()
                            .insert(ap.clone());
                        local_td
                            .param_ret_traces
                            .entry((dst_off.clone(), ap))
                            .or_insert(steps);
                    }
                    SymOrigin::Source { file, span } => {
                        let snip = snippet_from_texts(file_texts, file, span);
                        let sid = local_td.intern_source(file, span, snip);
                        summary
                            .internal_source_to_return
                            .insert((dst_off.clone(), sid));
                        local_td
                            .internal_src_ret_traces
                            .entry((dst_off.clone(), sid))
                            .or_insert(steps);
                    }
                }
            }
        }
    }

    let mut incomplete = Vec::new();
    if cfg_budget_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.file,
            cfg.origin.range,
            IncompleteCode::LocalFixpointBudgetExceeded,
            Some(rule_id),
        ));
    }
    if depth_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.file,
            cfg.origin.range,
            IncompleteCode::ShapeDepthBudgetExceeded,
            Some(rule_id),
        ));
    }
    if trace_truncated {
        incomplete.push(IncompleteSiteKey::new(
            cfg.file,
            cfg.origin.range,
            IncompleteCode::TraceHopBudgetExceeded,
            Some(rule_id),
        ));
    }
    for sp in poly_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.file,
            sp,
            IncompleteCode::PolymorphicTargetBudgetExceeded,
            Some(rule_id),
        ));
    }

    FnSummaryResult {
        summary,
        trace_data: local_td,
        findings: findings.into_values().collect(),
        incomplete,
    }
}

fn join_sym_env(
    dst: &mut SymEnv,
    src: &SymEnv,
    max_depth: usize,
    depth_exceeded: &mut bool,
) -> bool {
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
                changed |= existing.join(shape, max_depth, depth_exceeded);
            }
        }
    }
    changed
}

fn snippet_from_texts(file_texts: &BTreeMap<FileId, &str>, file: FileId, span: ByteSpan) -> String {
    let Some(&text) = file_texts.get(&file) else {
        return String::new();
    };
    let s = span.start as usize;
    let e = span.end as usize;
    if s > e || e > text.len() {
        return String::new();
    }
    let collapsed: String = text[s..e].split_whitespace().collect::<Vec<_>>().join(" ");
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

struct InterprocTransferCtx<'a> {
    func_id: FuncId,
    cfg: &'a FunctionCfg,
    model: &'a ProgramModel,
    specs: &'a BoundTaintSpecs,
    summaries: &'a BTreeMap<FuncId, FunctionSummary>,
    trace_data_map: &'a BTreeMap<FuncId, SummaryTraceData>,
    file_texts: &'a BTreeMap<FileId, &'a str>,
    rule_id: RuleId,
    library_models: &'a LibraryModelCatalog,
    max_shape_depth: usize,
    max_trace_hops: usize,
    max_poly: usize,
    depth_exceeded: &'a mut bool,
    trace_truncated: &'a mut bool,
    poly_exceeded: &'a mut Vec<ByteSpan>,
    summary: &'a mut FunctionSummary,
    local_td: &'a mut SummaryTraceData,
    findings: &'a mut BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding>,
}

impl<'a> InterprocTransferCtx<'a> {
    fn snippet(&self, file: FileId, span: ByteSpan) -> String {
        snippet_from_texts(self.file_texts, file, span)
    }

    fn make_source_shape(&self, source_span: ByteSpan) -> SymShape {
        let origin = SymOrigin::Source {
            file: self.cfg.file,
            span: source_span,
        };
        let step = TaintTraceStep {
            kind: TraceStepKind::Source,
            file: self.cfg.file,
            span: source_span,
            message: self.snippet(self.cfg.file, source_span),
        };
        SymShape::from_set(SymTaintSet::single(origin, vec![step]))
    }

    fn record_param_mutations(&mut self, env: &SymEnv) {
        for (pidx, &sym) in self.cfg.params.iter().enumerate() {
            let Some(shape) = env.get(&VarBase::Local(sym)) else {
                continue;
            };
            let mut paths = Vec::new();
            let mut prefix = Vec::new();
            shape.collect_paths(
                &mut prefix,
                self.max_shape_depth,
                self.depth_exceeded,
                &mut paths,
            );
            for (dst_off, taint_set) in paths {
                if dst_off.is_empty() {
                    // Only record mutations of fields/containers on parameters (not simple local reassignments).
                    continue;
                }
                let mut_path = AccessPath::new(pidx as u32, dst_off);
                for (origin, steps) in taint_set.origins {
                    match origin {
                        SymOrigin::Param { param_idx, offsets } => {
                            // Ignore self-referential inherited field reads like `param0.f` -> `param0.f`.
                            if param_idx == mut_path.param_idx && offsets == mut_path.offsets {
                                continue;
                            }
                            let src_path = AccessPath::new(param_idx, offsets);
                            self.summary
                                .param_to_param_mutation
                                .entry(mut_path.clone())
                                .or_default()
                                .insert(src_path.clone());
                            self.local_td
                                .param_mut_traces
                                .entry((mut_path.clone(), src_path))
                                .or_insert(steps);
                        }
                        SymOrigin::Source { file, span } => {
                            let snip = self.snippet(file, span);
                            let sid = self.local_td.intern_source(file, span, snip);
                            self.summary
                                .internal_source_to_param_mutation
                                .insert((mut_path.clone(), sid));
                            self.local_td
                                .internal_src_mut_traces
                                .entry((mut_path.clone(), sid))
                                .or_insert(steps);
                        }
                    }
                }
            }
        }
    }

    fn eval_rval(&mut self, rv: &Rval, env: &SymEnv) -> SymShape {
        if self.specs.is_exact_rval_sanitized(rv)
            || self.specs.is_in_nonexact_sanitizer(rv.origin.range)
        {
            return SymShape::bot();
        }
        let mut shape = match &rv.kind {
            RvalKind::Var(lval) => env.get(&lval.base).map_or_else(SymShape::bot, |s| {
                s.read_shape(&lval.offsets, self.max_shape_depth, self.depth_exceeded)
            }),
            RvalKind::Literal => SymShape::bot(),
            RvalKind::Unary(inner) => self.eval_rval(inner, env),
            RvalKind::Binary(l, r) => {
                let mut acc = self.eval_rval(l, env);
                let rhs = self.eval_rval(r, env);
                acc.join(&rhs, self.max_shape_depth, self.depth_exceeded);
                acc
            }
            RvalKind::Container(items) | RvalKind::Format(items) => {
                let mut acc = SymShape::bot();
                for item in items {
                    let s = self.eval_rval(item, env);
                    acc.join(&s, self.max_shape_depth, self.depth_exceeded);
                }
                acc
            }
        };

        if let Some(srcs) = self.specs.exact_sources_for_rval(rv) {
            for s in srcs {
                shape.join(
                    &self.make_source_shape(s.span),
                    self.max_shape_depth,
                    self.depth_exceeded,
                );
            }
        }
        if let Some(src_span) = self.specs.enclosing_nonexact_source(rv.origin.range) {
            shape.join(
                &self.make_source_shape(src_span),
                self.max_shape_depth,
                self.depth_exceeded,
            );
        }
        shape
    }

    fn eval_focused_in_rval(
        &mut self,
        rv: &Rval,
        focus: FocusTarget,
        env: &SymEnv,
    ) -> Option<SymTaintSet> {
        if rv.origin_ast == Some(focus.node) || rv.origin.range == focus.span {
            return Some(self.eval_rval(rv, env).flatten_all());
        }
        match &rv.kind {
            RvalKind::Unary(inner) => self.eval_focused_in_rval(inner, focus, env),
            RvalKind::Binary(l, r) => self
                .eval_focused_in_rval(l, focus, env)
                .or_else(|| self.eval_focused_in_rval(r, focus, env)),
            RvalKind::Container(items) | RvalKind::Format(items) => {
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

    fn record_sink_taint(&mut self, sink: &BoundSink, taint: &SymTaintSet) {
        if taint.is_empty() {
            return;
        }
        let sink_snip = self.snippet(self.cfg.file, sink.report_span);
        let sink_id = self
            .local_td
            .intern_sink(self.cfg.file, sink.report_span, sink_snip.clone());
        let sink_step = TaintTraceStep {
            kind: TraceStepKind::Sink,
            file: self.cfg.file,
            span: sink.report_span,
            message: sink_snip,
        };

        for (origin, steps) in &taint.origins {
            let full_trace =
                append_trace_step(steps, &sink_step, self.max_trace_hops, self.trace_truncated);
            match origin {
                SymOrigin::Source { file, span } => {
                    insert_shortest_interproc_finding(
                        self.findings,
                        InterprocFinding {
                            rule_id: self.rule_id,
                            source_file: *file,
                            source_span: *span,
                            sink_file: self.cfg.file,
                            sink_span: sink.report_span,
                            trace: full_trace,
                        },
                    );
                }
                SymOrigin::Param { param_idx, offsets } => {
                    let ap = AccessPath::new(*param_idx, offsets.clone());
                    let key = (ap, self.func_id, sink_id);
                    self.summary.param_to_sink.insert(key.clone());
                    match self.local_td.param_sink_traces.entry(key) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(full_trace);
                        }
                        std::collections::btree_map::Entry::Occupied(mut o) => {
                            if is_better_trace(&full_trace, o.get()) {
                                o.insert(full_trace);
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_term_sinks(&mut self, bb_id: BasicBlockId, rv: &Rval, env: &SymEnv) {
        let Some(sinks) = self.specs.term_sinks.get(&bb_id).cloned() else {
            return;
        };
        for sink in &sinks {
            if self.specs.is_in_nonexact_sanitizer(rv.origin.range) {
                continue;
            }
            let taint = if let Some(focus) = sink.focus {
                self.eval_focused_in_rval(rv, focus, env)
                    .unwrap_or_else(|| self.eval_rval(rv, env).flatten_all())
            } else {
                self.eval_rval(rv, env).flatten_all()
            };
            self.record_sink_taint(sink, &taint);
        }
    }

    fn check_instr_sinks(&mut self, instr: &IlInstr, env: &SymEnv) {
        let Some(sinks) = self.specs.sinks.get(&instr.id).cloned() else {
            return;
        };
        if self.specs.nonexact_sanitized_instrs.contains(&instr.id) {
            return;
        }
        for sink in &sinks {
            let taint = match &instr.kind {
                IlInstrKind::Call {
                    receiver,
                    args,
                    kwargs,
                    callee,
                    ..
                } => {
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
                        let mut all = SymTaintSet::empty();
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
                    let mut all = SymTaintSet::empty();
                    for inp in inputs {
                        all.union_from(&self.eval_rval(inp, env).flatten_all());
                    }
                    all
                }
            };
            self.record_sink_taint(sink, &taint);
        }
    }

    fn transfer_instr(&mut self, instr: &IlInstr, env: &mut SymEnv) {
        let is_sanitized = self.specs.sanitizers.contains(&instr.id);

        // ADR 0001: Evaluate sinks before sanitizing this instruction's returned value.
        self.check_instr_sinks(instr, env);

        match &instr.kind {
            IlInstrKind::Assign { dst, src } => {
                let mut val = if is_sanitized {
                    SymShape::bot()
                } else {
                    let mut v = self.eval_rval(src, env);
                    if let Some(srcs) = self.specs.sources.get(&instr.id) {
                        for s in srcs {
                            v.join(
                                &self.make_source_shape(s.span),
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                        }
                    }
                    v
                };

                if instr.is_statement_step && !instr.is_synthetic && !val.is_empty() {
                    let is_same_as_source = self
                        .specs
                        .sources
                        .get(&instr.id)
                        .is_some_and(|s| s.iter().any(|b| b.span == instr.origin.range));
                    if !is_same_as_source {
                        let step = TaintTraceStep {
                            kind: TraceStepKind::Propagation,
                            file: self.cfg.file,
                            span: instr.origin.range,
                            message: self.snippet(self.cfg.file, instr.origin.range),
                        };
                        val = val.with_step(&step, self.max_trace_hops, self.trace_truncated);
                    }
                }

                let entry = env.entry(dst.base).or_insert_with(SymShape::bot);
                entry.write(&dst.offsets, val, self.max_shape_depth, self.depth_exceeded);
            }
            IlInstrKind::Call {
                dst,
                callee,
                receiver,
                args,
                kwargs,
            } => {
                let recv_shape = receiver.as_ref().map(|r| self.eval_rval(r, env));
                let arg_shapes: Vec<SymShape> =
                    args.iter().map(|a| self.eval_rval(a, env)).collect();
                let kwarg_shapes: Vec<SymShape> =
                    kwargs.iter().map(|(_, v)| self.eval_rval(v, env)).collect();

                if is_sanitized {
                    if let Some(d) = dst {
                        let entry = env.entry(d.base).or_insert_with(SymShape::bot);
                        entry.write(
                            &d.offsets,
                            SymShape::bot(),
                            self.max_shape_depth,
                            self.depth_exceeded,
                        );
                    }
                    return;
                }

                if let Some(srcs) = self.specs.sources.get(&instr.id).cloned() {
                    let mut out = SymShape::bot();
                    for s in srcs {
                        out.join(
                            &self.make_source_shape(s.span),
                            self.max_shape_depth,
                            self.depth_exceeded,
                        );
                    }
                    if let Some(d) = dst {
                        let entry = env.entry(d.base).or_insert_with(SymShape::bot);
                        entry.write(&d.offsets, out, self.max_shape_depth, self.depth_exceeded);
                    }
                    return;
                }

                // Look up resolved call targets in `ProgramModel::call_graph`.
                let site_key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr.id);
                if let Some(site_meta) = self.model.call_graph.site(&site_key) {
                    let (mut targets, is_resolved) = match &site_meta.resolution {
                        CallResolution::Resolved(ts) => (ts.clone(), true),
                        CallResolution::PolymorphicMayTaint(ts) => (ts.clone(), true),
                        CallResolution::Unresolved(_) => (Vec::new(), false),
                    };

                    if is_resolved && !targets.is_empty() {
                        if matches!(site_meta.resolution, CallResolution::PolymorphicMayTaint(_))
                            && targets.len() > self.max_poly
                        {
                            targets.sort_unstable();
                            targets.truncate(self.max_poly);
                            self.poly_exceeded.push(instr.origin.range);
                        }

                        // Build base positional actual-arg shapes (keyword args are mapped per-target below
                        // since polymorphic targets may have distinct formal parameter names).
                        let mut base_actual_shapes: Vec<SymShape> = Vec::new();
                        let mut base_actual_lvals: Vec<Option<octo_core::Lval>> = Vec::new();
                        let is_ctor_call = site_meta.receiver_binds_self && receiver.is_none();
                        if site_meta.receiver_binds_self {
                            if let Some(rs) = &recv_shape {
                                base_actual_shapes.push(rs.clone());
                                base_actual_lvals.push(receiver.as_ref().and_then(
                                    |r| match &r.kind {
                                        RvalKind::Var(lv) => Some(lv.clone()),
                                        _ => None,
                                    },
                                ));
                            } else {
                                // Constructor call `MyClass(arg0, ...)` binds `dst` as `self` (param 0).
                                base_actual_shapes.push(SymShape::bot());
                                base_actual_lvals.push(dst.clone());
                            }
                        }
                        for (i, ash) in arg_shapes.iter().enumerate() {
                            base_actual_shapes.push(ash.clone());
                            base_actual_lvals.push(match &args[i].kind {
                                RvalKind::Var(lv) => Some(lv.clone()),
                                _ => None,
                            });
                        }

                        let call_step = TaintTraceStep {
                            kind: TraceStepKind::Call,
                            file: self.cfg.file,
                            span: instr.origin.range,
                            message: self.snippet(self.cfg.file, instr.origin.range),
                        };

                        let mut joined_ret = SymShape::bot();
                        for target_fid in targets {
                            let Some(tsum) = self.summaries.get(&target_fid) else {
                                continue;
                            };
                            let mut actual_shapes = base_actual_shapes.clone();
                            let mut actual_lvals = base_actual_lvals.clone();
                            if !kwargs.is_empty() {
                                let target_meta = self.model.func(target_fid);
                                for (kwi, (kw_name, _)) in kwargs.iter().enumerate() {
                                    if let Some(pidx) =
                                        target_meta.param_names.iter().position(|n| n == kw_name)
                                    {
                                        if actual_shapes.len() <= pidx {
                                            actual_shapes.resize(pidx + 1, SymShape::bot());
                                            actual_lvals.resize(pidx + 1, None);
                                        }
                                        actual_shapes[pidx].join(
                                            &kwarg_shapes[kwi],
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        if let RvalKind::Var(lv) = &kwargs[kwi].1.kind {
                                            actual_lvals[pidx] = Some(lv.clone());
                                        }
                                    }
                                }
                            }
                            let ttd = self.trace_data_map.get(&target_fid);
                            let mut target_ret = SymShape::bot();

                            // 1. param -> return (preserving `fields` and `clean_fields`!)
                            for (dst_off, src_paths) in &tsum.param_to_return {
                                for ap in src_paths {
                                    let Some(ash) = actual_shapes.get(ap.param_idx as usize) else {
                                        continue;
                                    };
                                    let read = ash.read_shape(
                                        &ap.offsets,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                    if read.is_empty() {
                                        continue;
                                    }
                                    let mut stepped = read.with_step(
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    if let Some(td) = ttd
                                        && let Some(cal_steps) =
                                            td.param_ret_traces.get(&(dst_off.clone(), ap.clone()))
                                    {
                                        stepped = stepped.with_steps(
                                            cal_steps,
                                            self.max_trace_hops,
                                            self.trace_truncated,
                                        );
                                    }
                                    if dst_off.is_empty() {
                                        target_ret.join(
                                            &stepped,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    } else {
                                        let mut nested = SymShape::bot();
                                        nested.write(
                                            dst_off,
                                            stepped,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        target_ret.join(
                                            &nested,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                }
                            }

                            // 2. internal source -> return
                            for (dst_off, src_id) in &tsum.internal_source_to_return {
                                if let Some(td) = ttd
                                    && let Some(&(sfile, sspan, ref ssnip)) =
                                        td.source_meta.get(*src_id as usize)
                                {
                                    let mut steps = td
                                        .internal_src_ret_traces
                                        .get(&(dst_off.clone(), *src_id))
                                        .cloned()
                                        .unwrap_or_else(|| {
                                            vec![TaintTraceStep {
                                                kind: TraceStepKind::Source,
                                                file: sfile,
                                                span: sspan,
                                                message: ssnip.clone(),
                                            }]
                                        });
                                    steps = append_trace_step(
                                        &steps,
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    let origin = SymOrigin::Source {
                                        file: sfile,
                                        span: sspan,
                                    };
                                    let sshape =
                                        SymShape::from_set(SymTaintSet::single(origin, steps));
                                    if dst_off.is_empty() {
                                        target_ret.join(
                                            &sshape,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    } else {
                                        let mut nested = SymShape::bot();
                                        nested.write(
                                            dst_off,
                                            sshape,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        target_ret.join(
                                            &nested,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                }
                            }

                            // 3. param -> sink
                            for (ap, sink_fid, sink_id) in &tsum.param_to_sink {
                                let Some(ash) = actual_shapes.get(ap.param_idx as usize) else {
                                    continue;
                                };
                                let read = ash
                                    .read_shape(
                                        &ap.offsets,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    )
                                    .flatten_all();
                                if read.is_empty() {
                                    continue;
                                }
                                let sink_td = self.trace_data_map.get(sink_fid);
                                let Some((sink_file, sink_span)) = sink_td
                                    .and_then(|td| td.sink_meta.get(*sink_id as usize))
                                    .map(|(f, s, _)| (*f, *s))
                                else {
                                    continue;
                                };
                                let callee_steps = ttd
                                    .and_then(|td| {
                                        td.param_sink_traces.get(&(ap.clone(), *sink_fid, *sink_id))
                                    })
                                    .cloned()
                                    .unwrap_or_default();
                                for (origin, caller_steps) in read.origins {
                                    let mut stitched = append_trace_step(
                                        &caller_steps,
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    for st in &callee_steps {
                                        stitched = append_trace_step(
                                            &stitched,
                                            st,
                                            self.max_trace_hops,
                                            self.trace_truncated,
                                        );
                                    }
                                    match origin {
                                        SymOrigin::Source { file, span } => {
                                            insert_shortest_interproc_finding(
                                                self.findings,
                                                InterprocFinding {
                                                    rule_id: self.rule_id,
                                                    source_file: file,
                                                    source_span: span,
                                                    sink_file,
                                                    sink_span,
                                                    trace: stitched,
                                                },
                                            );
                                        }
                                        SymOrigin::Param { param_idx, offsets } => {
                                            let caller_ap = AccessPath::new(param_idx, offsets);
                                            let key = (caller_ap, *sink_fid, *sink_id);
                                            self.summary.param_to_sink.insert(key.clone());
                                            match self.local_td.param_sink_traces.entry(key) {
                                                std::collections::btree_map::Entry::Vacant(v) => {
                                                    v.insert(stitched);
                                                }
                                                std::collections::btree_map::Entry::Occupied(
                                                    mut o,
                                                ) => {
                                                    if is_better_trace(&stitched, o.get()) {
                                                        o.insert(stitched);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 4. direct receiver / out-parameter mutations
                            for (mut_ap, src_paths) in &tsum.param_to_param_mutation {
                                let is_ctor_self = is_ctor_call && mut_ap.param_idx == 0;
                                if is_ctor_self {
                                    for sp in src_paths {
                                        let Some(ash) = actual_shapes.get(sp.param_idx as usize)
                                        else {
                                            continue;
                                        };
                                        let read = ash.read_shape(
                                            &sp.offsets,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        if read.is_empty() {
                                            continue;
                                        }
                                        let stepped = read.with_step(
                                            &call_step,
                                            self.max_trace_hops,
                                            self.trace_truncated,
                                        );
                                        let mut cur = target_ret.read_shape(
                                            &mut_ap.offsets,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        cur.join(
                                            &stepped,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        target_ret.write(
                                            &mut_ap.offsets,
                                            cur,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                    continue;
                                }
                                let Some(Some(dst_lv)) =
                                    actual_lvals.get(mut_ap.param_idx as usize)
                                else {
                                    continue;
                                };
                                if matches!(dst_lv.base, VarBase::Temp(_)) {
                                    continue;
                                }
                                let mut full_off = dst_lv.offsets.clone();
                                full_off.extend(mut_ap.offsets.iter().cloned());
                                for sp in src_paths {
                                    let Some(ash) = actual_shapes.get(sp.param_idx as usize) else {
                                        continue;
                                    };
                                    let read = ash.read_shape(
                                        &sp.offsets,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                    if read.is_empty() {
                                        continue;
                                    }
                                    let stepped = read.with_step(
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    let entry =
                                        env.entry(dst_lv.base).or_insert_with(SymShape::bot);
                                    let mut cur = entry.read_shape(
                                        &full_off,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                    cur.join(&stepped, self.max_shape_depth, self.depth_exceeded);
                                    entry.write(
                                        &full_off,
                                        cur,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                }
                            }
                            for (mut_ap, src_id) in &tsum.internal_source_to_param_mutation {
                                let is_ctor_self = is_ctor_call && mut_ap.param_idx == 0;
                                if let Some(td) = ttd
                                    && let Some(&(sfile, sspan, ref ssnip)) =
                                        td.source_meta.get(*src_id as usize)
                                {
                                    let mut steps = td
                                        .internal_src_mut_traces
                                        .get(&(mut_ap.clone(), *src_id))
                                        .cloned()
                                        .unwrap_or_else(|| {
                                            vec![TaintTraceStep {
                                                kind: TraceStepKind::Source,
                                                file: sfile,
                                                span: sspan,
                                                message: ssnip.clone(),
                                            }]
                                        });
                                    steps = append_trace_step(
                                        &steps,
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    let sshape = SymShape::from_set(SymTaintSet::single(
                                        SymOrigin::Source {
                                            file: sfile,
                                            span: sspan,
                                        },
                                        steps,
                                    ));
                                    if is_ctor_self {
                                        let mut cur = target_ret.read_shape(
                                            &mut_ap.offsets,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        cur.join(
                                            &sshape,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        target_ret.write(
                                            &mut_ap.offsets,
                                            cur,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        continue;
                                    }
                                    let Some(Some(dst_lv)) =
                                        actual_lvals.get(mut_ap.param_idx as usize)
                                    else {
                                        continue;
                                    };
                                    if matches!(dst_lv.base, VarBase::Temp(_)) {
                                        continue;
                                    }
                                    let mut full_off = dst_lv.offsets.clone();
                                    full_off.extend(mut_ap.offsets.iter().cloned());
                                    let entry =
                                        env.entry(dst_lv.base).or_insert_with(SymShape::bot);
                                    let mut cur = entry.read_shape(
                                        &full_off,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                    cur.join(&sshape, self.max_shape_depth, self.depth_exceeded);
                                    entry.write(
                                        &full_off,
                                        cur,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                }
                            }

                            joined_ret.join(&target_ret, self.max_shape_depth, self.depth_exceeded);
                        }

                        if let Some(d) = dst {
                            let entry = env.entry(d.base).or_insert_with(SymShape::bot);
                            entry.write(
                                &d.offsets,
                                joined_ret,
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                        }
                        return;
                    }
                }

                // Fallback for unresolved / external calls: consult LibraryModelCatalog,
                // else conservative receiver + args + kwargs -> return propagation.
                let mut arg_shape = SymShape::bot();
                for s in &arg_shapes {
                    arg_shape.join(s, self.max_shape_depth, self.depth_exceeded);
                }
                for s in &kwarg_shapes {
                    arg_shape.join(s, self.max_shape_depth, self.depth_exceeded);
                }

                let call_model = match callee {
                    CallTarget::Direct { name, .. } => self.library_models.model_for(name),
                    CallTarget::Dynamic(_) => None,
                };

                if call_model.is_some_and(|m| m.mutates_receiver)
                    && let Some(Rval {
                        kind: RvalKind::Var(recv_lval),
                        ..
                    }) = receiver
                    && !matches!(recv_lval.base, VarBase::Temp(_))
                {
                    let flat_args = arg_shape.flatten_all();
                    if !flat_args.is_empty() {
                        let entry = env.entry(recv_lval.base).or_insert_with(SymShape::bot);
                        if recv_lval.offsets.is_empty() {
                            entry.taint_container(
                                &flat_args,
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                        } else {
                            let mut sub = entry.read_shape(
                                &recv_lval.offsets,
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                            sub.taint_container(
                                &flat_args,
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                            entry.write(
                                &recv_lval.offsets,
                                sub,
                                self.max_shape_depth,
                                self.depth_exceeded,
                            );
                        }
                    }
                }

                let ret_shape = if call_model.is_some_and(|m| !m.return_propagates) {
                    SymShape::bot()
                } else {
                    let mut out = arg_shape;
                    if let Some(rs) = recv_shape {
                        out.join(&rs, self.max_shape_depth, self.depth_exceeded);
                    }
                    if let CallTarget::Dynamic(rv) = callee {
                        let ds = self.eval_rval(rv, env);
                        out.join(&ds, self.max_shape_depth, self.depth_exceeded);
                    }
                    out
                };

                if let Some(d) = dst {
                    let entry = env.entry(d.base).or_insert_with(SymShape::bot);
                    entry.write(
                        &d.offsets,
                        ret_shape,
                        self.max_shape_depth,
                        self.depth_exceeded,
                    );
                }
            }
            IlInstrKind::Opaque { inputs, dst, .. } => {
                if let Some(d) = dst {
                    let mut out = SymShape::bot();
                    if !is_sanitized {
                        for inp in inputs {
                            let s = self.eval_rval(inp, env);
                            out.join(&s, self.max_shape_depth, self.depth_exceeded);
                        }
                    }
                    let entry = env.entry(d.base).or_insert_with(SymShape::bot);
                    entry.write(&d.offsets, out, self.max_shape_depth, self.depth_exceeded);
                }
            }
        }
    }
}
