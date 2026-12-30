//! Shared context-sensitive, field-sensitive interprocedural SCC summary solver.
//!
//! Operates solely on `octo-core` types (`ProgramModel`, `FunctionCfg`, `RawSpecMatch`)
//! with zero dependency on `tree-sitter` or language adapters (ADR 0002, ADR 0004).
//!
//! `FunctionSummary` stores pure semantic transfer facts with ZERO raw byte offsets
//! so whitespace/body-span shifts never invalidate downstream callers (ADR 0005).

use crate::bind::{BoundSink, BoundTaintSpecs, bind_taint_specs};
use crate::call::{
    Actuals, Binding, CallValues, Input, LibraryCalls, WrittenBuffer, filled_receiver, is_modeled,
    passed_lval,
};
use crate::env::{Change, Env, Value};
use crate::groups::call_groups;
use crate::held::{self, Fields, Held, Origins};
use crate::inner::{InnerRuns, State, Step, captures_of};
use crate::lost::{LostTaintMemo, LostTaintPass};
use crate::path::{
    MAYBE_RESULT_FIELD, RESULT_FIELD, any_depth, covers, fold_repeats, has_repeat, is_any_depth,
    is_beside_whole, is_result, is_step_further, join_walks, push_step, result, walks_cycle, widen,
};
use crate::solver::{Stop, TaintLimits, TaintTraceStep};
use crate::trace::{Trace, is_better_trace, push_trace_step};
use octo_core::{
    BasicBlockId, ByteSpan, CallInstr, CallResolution, CallSiteKey, CallTarget, CallableId,
    FileCfgs, FileId, FocusTarget, FuncId, FunctionCfg, IlInstr, IlInstrKind, IlNodeId,
    IncompleteCode, IncompleteSiteKey, LibraryModel, Lval, LvalOffset, ParamRef, Place,
    ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, SelfArgs, SymbolId, TempId, Terminator,
    TraceStepKind, VarBase, Vocab, Write, is_result_number,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::ControlFlow;
use std::sync::Arc;

/// Semantic field/container path relative to a parameter or return value.
///
/// Strictly decoupled from source byte offsets (ADR 0005).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct AccessPath {
    pub param: ParamRef,
    pub offsets: Vec<LvalOffset>,
}

impl AccessPath {
    pub fn new(param: impl Into<ParamRef>, offsets: Vec<LvalOffset>) -> Self {
        let param = param.into();
        Self { param, offsets }
    }
}

/// A sink, as [`FunctionSummary::param_to_sink`] names it.
type SinkKey = (FuncId, u32);

/// What tells the flows of one origin apart: for a source the place that is reported, for a
/// parameter also the sink. A function in a header has a sink of its own in each file, at one place.
type FlowKey = ((FileId, ByteSpan), Option<SinkKey>);

/// Span-decoupled semantic summary of one callable for one rule.
///
/// Implements `Eq + PartialEq` without source byte offsets so whitespace or sibling
/// edits inside a callee stop caller cascades (ADR 0005 Early Cutoff #2).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FunctionSummary {
    /// Destination return offset -> set of parameter access paths flowing into it. Has every offset
    /// that differs from what the whole gives it, also one without taint: that was cleaned.
    pub param_to_return: BTreeMap<Vec<LvalOffset>, BTreeSet<AccessPath>>,
    /// The return offsets where the result still has what the whole of it gives them. At the other
    /// ones it was replaced, and `param_to_return` and `internal_source_to_return` say all of it.
    pub return_keeps_whole: BTreeSet<Vec<LvalOffset>>,
    /// `(return_offsets, local_source_id)` for rule sources created inside this callable/callees.
    pub internal_source_to_return: BTreeSet<(Vec<LvalOffset>, u32)>,
    /// Parameter access path -> `(sink_func, local_sink_id)` of the internal sinks its taint
    /// reaches, never an empty set.
    pub param_to_sink: BTreeMap<AccessPath, BTreeSet<SinkKey>>,
    /// Direct mutations of receiver (`self`, param 0) or out-parameter fields/containers:
    /// `mutated_param_path -> set of source param paths`.
    pub param_to_param_mutation: BTreeMap<AccessPath, BTreeSet<AccessPath>>,
    /// `(mutated_param_path, local_source_id)` for internal sources written into a receiver/out-param.
    pub internal_source_to_param_mutation: BTreeSet<(AccessPath, u32)>,
    /// The captured variables, by their place in [`Nesting::captures`](octo_core::Nesting), that
    /// hold a pointer the function writes through. Other writes to a whole captured variable
    /// replace the value it holds.
    pub captures_written_through: BTreeSet<u32>,
    /// The parameters that the function writes through two pointers, as in `**p = v`, itself or in a
    /// function that it calls. What it writes to them goes to what the first pointer points to.
    pub written_deeper: BTreeSet<ParamRef>,
    /// The parameters given to unknown code that may keep them where the function does not see it.
    /// A call of a function that [returns what is not
    /// followed](octo_core::Nesting::returns_unfollowed) has them in its result.
    pub handed_over: BTreeSet<ParamRef>,
}

impl FunctionSummary {
    /// Monotonically joins `other` into `self`.
    ///
    /// Returns `true` strictly when at least one new semantic transfer fact was added.
    pub fn join_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        // A part that only one of the two lists has in the other what the whole gives it.
        let mut kept = Vec::new();
        for (one, two) in [(&*self, other), (other, &*self)] {
            let is_listed = |path: &[LvalOffset]| two.param_to_return.contains_key(path);
            let paths = one.param_to_return.keys().filter(|path| {
                !is_listed(path) && (0..path.len()).any(|whole| is_listed(&path[..whole]))
            });
            kept.extend(paths.cloned());
        }
        for (dst_off, srcs) in &other.param_to_return {
            let entry = self.param_to_return.entry(dst_off.clone()).or_default();
            for s in srcs {
                changed |= entry.insert(s.clone());
            }
        }
        for dst_off in kept.iter().chain(&other.return_keeps_whole) {
            changed |= self.return_keeps_whole.insert(dst_off.clone());
        }
        for item in &other.internal_source_to_return {
            changed |= self.internal_source_to_return.insert(item.clone());
        }
        for (path, sinks) in &other.param_to_sink {
            let entry = self.param_to_sink.entry(path.clone()).or_default();
            for &sink in sinks {
                changed |= entry.insert(sink);
            }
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
        for &idx in &other.captures_written_through {
            changed |= self.captures_written_through.insert(idx);
        }
        for &param in &other.written_deeper {
            changed |= self.written_deeper.insert(param);
        }
        for &param in &other.handed_over {
            changed |= self.handed_over.insert(param);
        }
        changed
    }

    /// Whether any fact reads or writes `param`.
    fn uses_param(&self, param: ParamRef) -> bool {
        let is_param = |path: &AccessPath| path.param == param;
        let mut mutations = self.param_to_param_mutation.iter();
        self.param_to_return.values().flatten().any(is_param)
            || self.param_to_sink.keys().any(is_param)
            || mutations.any(|(to, from)| is_param(to) || from.iter().any(is_param))
            || self
                .internal_source_to_param_mutation
                .iter()
                .any(|(path, _)| is_param(path))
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
    source_meta: Vec<(FileId, ByteSpan)>,
    sink_meta: Vec<(FileId, ByteSpan)>,
    source_id_by_loc: BTreeMap<(FileId, ByteSpan), u32>,
    sink_id_by_loc: BTreeMap<(FileId, ByteSpan), u32>,
    /// `(return_offsets, src_id) -> shortest trace steps from source to return`.
    internal_src_ret_traces: BTreeMap<(Vec<LvalOffset>, u32), Vec<TaintTraceStep>>,
    /// `(return_offsets, param_path) -> shortest trace steps from parameter to return`.
    param_ret_traces: BTreeMap<(Vec<LvalOffset>, AccessPath), Vec<TaintTraceStep>>,
    /// `param_path -> sink -> shortest trace steps from parameter to sink`. Grouped by path, as in
    /// the summary: one path can reach hundreds of sinks, and paths are slow to compare.
    param_sink_traces: BTreeMap<AccessPath, BTreeMap<SinkKey, Vec<TaintTraceStep>>>,
    /// `(mutated_path, src_id) -> shortest trace steps`.
    internal_src_mut_traces: BTreeMap<(AccessPath, u32), Vec<TaintTraceStep>>,
}

impl SummaryTraceData {
    /// Frees what only direct callers read. Where a sink is, callers at any distance look up.
    fn keep_only_sinks(&mut self) {
        *self = Self {
            sink_meta: std::mem::take(&mut self.sink_meta),
            ..Self::default()
        };
    }

    fn intern_source(&mut self, file: FileId, span: ByteSpan) -> u32 {
        if let Some(&id) = self.source_id_by_loc.get(&(file, span)) {
            return id;
        }
        let id = self.source_meta.len() as u32;
        self.source_meta.push((file, span));
        self.source_id_by_loc.insert((file, span), id);
        id
    }

    fn intern_sink(&mut self, file: FileId, span: ByteSpan) -> u32 {
        if let Some(&id) = self.sink_id_by_loc.get(&(file, span)) {
            return id;
        }
        let id = self.sink_meta.len() as u32;
        self.sink_meta.push((file, span));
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
    /// Whether the lost-taint pass would have had something to do but was not asked for
    /// ([`TaintLimits::find_lost_taint`]).
    pub lost_taint_skipped: bool,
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
        param: ParamRef,
        offsets: Vec<LvalOffset>,
    },
}

const MAX_SYM_PARAM_PATHS_PER_PARAM: usize = 16;
const MAX_SHAPE_NODES: usize = 32;
/// Origins that a call may hold for all paths it gives taint to, before it reads each path twice.
const MAX_KEPT_ORIGINS: usize = 10_000;
/// Paths of one parameter a [`FunctionSummary`] lists for one sink. Every caller copies them, so
/// without a limit they multiply with the sinks up the call graph. The limit is far above what
/// ordinary code reaches: nothing is lost past it, but the paths are no longer told apart.
const MAX_SINK_PATHS_PER_PARAM: usize = 128;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct SymTaintSet {
    /// Every origin with its trace. Shared, because the state of a block is copied on every visit
    /// and differs from the one before in a few variables.
    origins: Arc<Origins<SymOrigin, Trace>>,
    /// The parameters whose symbolic access paths were monotonically widened to "anything below
    /// the parameter" to prevent combinatorial blowup.
    widened_params: BTreeSet<ParamRef>,
}

impl SymTaintSet {
    fn empty() -> Self {
        Self::default()
    }

    fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    fn single(origin: SymOrigin, trace: Trace) -> Self {
        Self {
            origins: Arc::new(Origins::from_iter([(origin, trace)])),
            widened_params: BTreeSet::new(),
        }
    }

    /// The origins in an order that does not depend on how the set was built.
    fn into_ordered(self) -> Vec<(SymOrigin, Trace)> {
        let mut ordered: Vec<_> = Arc::unwrap_or_clone(self.origins)
            .into_map()
            .into_iter()
            .collect();
        ordered.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        ordered
    }

    fn change<R>(&mut self, change: impl FnOnce(&mut FxHashMap<SymOrigin, Trace>) -> R) -> R {
        Arc::make_mut(&mut self.origins).change(change)
    }

    #[inline]
    fn is_param_widened(&self, param: ParamRef) -> bool {
        self.widened_params.contains(&param)
    }

    fn collapse_param(&mut self, param: ParamRef) -> bool {
        let newly_widened = self.widened_params.insert(param);

        let root = SymOrigin::Param {
            param,
            offsets: vec![any_depth()],
        };
        let had_root = self.origins.contains_key(&root);
        let mut best: Option<Trace> = None;
        let mut removed_any = false;
        let is_kept = |origin: &SymOrigin, trace: &mut Trace| {
            if let SymOrigin::Param { param: p, .. } = origin
                && *p == param
            {
                match &mut best {
                    Some(best) => best.take_better(trace),
                    None => best = Some(trace.clone()),
                }
                removed_any |= *origin != root;
                return false;
            }
            true
        };
        self.change(|origins| origins.retain(is_kept));
        let Some(trace) = best else {
            return newly_widened;
        };
        self.change(|origins| origins.insert(root, trace));
        newly_widened || removed_any || !had_root
    }

    /// Widens parameters with too many distinct paths. Only paths that walk no cycle count as
    /// overflow: collapsing cyclic walks is the expected way for them to converge.
    fn enforce_param_width(&mut self, depth_exceeded: &mut bool) -> bool {
        if self.origins.len() <= MAX_SYM_PARAM_PATHS_PER_PARAM {
            return false;
        }
        // Of each parameter: all its paths, and those that walk no cycle.
        let mut counts: BTreeMap<ParamRef, (usize, usize)> = BTreeMap::new();
        for origin in self.origins.keys() {
            if let SymOrigin::Param { param, offsets } = origin {
                let (all, acyclic) = counts.entry(*param).or_default();
                *all += 1;
                *acyclic += usize::from(!walks_cycle(offsets));
            }
        }
        let mut widened = false;
        for (param, (all, acyclic)) in counts {
            if all > MAX_SYM_PARAM_PATHS_PER_PARAM {
                *depth_exceeded |= acyclic > MAX_SYM_PARAM_PATHS_PER_PARAM;
                widened |= self.collapse_param(param);
            }
        }
        widened
    }

    /// Unions `other` into `self`. A better trace for an origin has to reach the blocks after this
    /// one too, or the trace shown would depend on the order they are visited in. That happens
    /// finitely often: a trace is only replaced by a shorter or, in a fixed order, an earlier one.
    fn union_from(&mut self, other: &Self, depth_exceeded: &mut bool) -> Change {
        if Arc::ptr_eq(&self.origins, &other.origins) && self.widened_params == other.widened_params
        {
            return Change::None;
        }
        if self.is_empty() && self.widened_params.is_empty() {
            self.clone_from(other);
            return Change::taint_if(!other.is_empty());
        }
        let mut changed = Change::None;
        for &param in &other.widened_params {
            if !self.is_param_widened(param) {
                changed |= Change::taint_if(self.collapse_param(param));
            }
        }
        // Parameters whose paths in `other` become one here, once the first of them was taken.
        let mut folded = Vec::new();
        for (origin, trace) in other.origins.iter() {
            let mut folds = None;
            let norm_origin = match origin {
                SymOrigin::Param { param, .. } if self.is_param_widened(*param) => {
                    folds = Some(*param);
                    Cow::Owned(SymOrigin::Param {
                        param: *param,
                        offsets: vec![any_depth()],
                    })
                }
                _ => Cow::Borrowed(origin),
            };
            match self.origins.get(&*norm_origin) {
                None => {
                    changed |=
                        Change::taint_if(self.insert_uncovered(norm_origin.into_owned(), trace));
                    folded.extend(folds);
                }
                Some(existing) => {
                    let is_better = trace.is_better_than(existing);
                    if is_better {
                        changed |= Change::Trace;
                    }
                    if is_better || folds.is_some_and(|param| folded.contains(&param)) {
                        self.change(|origins| {
                            insert_best(origins, norm_origin.into_owned(), trace.clone());
                        });
                        folded.extend(folds);
                    }
                }
            }
        }
        changed |= Change::taint_if(self.enforce_param_width(depth_exceeded));
        changed
    }

    /// Whether the part at `step`, which has this taint, still has all that the `whole` value gives
    /// it. Otherwise it was replaced, which only a field can be: results and elements are kept
    /// beside what the whole gives.
    fn keeps(&self, whole: &Self, step: &LvalOffset) -> bool {
        let becomes = |of_whole: &SymOrigin, origin: &SymOrigin| match (of_whole, origin) {
            (
                SymOrigin::Param { param, offsets },
                SymOrigin::Param {
                    param: of,
                    offsets: longer,
                },
            ) => param == of && is_step_further(offsets, step, longer),
            _ => of_whole == origin,
        };
        let is_field = matches!(step, LvalOffset::Field(name) if !is_beside_whole(name));
        let has = |of_whole| self.origins.keys().any(|origin| becomes(of_whole, origin));
        !is_field || whole.origins.keys().all(has)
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
        let origins = self.origins.iter().map(|(origin, trace)| {
            let trace = extra.iter().fold(trace.clone(), |trace, step| {
                trace.with_step(step, max_hops, trace_truncated)
            });
            (origin.clone(), trace)
        });
        Self {
            origins: Arc::new(origins.collect()),
            widened_params: self.widened_params.clone(),
        }
    }

    /// Adds an origin this set does not hold yet, unless a repeating path already describes it.
    /// A new repeating path replaces the paths it describes.
    fn insert_uncovered(&mut self, origin: SymOrigin, trace: &Trace) -> bool {
        if let SymOrigin::Param { param, offsets } = &origin {
            let covered = self.origins.keys().any(|o| {
                matches!(o, SymOrigin::Param { param: p, offsets: general }
                    if p == param && has_repeat(general) && covers(general, offsets))
            });
            if covered {
                return false;
            }
            if has_repeat(offsets) {
                let is_other = |o: &SymOrigin| {
                    !matches!(o, SymOrigin::Param { param: p, offsets: specific }
                        if p == param && covers(offsets, specific))
                };
                self.change(|origins| origins.retain(|o, _| is_other(o)));
            }
        }
        self.change(|origins| origins.insert(origin, trace.clone()));
        true
    }

    /// Rewrites the paths a loop has just derived from those in `seen`, the values it had on
    /// entry, so that they converge. See [`widen`].
    fn widen_from(&mut self, seen: &Self, max_depth: usize) {
        let paths_of = |of: ParamRef| {
            seen.origins.keys().filter_map(move |o| match o {
                SymOrigin::Param { param, offsets } if *param == of => Some(offsets.as_slice()),
                _ => None,
            })
        };
        let mut widened: Vec<(SymOrigin, ParamRef, Vec<LvalOffset>)> = self
            .origins
            .keys()
            .filter_map(|origin| {
                let SymOrigin::Param { param, offsets } = origin else {
                    return None;
                };
                if seen.origins.contains_key(origin)
                    || paths_of(*param).any(|old| covers(old, offsets))
                {
                    return None;
                }
                let offsets = widen(offsets, paths_of(*param), max_depth)?;
                Some((origin.clone(), *param, offsets))
            })
            .collect();
        let mut walks: Vec<_> = widened.iter_mut().map(|(_, p, to)| (*p, to)).collect();
        join_walks(&mut walks);
        if widened.is_empty() {
            return;
        }
        self.change(|origins| {
            for (from, param, offsets) in widened {
                if let Some(trace) = origins.remove(&from) {
                    insert_best(origins, SymOrigin::Param { param, offsets }, trace);
                }
            }
        });
    }

    /// Extends every symbolic `Param` origin by reading field/index offset `off`. A path past
    /// `max_depth` that takes a step again is folded into a repeating one.
    fn project_path(
        &self,
        path: &[LvalOffset],
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        let is_param = |origin: &SymOrigin| matches!(origin, SymOrigin::Param { .. });
        if !self.origins.keys().any(is_param) {
            return self.clone();
        }
        let mut origins =
            FxHashMap::with_capacity_and_hasher(self.origins.len(), Default::default());
        for (origin, trace) in self.origins.iter() {
            let projected = match origin {
                SymOrigin::Param { param, offsets } => {
                    let next = if self.is_param_widened(*param) {
                        vec![any_depth()]
                    } else {
                        let mut next = offsets.clone();
                        for step in path {
                            let known = next.len();
                            push_step(&mut next, step);
                            if next.len() > max_depth && !is_any_depth(step) {
                                if let Some(folded) = fold_repeats(&next) {
                                    next = folded;
                                } else {
                                    *depth_exceeded = true;
                                    next.truncate(known);
                                }
                            }
                        }
                        next
                    };
                    SymOrigin::Param {
                        param: *param,
                        offsets: next,
                    }
                }
                SymOrigin::Source { .. } => origin.clone(),
            };
            insert_best(&mut origins, projected, trace.clone());
        }
        Self {
            origins: Arc::new(Origins::new(origins)),
            widened_params: self.widened_params.clone(),
        }
    }
}

/// Adds an origin, keeping the better trace if it is already there.
fn insert_best(origins: &mut FxHashMap<SymOrigin, Trace>, origin: SymOrigin, trace: Trace) {
    match origins.entry(origin) {
        Entry::Vacant(v) => {
            v.insert(trace);
        }
        Entry::Occupied(mut o) => o.get_mut().take_better(&trace),
    }
}

/// What of the taint of a value was written there, and not only taken over from the whole that the
/// value is a part of.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum Written {
    #[default]
    Nothing,
    All,
    Only(Arc<SymTaintSet>),
}

impl Written {
    /// The written taint of a value with the taint `own`.
    fn of(&self, own: &SymTaintSet) -> SymTaintSet {
        match self {
            Self::Nothing => SymTaintSet::empty(),
            Self::All => own.clone(),
            Self::Only(set) => (**set).clone(),
        }
    }

    /// Adds the taint of another value to `own`, and what was written of it to this.
    fn union_from(
        &mut self,
        own: &mut SymTaintSet,
        (added, written): (&SymTaintSet, &Self),
        depth_exceeded: &mut bool,
    ) -> Change {
        let mut changed = Change::None;
        let stays = added.is_empty()
            || matches!(
                (&*self, written),
                (Self::Nothing | Self::Only(_), Self::Nothing) | (Self::All, Self::All)
            );
        if !stays {
            let mut set = self.of(own);
            changed = set.union_from(&written.of(added), depth_exceeded);
            *self = Self::Only(Arc::new(set));
        }
        changed |= own.union_from(added, depth_exceeded);
        changed
    }

    /// Changes the written taint as the value's own is changed.
    fn update(&mut self, change: impl FnOnce(&mut SymTaintSet)) {
        if let Self::Only(set) = self {
            change(Arc::make_mut(set));
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum SymShape {
    #[default]
    Bot,
    Obj {
        own: SymTaintSet,
        /// The fields that are known apart from the whole. A cleaned one is empty. A field that is
        /// not here has what the whole gives it.
        fields: Fields<String, SymShape>,
        dynamic_index: Option<Box<SymShape>>,
        written: Written,
        /// Monotonic collapse flag: once node budget is exceeded, all nested field writes/joins
        /// flatten into `own` so recursive self-referential structures (`self.x = [self]`) converge.
        collapsed: bool,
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
                fields: Fields::default(),
                dynamic_index: None,
                written: Written::Nothing,
                collapsed: false,
            }
        }
    }

    fn collapsed_from_set(set: SymTaintSet) -> Self {
        if set.is_empty() {
            Self::Bot
        } else {
            Self::Obj {
                own: set,
                fields: Fields::default(),
                dynamic_index: None,
                written: Written::All,
                collapsed: true,
            }
        }
    }

    /// This value, to be written somewhere.
    fn into_written(mut self) -> Self {
        if let Self::Obj { written, .. } = &mut self {
            *written = Written::All;
        }
        self
    }

    /// Adds taint that is written here.
    fn taint(&mut self, added: &SymTaintSet, depth_exceeded: &mut bool) -> Change {
        if added.is_empty() {
            return Change::None;
        }
        let Self::Obj { own, written, .. } = self.ensure_obj() else {
            unreachable!()
        };
        written.union_from(own, (added, &Written::All), depth_exceeded)
    }

    /// The nodes that taint was written to. The others come from the names in the code alone.
    fn node_count(&self) -> usize {
        match self {
            Self::Bot => 0,
            Self::Obj {
                fields,
                dynamic_index,
                written,
                ..
            } => {
                usize::from(!matches!(written, Written::Nothing))
                    + fields.values().map(Self::node_count).sum::<usize>()
                    + dynamic_index.as_deref().map_or(0, Self::node_count)
            }
        }
    }

    fn collapse_if_oversized(&mut self, depth_exceeded: &mut bool) -> bool {
        if self.node_count() <= MAX_SHAPE_NODES {
            return false;
        }
        *depth_exceeded = true;
        let flat = self.flatten_with_results(depth_exceeded);
        *self = Self::collapsed_from_set(flat);
        true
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

    /// The taint of the value and everything in it, but not of what a function in it returns when
    /// it is called: whoever uses the function without calling it does not get that.
    fn flatten_all(&self, depth_exceeded: &mut bool) -> SymTaintSet {
        let mut out = SymTaintSet::empty();
        self.collect(&mut out, false, depth_exceeded);
        out
    }

    /// As [`Self::flatten_all`], with the results: for where the paths are no longer told apart.
    fn flatten_with_results(&self, depth_exceeded: &mut bool) -> SymTaintSet {
        let mut out = SymTaintSet::empty();
        self.collect(&mut out, true, depth_exceeded);
        out
    }

    fn collect(&self, out: &mut SymTaintSet, results: bool, depth_exceeded: &mut bool) {
        if let Self::Obj { own, .. } = self {
            out.union_from(own, depth_exceeded);
            self.collect_parts(out, results, depth_exceeded);
        }
    }

    /// Adds what was written to the parts. What they took over from the whole, the whole has.
    fn collect_parts(&self, out: &mut SymTaintSet, results: bool, depth_exceeded: &mut bool) {
        for (step, part) in self.parts() {
            if results || !matches!(&step, LvalOffset::Field(name) if is_result(name)) {
                if let Self::Obj { own, written, .. } = part {
                    out.union_from(&written.of(own), depth_exceeded);
                }
                part.collect_parts(out, results, depth_exceeded);
            }
        }
    }

    /// The taint of the value as a whole.
    fn own(&self) -> SymTaintSet {
        match self {
            Self::Bot => SymTaintSet::empty(),
            Self::Obj { own, .. } => own.clone(),
        }
    }

    fn parts(&self) -> impl Iterator<Item = (LvalOffset, &Self)> {
        let (fields, elements) = match self {
            Self::Bot => (None, None),
            Self::Obj {
                fields,
                dynamic_index,
                ..
            } => (Some(fields), dynamic_index.as_deref()),
        };
        let fields = fields.into_iter().flat_map(|fields| fields.iter());
        fields
            .map(|(name, part)| (LvalOffset::Field(name.clone()), part))
            .chain(elements.map(|part| (LvalOffset::DynamicIndex, part)))
    }

    /// The function that returns `value`.
    fn function(value: Self) -> Self {
        Self::with_field(RESULT_FIELD, value.into_written())
    }

    fn with_field(name: &str, value: Self) -> Self {
        if value.is_empty() {
            return Self::Bot;
        }
        let mut shape = Self::Bot;
        if let Self::Obj { fields, .. } = shape.ensure_obj() {
            fields.change(|fields| fields.insert(name.to_string(), value));
        }
        shape
    }

    /// Adds what the functions in this value may return to unknown code that has it.
    fn collect_results(&self, out: &mut SymTaintSet, depth_exceeded: &mut bool) {
        if let Self::Obj {
            fields,
            dynamic_index,
            ..
        } = self
        {
            for (name, field) in fields.iter() {
                if name == RESULT_FIELD {
                    field.collect(out, true, depth_exceeded);
                } else if !is_result(name) {
                    field.collect_results(out, depth_exceeded);
                }
            }
            if let Some(d) = dynamic_index {
                d.collect_results(out, depth_exceeded);
            }
        }
    }

    fn results(&self, depth_exceeded: &mut bool) -> Self {
        let mut out = SymTaintSet::empty();
        self.collect_results(&mut out, depth_exceeded);
        Self::from_set(out)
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
            (_, Some((LvalOffset::Field(name), tail))) if is_result_number(name) => self
                .clone()
                .returned(Some(name), max_depth, depth_exceeded)
                .read_shape(tail, max_depth, depth_exceeded),
            // Without parts, every step gives what the whole gives.
            (
                Self::Obj {
                    own,
                    fields,
                    dynamic_index: None,
                    collapsed: false,
                    ..
                },
                _,
            ) if fields.is_empty() => {
                Self::from_set(own.project_path(offsets, max_depth, depth_exceeded))
            }
            // Any depth below this value: all of its taint, and any path of a parameter in it.
            (_, Some((head, _))) if is_any_depth(head) => {
                let all = self.flatten_with_results(depth_exceeded);
                Self::from_set(all.project_path(
                    std::slice::from_ref(head),
                    max_depth,
                    depth_exceeded,
                ))
            }
            (
                Self::Obj {
                    own,
                    collapsed: true,
                    ..
                },
                Some(_),
            ) => Self::collapsed_from_set(own.clone()),
            (_, Some((head @ LvalOffset::Repeat(_), tail))) => {
                self.read_repeated(head, tail, max_depth, depth_exceeded)
            }
            (
                Self::Obj {
                    dynamic_index,
                    collapsed: false,
                    ..
                },
                Some((head, tail)),
            ) => match head {
                LvalOffset::Field(name) => {
                    let part = self.part(name, max_depth, depth_exceeded);
                    if tail.is_empty() {
                        return part.into_owned();
                    }
                    part.read_shape(tail, max_depth, depth_exceeded)
                }
                LvalOffset::DynamicIndex => {
                    let inherited = self.element(head, max_depth, depth_exceeded);
                    let mut read = inherited.read_shape(tail, max_depth, depth_exceeded);
                    if let Some(ds) = dynamic_index {
                        let element = ds.read_shape(tail, max_depth, depth_exceeded);
                        read.join(&element, max_depth, depth_exceeded);
                    }
                    read
                }
                LvalOffset::Repeat(_) => unreachable!("read by `read_repeated`"),
            },
        }
    }

    /// What the value has in the field `name`: what was written there, or else what the whole gives
    /// it. Reading, writing and joining all ask here.
    fn part(&self, name: &str, max_path: usize, depth_exceeded: &mut bool) -> Cow<'_, Self> {
        if let Self::Obj { fields, .. } = self
            && let Some(known) = fields.get(name).filter(|_| !is_beside_whole(name))
        {
            return Cow::Borrowed(known);
        }
        let step = LvalOffset::Field(name.to_string());
        Cow::Owned(self.element(&step, max_path, depth_exceeded))
    }

    /// Whether the whole of `self` gives a field all that the whole of `other` gives it.
    fn whole_covers(&self, other: &Self) -> bool {
        let (Self::Obj { own, .. }, Self::Obj { own: o, fields, .. }) = (self, other) else {
            return other.is_empty();
        };
        !fields.keys().any(|name| is_result(name))
            && (Arc::ptr_eq(&own.origins, &o.origins)
                || o.origins
                    .keys()
                    .all(|known| own.origins.contains_key(known)))
    }

    /// The result of that number of a call with several, or all of them as one value. What is not
    /// known to belong to one of them, such as what unknown code returns, may be in each.
    fn returned(
        mut self,
        number: Option<&str>,
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        let Self::Obj { fields, .. } = &mut self else {
            return self;
        };
        if !fields.keys().any(|name| is_result_number(name)) {
            return self;
        }
        let mut wanted = Vec::new();
        let is_kept = |name: &String, result: &mut Self| {
            let is_numbered = is_result_number(name);
            if is_numbered && number.is_none_or(|number| number == name) {
                wanted.push(std::mem::take(result));
            }
            !is_numbered
        };
        fields.change(|fields| fields.retain(is_kept));
        self.prune_empty();
        for result in &wanted {
            self.join(result, max_depth, depth_exceeded);
        }
        self
    }

    /// The list that `append` adds for this argument. In `append(list, x...)`, which looks the same
    /// as `append(list, x)`, `x` is a list itself. Its fields can only be those of an element.
    fn into_list(mut self, max_depth: usize, depth_exceeded: &mut bool) -> Self {
        let Self::Obj {
            own, dynamic_index, ..
        } = &mut self
        else {
            return self;
        };
        let mut list = Self::from_set(own.clone());
        let elements = dynamic_index.take().map(|elements| *elements);
        for element in elements.into_iter().chain([self]) {
            if !element.is_empty() {
                list.write(
                    &[LvalOffset::DynamicIndex],
                    element,
                    max_depth,
                    depth_exceeded,
                );
            }
        }
        list
    }

    /// What reading `step` gives if nothing was stored there: what holds for the value as a whole.
    /// If a composite value has a function in it, each part may be that function.
    fn element(&self, step: &LvalOffset, max_depth: usize, depth_exceeded: &mut bool) -> Self {
        let Self::Obj { own, fields, .. } = self else {
            return Self::Bot;
        };
        let path = std::slice::from_ref(step);
        let mut element = Self::from_set(own.project_path(path, max_depth, depth_exceeded));
        for name in [RESULT_FIELD, MAYBE_RESULT_FIELD] {
            let Some(returned) = fields.get(name) else {
                continue;
            };
            let part = match step {
                LvalOffset::Field(step) if is_result(step) => returned.clone(),
                // The elements of a list are alike.
                LvalOffset::DynamicIndex => Self::with_field(name, returned.clone()),
                _ => Self::with_field(MAYBE_RESULT_FIELD, returned.clone()),
            };
            element.join(&part, max_depth, depth_exceeded);
        }
        element
    }

    /// Reads `tail` one or more `repeat` steps down.
    fn read_repeated(
        &self,
        repeat: &LvalOffset,
        tail: &[LvalOffset],
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        let (
            Self::Obj {
                own,
                fields,
                dynamic_index,
                ..
            },
            LvalOffset::Repeat(steps),
        ) = (self, repeat)
        else {
            return Self::Bot;
        };
        let mut out = Self::Bot;
        // Whether some step reads what the value as a whole holds.
        let mut inherits = false;
        for step in steps {
            let child = match step {
                LvalOffset::Field(name) => {
                    let child = fields.get(name);
                    inherits |= child.is_none();
                    child
                }
                _ => {
                    inherits = true;
                    dynamic_index.as_deref()
                }
            };
            if let Some(child) = child {
                let here = child.read_shape(tail, max_depth, depth_exceeded);
                out.join(&here, max_depth, depth_exceeded);
                let below = child.read_shape_below(repeat, tail, max_depth, depth_exceeded);
                out.join(&below, max_depth, depth_exceeded);
            }
        }
        if inherits && !own.is_empty() {
            let projected =
                own.project_path(std::slice::from_ref(repeat), max_depth, depth_exceeded);
            let rest = Self::from_set(projected).read_shape(tail, max_depth, depth_exceeded);
            out.join(&rest, max_depth, depth_exceeded);
        }
        out
    }

    fn read_shape_below(
        &self,
        repeat: &LvalOffset,
        tail: &[LvalOffset],
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) -> Self {
        match self {
            Self::Obj {
                own,
                collapsed: true,
                ..
            } => Self::collapsed_from_set(own.clone()),
            _ => self.read_repeated(repeat, tail, max_depth, depth_exceeded),
        }
    }

    /// Applies [`SymTaintSet::widen_from`] to every value also present in `seen`.
    fn widen_from(&mut self, seen: &Self, max_depth: usize) {
        let (
            Self::Obj {
                own,
                fields,
                dynamic_index,
                written,
                ..
            },
            Self::Obj {
                own: seen_own,
                fields: seen_fields,
                dynamic_index: seen_dynamic,
                ..
            },
        ) = (self, seen)
        else {
            return;
        };
        own.widen_from(seen_own, max_depth);
        written.update(|set| set.widen_from(seen_own, max_depth));
        fields.change(|fields| {
            for (name, shape) in fields {
                if let Some(seen) = seen_fields.get(name) {
                    shape.widen_from(seen, max_depth);
                }
            }
        });
        if let (Some(shape), Some(seen)) = (dynamic_index, seen_dynamic) {
            shape.widen_from(seen, max_depth);
        }
    }

    fn fold_to_depth(&self, max_depth: usize, depth_exceeded: &mut bool) -> Self {
        let Self::Obj {
            own,
            fields,
            dynamic_index,
            written,
            collapsed: false,
        } = self
        else {
            return self.clone();
        };
        if max_depth == 0 {
            let mut folded = SymTaintSet::empty();
            self.collect_parts(&mut folded, true, depth_exceeded);
            *depth_exceeded |= !folded.is_empty();
            let mut cut = Self::from_set(own.clone());
            if let Self::Obj { written: kept, .. } = &mut cut {
                kept.clone_from(written);
            }
            cut.taint(&folded, depth_exceeded);
            return cut;
        }
        let mut fold = |part: &Self| part.fold_to_depth(max_depth - 1, depth_exceeded);
        let fields = fields.iter().map(|(name, part)| (name.clone(), fold(part)));
        let mut folded = Self::Obj {
            own: own.clone(),
            fields: fields.collect(),
            dynamic_index: dynamic_index.as_deref().map(|part| Box::new(fold(part))),
            written: written.clone(),
            collapsed: false,
        };
        folded.prune_empty();
        folded
    }

    fn write(
        &mut self,
        offsets: &[LvalOffset],
        val: Self,
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) {
        self.write_at(offsets, val, false, max_depth, max_depth, depth_exceeded);
    }

    /// As [`Self::write`], but what is there stays too.
    fn add(
        &mut self,
        offsets: &[LvalOffset],
        val: Self,
        max_depth: usize,
        depth_exceeded: &mut bool,
    ) {
        self.write_at(offsets, val, true, max_depth, max_depth, depth_exceeded);
    }

    /// Writes in a value that may have `max_depth` levels, with paths up to `max_path`.
    fn write_at(
        &mut self,
        offsets: &[LvalOffset],
        val: Self,
        keep: bool,
        max_depth: usize,
        max_path: usize,
        depth_exceeded: &mut bool,
    ) {
        let Some((head, tail)) = offsets.split_first() else {
            let val = val.into_written();
            if keep {
                self.join_at(&val, max_depth, max_path, depth_exceeded);
            } else {
                *self = val.fold_to_depth(max_depth, depth_exceeded);
            }
            self.collapse_if_oversized(depth_exceeded);
            return;
        };
        let is_collapsed = matches!(
            self,
            Self::Obj {
                collapsed: true,
                ..
            }
        );
        if is_collapsed || max_depth == 0 {
            *depth_exceeded |= !is_collapsed;
            self.taint(&val.flatten_with_results(depth_exceeded), depth_exceeded);
            return;
        }
        match head {
            // Only parameter paths repeat, and values are never written through one.
            LvalOffset::Repeat(_) => unreachable!("written paths come from lowered code"),
            LvalOffset::Field(name) => {
                let known = match self.ensure_obj() {
                    Self::Obj { fields, .. } => fields.change(|fields| fields.remove(name)),
                    Self::Bot => None,
                };
                let mut part = match known {
                    Some(known) => known,
                    // What a function returns is kept beside what the whole gives.
                    None if tail.is_empty() && !keep || is_beside_whole(name) => Self::Bot,
                    None => self.part(name, max_path, depth_exceeded).into_owned(),
                };
                part.write_at(tail, val, keep, max_depth - 1, max_path, depth_exceeded);
                part.prune_empty();
                if let Self::Obj { fields, .. } = self {
                    fields.change(|fields| fields.insert(name.clone(), part));
                }
            }
            LvalOffset::DynamicIndex => {
                let Self::Obj { dynamic_index, .. } = self.ensure_obj() else {
                    unreachable!()
                };
                let slot = dynamic_index.get_or_insert_default();
                if keep {
                    slot.write_at(tail, val, true, max_depth - 1, max_path, depth_exceeded);
                } else {
                    let mut nested = Self::Bot;
                    nested.write_at(tail, val, false, max_depth - 1, max_path, depth_exceeded);
                    slot.join_at(&nested, max_depth - 1, max_path, depth_exceeded);
                }
            }
        }
        self.collapse_if_oversized(depth_exceeded);
    }

    /// Adds what is in `val` to the elements.
    fn taint_container(&mut self, val: &Self, max_depth: usize, depth_exceeded: &mut bool) {
        let mut element = Self::from_set(val.flatten_all(depth_exceeded)).into_written();
        let results = val.results(depth_exceeded);
        element.join(&Self::function(results), max_depth, depth_exceeded);
        if element.is_empty() {
            return;
        }
        if let Self::Obj {
            own,
            collapsed: true,
            ..
        } = self
        {
            own.union_from(
                &element.flatten_with_results(depth_exceeded),
                depth_exceeded,
            );
            return;
        }
        let Self::Obj { dynamic_index, .. } = self.ensure_obj() else {
            unreachable!()
        };
        let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
        if max_depth == 0 {
            *depth_exceeded = true;
            slot.join(&element, 0, depth_exceeded);
        } else {
            slot.join(&element, max_depth - 1, depth_exceeded);
        }
        self.collapse_if_oversized(depth_exceeded);
    }

    fn with_step(
        &self,
        step: &TaintTraceStep,
        max_hops: usize,
        trace_truncated: &mut bool,
    ) -> Self {
        self.with_steps(std::slice::from_ref(step), max_hops, trace_truncated)
    }

    /// Appends multiple trace steps recursively without flattening `fields`.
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
                written,
                collapsed,
            } => {
                let mut written = written.clone();
                written.update(|set| *set = set.with_steps(extra, max_hops, trace_truncated));
                Self::Obj {
                    own: own.with_steps(extra, max_hops, trace_truncated),
                    fields: fields
                        .iter()
                        .map(|(k, v)| (k.clone(), v.with_steps(extra, max_hops, trace_truncated)))
                        .collect(),
                    dynamic_index: dynamic_index
                        .as_deref()
                        .map(|d| Box::new(d.with_steps(extra, max_hops, trace_truncated))),
                    written,
                    collapsed: *collapsed,
                }
            }
        }
    }

    fn join(&mut self, other: &Self, max_depth: usize, depth_exceeded: &mut bool) -> Change {
        self.join_at(other, max_depth, max_depth, depth_exceeded)
    }

    /// Joins `other` into a value that may have `max_depth` levels, with paths up to `max_path`.
    /// Each field gets what it has on either side, see [`Self::part`]. So a field is clean after
    /// a join only if it has nothing on both sides.
    fn join_at(
        &mut self,
        other: &Self,
        max_depth: usize,
        max_path: usize,
        depth_exceeded: &mut bool,
    ) -> Change {
        if matches!(other, Self::Bot) {
            return Change::None;
        }
        let folded = (max_depth == 0).then(|| other.fold_to_depth(0, depth_exceeded));
        let other = folded.as_ref().unwrap_or(other);
        let Self::Obj {
            own: o_own,
            fields: o_fields,
            dynamic_index: o_dyn,
            written: o_written,
            collapsed: o_collapsed,
        } = other
        else {
            return Change::None;
        };

        if matches!(self, Self::Bot) {
            let mut next = other.fold_to_depth(max_depth, depth_exceeded);
            next.collapse_if_oversized(depth_exceeded);
            next.prune_empty();
            if matches!(next, Self::Bot) {
                return Change::None;
            }
            *self = next;
            return Change::Taint;
        }
        if let Self::Obj {
            collapsed: true, ..
        } = self
        {
            return self.taint(&other.flatten_with_results(depth_exceeded), depth_exceeded);
        }
        if *o_collapsed {
            let mut flat = self.flatten_with_results(depth_exceeded);
            flat.union_from(&other.flatten_with_results(depth_exceeded), depth_exceeded);
            *self = Self::collapsed_from_set(flat);
            return Change::Taint;
        }
        let mut changed = Change::None;
        // A field cleaned on one side only needs no entry if the whole of the other side has all
        // that the two have: then the field has what the whole has.
        let is_covered = matches!(self, Self::Obj { fields, .. } if fields.values().any(Self::is_empty))
            && other.whole_covers(self);
        if let Self::Obj { fields, .. } = self {
            let is_kept = |name: &String, part: &mut Self| {
                if is_covered && part.is_empty() && !o_fields.contains_key(name) {
                    changed = Change::Taint;
                    return false;
                }
                if !is_beside_whole(name) {
                    let added = other.part(name, max_path, depth_exceeded);
                    changed |= part.join_at(&added, max_depth - 1, max_path, depth_exceeded);
                }
                true
            };
            fields.change(|fields| fields.retain(is_kept));
        }
        for (name, added) in o_fields.iter().filter(|(name, _)| !is_beside_whole(name)) {
            if matches!(self, Self::Obj { fields, .. } if fields.contains_key(name))
                || added.is_empty() && self.whole_covers(other)
            {
                continue;
            }
            let mut part = self.part(name, max_path, depth_exceeded).into_owned();
            changed |= part.join_at(added, max_depth - 1, max_path, depth_exceeded);
            if let Self::Obj { fields, .. } = self {
                fields.change(|fields| fields.insert(name.clone(), part));
            }
        }

        let Self::Obj {
            own,
            fields,
            dynamic_index,
            written,
            ..
        } = self
        else {
            unreachable!()
        };
        changed |= written.union_from(own, (o_own, o_written), depth_exceeded);
        for (name, result) in o_fields.iter().filter(|(name, _)| is_beside_whole(name)) {
            changed |= fields.change(|fields| {
                let known = fields.entry(name.clone()).or_default();
                known.join_at(result, max_depth - 1, max_path, depth_exceeded)
            });
        }
        if let Some(added) = o_dyn {
            let known = dynamic_index.get_or_insert_default();
            changed |= known.join_at(added, max_depth - 1, max_path, depth_exceeded);
        }
        if self.collapse_if_oversized(depth_exceeded) {
            changed = Change::Taint;
        }
        changed
    }

    fn ensure_obj(&mut self) -> &mut Self {
        if matches!(self, Self::Bot) {
            *self = Self::Obj {
                own: SymTaintSet::empty(),
                fields: Fields::default(),
                dynamic_index: None,
                written: Written::Nothing,
                collapsed: false,
            };
        }
        self
    }

    fn prune_empty(&mut self) {
        if self.is_empty() {
            *self = Self::Bot;
        }
    }

    /// Lists this value and its parts up to `max_depth`, folding deeper ones.
    fn collect_paths(
        &self,
        whole: &SymTaintSet,
        prefix: &mut Vec<LvalOffset>,
        max_depth: usize,
        depth_exceeded: &mut bool,
        out: &mut Vec<PartTaint>,
    ) {
        let folded = (max_depth == 0).then(|| self.fold_to_depth(0, depth_exceeded));
        let shape = folded.as_ref().unwrap_or(self);
        let own = shape.own();
        let mut parts: Vec<_> = shape.parts().collect();
        parts.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        out.push(PartTaint {
            path: prefix.clone(),
            whole: whole.clone(),
            own: own.clone(),
            written: match shape {
                Self::Obj { own, written, .. } => written.of(own),
                Self::Bot => SymTaintSet::empty(),
            },
        });
        for (step, part) in parts {
            prefix.push(step);
            part.collect_paths(&own, prefix, max_depth - 1, depth_exceeded, out);
            prefix.pop();
        }
    }
}

/// The taint of one part of a value.
struct PartTaint {
    path: Vec<LvalOffset>,
    own: SymTaintSet,
    /// What of `own` was written here.
    written: SymTaintSet,
    /// The taint of the value that this is a part of.
    whole: SymTaintSet,
}

/// What a call gives to one of its targets, whose summary and traces say which sinks it reaches.
struct Passed<'a> {
    actuals: Actuals<SymShape>,
    summary: &'a FunctionSummary,
    traces: Option<&'a SummaryTraceData>,
}

/// A path of a parameter from which a function reaches `sinks`.
struct Way<'a> {
    path: &'a AccessPath,
    sinks: &'a BTreeSet<SinkKey>,
    traces: Option<&'a SummaryTraceData>,
}

impl<'a> Way<'a> {
    /// The rest of the way to each sink.
    fn traces(&self) -> Option<&'a BTreeMap<SinkKey, Vec<TaintTraceStep>>> {
        self.traces?.param_sink_traces.get(self.path)
    }
}

type SymEnv = Env<SymShape>;

impl Value for SymShape {
    fn is_clean(&self) -> bool {
        self.is_empty()
    }

    fn depth(&self) -> usize {
        self.parts()
            .map(|(_, part)| 1 + part.depth())
            .max()
            .unwrap_or(0)
    }
}

impl State for SymEnv {
    type Value = SymShape;

    fn value(&self, var: VarBase) -> SymShape {
        Env::value(self, var)
    }

    fn gained(&self, var: VarBase, before: &SymShape) -> bool {
        self.get(var)
            .is_some_and(|now| before.clone().join(now, usize::MAX, &mut false) == Change::Taint)
    }

    fn is_tainted(value: &SymShape) -> bool {
        !value.is_empty()
    }

    fn add(&mut self, to: VarBase, from: VarBase) {
        if let Some(added) = self.get(from).cloned() {
            self.update(to, |known| {
                known.join(&added, usize::MAX, &mut false);
            });
        }
    }
}

// =============================================================================
// Deterministic callees-first Tarjan SCC computation
// =============================================================================

/// Computes strongly connected components in deterministic callees-first order.
pub fn compute_tarjan_sccs(model: &ProgramModel) -> Vec<Vec<FuncId>> {
    compute_tarjan_sccs_subset(model, None)
}

/// Computes callees-first Tarjan SCCs restricted to a forward-closed `subset` of callables
/// (or all callables in `model` when `subset` is `None`).
pub(crate) fn compute_tarjan_sccs_subset(
    model: &ProgramModel,
    subset: Option<&BTreeSet<FuncId>>,
) -> Vec<Vec<FuncId>> {
    let count = model.funcs.len();
    let callee = |node: usize, at: usize| {
        let callees = model.call_graph.callees_of(FuncId(node as u32));
        callees.get(at).map(|to| to.0 as usize)
    };
    let groups = match subset {
        None => call_groups(count, 0..count, callee),
        Some(funcs) => call_groups(count, funcs.iter().map(|fid| fid.0 as usize), callee),
    };
    let sorted = |group: Vec<usize>| {
        let mut scc: Vec<FuncId> = group.into_iter().map(|node| FuncId(node as u32)).collect();
        scc.sort_unstable();
        scc
    };
    groups.into_iter().map(sorted).collect()
}

/// Computes the functions the lost-taint pass has to visit: every one a source can reach,
/// because taint can be lost (and must be reported) in a function that is on no flow to a sink.
/// A program without a sink needs none, since no lost value could have produced a finding.
pub fn compute_lost_scope(
    model: &ProgramModel,
    src_funcs: &BTreeSet<FuncId>,
    sink_funcs: &BTreeSet<FuncId>,
) -> BTreeSet<FuncId> {
    if sink_funcs.is_empty() {
        return BTreeSet::new();
    }
    let all: BTreeSet<FuncId> = (0..model.funcs.len()).map(|i| FuncId(i as u32)).collect();
    compute_relevant_funcs(model, src_funcs, &all)
}

/// Computes the exact forward-closed set of functions that can participate in any
/// source-to-sink interprocedural taint flow, which are the only ones summaries are solved for:
/// `forward_reachable(reverse_reachable(src_funcs) ∩ reverse_reachable(sink_funcs))`.
pub fn compute_relevant_funcs(
    model: &ProgramModel,
    src_funcs: &BTreeSet<FuncId>,
    sink_funcs: &BTreeSet<FuncId>,
) -> BTreeSet<FuncId> {
    if src_funcs.is_empty() || sink_funcs.is_empty() {
        return BTreeSet::new();
    }
    let n = model.funcs.len();
    let mut rev: Vec<Vec<FuncId>> = vec![Vec::new(); n];
    for (&caller, callees) in &model.call_graph.caller_callees {
        for &callee in callees {
            let ci = callee.0 as usize;
            if ci < n {
                rev[ci].push(caller);
            }
        }
    }

    let mut can_reach_src = vec![false; n];
    let mut queue = VecDeque::new();
    for &fid in src_funcs {
        let i = fid.0 as usize;
        if i < n && !can_reach_src[i] {
            can_reach_src[i] = true;
            queue.push_back(fid);
        }
    }
    while let Some(fid) = queue.pop_front() {
        for &caller in &rev[fid.0 as usize] {
            let ci = caller.0 as usize;
            if ci < n && !can_reach_src[ci] {
                can_reach_src[ci] = true;
                queue.push_back(caller);
            }
        }
    }

    let mut can_reach_sink = vec![false; n];
    for &fid in sink_funcs {
        let i = fid.0 as usize;
        if i < n && !can_reach_sink[i] {
            can_reach_sink[i] = true;
            queue.push_back(fid);
        }
    }
    while let Some(fid) = queue.pop_front() {
        for &caller in &rev[fid.0 as usize] {
            let ci = caller.0 as usize;
            if ci < n && !can_reach_sink[ci] {
                can_reach_sink[ci] = true;
                queue.push_back(caller);
            }
        }
    }

    let mut relevant = vec![false; n];
    for i in 0..n {
        if can_reach_src[i] && can_reach_sink[i] {
            relevant[i] = true;
            queue.push_back(FuncId(i as u32));
        }
    }
    while let Some(fid) = queue.pop_front() {
        for &callee in model.call_graph.callees_of(fid) {
            let ci = callee.0 as usize;
            if ci < n && !relevant[ci] {
                relevant[ci] = true;
                queue.push_back(callee);
            }
        }
    }

    let mut out = BTreeSet::new();
    for (i, &is_rel) in relevant.iter().enumerate() {
        if is_rel {
            out.insert(FuncId(i as u32));
        }
    }
    out
}

// =============================================================================
// Public solver entry point
// =============================================================================

/// Solves context-sensitive, field-sensitive interprocedural taint across `model`
/// for one `rule_id`.
///
/// Works identically on parsed Python/C CFGs and parser-free synthetic unit tests.
pub fn solve_taint_rule(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    rule_id: RuleId,
    library_models: &Vocab,
    limits: &TaintLimits,
) -> InterprocOutput {
    solve_taint_rule_with_bound_specs(
        model,
        cfgs,
        &BTreeMap::new(),
        raw_specs_by_file,
        rule_id,
        library_models,
        limits,
    )
}

/// [`solve_taint_rule`] without the lost-taint pass, for a caller that runs
/// [`LostTaintPass`] itself and so only loads the CFGs of [`compute_relevant_funcs`] here.
pub fn solve_taint_flows(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    rule_id: RuleId,
    library_models: &Vocab,
    limits: &TaintLimits,
) -> InterprocOutput {
    solve(
        model,
        cfgs,
        &BTreeMap::new(),
        raw_specs_by_file,
        rule_id,
        library_models,
        limits,
        false,
    )
}

/// Solves interprocedural taint using optional pre-bound [`BoundTaintSpecs`] (e.g. from
/// `bind_taint_specs_resolved` for preprocessed C/C++ CFGs whose `NormalizedAst` was dropped).
#[allow(clippy::too_many_arguments)]
pub fn solve_taint_rule_with_bound_specs(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    prebound_specs: &BTreeMap<FuncId, &BoundTaintSpecs>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    rule_id: RuleId,
    library_models: &Vocab,
    limits: &TaintLimits,
) -> InterprocOutput {
    solve(
        model,
        cfgs,
        prebound_specs,
        raw_specs_by_file,
        rule_id,
        library_models,
        limits,
        true,
    )
}

type FindingKey = (RuleId, FileId, ByteSpan, FileId, ByteSpan);

pub(crate) fn is_cyclic(model: &ProgramModel, scc: &[FuncId]) -> bool {
    scc.len() > 1
        || scc
            .first()
            .is_some_and(|&fid| model.call_graph.callees_of(fid).contains(&fid))
}

/// The functions of `scc` so that a fact gets as far up the calls in one round as it can. Code
/// outside the component has no say in the order, or a watch could see another one than a scan.
fn callees_first(model: &ProgramModel, scc: &[FuncId]) -> Vec<FuncId> {
    let mut left: BTreeSet<FuncId> = scc.iter().copied().collect();
    let mut order = Vec::with_capacity(scc.len());
    // The way down from a member, each with how many of its callees were followed. It is kept
    // here, and not on the stack of the thread, since a ring of calls can be as long as the project.
    let mut way: Vec<(FuncId, usize)> = Vec::new();
    for &root in scc {
        if left.remove(&root) {
            way.push((root, 0));
        }
        while let Some((fid, followed)) = way.last_mut() {
            match model.call_graph.callees_of(*fid).get(*followed) {
                Some(&callee) => {
                    *followed += 1;
                    if left.remove(&callee) {
                        way.push((callee, 0));
                    }
                }
                None => {
                    order.push(*fid);
                    way.pop();
                }
            }
        }
    }
    order
}

/// What solving one strongly connected component found, besides the summaries.
#[derive(Default)]
struct SolvedComponent {
    findings: BTreeMap<FuncId, BTreeMap<FindingKey, InterprocFinding>>,
    incomplete: BTreeMap<FuncId, BTreeSet<IncompleteSiteKey>>,
    /// Set when the component is a cycle that did not settle within `max_scc_rounds`.
    unsettled: Vec<IncompleteSiteKey>,
    /// The deadline or cancellation cut it short: its functions have no summary, and the rest
    /// holds what the visits had found by then.
    stopped: bool,
    visits: usize,
}

/// Visits the functions of `scc` until their summaries settle, adding to `summaries` and
/// `trace_data`, which already hold those of the callees outside it.
fn solve_component<'b>(
    scc: &[FuncId],
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    specs_of: impl Fn(FuncId) -> Option<&'b BoundTaintSpecs>,
    ctx: &RuleContext<'_>,
    summaries: &mut BTreeMap<FuncId, FunctionSummary>,
    trace_data: &mut BTreeMap<FuncId, SummaryTraceData>,
) -> SolvedComponent {
    let RuleContext {
        model,
        rule_id,
        limits,
        ..
    } = *ctx;
    let empty_bound = BoundTaintSpecs::default();
    let mut out = SolvedComponent::default();
    let is_cyclic = is_cyclic(model, scc);
    let round_cap = if is_cyclic {
        limits.max_scc_rounds.max(1)
    } else {
        1
    };
    let order = callees_first(model, scc);
    for _round in 0..round_cap {
        let mut changed = false;
        for &fid in &order {
            let Some(&cfg) = cfgs.get(&fid) else {
                continue;
            };
            let visit = (!limits.should_stop()).then(|| {
                let env = FnSolveEnv {
                    rule: ctx,
                    cfgs,
                    summaries,
                    trace_data_map: trace_data,
                };
                analyze_function_summary(fid, cfg, specs_of(fid).unwrap_or(&empty_bound), &env)
            });
            let mut summary = None;
            if let Some(visit) = visit {
                out.visits += 1;
                let findings = out.findings.entry(fid).or_default();
                for finding in visit.findings {
                    insert_shortest_interproc_finding(findings, finding);
                }
                let incomplete = out.incomplete.entry(fid).or_default();
                incomplete.extend(visit.incomplete);
                summary = visit.summary;
            }
            let Some((new_summary, new_traces)) = summary else {
                // The rounds so far do not add up to a summary of the component.
                for fid in scc {
                    summaries.remove(fid);
                    trace_data.remove(fid);
                }
                out.stopped = true;
                return out;
            };
            let merged = merge_summary(
                summaries.entry(fid).or_default(),
                trace_data.entry(fid).or_default(),
                new_summary,
                new_traces,
                is_cyclic.then_some(limits.max_shape_depth as usize),
            );
            changed |= merged.grew;
            if merged.sink_paths_exceeded {
                let site = shape_budget_site(cfg, rule_id);
                out.incomplete.entry(fid).or_default().insert(site);
            }
        }
        if !changed {
            return out;
        }
    }
    if is_cyclic {
        out.unsettled = scc
            .iter()
            .map(|&fid| {
                let origin = model.func(fid).origin;
                IncompleteSiteKey::new(
                    origin.file,
                    origin.range,
                    IncompleteCode::SccFixpointBudgetExceeded,
                    Some(rule_id),
                )
            })
            .collect();
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn solve(
    model: &ProgramModel,
    cfgs: &BTreeMap<FuncId, &FunctionCfg>,
    prebound_specs: &BTreeMap<FuncId, &BoundTaintSpecs>,
    raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
    rule_id: RuleId,
    library_models: &Vocab,
    limits: &TaintLimits,
    find_lost: bool,
) -> InterprocOutput {
    let mut summaries: BTreeMap<FuncId, FunctionSummary> = BTreeMap::new();
    let mut trace_data: BTreeMap<FuncId, SummaryTraceData> = BTreeMap::new();
    let mut findings: BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding> =
        BTreeMap::new();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    // Pre-bind taint specs only for files that actually contain specs for `rule_id` (ADR 0001).
    let mut owned_bound_specs: BTreeMap<FuncId, BoundTaintSpecs> = BTreeMap::new();
    let mut has_any_spec = false;
    let mut src_funcs: BTreeSet<FuncId> = BTreeSet::new();
    let mut sink_funcs: BTreeSet<FuncId> = BTreeSet::new();
    for (&fid, &cfg) in cfgs {
        if let Some(&pre) = prebound_specs.get(&fid) {
            if !pre.is_empty() {
                has_any_spec = true;
                if pre.has_source() {
                    src_funcs.insert(fid);
                }
                if pre.has_sink() {
                    sink_funcs.insert(fid);
                }
            }
            continue;
        }
        let Some(&specs) = raw_specs_by_file.get(&cfg.file) else {
            continue;
        };
        if !specs.iter().any(|s| s.rule_id == rule_id) {
            continue;
        }
        has_any_spec = true;
        let bound = bind_taint_specs(cfg, specs, rule_id);
        if bound.has_source() {
            src_funcs.insert(fid);
        }
        if bound.has_sink() {
            sink_funcs.insert(fid);
        }
        owned_bound_specs.insert(fid, bound);
    }

    let lost_taint_skipped =
        find_lost && !limits.find_lost_taint && !src_funcs.is_empty() && !sink_funcs.is_empty();
    if find_lost && limits.find_lost_taint {
        let mut bound: BTreeMap<FuncId, &BoundTaintSpecs> =
            owned_bound_specs.iter().map(|(&f, b)| (f, b)).collect();
        bound.extend(prebound_specs);
        let scope = compute_lost_scope(model, &src_funcs, &sink_funcs);
        let mut lost = LostTaintPass::new(model, library_models, scope, *limits);
        lost.visit(cfgs, &bound);
        incomplete_set.extend(lost.finish());
    }

    let scc_order = if has_any_spec {
        let relevant = compute_relevant_funcs(model, &src_funcs, &sink_funcs);
        if relevant.is_empty() {
            return InterprocOutput {
                incomplete: incomplete_set.into_iter().collect(),
                lost_taint_skipped,
                ..InterprocOutput::default()
            };
        }
        compute_tarjan_sccs_subset(model, Some(&relevant))
    } else {
        compute_tarjan_sccs(model)
    };

    let ctx = RuleContext {
        model,
        rule_id,
        library_models,
        limits,
    };
    let specs_of = |fid: FuncId| {
        let prebound = prebound_specs.get(&fid).copied();
        prebound.or_else(|| owned_bound_specs.get(&fid))
    };
    // Solving a component reads the traces of its functions and of those they call. Together they
    // can take more memory than all the rest, so they are kept only until the last such component.
    let read_by = |scc: &[FuncId]| -> BTreeSet<FuncId> {
        let callees = scc.iter().flat_map(|&f| model.call_graph.callees_of(f));
        callees.chain(scc).copied().collect()
    };
    let mut last_reader: BTreeMap<FuncId, usize> = BTreeMap::new();
    for (at, scc) in scc_order.iter().enumerate() {
        last_reader.extend(read_by(scc).into_iter().map(|fid| (fid, at)));
    }
    for (at, scc) in scc_order.iter().enumerate() {
        if limits.should_stop() {
            incomplete_set.extend(stopped_site(model, scc, limits));
            break;
        }
        let solved = solve_component(scc, cfgs, specs_of, &ctx, &mut summaries, &mut trace_data);
        for finding in solved
            .findings
            .into_values()
            .flat_map(BTreeMap::into_values)
        {
            insert_shortest_interproc_finding(&mut findings, finding);
        }
        incomplete_set.extend(solved.incomplete.into_values().flatten());
        incomplete_set.extend(solved.unsettled);
        if solved.stopped {
            incomplete_set.extend(stopped_site(model, scc, limits));
            break;
        }
        for fid in read_by(scc) {
            if last_reader.get(&fid) == Some(&at)
                && let Some(traces) = trace_data.get_mut(&fid)
            {
                traces.keep_only_sinks();
            }
        }
    }

    InterprocOutput {
        findings: findings.into_values().collect(),
        summaries,
        incomplete: incomplete_set.into_iter().collect(),
        lost_taint_skipped,
    }
}

/// The diagnostic for a solve cut short before finishing `scc`. Only a deadline is recorded:
/// a cancelled solve is discarded by its caller.
pub(crate) fn stopped_site(
    model: &ProgramModel,
    scc: &[FuncId],
    limits: &TaintLimits<'_>,
) -> Option<IncompleteSiteKey> {
    limits
        .deadline
        .filter(|&d| std::time::Instant::now() >= d)?;
    let file = model.func(*scc.first()?).file;
    Some(IncompleteSiteKey::new(
        file,
        ByteSpan::new(0, 0),
        IncompleteCode::ScanTimeoutExceeded,
        None,
    ))
}

// =============================================================================
// Incremental summary solver with Early Cutoff #2 and FileSpanMap (ADR 0005)
// =============================================================================

/// Compact per-callable IR-to-span table stored inside [`FileSpanMap`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallableSpanTable {
    pub callable_span: ByteSpan,
    pub instr_spans: Vec<(octo_core::IlNodeId, ByteSpan)>,
    pub instr_rval_spans: Vec<(octo_core::IlNodeId, u32, ByteSpan)>,
    pub term_spans: Vec<(BasicBlockId, ByteSpan)>,
    pub term_rval_spans: Vec<(BasicBlockId, u32, ByteSpan)>,
}

/// Per-file span table mapping stable file-local IR keys to current UTF-8 [`ByteSpan`]s.
///
/// Paired with span-decoupled [`FunctionSummary`] equality so whitespace and sibling edits
/// halt caller re-solving cascades while Stage 5 materializes exact updated spans (ADR 0005).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileSpanMap {
    pub callables: BTreeMap<CallableId, CallableSpanTable>,
}

impl FileSpanMap {
    /// Builds a [`FileSpanMap`] directly from a file's lowered CFGs.
    pub fn from_file_cfgs(cfgs: &FileCfgs) -> Self {
        let mut map = Self::default();
        let mut rval_buf = Vec::new();
        for cfg in &cfgs.cfgs {
            let mut table = CallableSpanTable {
                callable_span: cfg.origin.range,
                ..CallableSpanTable::default()
            };
            for block in &cfg.blocks {
                for instr in &block.instrs {
                    table.instr_spans.push((instr.id, instr.origin.range));
                    rval_buf.clear();
                    collect_instr_rval_spans(instr, &mut rval_buf);
                    for (idx, &sp) in rval_buf.iter().enumerate() {
                        table.instr_rval_spans.push((instr.id, idx as u32, sp));
                    }
                }
                if let Some(rv) = terminator_rval(&block.terminator) {
                    table.term_spans.push((block.id, rv.origin.range));
                    rval_buf.clear();
                    collect_rval_spans(rv, &mut rval_buf);
                    for (idx, &sp) in rval_buf.iter().enumerate() {
                        table.term_rval_spans.push((block.id, idx as u32, sp));
                    }
                }
            }
            map.callables.insert(cfg.callable, table);
        }
        map
    }

    /// Computes an exact `old_span -> new_span` remap table for one `callable` between two
    /// revisions of the same file.
    ///
    /// Returns `false` if the callable's IR structure (instruction/rval/terminator keys) changed
    /// or produced conflicting span mappings.
    pub fn diff_callable_spans(
        &self,
        callable: CallableId,
        next: &FileSpanMap,
        out: &mut BTreeMap<ByteSpan, ByteSpan>,
    ) -> bool {
        let (Some(old_t), Some(new_t)) =
            (self.callables.get(&callable), next.callables.get(&callable))
        else {
            return false;
        };
        if old_t.instr_spans.len() != new_t.instr_spans.len()
            || old_t.instr_rval_spans.len() != new_t.instr_rval_spans.len()
            || old_t.term_spans.len() != new_t.term_spans.len()
            || old_t.term_rval_spans.len() != new_t.term_rval_spans.len()
        {
            return false;
        }
        let mut record = |old_sp: ByteSpan, new_sp: ByteSpan| -> bool {
            if let Some(&prev) = out.get(&old_sp) {
                return prev == new_sp;
            }
            if old_sp != new_sp {
                out.insert(old_sp, new_sp);
            }
            true
        };
        if !record(old_t.callable_span, new_t.callable_span) {
            return false;
        }
        for (&(ok, os), &(nk, ns)) in old_t.instr_spans.iter().zip(new_t.instr_spans.iter()) {
            if ok != nk || !record(os, ns) {
                return false;
            }
        }
        for (&(ok, oi, os), &(nk, ni, ns)) in old_t
            .instr_rval_spans
            .iter()
            .zip(new_t.instr_rval_spans.iter())
        {
            if ok != nk || oi != ni || !record(os, ns) {
                return false;
            }
        }
        for (&(ok, os), &(nk, ns)) in old_t.term_spans.iter().zip(new_t.term_spans.iter()) {
            if ok != nk || !record(os, ns) {
                return false;
            }
        }
        for (&(ok, oi, os), &(nk, ni, ns)) in old_t
            .term_rval_spans
            .iter()
            .zip(new_t.term_rval_spans.iter())
        {
            if ok != nk || oi != ni || !record(os, ns) {
                return false;
            }
        }
        true
    }
}

fn collect_rval_spans(rv: &Rval, out: &mut Vec<ByteSpan>) {
    out.push(rv.origin.range);
    match &rv.kind {
        RvalKind::Var(_) | RvalKind::Literal => {}
        RvalKind::Unary(inner) => collect_rval_spans(inner, out),
        RvalKind::Binary(l, r) => {
            collect_rval_spans(l, out);
            collect_rval_spans(r, out);
        }
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            for item in items {
                collect_rval_spans(item, out);
            }
        }
    }
}

fn collect_instr_rval_spans(instr: &IlInstr, out: &mut Vec<ByteSpan>) {
    match &instr.kind {
        IlInstrKind::Assign { src, .. } => collect_rval_spans(src, out),
        IlInstrKind::Call(call) => {
            if let CallTarget::Dynamic(rv) = &call.callee {
                collect_rval_spans(rv, out);
            }
            if let Some(recv) = &call.receiver {
                collect_rval_spans(recv, out);
            }
            for a in &call.args {
                collect_rval_spans(a, out);
            }
            for (_, v) in &call.kwargs {
                collect_rval_spans(v, out);
            }
        }
        IlInstrKind::Opaque { inputs, .. } => {
            for inp in inputs {
                collect_rval_spans(inp, out);
            }
        }
    }
}

fn terminator_rval(term: &Terminator) -> Option<&Rval> {
    match term {
        Terminator::Branch { cond, .. } => Some(cond),
        Terminator::Return(Some(rv)) | Terminator::Throw(Some(rv)) => Some(rv),
        _ => None,
    }
}

/// Bundled inputs to [`solve_taint_flows_incremental`].
pub struct IncrementalSolveInput<'a> {
    pub model: &'a ProgramModel,
    pub cfgs: &'a BTreeMap<FuncId, &'a FunctionCfg>,
    pub raw_specs_by_file: &'a BTreeMap<FileId, &'a [RawSpecMatch]>,
    pub rule_id: RuleId,
    pub library_models: &'a Vocab,
    pub limits: &'a TaintLimits<'a>,
    pub dirty_files: &'a BTreeSet<FileId>,
    /// `(old_span_map, new_span_map)` pairs for dirty files that retained a prior [`FileSpanMap`].
    pub changed_span_maps: &'a BTreeMap<FileId, (&'a FileSpanMap, &'a FileSpanMap)>,
}

/// Observability counters returned by [`solve_taint_flows_incremental`].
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
    FireAndForget(Vec<(FileId, CallableId)>),
    Guessed(Vec<(FileId, CallableId)>, bool),
    Overridden(Vec<(FileId, CallableId)>, IncompleteCode),
    Unresolved(IncompleteCode),
}

/// Persistent per-rule cache enabling incremental SCC re-solving and Early Cutoff #2 (ADR 0005).
#[derive(Clone, Debug, Default)]
pub struct IncrementalRuleCache {
    initialized: bool,
    spec_files: BTreeSet<FileId>,
    fn_has_source: BTreeSet<(FileId, CallableId)>,
    fn_has_sink: BTreeSet<(FileId, CallableId)>,
    summaries: BTreeMap<(FileId, CallableId), FunctionSummary>,
    trace_data: BTreeMap<(FileId, CallableId), SummaryTraceData>,
    fn_findings: BTreeMap<(FileId, CallableId), Vec<InterprocFinding>>,
    fn_incomplete: BTreeMap<(FileId, CallableId), Vec<IncompleteSiteKey>>,
    scc_incomplete: BTreeMap<Vec<(FileId, CallableId)>, Vec<IncompleteSiteKey>>,
    prev_func_keys: BTreeMap<FuncId, (FileId, CallableId)>,
    prev_call_targets: BTreeMap<
        (FileId, CallableId),
        BTreeMap<octo_core::IlNodeId, (CallResolutionKeys, SelfArgs)>,
    >,
    prev_param_names: BTreeMap<(FileId, CallableId), Vec<String>>,
    prev_is_cyclic: BTreeMap<(FileId, CallableId), bool>,
    lost: LostTaintMemo,
    /// The packages of entries that the scan held.
    held_packages: BTreeSet<(String, Option<String>)>,
}

impl IncrementalRuleCache {
    /// Library effects and call targets can change. The rules and their source
    /// and sink matches still identify the same functions.
    pub fn invalidate_library_models(&mut self) {
        self.forget_solve();
        self.lost = LostTaintMemo::default();
    }

    /// Drops everything solved, and keeps which files and functions hold the endpoints.
    fn forget_solve(&mut self) {
        *self = Self {
            initialized: true,
            spec_files: std::mem::take(&mut self.spec_files),
            fn_has_source: std::mem::take(&mut self.fn_has_source),
            fn_has_sink: std::mem::take(&mut self.fn_has_sink),
            lost: std::mem::take(&mut self.lost),
            ..Self::default()
        };
    }

    /// Pre-seeds known spec files and `(FileId, CallableId)` source/sink endpoints on cold init
    /// so demand-driven initialization never needs to load CFGs for unreachable files while
    /// preserving 100% soundness for future incremental edits.
    pub fn seed_endpoints(
        &mut self,
        spec_files: BTreeSet<FileId>,
        fn_has_source: BTreeSet<(FileId, CallableId)>,
        fn_has_sink: BTreeSet<(FileId, CallableId)>,
    ) {
        self.spec_files = spec_files;
        self.fn_has_source = fn_has_source;
        self.fn_has_sink = fn_has_sink;
        self.initialized = true;
    }

    fn sync_file_spec_presence(
        &mut self,
        model: &ProgramModel,
        files_to_check: &BTreeSet<FileId>,
        cfgs: &BTreeMap<FuncId, &FunctionCfg>,
        raw_specs_by_file: &BTreeMap<FileId, &[RawSpecMatch]>,
        rule_id: RuleId,
        prebound: &mut BTreeMap<FuncId, BoundTaintSpecs>,
    ) {
        self.fn_has_source
            .retain(|k| model.local_to_func.contains_key(k));
        self.fn_has_sink
            .retain(|k| model.local_to_func.contains_key(k));
        self.spec_files.retain(|&file| {
            model
                .local_to_func
                .range((file, CallableId(0))..=(file, CallableId(u32::MAX)))
                .next()
                .is_some()
        });

        for &file in files_to_check {
            // A file with neither specs nor CFGs loaded says nothing about its endpoints:
            // keep what an earlier sync recorded.
            let loaded = raw_specs_by_file.contains_key(&file)
                || model
                    .local_to_func
                    .range((file, CallableId(0))..=(file, CallableId(u32::MAX)))
                    .any(|(_, fid)| cfgs.contains_key(fid));
            if !loaded {
                continue;
            }
            let old_src: Vec<_> = self
                .fn_has_source
                .range((file, CallableId(0))..=(file, CallableId(u32::MAX)))
                .copied()
                .collect();
            for k in old_src {
                self.fn_has_source.remove(&k);
            }
            let old_sink: Vec<_> = self
                .fn_has_sink
                .range((file, CallableId(0))..=(file, CallableId(u32::MAX)))
                .copied()
                .collect();
            for k in old_sink {
                self.fn_has_sink.remove(&k);
            }

            if let Some(&specs) = raw_specs_by_file.get(&file)
                && specs.iter().any(|s| s.rule_id == rule_id)
            {
                self.spec_files.insert(file);
                for (&(_, cid), &fid) in model
                    .local_to_func
                    .range((file, CallableId(0))..=(file, CallableId(u32::MAX)))
                {
                    if let Some(&cfg) = cfgs.get(&fid) {
                        let bound = bind_taint_specs(cfg, specs, rule_id);
                        if bound.has_source() {
                            self.fn_has_source.insert((file, cid));
                        }
                        if bound.has_sink() {
                            self.fn_has_sink.insert((file, cid));
                        }
                        prebound.insert(fid, bound);
                    }
                }
            } else {
                self.spec_files.remove(&file);
            }
        }
    }

    /// Whether a source and a sink of the rule are both in `model`, so that the lost-taint pass
    /// has something to do.
    pub fn has_source_and_sink(&self, model: &ProgramModel) -> bool {
        let present = |keys: &BTreeSet<(FileId, CallableId)>| {
            keys.iter().any(|&(f, c)| model.func_id(f, c).is_some())
        };
        present(&self.fn_has_source) && present(&self.fn_has_sink)
    }

    /// Starts the rule's lost-taint pass from the cached endpoints, keeping what the previous
    /// revision found about functions an edit to `dirty_files` cannot have changed. Run it
    /// after the solve, and end it with [`keep_lost_taint`](Self::keep_lost_taint).
    pub fn lost_taint_pass<'a>(
        &mut self,
        model: &'a ProgramModel,
        library_models: &'a Vocab,
        limits: TaintLimits<'a>,
        dirty_files: &BTreeSet<FileId>,
    ) -> LostTaintPass<'a> {
        let endpoints = |keys: &BTreeSet<(FileId, CallableId)>| -> BTreeSet<FuncId> {
            keys.iter()
                .filter_map(|&(f, c)| model.func_id(f, c))
                .collect()
        };
        let scope = compute_lost_scope(
            model,
            &endpoints(&self.fn_has_source),
            &endpoints(&self.fn_has_sink),
        );
        LostTaintPass::resume(
            model,
            library_models,
            scope,
            limits,
            &mut self.lost,
            dirty_files,
        )
    }

    /// Ends a [`lost_taint_pass`](Self::lost_taint_pass) and returns its gaps.
    pub fn keep_lost_taint(&mut self, pass: LostTaintPass<'_>) -> Vec<IncompleteSiteKey> {
        pass.finish_into(&mut self.lost)
    }

    /// Updates cached source/sink presence for `dirty_files` and returns the exact set of
    /// `FileId`s whose CFGs/RawSpecs may be needed to solve this rule with
    /// [`solve_taint_flows_incremental`].
    pub fn plan_needed_files(
        &mut self,
        model: &ProgramModel,
        dirty_files: &BTreeSet<FileId>,
        dirty_cfgs: &BTreeMap<FuncId, &FunctionCfg>,
        dirty_raw_specs: &BTreeMap<FileId, &[RawSpecMatch]>,
        rule_id: RuleId,
    ) -> BTreeSet<FileId> {
        let mut prebound = BTreeMap::new();
        self.sync_file_spec_presence(
            model,
            dirty_files,
            dirty_cfgs,
            dirty_raw_specs,
            rule_id,
            &mut prebound,
        );
        if self.spec_files.is_empty() {
            return BTreeSet::new();
        }
        let src_funcs: BTreeSet<FuncId> = self
            .fn_has_source
            .iter()
            .filter_map(|&(f, c)| model.func_id(f, c))
            .collect();
        let sink_funcs: BTreeSet<FuncId> = self
            .fn_has_sink
            .iter()
            .filter_map(|&(f, c)| model.func_id(f, c))
            .collect();
        let relevant = compute_relevant_funcs(model, &src_funcs, &sink_funcs);
        relevant
            .into_iter()
            .map(|fid| model.func(fid).file)
            .collect()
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
        CallResolution::FireAndForget(ts) => CallResolutionKeys::FireAndForget(
            ts.iter()
                .filter_map(|fid| cur_keys.get(fid).copied())
                .collect(),
        ),
        CallResolution::Guessed { targets, certain } => CallResolutionKeys::Guessed(
            targets
                .iter()
                .filter_map(|fid| cur_keys.get(fid).copied())
                .collect(),
            *certain,
        ),
        CallResolution::Overridden { targets, code } => CallResolutionKeys::Overridden(
            targets
                .iter()
                .filter_map(|fid| cur_keys.get(fid).copied())
                .collect(),
            *code,
        ),
        CallResolution::Unresolved(code) => CallResolutionKeys::Unresolved(*code),
    }
}

fn remap_summary_fids(
    summary: &FunctionSummary,
    old_to_new: &BTreeMap<FuncId, FuncId>,
) -> Option<FunctionSummary> {
    let mut param_to_sink = BTreeMap::new();
    for (path, sinks) in &summary.param_to_sink {
        let sinks = sinks
            .iter()
            .map(|(func, id)| Some((*old_to_new.get(func)?, *id)));
        param_to_sink.insert(path.clone(), sinks.collect::<Option<_>>()?);
    }
    Some(FunctionSummary {
        param_to_return: summary.param_to_return.clone(),
        return_keeps_whole: summary.return_keeps_whole.clone(),
        internal_source_to_return: summary.internal_source_to_return.clone(),
        param_to_sink,
        param_to_param_mutation: summary.param_to_param_mutation.clone(),
        internal_source_to_param_mutation: summary.internal_source_to_param_mutation.clone(),
        captures_written_through: summary.captures_written_through.clone(),
        written_deeper: summary.written_deeper.clone(),
        handed_over: summary.handed_over.clone(),
    })
}

fn remap_trace_data_fids(
    td: &SummaryTraceData,
    old_to_new: &BTreeMap<FuncId, FuncId>,
) -> Option<SummaryTraceData> {
    let mut param_sink_traces = BTreeMap::new();
    for (path, sinks) in &td.param_sink_traces {
        let sinks = sinks.iter().map(|((func, id), steps)| {
            let func = *old_to_new.get(func)?;
            Some(((func, *id), steps.clone()))
        });
        param_sink_traces.insert(path.clone(), sinks.collect::<Option<_>>()?);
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
    })
}

fn resolve_span_with_override(
    file: FileId,
    span: ByteSpan,
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
    override_file: Option<(FileId, &BTreeMap<ByteSpan, ByteSpan>)>,
) -> ByteSpan {
    if let Some((of, omap)) = override_file
        && of == file
        && let Some(&next) = omap.get(&span)
    {
        return next;
    }
    remap_span(file, span, remaps).0
}

fn steps_match_under_remaps(
    old_steps: &[TaintTraceStep],
    new_steps: &[TaintTraceStep],
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
    override_file: Option<(FileId, &BTreeMap<ByteSpan, ByteSpan>)>,
) -> bool {
    if old_steps.len() != new_steps.len() {
        return false;
    }
    for (o, n) in old_steps.iter().zip(new_steps.iter()) {
        // Taken apart, so that a new field of a step cannot be forgotten here.
        let TaintTraceStep {
            kind,
            file,
            span,
            message,
        } = o;
        let span = resolve_span_with_override(*file, *span, remaps, override_file);
        if (*kind, *file, span, message) != (n.kind, n.file, n.span, &n.message) {
            return false;
        }
    }
    true
}

/// Verifies that every span in `old_td` maps via the [`FileSpanMap`]-derived remap tables
/// to the exact corresponding span in `new_td` with identical trace structure and messages.
fn trace_data_matches_under_remaps(
    old_td: &SummaryTraceData,
    new_td: &SummaryTraceData,
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
    override_file: Option<(FileId, &BTreeMap<ByteSpan, ByteSpan>)>,
) -> bool {
    if old_td.source_meta.len() != new_td.source_meta.len()
        || old_td.sink_meta.len() != new_td.sink_meta.len()
        || old_td.internal_src_ret_traces.len() != new_td.internal_src_ret_traces.len()
        || old_td.param_ret_traces.len() != new_td.param_ret_traces.len()
        || old_td.param_sink_traces.len() != new_td.param_sink_traces.len()
        || old_td.internal_src_mut_traces.len() != new_td.internal_src_mut_traces.len()
    {
        return false;
    }
    for ((of, os), (nf, ns)) in old_td.source_meta.iter().zip(new_td.source_meta.iter()) {
        if of != nf || resolve_span_with_override(*of, *os, remaps, override_file) != *ns {
            return false;
        }
    }
    for ((of, os), (nf, ns)) in old_td.sink_meta.iter().zip(new_td.sink_meta.iter()) {
        if of != nf || resolve_span_with_override(*of, *os, remaps, override_file) != *ns {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .internal_src_ret_traces
        .iter()
        .zip(new_td.internal_src_ret_traces.iter())
    {
        if ok != nk || !steps_match_under_remaps(ov, nv, remaps, override_file) {
            return false;
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .param_ret_traces
        .iter()
        .zip(new_td.param_ret_traces.iter())
    {
        if ok != nk || !steps_match_under_remaps(ov, nv, remaps, override_file) {
            return false;
        }
    }
    for ((old_path, old), (new_path, new)) in old_td
        .param_sink_traces
        .iter()
        .zip(new_td.param_sink_traces.iter())
    {
        if old_path != new_path || old.len() != new.len() {
            return false;
        }
        for ((ok, ov), (nk, nv)) in old.iter().zip(new) {
            if ok != nk || !steps_match_under_remaps(ov, nv, remaps, override_file) {
                return false;
            }
        }
    }
    for ((ok, ov), (nk, nv)) in old_td
        .internal_src_mut_traces
        .iter()
        .zip(new_td.internal_src_mut_traces.iter())
    {
        if ok != nk || !steps_match_under_remaps(ov, nv, remaps, override_file) {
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
    for (file, span) in &mut td.source_meta {
        let (next, changed) = remap_span(*file, *span, remaps);
        if changed {
            *span = next;
            rebuild_src_idx = true;
            updated += 1;
        }
    }
    if rebuild_src_idx {
        td.source_id_by_loc.clear();
        for (idx, &(file, span)) in td.source_meta.iter().enumerate() {
            td.source_id_by_loc.insert((file, span), idx as u32);
        }
    }
    let mut rebuild_sink_idx = false;
    for (file, span) in &mut td.sink_meta {
        let (next, changed) = remap_span(*file, *span, remaps);
        if changed {
            *span = next;
            rebuild_sink_idx = true;
            updated += 1;
        }
    }
    if rebuild_sink_idx {
        td.sink_id_by_loc.clear();
        for (idx, &(file, span)) in td.sink_meta.iter().enumerate() {
            td.sink_id_by_loc.insert((file, span), idx as u32);
        }
    }
    for steps in td
        .internal_src_ret_traces
        .values_mut()
        .chain(td.param_ret_traces.values_mut())
        .chain(
            td.param_sink_traces
                .values_mut()
                .flat_map(BTreeMap::values_mut),
        )
        .chain(td.internal_src_mut_traces.values_mut())
    {
        updated += apply_remaps_to_steps(steps, remaps);
    }
    updated
}

fn apply_remaps_to_steps(
    steps: &mut [TaintTraceStep],
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> usize {
    let mut updated = 0;
    for step in steps {
        let (next, changed) = remap_span(step.file, step.span, remaps);
        step.span = next;
        updated += usize::from(changed);
    }
    updated
}

fn apply_remaps_to_finding(
    finding: &mut InterprocFinding,
    remaps: &BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>>,
) -> usize {
    let (source, source_moved) = remap_span(finding.source_file, finding.source_span, remaps);
    let (sink, sink_moved) = remap_span(finding.sink_file, finding.sink_span, remaps);
    finding.source_span = source;
    finding.sink_span = sink;
    usize::from(source_moved)
        + usize::from(sink_moved)
        + apply_remaps_to_steps(&mut finding.trace, remaps)
}

/// Incrementally solves context-sensitive interprocedural taint for one rule, reusing cached
/// span-decoupled [`FunctionSummary`]s across revisions and enforcing Early Cutoff #2 (ADR 0005).
///
/// Produces findings, summaries, and completeness diagnostics identical to [`solve_taint_flows`].
/// Lost taint is the caller's to add, with [`IncrementalRuleCache::lost_taint_pass`].
pub fn solve_taint_flows_incremental(
    input: &IncrementalSolveInput<'_>,
    cache: &mut IncrementalRuleCache,
) -> (InterprocOutput, IncrementalSolveStats) {
    let IncrementalSolveInput {
        model,
        cfgs,
        raw_specs_by_file,
        rule_id,
        library_models,
        limits,
        dirty_files,
        changed_span_maps,
    } = *input;
    let mut stats = IncrementalSolveStats::default();

    // A module that comes or goes may take the package of an entry into the scan, or out of it,
    // and that changes what its calls do but not how they resolve.
    let held = library_models.packages().flat_map(|package| {
        let holders = model.own_packages.holders(package);
        holders.map(move |holder| (package.to_string(), holder.map(String::from)))
    });
    let held: BTreeSet<_> = held.collect();
    if cache.initialized && cache.held_packages != held {
        cache.forget_solve();
        cache.lost = LostTaintMemo::default();
    }
    cache.held_packages = held;

    // Update cached source/sink presence for dirty files (or all files when uninitialized).
    let mut prebound_specs: BTreeMap<FuncId, BoundTaintSpecs> = BTreeMap::new();
    let files_to_sync: BTreeSet<FileId> = if !cache.initialized {
        let mut all = dirty_files.clone();
        all.extend(raw_specs_by_file.keys().copied());
        all
    } else {
        dirty_files.clone()
    };
    cache.sync_file_spec_presence(
        model,
        &files_to_sync,
        cfgs,
        raw_specs_by_file,
        rule_id,
        &mut prebound_specs,
    );

    let (relevant_funcs, scc_order) = if cache.spec_files.is_empty() {
        cache.forget_solve();
        return (InterprocOutput::default(), stats);
    } else {
        let src_funcs: BTreeSet<FuncId> = cache
            .fn_has_source
            .iter()
            .filter_map(|&(f, c)| model.func_id(f, c))
            .collect();
        let sink_funcs: BTreeSet<FuncId> = cache
            .fn_has_sink
            .iter()
            .filter_map(|&(f, c)| model.func_id(f, c))
            .collect();
        let relevant = compute_relevant_funcs(model, &src_funcs, &sink_funcs);
        if relevant.is_empty() {
            cache.forget_solve();
            return (InterprocOutput::default(), stats);
        }
        let sccs = compute_tarjan_sccs_subset(model, Some(&relevant));
        (relevant, sccs)
    };

    // Map current FuncId <-> stable (FileId, CallableId) keys strictly for `relevant_funcs`.
    let mut cur_keys: BTreeMap<FuncId, (FileId, CallableId)> = BTreeMap::new();
    let mut key_to_cur_fid: BTreeMap<(FileId, CallableId), FuncId> = BTreeMap::new();
    for &fid in &relevant_funcs {
        let meta = model.func(fid);
        let key = (meta.file, meta.callable);
        cur_keys.insert(fid, key);
        key_to_cur_fid.insert(key, fid);
    }

    let mut old_to_new_fid: BTreeMap<FuncId, FuncId> = BTreeMap::new();
    if cache.initialized {
        for (&old_fid, &key) in &cache.prev_func_keys {
            if let Some(&new_fid) = key_to_cur_fid.get(&key) {
                old_to_new_fid.insert(old_fid, new_fid);
            }
        }
    }

    // Build current call-target snapshots strictly for callables in `relevant_funcs`.
    let mut cur_call_targets: BTreeMap<
        (FileId, CallableId),
        BTreeMap<octo_core::IlNodeId, (CallResolutionKeys, SelfArgs)>,
    > = BTreeMap::new();
    let mut reverse_callers: BTreeMap<FuncId, Vec<FuncId>> = BTreeMap::new();
    for &fid in &relevant_funcs {
        let meta = model.func(fid);
        let lo = CallSiteKey::new(meta.file, meta.callable, octo_core::IlNodeId(0));
        let hi = CallSiteKey::new(meta.file, meta.callable, octo_core::IlNodeId(u32::MAX));
        let mut site_map = BTreeMap::new();
        for (site_key, site_meta) in model.call_graph.sites.range(lo..=hi) {
            site_map.insert(
                site_key.instr,
                (
                    translate_call_resolution(&site_meta.resolution, &cur_keys),
                    site_meta.self_args.clone(),
                ),
            );
        }
        if !site_map.is_empty() {
            cur_call_targets.insert((meta.file, meta.callable), site_map);
        }
        for &callee in model.call_graph.callees_of(fid) {
            let list = reverse_callers.entry(callee).or_default();
            if !list.contains(&fid) {
                list.push(fid);
            }
        }
    }

    // Identify cyclic SCC membership and seed active summaries/trace_data in the new FuncId space.
    let mut cur_is_cyclic: BTreeMap<(FileId, CallableId), bool> = BTreeMap::new();
    for scc in &scc_order {
        let is_cyclic = is_cyclic(model, scc);
        for &fid in scc {
            if let Some(&key) = cur_keys.get(&fid) {
                cur_is_cyclic.insert(key, is_cyclic);
            }
        }
    }

    let mut summaries: BTreeMap<FuncId, FunctionSummary> = BTreeMap::new();
    let mut trace_data: BTreeMap<FuncId, SummaryTraceData> = BTreeMap::new();
    let mut dirty_fids: BTreeSet<FuncId> = BTreeSet::new();
    let empty_call_targets = BTreeMap::new();

    for &fid in &relevant_funcs {
        let meta = model.func(fid);
        let key = (meta.file, meta.callable);
        if !cache.initialized {
            dirty_fids.insert(fid);
            continue;
        }
        let mut needs_solve = dirty_files.contains(&meta.file);
        if !needs_solve {
            let same_calls = cache
                .prev_call_targets
                .get(&key)
                .unwrap_or(&empty_call_targets)
                == cur_call_targets.get(&key).unwrap_or(&empty_call_targets);
            let same_cyclic = cache.prev_is_cyclic.get(&key) == cur_is_cyclic.get(&key);
            if !same_calls || !same_cyclic {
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

    // Drop stale entries for removed or no-longer-relevant callables.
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
        cache.summaries.clear();
        cache.trace_data.clear();
        cache.fn_findings.clear();
        cache.fn_incomplete.clear();
        cache.scc_incomplete.clear();
    }

    let ctx = RuleContext {
        model,
        rule_id,
        library_models,
        limits,
    };
    let mut file_span_remaps: BTreeMap<FileId, BTreeMap<ByteSpan, ByteSpan>> = BTreeMap::new();
    let mut new_scc_incomplete: BTreeMap<Vec<(FileId, CallableId)>, Vec<IncompleteSiteKey>> =
        BTreeMap::new();
    // The first component left unsolved because the deadline passed or the solve was cancelled,
    // and what the visits of it had found by then.
    let mut stopped_at: Option<usize> = None;
    let mut stopped_findings = BTreeMap::new();

    for (at, scc) in scc_order.iter().enumerate() {
        let scc_keys: Vec<(FileId, CallableId)> = scc.iter().map(|fid| cur_keys[fid]).collect();
        let is_cyclic = is_cyclic(model, scc);
        let has_dirty = scc.iter().any(|fid| dirty_fids.contains(fid));
        let has_cached_scc_inc = !is_cyclic || cache.scc_incomplete.contains_key(&scc_keys);

        if !has_dirty && has_cached_scc_inc {
            for &fid in scc {
                let key = cur_keys[&fid];
                if let Some(s) = summaries.get(&fid) {
                    cache.summaries.insert(key, s.clone());
                }
                // Every step comes from these functions or from callees, which are done by now.
                if let Some(td) = trace_data.get_mut(&fid) {
                    stats.spans_rematerialized += apply_remaps_to_trace_data(td, &file_span_remaps);
                    cache.trace_data.insert(key, td.clone());
                }
                for finding in cache.fn_findings.get_mut(&key).into_iter().flatten() {
                    stats.spans_rematerialized +=
                        apply_remaps_to_finding(finding, &file_span_remaps);
                }
            }
            if let Some(inc) = cache.scc_incomplete.get(&scc_keys) {
                new_scc_incomplete.insert(scc_keys, inc.clone());
            }
            continue;
        }

        if limits.should_stop() {
            stopped_at = Some(at);
            break;
        }
        stats.scc_solves += 1;

        // Pre-bind taint specs only for callables in this dirty SCC that were not already bound.
        let mut scc_bound_specs: BTreeMap<FuncId, BoundTaintSpecs> = BTreeMap::new();
        for &fid in scc {
            if let Some(b) = prebound_specs.remove(&fid) {
                scc_bound_specs.insert(fid, b);
            } else if let Some(&cfg) = cfgs.get(&fid)
                && let Some(specs) = raw_specs_by_file.get(&cfg.file)
                && specs.iter().any(|s| s.rule_id == rule_id)
            {
                scc_bound_specs.insert(fid, bind_taint_specs(cfg, specs, rule_id));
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

        let mut solved = solve_component(
            scc,
            cfgs,
            |fid| scc_bound_specs.get(&fid),
            &ctx,
            &mut summaries,
            &mut trace_data,
        );
        stats.functions_solved += solved.visits;
        if solved.stopped {
            stopped_at = Some(at);
            stopped_findings = solved.findings;
            break;
        }
        if is_cyclic {
            new_scc_incomplete.insert(scc_keys, solved.unsettled);
        }

        // Apply Early Cutoff #2: compare new span-decoupled `FunctionSummary` against cached
        // and derive exact span remaps via `FileSpanMap::diff_callable_spans` (ADR 0005).
        let scc_set: BTreeSet<FuncId> = scc.iter().copied().collect();
        for &fid in scc {
            let key = cur_keys[&fid];
            let (file, callable) = key;
            let new_sum = summaries.get(&fid).cloned().unwrap_or_default();
            let new_td = trace_data.get(&fid).cloned().unwrap_or_default();

            // A caller may be skipped only if everything it could show is unchanged, or is moved
            // along by `file_span_remaps` when its turn comes. It reads the summary and the trace
            // data of this function, and the names of the parameters to bind keyword arguments.
            // Still open: which of two equally long traces it prefers can depend on their places.
            let mut propagate_to_callers = true;
            if cache.initialized
                && cache.prev_param_names.get(&key) == Some(&model.func(fid).param_names)
                && let Some(old_sum) = old_summaries.get(&fid)
                && old_sum == &new_sum
            {
                let old_td = old_trace_data.get(&fid).cloned().unwrap_or_default();
                if new_sum.is_empty()
                    && old_td.source_meta.is_empty()
                    && old_td.sink_meta.is_empty()
                    && new_td.source_meta.is_empty()
                    && new_td.sink_meta.is_empty()
                {
                    propagate_to_callers = false;
                    stats.early_cutoffs += 1;
                } else if let Some(&(old_sm, new_sm)) = changed_span_maps.get(&file) {
                    let mut local_remaps = BTreeMap::new();
                    if old_sm.diff_callable_spans(callable, new_sm, &mut local_remaps)
                        && trace_data_matches_under_remaps(
                            &old_td,
                            &new_td,
                            &file_span_remaps,
                            Some((file, &local_remaps)),
                        )
                    {
                        if !local_remaps.is_empty() {
                            file_span_remaps
                                .entry(file)
                                .or_default()
                                .extend(local_remaps);
                        }
                        propagate_to_callers = false;
                        stats.early_cutoffs += 1;
                    }
                } else if trace_data_matches_under_remaps(&old_td, &new_td, &file_span_remaps, None)
                {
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
            let findings = solved.findings.remove(&fid).unwrap_or_default();
            cache
                .fn_findings
                .insert(key, findings.into_values().collect());
            let incomplete = solved.incomplete.remove(&fid).unwrap_or_default();
            cache
                .fn_incomplete
                .insert(key, incomplete.into_iter().collect());
        }
    }

    // Forget what is cached about the components a stop left unsolved. Without a summary the next
    // solve takes them up again, whatever was edited in between.
    if let Some(at) = stopped_at {
        for &fid in scc_order[at..].iter().flatten() {
            let key = cur_keys[&fid];
            summaries.remove(&fid);
            cache.summaries.remove(&key);
            cache.trace_data.remove(&key);
            cache.fn_findings.remove(&key);
            cache.fn_incomplete.remove(&key);
        }
        for (fid, found) in stopped_findings {
            cache
                .fn_findings
                .insert(cur_keys[&fid], found.into_values().collect());
        }
        let scc = &scc_order[at];
        new_scc_incomplete.insert(
            scc.iter().map(|fid| cur_keys[fid]).collect(),
            stopped_site(model, scc, limits).into_iter().collect(),
        );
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

    // Update cache snapshots strictly for `relevant_funcs`.
    cache.initialized = true;
    cache.scc_incomplete = new_scc_incomplete;
    cache.prev_func_keys = cur_keys;
    cache.prev_call_targets = cur_call_targets;
    cache.prev_param_names = relevant_funcs
        .iter()
        .map(|&fid| {
            let m = model.func(fid);
            ((m.file, m.callable), m.param_names.clone())
        })
        .collect();
    cache.prev_is_cyclic = cur_is_cyclic;

    (
        InterprocOutput {
            findings: all_findings.into_values().collect(),
            summaries,
            incomplete: all_incomplete.into_iter().collect(),
            lost_taint_skipped: false,
        },
        stats,
    )
}

/// Returns the [weight](held) that the flow had in `map` before, and the one that it has now.
fn insert_shortest_interproc_finding(
    map: &mut BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding>,
    finding: InterprocFinding,
) -> (usize, usize) {
    let weight = held::flow(finding.trace.len());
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
            (0, weight)
        }
        Some(existing) => {
            let known = held::flow(existing.trace.len());
            if !is_better_trace(&finding.trace, &existing.trace) {
                return (known, known);
            }
            *existing = finding;
            (known, weight)
        }
    }
}

/// Returns the [weight](held) that the flow had in `map` before, and the one that it has now.
fn upsert_shortest_trace<K: Ord>(
    map: &mut BTreeMap<K, Vec<TaintTraceStep>>,
    key: K,
    steps: Vec<TaintTraceStep>,
) -> (usize, usize) {
    let weight = held::flow(steps.len());
    match map.entry(key) {
        std::collections::btree_map::Entry::Vacant(v) => {
            v.insert(steps);
            (0, weight)
        }
        std::collections::btree_map::Entry::Occupied(mut o) => {
            let known = held::flow(o.get().len());
            if !is_better_trace(&steps, o.get()) {
                return (known, known);
            }
            o.insert(steps);
            (known, weight)
        }
    }
}

/// What [`merge_summary`] did to a function's summary.
struct Merged {
    /// Whether it holds a fact it did not hold before.
    grew: bool,
    /// Whether it exceeded [`MAX_SINK_PATHS_PER_PARAM`].
    sink_paths_exceeded: bool,
}

/// Adds what one visit of a function found to what is `known` about it and to its `traces`.
/// `recursive_depth` is the path depth limit for a function on a call cycle, whose new paths are
/// widened so that the rounds converge.
fn merge_summary(
    known: &mut FunctionSummary,
    traces: &mut SummaryTraceData,
    mut new: FunctionSummary,
    new_traces: SummaryTraceData,
    recursive_depth: Option<usize>,
) -> Merged {
    // The new source ids are numbered from zero: bring them into the ID space of `traces` BEFORE
    // joining, so summary and trace-data IDs never drift.
    let src_remap = merge_trace_data(traces, new_traces);
    remap_source_ids(&mut new, &src_remap);
    if let Some(max_depth) = recursive_depth {
        widen_recursive_paths(&mut new, traces, known, max_depth);
    }
    let grew = known.join_from(&new);
    Merged {
        grew,
        sink_paths_exceeded: limit_sink_paths(known, traces),
    }
}

/// Replaces the paths of a parameter to a sink by "anything below the parameter" once there are
/// more than [`MAX_SINK_PATHS_PER_PARAM`]. Returns whether it did.
fn limit_sink_paths(summary: &mut FunctionSummary, traces: &mut SummaryTraceData) -> bool {
    let mut counts: FxHashMap<(ParamRef, SinkKey), usize> = FxHashMap::default();
    for (path, sinks) in &summary.param_to_sink {
        for &sink in sinks {
            *counts.entry((path.param, sink)).or_default() += 1;
        }
    }
    counts.retain(|_, count| *count > MAX_SINK_PATHS_PER_PARAM);
    if counts.is_empty() {
        return false;
    }
    for (path, sinks) in std::mem::take(&mut summary.param_to_sink) {
        for sink in sinks {
            let mut to = path.clone();
            if counts.contains_key(&(path.param, sink)) {
                to.offsets = vec![any_depth()];
                rekey_sink_trace(traces, &path, sink, Some(&to));
            }
            summary.param_to_sink.entry(to).or_default().insert(sink);
        }
    }
    true
}

/// Moves a trace along with its fact, or drops it when the fact has none to move to.
fn rekey_trace<K: Ord>(map: &mut BTreeMap<K, Vec<TaintTraceStep>>, from: &K, to: Option<K>) {
    if let Some(steps) = map.remove(from)
        && let Some(to) = to
    {
        upsert_shortest_trace(map, to, steps);
    }
}

/// [`rekey_trace`] for a path to a sink.
fn rekey_sink_trace(
    traces: &mut SummaryTraceData,
    from: &AccessPath,
    sink: SinkKey,
    to: Option<&AccessPath>,
) {
    let by_path = &mut traces.param_sink_traces;
    let Some(steps) = by_path.get_mut(from).and_then(|sinks| sinks.remove(&sink)) else {
        return;
    };
    if by_path[from].is_empty() {
        by_path.remove(from);
    }
    if let Some(to) = to {
        let sinks = by_path.entry(to.clone()).or_default();
        upsert_shortest_trace(sinks, sink, steps);
    }
}

fn remap_source_ids(summary: &mut FunctionSummary, src_remap: &[u32]) {
    summary.internal_source_to_return = std::mem::take(&mut summary.internal_source_to_return)
        .into_iter()
        .map(|(off, sid)| (off, src_remap[sid as usize]))
        .collect();
    summary.internal_source_to_param_mutation =
        std::mem::take(&mut summary.internal_source_to_param_mutation)
            .into_iter()
            .map(|(ap, sid)| (ap, src_remap[sid as usize]))
            .collect();
}

/// Merges the traces of one visit into those of earlier ones, and returns the merged id of every
/// source of `src`. Sinks need none: a visit continues the sink ids of the earlier ones.
fn merge_trace_data(dst: &mut SummaryTraceData, src: SummaryTraceData) -> Vec<u32> {
    let src_remap: Vec<u32> = src
        .source_meta
        .into_iter()
        .map(|(file, span)| dst.intern_source(file, span))
        .collect();
    dst.sink_meta = src.sink_meta;
    dst.sink_id_by_loc = src.sink_id_by_loc;

    for ((off, sid), steps) in src.internal_src_ret_traces {
        let key = (off, src_remap[sid as usize]);
        upsert_shortest_trace(&mut dst.internal_src_ret_traces, key, steps);
    }
    for (k, steps) in src.param_ret_traces {
        upsert_shortest_trace(&mut dst.param_ret_traces, k, steps);
    }
    for (path, sinks) in src.param_sink_traces {
        let known = dst.param_sink_traces.entry(path).or_default();
        for (sink, steps) in sinks {
            upsert_shortest_trace(known, sink, steps);
        }
    }
    for ((mp, sid), steps) in src.internal_src_mut_traces {
        let key = (mp, src_remap[sid as usize]);
        upsert_shortest_trace(&mut dst.internal_src_mut_traces, key, steps);
    }
    src_remap
}

/// Rewrites the parameter paths one more round of a recursion added to `seen`, the summary of
/// the rounds before it, so that the fixpoint converges. See [`widen`].
fn widen_recursive_paths(
    new: &mut FunctionSummary,
    trace_data: &mut SummaryTraceData,
    seen: &FunctionSummary,
    max_depth: usize,
) {
    if seen.is_empty() {
        return;
    }
    /// Rewrites the `found` paths of each key by those `seen` under it, and calls `moved` with
    /// every path that changed and what it became. A path that `seen` holds stays, and with it the
    /// trace; one that `seen` describes in more general terms is dropped.
    fn widened<'a, K: Copy + Ord, S: Iterator<Item = &'a AccessPath> + Clone>(
        found: impl Iterator<Item = (K, AccessPath)>,
        seen: impl Fn(K) -> S,
        max_depth: usize,
        mut moved: impl FnMut(K, AccessPath, Option<AccessPath>),
    ) -> Vec<(K, AccessPath)> {
        let mut paths: Vec<(K, AccessPath, Option<AccessPath>)> = found
            .map(|(key, from)| {
                let seen = seen(key)
                    .filter(|p| p.param == from.param)
                    .map(|p| p.offsets.as_slice());
                let to = if seen.clone().any(|p| p == from.offsets) {
                    Some(from.clone())
                } else if seen.clone().any(|p| covers(p, &from.offsets)) {
                    None
                } else {
                    let offsets = widen(&from.offsets, seen, max_depth);
                    let offsets = offsets.unwrap_or(from.offsets.clone());
                    Some(AccessPath::new(from.param, offsets))
                };
                (key, from, to)
            })
            .collect();
        let mut walks: Vec<_> = paths
            .iter_mut()
            .filter_map(|(key, from, to)| {
                let to = to.as_mut().filter(|to| *to != from)?;
                Some(((*key, to.param), &mut to.offsets))
            })
            .collect();
        join_walks(&mut walks);
        let mut kept = Vec::new();
        for (key, from, to) in paths {
            kept.extend(to.clone().map(|to| (key, to)));
            if to.as_ref() != Some(&from) {
                moved(key, from, to);
            }
        }
        kept
    }

    for (dst, sources) in &mut new.param_to_return {
        let Some(old) = seen.param_to_return.get(dst) else {
            continue;
        };
        let found = std::mem::take(sources).into_iter().map(|path| ((), path));
        let kept = widened(
            found,
            |()| old.iter(),
            max_depth,
            |(), from, to| {
                let to = to.map(|to| (dst.clone(), to));
                rekey_trace(&mut trace_data.param_ret_traces, &(dst.clone(), from), to);
            },
        );
        sources.extend(kept.into_iter().map(|((), path)| path));
    }

    let found = std::mem::take(&mut new.param_to_sink)
        .into_iter()
        .flat_map(|(path, sinks)| sinks.into_iter().map(move |sink| (sink, path.clone())));
    let old = |sink| {
        let same_sink = seen.param_to_sink.iter();
        let same_sink = same_sink.filter(move |(_, sinks)| sinks.contains(&sink));
        same_sink.map(|(path, _)| path)
    };
    let kept = widened(found, old, max_depth, |sink, from, to| {
        rekey_sink_trace(trace_data, &from, sink, to.as_ref());
    });
    for (sink, path) in kept {
        new.param_to_sink.entry(path).or_default().insert(sink);
    }

    for (dst, sources) in &mut new.param_to_param_mutation {
        let Some(old) = seen.param_to_param_mutation.get(dst) else {
            continue;
        };
        let found = std::mem::take(sources).into_iter().map(|path| ((), path));
        let kept = widened(found, |()| old.iter(), max_depth, |_, _, _| {});
        sources.extend(kept.into_iter().map(|((), path)| path));
    }
    new.param_to_param_mutation
        .retain(|_, sources| !sources.is_empty());
}

/// What stays the same while one rule is solved.
#[derive(Clone, Copy)]
struct RuleContext<'a> {
    model: &'a ProgramModel,
    rule_id: RuleId,
    library_models: &'a Vocab,
    limits: &'a TaintLimits<'a>,
}

struct FnSolveEnv<'a> {
    rule: &'a RuleContext<'a>,
    cfgs: &'a BTreeMap<FuncId, &'a FunctionCfg>,
    summaries: &'a BTreeMap<FuncId, FunctionSummary>,
    trace_data_map: &'a BTreeMap<FuncId, SummaryTraceData>,
}

struct FnSummaryResult {
    /// `None` when the deadline or cancellation cut the visit short: what is known then is no
    /// summary of the function, and must not be used or cached as one.
    summary: Option<(FunctionSummary, SummaryTraceData)>,
    /// Every flow found, also when the visit was cut short.
    findings: Vec<InterprocFinding>,
    incomplete: Vec<IncompleteSiteKey>,
}

fn analyze_function_summary(
    func_id: FuncId,
    cfg: &FunctionCfg,
    specs: &BoundTaintSpecs,
    solve_env: &FnSolveEnv<'_>,
) -> FnSummaryResult {
    let RuleContext {
        model,
        rule_id,
        library_models,
        limits,
    } = *solve_env.rule;
    let summaries = solve_env.summaries;
    let trace_data_map = solve_env.trace_data_map;

    let n = cfg.blocks.len();
    let max_shape_depth = limits.max_shape_depth as usize;
    let max_trace_hops = limits.max_trace_hops as usize;
    let max_poly = limits.max_polymorphic_targets.max(1) as usize;

    // Initialize formal parameters with symbolic taint origins.
    let mut entry_env = SymEnv::default();
    for (idx, &sym) in cfg.params.iter().enumerate() {
        let origin = SymOrigin::Param {
            param: ParamRef::Declared(idx as u32),
            offsets: Vec::new(),
        };
        let step = TaintTraceStep {
            kind: TraceStepKind::Parameter,
            file: cfg.origin.file,
            span: cfg.origin.range,
            message: format!("parameter #{idx}"),
        };
        let mut set = SymTaintSet::single(origin, Trace::new(step));
        for source in specs.param_sources.get(&idx).into_iter().flatten() {
            let step = TaintTraceStep {
                kind: TraceStepKind::Source,
                file: source.file,
                span: source.span,
                message: String::new(),
            };
            let origin = SymOrigin::Source {
                file: source.file,
                span: source.span,
            };
            set.insert_uncovered(origin, &Trace::new(step));
        }
        entry_env.set(VarBase::Local(sym), SymShape::from_set(set));
    }
    for (var, idx) in cfg.nesting.captures.iter().zip(0..) {
        let origin = SymOrigin::Param {
            param: ParamRef::Captured(idx),
            offsets: Vec::new(),
        };
        let step = TaintTraceStep {
            kind: TraceStepKind::Parameter,
            file: var.origin.file,
            span: var.origin.range,
            message: format!("captured variable {}", var.name),
        };
        let set = SymTaintSet::single(origin, Trace::new(step));
        entry_env.set(VarBase::Local(var.symbol), SymShape::from_set(set));
    }
    let inner_runs = InnerRuns::new(model, solve_env.cfgs, func_id, cfg, |target, param| {
        summaries
            .get(&target)
            .is_some_and(|summary| summary.uses_param(param))
    });
    let endless = blocks_without_exit(cfg);
    let read_temps = read_temps(cfg);

    let mut succs: Vec<Vec<BasicBlockId>> = vec![Vec::new(); n];
    for &(from, to, _) in &cfg.edges {
        let list = &mut succs[from.0 as usize];
        if !list.contains(&to) {
            list.push(to);
        }
    }

    let order = block_order(cfg.entry, &succs);
    let max_visits = limits.max_cfg_iters;
    let mut in_envs: Vec<Option<SymEnv>> = Vec::new();
    let mut cfg_budget_exceeded = false;
    let mut memory_exceeded = false;
    let mut flows = Held::default();
    let mut runs_exceeded = false;
    let mut depth_exceeded = false;
    let mut trace_truncated = false;
    let mut poly_exceeded: Vec<(FileId, ByteSpan)> = Vec::new();

    let written_deeper = cfg.all_params();
    let written_deeper = written_deeper.filter(|(_, sym)| cfg.written_deeper.contains(sym));
    let mut summary = FunctionSummary {
        written_deeper: written_deeper.map(|(param, _)| param).collect(),
        ..Default::default()
    };
    // Continue the sink ids of the rounds before: a fact that comes back through a recursive call
    // already carries one, and must not be taken for another sink of this round.
    let mut local_td = SummaryTraceData::default();
    if let Some(known) = trace_data_map.get(&func_id) {
        local_td.sink_meta.clone_from(&known.sink_meta);
        local_td.sink_id_by_loc.clone_from(&known.sink_id_by_loc);
    }
    let mut findings: BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding> =
        BTreeMap::new();
    let mut ret_shape = SymShape::bot();

    let mut written_through: BTreeSet<VarBase> = cfg
        .written_through
        .iter()
        .map(|&sym| VarBase::Local(sym))
        .collect();
    let library = LibraryCalls {
        vocab: library_models,
        model,
        cfg,
    };
    let mut replaced_unmoved = BTreeSet::new();
    let mut ctx = InterprocTransferCtx {
        func_id,
        cfg,
        cfgs: solve_env.cfgs,
        inner_runs: &inner_runs,
        endless: &endless,
        read_temps: &read_temps,
        model,
        specs,
        summaries,
        trace_data_map,
        rule_id,
        library: &library,
        max_shape_depth,
        max_trace_hops,
        max_poly,
        depth_exceeded: &mut depth_exceeded,
        runs_exceeded: &mut runs_exceeded,
        trace_truncated: &mut trace_truncated,
        poly_exceeded: &mut poly_exceeded,
        written_through: &mut written_through,
        replaced_unmoved: &mut replaced_unmoved,
        summary: &mut summary,
        local_td: &mut local_td,
        findings: &mut findings,
        flows: &mut flows,
        limits,
    };

    // Settling every loop before the code after it takes the fewest visits as a rule, but settles
    // an inner loop again on each pass of the one around it. When a block runs out of visits that
    // way, start over and take the blocks in turn, so that all loops share the passes. What the
    // first attempt found is true and stays.
    'attempts: for in_turn in [false, true] {
        cfg_budget_exceeded = false;
        in_envs = vec![None; n];
        in_envs[cfg.entry.0 as usize] = Some(entry_env.clone());
        let mut visits: Vec<u32> = vec![0; n];
        let mut waiting = WaitingBlocks::new(&order, in_turn);
        waiting.add(cfg.entry);
        // Blocks that only got better traces wait until all taint has settled, and have visits of
        // their own: a trace must never keep taint from being found.
        let mut trace_visits: Vec<u32> = vec![0; n];
        let mut waiting_for_trace = WaitingBlocks::new(&order, false);

        loop {
            let bb_id = if let Some(block) = waiting.pop() {
                visits[block.0 as usize] += 1;
                waiting_for_trace.remove(block);
                block
            } else if let Some(block) = waiting_for_trace.pop() {
                if trace_visits[block.0 as usize] >= max_visits {
                    continue;
                }
                trace_visits[block.0 as usize] += 1;
                block
            } else {
                break;
            };
            let bi = bb_id.0 as usize;
            let Some(mut env) = in_envs[bi].clone() else {
                continue;
            };
            match ctx.visit_block(bb_id, &mut env, &mut ret_shape) {
                ControlFlow::Continue(()) => {}
                ControlFlow::Break(Stop::Scan) => {
                    return FnSummaryResult {
                        summary: None,
                        findings: findings.into_values().collect(),
                        incomplete: Vec::new(),
                    };
                }
                ControlFlow::Break(Stop::Memory) => {
                    memory_exceeded = true;
                    break 'attempts;
                }
            }

            for &succ_id in &succs[bi] {
                let si = succ_id.0 as usize;
                let changed = match &mut in_envs[si] {
                    None => {
                        in_envs[si] = Some(env.clone());
                        Change::Taint
                    }
                    Some(existing) => existing.join(&env, ctx.max_shape_depth, |known, added| {
                        let mut value = known.clone();
                        let widened = order.loop_header[si].then(|| {
                            let mut widened = added.clone();
                            widened.widen_from(known, ctx.max_shape_depth);
                            widened
                        });
                        let added = widened.as_ref().unwrap_or(added);
                        let change = value.join(added, ctx.max_shape_depth, ctx.depth_exceeded);
                        (value, change)
                    }),
                };
                match changed {
                    Change::None => {}
                    Change::Trace => waiting_for_trace.add(succ_id),
                    Change::Taint if visits[si] < max_visits => waiting.add(succ_id),
                    Change::Taint => {
                        cfg_budget_exceeded = true;
                        if !in_turn {
                            continue 'attempts;
                        }
                    }
                }
            }
        }
        break;
    }

    // Also inspect `exit` block in case it was reached via exception edge without Return terminator.
    if let Some(exit_env) = &in_envs[cfg.exit.0 as usize] {
        ctx.record_param_mutations(exit_env);
    }
    // The summary needs room, and only what is returned.
    drop((in_envs, entry_env));

    // Every path to a sink has a trace.
    let traces = local_td.param_sink_traces.iter();
    summary.param_to_sink = traces
        .map(|(path, sinks)| (path.clone(), sinks.keys().copied().collect()))
        .collect();

    // Finalize `param_to_return` and `internal_source_to_return` from joined `ret_shape`.
    if !ret_shape.is_empty() {
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        ret_shape.collect_paths(
            &SymTaintSet::empty(),
            &mut prefix,
            max_shape_depth,
            &mut depth_exceeded,
            &mut paths,
        );
        let returned = paths.into_iter().filter_map(|part| {
            let keeps = |step| !part.whole.is_empty() && part.own.keeps(&part.whole, step);
            let is_kept = part.path.last().is_some_and(keeps);
            let taint_set = if is_kept { part.written } else { part.own };
            let is_nothing = taint_set.is_empty() && (is_kept || part.whole.is_empty());
            (!is_nothing).then_some((part.path, is_kept, taint_set))
        });
        let mut returned: Vec<_> = returned.collect();
        // Each path gets a copy of all traces. As for the flows of a call, all have room or none.
        let traces = returned.iter().flat_map(|(_, _, set)| set.origins.values());
        let size: usize = traces.map(|trace| held::flow(trace.len())).sum();
        if limits.has_no_room_for(size) {
            memory_exceeded = true;
            returned.clear();
        }
        for (dst_off, is_kept, taint_set) in returned {
            summary.param_to_return.entry(dst_off.clone()).or_default();
            if is_kept {
                summary.return_keeps_whole.insert(dst_off.clone());
            }
            // Sort FxHashMap origins deterministically before interning canonical source IDs
            // so Early Cutoff #2 and FunctionSummary equality remain order-independent (ADR 0005).
            for (origin, trace) in taint_set.into_ordered() {
                match origin {
                    SymOrigin::Param { param, offsets } => {
                        let ap = AccessPath::new(param, offsets);
                        summary
                            .param_to_return
                            .entry(dst_off.clone())
                            .or_default()
                            .insert(ap.clone());
                        local_td
                            .param_ret_traces
                            .entry((dst_off.clone(), ap))
                            .or_insert_with(|| trace.to_vec());
                    }
                    SymOrigin::Source { file, span } => {
                        let sid = local_td.intern_source(file, span);
                        summary
                            .internal_source_to_return
                            .insert((dst_off.clone(), sid));
                        local_td
                            .internal_src_ret_traces
                            .entry((dst_off.clone(), sid))
                            .or_insert_with(|| trace.to_vec());
                    }
                }
            }
        }
    }

    let mut incomplete = Vec::new();
    if cfg_budget_exceeded || runs_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.origin.file,
            cfg.origin.range,
            IncompleteCode::LocalFixpointBudgetExceeded,
            Some(rule_id),
        ));
    }
    if memory_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            cfg.origin.file,
            cfg.origin.range,
            IncompleteCode::FunctionMemoryBudgetExceeded,
            Some(rule_id),
        ));
    }
    if depth_exceeded {
        incomplete.push(shape_budget_site(cfg, rule_id));
    }
    if trace_truncated {
        incomplete.push(IncompleteSiteKey::new(
            cfg.origin.file,
            cfg.origin.range,
            IncompleteCode::TraceHopBudgetExceeded,
            Some(rule_id),
        ));
    }
    for (pfile, sp) in poly_exceeded {
        incomplete.push(IncompleteSiteKey::new(
            pfile,
            sp,
            IncompleteCode::PolymorphicTargetBudgetExceeded,
            Some(rule_id),
        ));
    }

    FnSummaryResult {
        summary: Some((summary, local_td)),
        findings: findings.into_values().collect(),
        incomplete,
    }
}

/// The temporaries whose value `cfg` uses.
fn read_temps(cfg: &FunctionCfg) -> FxHashSet<TempId> {
    let mut read = FxHashSet::default();
    cfg.for_each_read(|_, lval| {
        if let VarBase::Temp(temp) = lval.base {
            read.insert(temp);
        }
    });
    read
}

/// The blocks from which `cfg`, an inner function, never returns. What it writes to a captured
/// variable in an endless loop is seen outside all the same.
fn blocks_without_exit(cfg: &FunctionCfg) -> BTreeSet<BasicBlockId> {
    if cfg.nesting.captures.is_empty() {
        return BTreeSet::new();
    }
    let mut preds: BTreeMap<BasicBlockId, Vec<BasicBlockId>> = BTreeMap::new();
    for &(from, to, _) in &cfg.edges {
        preds.entry(to).or_default().push(from);
    }
    let mut endless: BTreeSet<BasicBlockId> = cfg.blocks.iter().map(|block| block.id).collect();
    let mut pending = vec![cfg.exit];
    pending.extend(cfg.blocks.iter().filter_map(|block| {
        let ends = matches!(
            block.terminator,
            Terminator::Return(_) | Terminator::Throw(_)
        );
        ends.then_some(block.id)
    }));
    while let Some(block) = pending.pop() {
        if endless.remove(&block) {
            pending.extend(preds.get(&block).into_iter().flatten());
        }
    }
    endless
}

/// The diagnostic for paths or values of a function that were folded into less exact ones.
fn shape_budget_site(cfg: &FunctionCfg, rule_id: RuleId) -> IncompleteSiteKey {
    IncompleteSiteKey::new(
        cfg.origin.file,
        cfg.origin.range,
        IncompleteCode::ShapeDepthBudgetExceeded,
        Some(rule_id),
    )
}

/// The blocks reachable from a function's entry in reverse post-order: each after the blocks that
/// lead to it, except where a loop jumps back.
struct BlockOrder {
    /// The place of every block in the order; meaningless for an unreachable one.
    position: Vec<usize>,
    /// Whether some edge jumps back to the block.
    loop_header: Vec<bool>,
}

/// The blocks of a function that have something new to pass on.
struct WaitingBlocks<'a> {
    order: &'a BlockOrder,
    /// Whether to take them in the order they were added, instead of the earliest in `order`.
    in_turn: bool,
    added: usize,
    /// The rank of every waiting block, which is its place in `ranked`.
    rank: Vec<Option<usize>>,
    ranked: BTreeSet<(usize, BasicBlockId)>,
}

impl<'a> WaitingBlocks<'a> {
    fn new(order: &'a BlockOrder, in_turn: bool) -> Self {
        Self {
            order,
            in_turn,
            added: 0,
            rank: vec![None; order.position.len()],
            ranked: BTreeSet::new(),
        }
    }

    fn add(&mut self, block: BasicBlockId) {
        let i = block.0 as usize;
        if self.rank[i].is_some() {
            return;
        }
        self.added += 1;
        let rank = if self.in_turn {
            self.added
        } else {
            self.order.position[i]
        };
        self.rank[i] = Some(rank);
        self.ranked.insert((rank, block));
    }

    fn remove(&mut self, block: BasicBlockId) {
        if let Some(rank) = self.rank[block.0 as usize].take() {
            self.ranked.remove(&(rank, block));
        }
    }

    fn pop(&mut self) -> Option<BasicBlockId> {
        let (_, block) = self.ranked.pop_first()?;
        self.rank[block.0 as usize] = None;
        Some(block)
    }
}

/// Orders the blocks by a depth-first walk from `entry`. Every edge that goes back in this order
/// leads to a loop header.
fn block_order(entry: BasicBlockId, succs: &[Vec<BasicBlockId>]) -> BlockOrder {
    let mut loop_header = vec![false; succs.len()];
    // `false` while a block is on the walk's stack, `true` once it is finished.
    let mut state: Vec<Option<bool>> = vec![None; succs.len()];
    // Successors are taken from the last, so that a loop's body comes before its exit.
    let mut stack = vec![(entry, succs[entry.0 as usize].iter().rev())];
    state[entry.0 as usize] = Some(false);
    let mut order = Vec::with_capacity(succs.len());
    while let Some((block, rest)) = stack.last_mut() {
        let Some(&succ) = rest.next() else {
            state[block.0 as usize] = Some(true);
            order.push(*block);
            stack.pop();
            continue;
        };
        let i = succ.0 as usize;
        match state[i] {
            None => {
                state[i] = Some(false);
                stack.push((succ, succs[i].iter().rev()));
            }
            Some(false) => loop_header[i] = true,
            Some(true) => {}
        }
    }
    order.reverse();
    let mut position = vec![0; succs.len()];
    for (at, block) in order.iter().enumerate() {
        position[block.0 as usize] = at;
    }
    BlockOrder {
        position,
        loop_header,
    }
}

struct InterprocTransferCtx<'a> {
    func_id: FuncId,
    cfg: &'a FunctionCfg,
    cfgs: &'a BTreeMap<FuncId, &'a FunctionCfg>,
    inner_runs: &'a InnerRuns<'a>,
    /// The temporaries whose value the function uses.
    read_temps: &'a FxHashSet<TempId>,
    /// The blocks from which the function never returns, if it captures variables.
    endless: &'a BTreeSet<BasicBlockId>,
    model: &'a ProgramModel,
    specs: &'a BoundTaintSpecs,
    summaries: &'a BTreeMap<FuncId, FunctionSummary>,
    trace_data_map: &'a BTreeMap<FuncId, SummaryTraceData>,
    rule_id: RuleId,
    library: &'a LibraryCalls<'a>,
    max_shape_depth: usize,
    max_trace_hops: usize,
    max_poly: usize,
    depth_exceeded: &'a mut bool,
    /// Whether an inner function was applied too often ([`Step::GaveUp`]).
    runs_exceeded: &'a mut bool,
    trace_truncated: &'a mut bool,
    poly_exceeded: &'a mut Vec<(FileId, ByteSpan)>,
    /// Variables whose whole value the caller observes when they are parameters.
    written_through: &'a mut BTreeSet<VarBase>,
    /// Parameters whose value a library function replaced while it was still the caller's. They
    /// stay here for the rest of the function, also after they are bound anew.
    replaced_unmoved: &'a mut BTreeSet<VarBase>,
    summary: &'a mut FunctionSummary,
    local_td: &'a mut SummaryTraceData,
    findings: &'a mut BTreeMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), InterprocFinding>,
    /// The weight of `findings` and of the traces in `local_td`.
    flows: &'a mut Held,
    limits: &'a TaintLimits<'a>,
}

impl<'a> InterprocTransferCtx<'a> {
    fn make_source_shape(&self, source_file: FileId, source_span: ByteSpan) -> SymShape {
        let origin = SymOrigin::Source {
            file: source_file,
            span: source_span,
        };
        let step = TaintTraceStep {
            kind: TraceStepKind::Source,
            file: source_file,
            span: source_span,
            message: String::new(),
        };
        SymShape::from_set(SymTaintSet::single(origin, Trace::new(step)))
    }

    /// Writes `val` to `buffer`, which keeps the taint it has unless the write replaces it.
    fn fill_buffer(&mut self, buffer: &WrittenBuffer, val: SymShape, env: &mut SymEnv) {
        let Lval { base, offsets, .. } = &buffer.lval;
        if !val.is_empty() {
            self.note_write_through(*base, offsets);
        } else if !buffer.replaced {
            return;
        }
        if buffer.replaced {
            // Afterwards nothing of the value tells that it was what the caller passed.
            if offsets.is_empty() && self.is_unmoved(*base, env) {
                self.replaced_unmoved.insert(*base);
            }
            self.write_to(&buffer.lval, val, env);
        } else {
            self.add_to(*base, offsets, val, env);
        }
    }

    /// Stores what `model` says the call stores in its receiver, and writes into the buffers
    /// that it says the call fills.
    fn fill_modeled(
        &mut self,
        instr: IlNodeId,
        model: &LibraryModel,
        call: &CallInstr,
        values: &CallValues<'_, SymShape>,
        env: &mut SymEnv,
    ) {
        if let Some(recv_lval) = filled_receiver(model, call) {
            let flows = model.flows_to(Place::Receiver);
            let stored = self.joined(flows.flat_map(|flow| values.at(model, flow.from)));
            self.store_in(&recv_lval, &stored, env);
        }
        for (from, buffer) in self.library.written_arguments(instr, model, call) {
            let mut given = self.joined(from.iter().flat_map(|&from| values.at(model, from)));
            // A user's entry says that data arrives, not under which name: all of it is on the
            // whole of what is written.
            if model.user.is_some() {
                given = SymShape::from_set(given.flatten_with_results(self.depth_exceeded));
            }
            self.fill_buffer(&buffer, given, env);
        }
    }

    /// Adds `stored` to the elements of what `dst` holds.
    fn store_in(&mut self, dst: &Lval, stored: &SymShape, env: &mut SymEnv) {
        if stored.is_empty() {
            return;
        }
        env.update(dst.base, |value| {
            if dst.offsets.is_empty() {
                value.taint_container(stored, self.max_shape_depth, self.depth_exceeded);
                return;
            }
            let mut sub = value.read_shape(&dst.offsets, self.max_shape_depth, self.depth_exceeded);
            sub.taint_container(stored, self.max_shape_depth, self.depth_exceeded);
            value.write(&dst.offsets, sub, self.max_shape_depth, self.depth_exceeded);
        });
    }

    fn joined<'v>(&mut self, values: impl Iterator<Item = &'v SymShape>) -> SymShape {
        let mut joined = SymShape::bot();
        for value in values {
            joined.join(value, self.max_shape_depth, self.depth_exceeded);
        }
        joined
    }

    /// What `model` says the result of a call gets of the values that the call passes.
    fn result_of(&mut self, model: &LibraryModel, values: &CallValues<'_, SymShape>) -> SymShape {
        let mut result = SymShape::bot();
        for flow in model.flows_to(Place::Result) {
            for value in values.at(model, flow.from) {
                if flow.write == Write::Append {
                    let element = value.clone();
                    let list = element.into_list(self.max_shape_depth, self.depth_exceeded);
                    result.join(&list, self.max_shape_depth, self.depth_exceeded);
                } else {
                    result.join(value, self.max_shape_depth, self.depth_exceeded);
                }
            }
        }
        result
    }

    /// Adds `added` to what `base` holds at `offsets`.
    fn add_to(&mut self, base: VarBase, offsets: &[LvalOffset], added: SymShape, env: &mut SymEnv) {
        env.update(base, |value| {
            value.add(offsets, added, self.max_shape_depth, self.depth_exceeded);
        });
    }

    /// Replaces what `dst` holds by `val`.
    fn write_to(&mut self, dst: &Lval, val: SymShape, env: &mut SymEnv) {
        env.update(dst.base, |value| {
            value.write(&dst.offsets, val, self.max_shape_depth, self.depth_exceeded);
        });
    }

    /// Notes a write to the value behind `base`, such as a callee filling a buffer the caller
    /// passed in, so it propagates when `base` is a parameter.
    fn note_write_through(&mut self, base: VarBase, offsets: &[LvalOffset]) {
        if offsets.is_empty() {
            self.written_through.insert(base);
        }
    }

    /// Notes that a callee writes through what `base` points to, so that the callers do as well if
    /// `base` is a parameter.
    fn note_written_deeper(&mut self, base: VarBase) {
        let param = self.cfg.param_of(base);
        self.summary.written_deeper.extend(param);
    }

    fn record_param_mutations(&mut self, env: &SymEnv) {
        for (param, sym) in self.cfg.all_params() {
            self.record_mutations_of(param, sym, env);
        }
    }

    /// Records what was written into what `var` got before an assignment binds it anew, if it is a
    /// parameter: the caller sees that. Nothing is recorded in a function that also assigns through
    /// `var` (`*p = x`), where what `var` got cannot be told from what was assigned.
    fn record_before_move(&mut self, var: SymbolId, env: &SymEnv) {
        let base = VarBase::Local(var);
        let Some(idx) = self.cfg.params.iter().position(|&param| param == var) else {
            return;
        };
        let is_callers = self.is_unmoved(base, env) || self.replaced_unmoved.contains(&base);
        if is_callers && !self.cfg.written_through.contains(&var) {
            self.record_mutations_of(ParamRef::Declared(idx as u32), var, env);
        }
    }

    /// Whether `base` is a parameter that may still point where the caller made it point.
    fn is_unmoved(&self, base: VarBase, env: &SymEnv) -> bool {
        let Some(param) = self.cfg.param_of(base) else {
            return false;
        };
        let unmoved = SymOrigin::Param {
            param,
            offsets: Vec::new(),
        };
        matches!(env.get(base),
            Some(SymShape::Obj { own, .. }) if own.origins.contains_key(&unmoved))
    }

    fn record_mutations_of(&mut self, param: ParamRef, sym: SymbolId, env: &SymEnv) {
        // Value-receiver methods (e.g. Go `func (r Req) Set(v string)`) mutate only a
        // local copy of param 0 and must not propagate mutations back to the caller.
        let func_meta = self.model.func(self.func_id);
        if param == ParamRef::Declared(0) && func_meta.is_method && !func_meta.is_pointer_receiver {
            return;
        }
        let is_written_through = self.written_through.contains(&VarBase::Local(sym));
        // Before the value is asked for: a variable that was written with something clean may have
        // no entry, and the caller has to know that it was written.
        if let ParamRef::Captured(idx) = param
            && is_written_through
        {
            self.summary.captures_written_through.insert(idx);
        }
        let Some(shape) = env.get(VarBase::Local(sym)) else {
            return;
        };
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        shape.collect_paths(
            &SymTaintSet::empty(),
            &mut prefix,
            self.max_shape_depth,
            self.depth_exceeded,
            &mut paths,
        );
        for part in paths {
            let dst_off = part.path;
            let mut taint_set = part.written;
            if dst_off.is_empty() {
                // A plain reassignment of a parameter stays local; only field, container
                // and write-through mutations reach the caller.
                if matches!(param, ParamRef::Declared(_)) && !is_written_through {
                    continue;
                }
                taint_set = part.own;
            }
            let mut_path = AccessPath::new(param, dst_off);
            for (origin, trace) in taint_set.into_ordered() {
                match origin {
                    SymOrigin::Param { param, offsets } => {
                        // Ignore self-referential inherited field reads like `param0.f` -> `param0.f`.
                        if param == mut_path.param && offsets == mut_path.offsets {
                            continue;
                        }
                        let src_path = AccessPath::new(param, offsets);
                        self.summary
                            .param_to_param_mutation
                            .entry(mut_path.clone())
                            .or_default()
                            .insert(src_path);
                    }
                    SymOrigin::Source { file, span } => {
                        let sid = self.local_td.intern_source(file, span);
                        self.summary
                            .internal_source_to_param_mutation
                            .insert((mut_path.clone(), sid));
                        self.flows.replace(upsert_shortest_trace(
                            &mut self.local_td.internal_src_mut_traces,
                            (mut_path.clone(), sid),
                            trace.to_vec(),
                        ));
                    }
                }
            }
        }
    }

    /// Notes that unknown code gets `given` and may keep it.
    fn note_handed_over(&mut self, given: &SymShape) {
        // Only which parameters it holds counts, and no limit on their paths changes that.
        let given = given.flatten_all(&mut false);
        let params = given.origins.keys().filter_map(|origin| match origin {
            SymOrigin::Param { param, .. } => Some(*param),
            SymOrigin::Source { .. } => None,
        });
        self.summary.handed_over.extend(params);
    }

    /// Adds what `call` gets to the places whose address it gets as well, if it is not followed.
    fn fill_exposed_places(
        &mut self,
        instr: &IlInstr,
        call: &CallInstr,
        receiver: Option<&SymShape>,
        args: &[SymShape],
        env: &mut SymEnv,
    ) {
        let step = TaintTraceStep {
            kind: TraceStepKind::Propagation,
            file: instr.origin.file,
            span: instr.origin.range,
            message: String::new(),
        };
        for (number, place) in self.library.exposed_places(instr.id, call) {
            let others = args.iter().enumerate().filter(|(idx, _)| *idx != number);
            let mut given = SymTaintSet::empty();
            for value in others.map(|(_, value)| value).chain(receiver) {
                value.collect(&mut given, true, self.depth_exceeded);
            }
            if !given.is_empty() {
                let given = SymShape::from_set(given);
                let given = given.with_step(&step, self.max_trace_hops, self.trace_truncated);
                self.add_to(place.base, &place.offsets, given, env);
            }
        }
    }

    /// Whether the function uses what is written to `dst`.
    fn is_read(&self, dst: &Lval) -> bool {
        match dst.base {
            VarBase::Temp(temp) => self.read_temps.contains(&temp),
            _ => true,
        }
    }

    /// Whether a call of a builtin may put its arguments where only it knows: it gets the address
    /// of something, or nothing uses its result.
    fn builtin_may_keep_arguments(&self, call: &CallInstr) -> bool {
        let is_address = |arg: &Rval| matches!(&arg.kind, RvalKind::Unary(_));
        call.args.iter().any(is_address) || !call.dst.as_ref().is_some_and(|dst| self.is_read(dst))
    }

    fn eval_rval(&mut self, rv: &Rval, env: &SymEnv) -> SymShape {
        if self.specs.is_rval_sanitized(rv, rv.origin.range)
            || self.specs.is_in_nonexact_sanitizer(rv.origin.range)
        {
            return SymShape::bot();
        }
        let mut shape = match &rv.kind {
            RvalKind::Var(_) if self.specs.is_base_cleared(rv, rv.origin.range) => SymShape::bot(),
            RvalKind::Var(lval) => env.get(lval.base).map_or_else(SymShape::bot, |s| {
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
            RvalKind::Results(items) => {
                let mut results = SymShape::bot();
                for (idx, item) in items.iter().enumerate() {
                    let value = self.eval_rval(item, env);
                    if !value.is_empty() {
                        let place = [LvalOffset::result(idx)];
                        results.write(&place, value, self.max_shape_depth, self.depth_exceeded);
                    }
                }
                results
            }
        };

        if let Some(srcs) = self.specs.sources_for_rval(rv, rv.origin.range) {
            for s in srcs {
                shape.join(
                    &self.make_source_shape(s.file, s.span),
                    self.max_shape_depth,
                    self.depth_exceeded,
                );
            }
        }
        if let Some(src_span) = self.specs.enclosing_nonexact_source(rv.origin.range) {
            shape.join(
                &self.make_source_shape(rv.origin.file, src_span),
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
        // Everything that a macro adds has the range of its call.
        let is_focus = match rv.origin_ast {
            Some(node) => node == focus.node,
            None => rv.origin.range == focus.span,
        };
        if is_focus {
            let val = self.eval_rval(rv, env);
            return Some(val.flatten_all(self.depth_exceeded));
        }
        let cfg = self.cfg;
        rv.parts()
            .chain(cfg.indexes_of(rv))
            .find_map(|part| self.eval_focused_in_rval(part, focus, env))
    }

    /// Records what reaches sinks in the functions called at `call_step`.
    fn pass_to_sinks(
        &mut self,
        passed: &[Passed<'_>],
        call_step: &TaintTraceStep,
    ) -> ControlFlow<Stop> {
        let known = self.check_new_flows(passed)?;
        self.for_each_way(passed, &known, |ctx, taint, way| {
            let traces = way.traces();
            for (origin, trace) in taint.origins.iter() {
                if ctx.limits.should_stop() {
                    return ControlFlow::Break(Stop::Scan);
                }
                ctx.pass_origin_to_sinks(origin, trace, call_step, way.sinks, traces);
            }
            ControlFlow::Continue(())
        })
    }

    /// Calls `visit` with the taint that comes to each path of a parameter from which sinks are
    /// reached. There can be hundreds of paths, each with a copy of all origins, so only one is held
    /// at a time. The first ones may be `known`.
    fn for_each_way<'b>(
        &mut self,
        passed: &[Passed<'b>],
        known: &[SymTaintSet],
        mut visit: impl FnMut(&mut Self, &SymTaintSet, Way<'b>) -> ControlFlow<Stop>,
    ) -> ControlFlow<Stop> {
        let mut known = known.iter().cloned();
        for passed in passed {
            for (path, sinks) in &passed.summary.param_to_sink {
                let Some(value) = passed.actuals.get(path.param) else {
                    continue;
                };
                let taint = known.next().unwrap_or_else(|| {
                    value
                        .read_shape(&path.offsets, self.max_shape_depth, self.depth_exceeded)
                        .flatten_all(self.depth_exceeded)
                });
                let traces = passed.traces;
                visit(
                    self,
                    &taint,
                    Way {
                        path,
                        sinks,
                        traces,
                    },
                )?;
            }
        }
        ControlFlow::Continue(())
    }

    /// Whether there is room for all flows that `passed` brings, which can be millions. Either all of
    /// them are recorded or none: the origins do not have the same order in every scan, and what is
    /// found must not depend on it. Returns the first of what comes to each path, to spare reading it
    /// again.
    fn check_new_flows(&mut self, passed: &[Passed<'_>]) -> ControlFlow<Stop, Vec<SymTaintSet>> {
        let room = self
            .limits
            .max_function_memory
            .saturating_sub(held::total());
        let mut pairs = 0_usize;
        let mut origins = 0;
        let mut known = Vec::new();
        self.for_each_way(passed, &[], |_, taint, way| {
            pairs += taint.origins.len() * way.sinks.len();
            origins += taint.origins.len();
            if origins <= MAX_KEPT_ORIGINS {
                known.push(taint.clone());
            }
            ControlFlow::Continue(())
        })?;
        // Quick, and never less than the exact sum below.
        if pairs.saturating_mul(held::flow(self.max_trace_hops)) <= room {
            return ControlFlow::Continue(known);
        }
        // Mostly the same taint comes in many paths that reach the same sinks, or is known already.
        let mut new: FxHashMap<SymOrigin, FxHashMap<FlowKey, usize>> = FxHashMap::default();
        let mut count = 0;
        self.for_each_way(passed, &known, |ctx, taint, way| {
            let traces = way.traces();
            for (origin, trace) in taint.origins.iter() {
                if ctx.limits.should_stop() {
                    return ControlFlow::Break(Stop::Scan);
                }
                let steps = new.entry(origin.clone()).or_default();
                for (sink, flow) in ctx.unknown_flows(origin, way.sinks) {
                    let after = traces.and_then(|traces| traces.get(&sink));
                    let way = trace.len() + 1 + after.map_or(0, Vec::len);
                    let shortest = steps.entry(flow).or_insert_with(|| {
                        count += 1;
                        way
                    });
                    *shortest = way.min(*shortest);
                }
                // Another way may still be shorter, but never without a flow.
                if count * held::flow(0) > room {
                    return ControlFlow::Break(Stop::Memory);
                }
            }
            ControlFlow::Continue(())
        })?;
        let steps = new.values().flat_map(FxHashMap::values);
        let sizes = steps.map(|&steps| held::flow(steps.min(self.max_trace_hops)));
        if sizes.sum::<usize>() > room {
            return ControlFlow::Break(Stop::Memory);
        }
        ControlFlow::Continue(known)
    }

    /// The `sinks` that taint of `origin` is not yet known to reach, with the flow to each.
    fn unknown_flows(
        &self,
        origin: &SymOrigin,
        sinks: &BTreeSet<SinkKey>,
    ) -> Vec<(SinkKey, FlowKey)> {
        let known = match origin {
            SymOrigin::Param { param, offsets } => {
                let path = AccessPath::new(*param, offsets.clone());
                self.local_td.param_sink_traces.get(&path)
            }
            SymOrigin::Source { .. } => None,
        };
        let unknown = sinks.iter().filter_map(|&sink| {
            let place = self.sink_place(sink)?;
            let (is_known, of_param) = match *origin {
                SymOrigin::Source { file, span } => {
                    let key = (self.rule_id, file, span, place.0, place.1);
                    (self.findings.contains_key(&key), None)
                }
                SymOrigin::Param { .. } => (
                    known.is_some_and(|known| known.contains_key(&sink)),
                    Some(sink),
                ),
            };
            (!is_known).then_some((sink, (place, of_param)))
        });
        unknown.collect()
    }

    fn sink_place(&self, (func, id): SinkKey) -> Option<(FileId, ByteSpan)> {
        let known = self.trace_data_map.get(&func)?;
        known.sink_meta.get(id as usize).copied()
    }

    /// Records that taint of `origin`, which came here on `trace`, reaches the sinks.
    fn pass_origin_to_sinks(
        &mut self,
        origin: &SymOrigin,
        trace: &Trace,
        call_step: &TaintTraceStep,
        sinks: &BTreeSet<SinkKey>,
        callee_traces: Option<&BTreeMap<SinkKey, Vec<TaintTraceStep>>>,
    ) {
        let mut reached = Vec::with_capacity(sinks.len());
        for &sink in sinks {
            let Some(place) = self.sink_place(sink) else {
                continue;
            };
            let callee_steps = callee_traces
                .and_then(|traces| traces.get(&sink))
                .map_or(&[][..], Vec::as_slice);
            let mut stitched = trace.to_vec_with_room(1 + callee_steps.len());
            for step in std::iter::once(call_step).chain(callee_steps) {
                push_trace_step(
                    &mut stitched,
                    step,
                    self.max_trace_hops,
                    self.trace_truncated,
                );
            }
            reached.push((sink, place, stitched));
        }
        if reached.is_empty() {
            return;
        }
        match origin {
            SymOrigin::Source { file, span } => {
                for (_, (sink_file, sink_span), trace) in reached {
                    self.flows.replace(insert_shortest_interproc_finding(
                        self.findings,
                        InterprocFinding {
                            rule_id: self.rule_id,
                            source_file: *file,
                            source_span: *span,
                            sink_file,
                            sink_span,
                            trace,
                        },
                    ));
                }
            }
            SymOrigin::Param { param, offsets } => {
                let path = AccessPath::new(*param, offsets.clone());
                let known = self.local_td.param_sink_traces.entry(path).or_default();
                for (sink, _, trace) in reached {
                    self.flows
                        .replace(upsert_shortest_trace(known, sink, trace));
                }
            }
        }
    }

    fn record_sink_taint(&mut self, sink: &BoundSink, taint: &SymTaintSet) {
        if taint.is_empty() {
            return;
        }
        let sink_file = sink.report_file;
        let sink_id = self.local_td.intern_sink(sink_file, sink.report_span);
        let sink_step = TaintTraceStep {
            kind: TraceStepKind::Sink,
            file: sink_file,
            span: sink.report_span,
            message: String::new(),
        };

        for (origin, trace) in taint.origins.iter() {
            let mut full_trace = trace.to_vec_with_room(1);
            push_trace_step(
                &mut full_trace,
                &sink_step,
                self.max_trace_hops,
                self.trace_truncated,
            );
            match origin {
                SymOrigin::Source { file, span } => {
                    self.flows.replace(insert_shortest_interproc_finding(
                        self.findings,
                        InterprocFinding {
                            rule_id: self.rule_id,
                            source_file: *file,
                            source_span: *span,
                            sink_file,
                            sink_span: sink.report_span,
                            trace: full_trace,
                        },
                    ));
                }
                SymOrigin::Param { param, offsets } => {
                    let path = AccessPath::new(*param, offsets.clone());
                    let sinks = self.local_td.param_sink_traces.entry(path).or_default();
                    let sink = (self.func_id, sink_id);
                    self.flows
                        .replace(upsert_shortest_trace(sinks, sink, full_trace));
                }
            }
        }
    }

    /// Runs a block on `env`, the state on entry to it, and records what it finds. `env` becomes
    /// the state to pass on. Breaks when the solve of the function has to end.
    fn visit_block(
        &mut self,
        bb_id: BasicBlockId,
        env: &mut SymEnv,
        ret_shape: &mut SymShape,
    ) -> ControlFlow<Stop> {
        let block = self.cfg.block(bb_id);
        for instr in &block.instrs {
            let runs = self.inner_runs;
            let step = runs.step(instr, env, self.limits, |instr, env| {
                self.transfer_instr(instr, env)
            })?;
            *self.runs_exceeded |= step == Step::GaveUp;
        }
        self.limits.check()?;

        match &block.terminator {
            Terminator::Branch { cond, .. } => {
                self.check_term_sinks(bb_id, cond, env);
            }
            Terminator::Throw(Some(rv)) => {
                self.check_term_sinks(bb_id, rv, env);
            }
            Terminator::Return(Some(rv)) => {
                self.check_term_sinks(bb_id, rv, env);
                let mut rv_shape = self.eval_rval(rv, env);
                if !rv_shape.is_empty() {
                    let ret_step = TaintTraceStep {
                        kind: TraceStepKind::Return,
                        file: rv.origin.file,
                        span: rv.origin.range,
                        message: "return ".to_string(),
                    };
                    rv_shape =
                        rv_shape.with_step(&ret_step, self.max_trace_hops, self.trace_truncated);
                    ret_shape.join(&rv_shape, self.max_shape_depth, self.depth_exceeded);
                }
            }
            _ => {}
        }

        // Capture receiver / out-parameter mutations at exit-reaching blocks.
        if matches!(
            block.terminator,
            Terminator::Return(_) | Terminator::Throw(_)
        ) || self.endless.contains(&bb_id)
        {
            self.record_param_mutations(env);
        }

        // Prune dead temporary variables.
        if let Some(live_bits) = self.cfg.live_out_for_block(bb_id.0 as usize) {
            env.retain(|base| match base {
                VarBase::Temp(t) => {
                    let idx = t.0 as usize;
                    let word = idx / 64;
                    word < live_bits.len() && (live_bits[word] & (1u64 << (idx % 64))) != 0
                }
                VarBase::Local(_) | VarBase::Global(_) => true,
            });
        }
        ControlFlow::Continue(())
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
                    .unwrap_or_else(|| {
                        let val = self.eval_rval(rv, env);
                        val.flatten_all(self.depth_exceeded)
                    })
            } else {
                let val = self.eval_rval(rv, env);
                val.flatten_all(self.depth_exceeded)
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
                        let mut all = SymTaintSet::empty();
                        if let Some(recv) = receiver {
                            let val = self.eval_rval(recv, env);
                            all.union_from(
                                &val.flatten_all(self.depth_exceeded),
                                self.depth_exceeded,
                            );
                        }
                        for arg in args {
                            let val = self.eval_rval(arg, env);
                            all.union_from(
                                &val.flatten_all(self.depth_exceeded),
                                self.depth_exceeded,
                            );
                        }
                        for (_, val) in kwargs {
                            let evaled = self.eval_rval(val, env);
                            all.union_from(
                                &evaled.flatten_all(self.depth_exceeded),
                                self.depth_exceeded,
                            );
                        }
                        all
                    }
                }
                IlInstrKind::Assign { src, .. } => {
                    if let Some(focus) = sink.focus {
                        self.eval_focused_in_rval(src, focus, env)
                            .unwrap_or_else(|| {
                                let val = self.eval_rval(src, env);
                                val.flatten_all(self.depth_exceeded)
                            })
                    } else {
                        let val = self.eval_rval(src, env);
                        val.flatten_all(self.depth_exceeded)
                    }
                }
                IlInstrKind::Opaque { inputs, .. } => {
                    let mut all = SymTaintSet::empty();
                    for inp in inputs {
                        let val = self.eval_rval(inp, env);
                        all.union_from(&val.flatten_all(self.depth_exceeded), self.depth_exceeded);
                        // What the focus is on can be an index, which is no part of the value.
                        let focused = sink.focus;
                        let hit = focused.and_then(|f| self.eval_focused_in_rval(inp, f, env));
                        if let Some(hit) = hit {
                            all.union_from(&hit, self.depth_exceeded);
                        }
                    }
                    all
                }
            };
            self.record_sink_taint(sink, &taint);
        }
    }

    fn transfer_instr(&mut self, instr: &IlInstr, env: &mut SymEnv) -> ControlFlow<Stop> {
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
                                &self.make_source_shape(s.file, s.span),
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
                            file: instr.origin.file,
                            span: instr.origin.range,
                            message: String::new(),
                        };
                        val = val.with_step(&step, self.max_trace_hops, self.trace_truncated);
                    }
                }

                if let VarBase::Local(var) = dst.base
                    && dst.offsets.is_empty()
                {
                    self.record_before_move(var, env);
                }
                self.write_to(dst, val, env);
            }
            IlInstrKind::Call(call) => {
                // A result that nothing uses is not stored. It would keep what the arguments held,
                // such as the buffer that `strcat` returns, and each later write there would copy
                // that.
                let dst = call.dst.as_ref().filter(|dst| self.is_read(dst));
                let callee = &call.callee;
                let receiver = &call.receiver;
                let args = &call.args;
                let kwargs = &call.kwargs;
                let recv_shape = receiver.as_ref().map(|r| self.eval_rval(r, env));
                // `f(g())` passes all results of `g`.
                let arg_shapes: Vec<SymShape> = args
                    .iter()
                    .map(|a| {
                        let value = self.eval_rval(a, env);
                        value.returned(None, self.max_shape_depth, self.depth_exceeded)
                    })
                    .collect();
                let kwarg_shapes: Vec<SymShape> =
                    kwargs.iter().map(|(_, v)| self.eval_rval(v, env)).collect();

                // A sanitizer cleans what the call returns, not what it writes.
                self.fill_exposed_places(instr, call, recv_shape.as_ref(), &arg_shapes, env);

                // A rule that names the call as a sanitizer or as a source speaks of what it
                // returns. What a user's entry says is written is written all the same.
                let is_source = self.specs.sources.contains_key(&instr.id);
                if (is_sanitized || is_source)
                    && let Some(model) = self.library.described(instr.id, call)
                {
                    let values = CallValues {
                        call,
                        receiver: recv_shape.as_ref(),
                        args: &arg_shapes,
                        kwargs: &kwarg_shapes,
                    };
                    self.fill_modeled(instr.id, model, call, &values, env);
                }

                if is_sanitized {
                    if let Some(d) = dst {
                        self.write_to(d, SymShape::bot(), env);
                    }
                    return ControlFlow::Continue(());
                }

                if let Some(srcs) = self.specs.sources.get(&instr.id).cloned() {
                    let mut out = SymShape::bot();
                    for s in srcs {
                        out.join(
                            &self.make_source_shape(s.file, s.span),
                            self.max_shape_depth,
                            self.depth_exceeded,
                        );
                    }
                    for buffer in self.library.filled_by_source(instr.id, call) {
                        self.fill_buffer(&buffer, out.clone(), env);
                    }
                    if let Some(d) = dst {
                        self.write_to(d, out, env);
                    }
                    return ControlFlow::Continue(());
                }

                // What the possible targets return, if the call may also be an external one.
                let mut guessed_ret = None;

                // Look up resolved call targets in `ProgramModel::call_graph`.
                let site_key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr.id);
                if let Some(site_meta) = self.model.call_graph.site(&site_key) {
                    let mut targets: Vec<_> = site_meta.bound_targets().collect();
                    if !targets.is_empty() {
                        if matches!(
                            site_meta.resolution,
                            CallResolution::PolymorphicMayTaint(_)
                                | CallResolution::FireAndForget(_)
                        ) && targets.len() > self.max_poly
                        {
                            targets.sort_unstable();
                            targets.truncate(self.max_poly);
                            self.poly_exceeded
                                .push((instr.origin.file, instr.origin.range));
                        }

                        let call_step = TaintTraceStep {
                            kind: TraceStepKind::Call,
                            file: instr.origin.file,
                            span: instr.origin.range,
                            message: String::new(),
                        };

                        let mut joined_ret = SymShape::bot();
                        // What unknown code in the body got may be in the result.
                        let mut kept = SymShape::bot();
                        let mut passed_on = Vec::new();
                        for (target_fid, self_arg) in targets {
                            let Some(tsum) = self.summaries.get(&target_fid) else {
                                continue;
                            };
                            let meta = self.model.func(target_fid);
                            let captures =
                                captures_of(self.model, self.cfgs, self.func_id, target_fid);
                            let binding = Binding::new(
                                call,
                                site_meta,
                                self_arg,
                                &meta.param_names,
                                captures,
                                (self.cfg, instr.id),
                            );
                            let passed = |input: &Input| match *input {
                                Input::Receiver => recv_shape.as_ref(),
                                Input::Arg(i) => arg_shapes.get(i),
                                Input::Kwarg(i) => kwarg_shapes.get(i),
                            };
                            let mut declared: Vec<SymShape> =
                                Vec::with_capacity(binding.params.len());
                            for inputs in &binding.params {
                                let mut shape = SymShape::bot();
                                for passed in inputs.iter().filter_map(passed) {
                                    shape.join(passed, self.max_shape_depth, self.depth_exceeded);
                                }
                                declared.push(shape);
                            }
                            let captured = captures
                                .iter()
                                .map(|var| env.value(VarBase::Local(var.symbol)));
                            let actuals = Actuals {
                                declared,
                                captured: captured.collect(),
                            };
                            let ttd = self.trace_data_map.get(&target_fid);
                            if site_meta.resolution.is_overridden() {
                                passed_on.push(Passed {
                                    actuals,
                                    summary: tsum,
                                    traces: ttd,
                                });
                                continue;
                            }
                            let mut target_ret = SymShape::bot();

                            // What the body gives to unknown code, and arguments that match no
                            // parameter (`*args`).
                            let mut given = SymShape::bot();
                            let extra = actuals.declared.iter().skip(meta.param_count);
                            let unmatched = binding.unmatched.iter().filter_map(passed);
                            let mut handed_over = Vec::new();
                            for &param in &tsum.handed_over {
                                match (param, actuals.get(param)) {
                                    (ParamRef::Declared(_), Some(value)) => handed_over.push(value),
                                    (ParamRef::Captured(_), Some(value)) => {
                                        self.note_handed_over(value);
                                    }
                                    (_, None) => {}
                                }
                            }
                            for value in extra.chain(unmatched).chain(handed_over) {
                                given.join(value, self.max_shape_depth, self.depth_exceeded);
                            }
                            self.note_handed_over(&given);
                            let cfg = self.cfgs.get(&target_fid);
                            if cfg.is_some_and(|cfg| cfg.nesting.returns_unfollowed) {
                                let given = given.flatten_all(self.depth_exceeded);
                                let given = SymShape::from_set(given).with_step(
                                    &call_step,
                                    self.max_trace_hops,
                                    self.trace_truncated,
                                );
                                kept.join(&given, self.max_shape_depth, self.depth_exceeded);
                            }

                            // 1. param -> return (skipped for FireAndForget calls such as `go f(x)`)
                            if binding.returns {
                                let mut parts: BTreeMap<_, SymShape> = BTreeMap::new();
                                for (dst_off, src_paths) in &tsum.param_to_return {
                                    let returned = parts.entry(dst_off).or_default();
                                    for ap in src_paths {
                                        let Some(ash) = actuals.get(ap.param) else {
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
                                            && let Some(cal_steps) = td
                                                .param_ret_traces
                                                .get(&(dst_off.clone(), ap.clone()))
                                        {
                                            stepped = stepped.with_steps(
                                                cal_steps,
                                                self.max_trace_hops,
                                                self.trace_truncated,
                                            );
                                        }
                                        returned.join(
                                            &stepped,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                }

                                // 2. internal source -> return
                                for (dst_off, src_id) in &tsum.internal_source_to_return {
                                    if let Some(td) = ttd
                                        && let Some(&(sfile, sspan)) =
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
                                                    message: String::new(),
                                                }]
                                            });
                                        push_trace_step(
                                            &mut steps,
                                            &call_step,
                                            self.max_trace_hops,
                                            self.trace_truncated,
                                        );
                                        let origin = SymOrigin::Source {
                                            file: sfile,
                                            span: sspan,
                                        };
                                        let sshape = SymShape::from_set(SymTaintSet::single(
                                            origin,
                                            Trace::from_steps(steps),
                                        ));
                                        let returned = parts.entry(dst_off).or_default();
                                        returned.join(
                                            &sshape,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                }
                                // The whole comes first, then what differs in its parts.
                                for (dst_off, part) in parts {
                                    let store = if tsum.return_keeps_whole.contains(dst_off) {
                                        SymShape::add
                                    } else {
                                        SymShape::write
                                    };
                                    store(
                                        &mut target_ret,
                                        dst_off,
                                        part,
                                        self.max_shape_depth,
                                        self.depth_exceeded,
                                    );
                                }
                            }

                            // 3. direct receiver / out-parameter mutations
                            let writes_through = |param: ParamRef| match param {
                                ParamRef::Declared(_) => true,
                                ParamRef::Captured(idx) => {
                                    tsum.captures_written_through.contains(&idx)
                                }
                            };
                            let written_to = |param: ParamRef| {
                                let deeper = tsum.written_deeper.contains(&param);
                                let deeper = deeper
                                    .then(|| binding.written_behind(call, param, passed_lval));
                                binding
                                    .written_to(call, param, passed_lval)
                                    .chain(deeper.into_iter().flatten())
                            };
                            for &param in &tsum.written_deeper {
                                for place in binding.written_to(call, param, passed_lval) {
                                    self.note_written_deeper(place.base);
                                }
                            }
                            for (mut_ap, src_paths) in &tsum.param_to_param_mutation {
                                let is_ctor_self =
                                    binding.constructs && mut_ap.param == ParamRef::Declared(0);
                                if is_ctor_self {
                                    for sp in src_paths {
                                        let Some(ash) = actuals.get(sp.param) else {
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
                                        target_ret.add(
                                            &mut_ap.offsets,
                                            stepped,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                    }
                                    continue;
                                }
                                for dst_lv in written_to(mut_ap.param) {
                                    let mut full_off = dst_lv.offsets.clone();
                                    full_off.extend(mut_ap.offsets.iter().cloned());
                                    for sp in src_paths {
                                        let Some(ash) = actuals.get(sp.param) else {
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
                                        if writes_through(mut_ap.param) {
                                            self.note_write_through(dst_lv.base, &full_off);
                                        }
                                        self.add_to(dst_lv.base, &full_off, stepped, env);
                                    }
                                }
                            }
                            for (mut_ap, src_id) in &tsum.internal_source_to_param_mutation {
                                let is_ctor_self =
                                    binding.constructs && mut_ap.param == ParamRef::Declared(0);
                                if let Some(td) = ttd
                                    && let Some(&(sfile, sspan)) =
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
                                                message: String::new(),
                                            }]
                                        });
                                    push_trace_step(
                                        &mut steps,
                                        &call_step,
                                        self.max_trace_hops,
                                        self.trace_truncated,
                                    );
                                    let sshape = SymShape::from_set(SymTaintSet::single(
                                        SymOrigin::Source {
                                            file: sfile,
                                            span: sspan,
                                        },
                                        Trace::from_steps(steps),
                                    ));
                                    if is_ctor_self {
                                        target_ret.add(
                                            &mut_ap.offsets,
                                            sshape,
                                            self.max_shape_depth,
                                            self.depth_exceeded,
                                        );
                                        continue;
                                    }
                                    for dst_lv in written_to(mut_ap.param) {
                                        let mut full_off = dst_lv.offsets.clone();
                                        full_off.extend(mut_ap.offsets.iter().cloned());
                                        if writes_through(mut_ap.param) {
                                            self.note_write_through(dst_lv.base, &full_off);
                                        }
                                        self.add_to(dst_lv.base, &full_off, sshape.clone(), env);
                                    }
                                }
                            }

                            joined_ret.join(&target_ret, self.max_shape_depth, self.depth_exceeded);
                            passed_on.push(Passed {
                                actuals,
                                summary: tsum,
                                traces: ttd,
                            });
                        }

                        // 4. param -> sink
                        self.pass_to_sinks(&passed_on, &call_step)?;

                        if !site_meta.resolution.is_overridden() {
                            joined_ret.join(&kept, self.max_shape_depth, self.depth_exceeded);
                            if let Some(&var) = self.cfg.nesting.called.get(&instr.id) {
                                let function = env.value(VarBase::Local(var));
                                let returned = function.read_shape(
                                    &[result()],
                                    self.max_shape_depth,
                                    self.depth_exceeded,
                                );
                                joined_ret.join(
                                    &returned,
                                    self.max_shape_depth,
                                    self.depth_exceeded,
                                );
                            }
                            if matches!(callee, CallTarget::Inner { .. }) {
                                joined_ret = SymShape::function(joined_ret);
                            }
                            if site_meta.resolution.may_be_external() {
                                guessed_ret = Some(joined_ret);
                            } else {
                                if let Some(d) = dst {
                                    self.write_to(d, joined_ret, env);
                                }
                                return ControlFlow::Continue(());
                            }
                        }
                    }
                }

                // Fallback for unresolved / external calls: consult the vocab,
                // else conservative receiver + args + kwargs -> return propagation.
                let call_model = self.library.model(instr.id, call);

                // A model of a function says all that it does. If nothing uses the result, writing
                // buffers is all that is left. Values share their taint sets, and a set is copied
                // when a value that shares it is written: what a buffer held is let go before the
                // write, or the write would copy it.
                let only_writes = call_model.filter(|model| {
                    dst.is_none() && !model.stores_in_receiver() && !model.is_about_result
                });
                let mut arg_shapes = arg_shapes;
                // With `*xs`, `**kw` or `xs...`, a value may be at another position.
                let is_as_written = !call.unpacks_arguments() && call.packs() == 0;
                if let Some(model) = only_writes
                    && is_as_written
                {
                    for (position, value) in arg_shapes.iter_mut().enumerate() {
                        if !model.writes_from(position) {
                            *value = SymShape::bot();
                        }
                    }
                }
                let values = CallValues {
                    call,
                    receiver: recv_shape.as_ref(),
                    args: &arg_shapes,
                    kwargs: &kwarg_shapes,
                };
                if let Some(model) = only_writes {
                    self.fill_modeled(instr.id, model, call, &values, env);
                    return ControlFlow::Continue(());
                }

                let mut arg_shape = SymShape::bot();
                for s in &arg_shapes {
                    arg_shape.join(s, self.max_shape_depth, self.depth_exceeded);
                }
                for s in &kwarg_shapes {
                    arg_shape.join(s, self.max_shape_depth, self.depth_exceeded);
                }

                if let Some(model) = call_model {
                    self.fill_modeled(instr.id, model, call, &values, env);
                }

                let is_builtin =
                    self.model.call_graph.site(&site_key).is_some_and(|site| {
                        matches!(&site.resolution, CallResolution::Resolved(_))
                    });
                let is_modeled = is_modeled(call_model, call);
                if !is_modeled && (!is_builtin || self.builtin_may_keep_arguments(call)) {
                    self.note_handed_over(&arg_shape);
                    // A method can only keep its receiver in an argument.
                    if let Some(receiver) = &recv_shape
                        && args
                            .iter()
                            .any(|arg| !matches!(arg.kind, RvalKind::Literal))
                    {
                        self.note_handed_over(receiver);
                    }
                }

                let mut ret_shape = match self.library.result_model(instr.id, call, call_model) {
                    Some(model) => self.result_of(model, &values),
                    None => {
                        let mut out = arg_shape;
                        if let Some(rs) = recv_shape {
                            out.join(&rs, self.max_shape_depth, self.depth_exceeded);
                        }
                        out
                    }
                };
                // It may call every function it gets, and return what that returns.
                let results = ret_shape.results(self.depth_exceeded);
                ret_shape.join(&results, self.max_shape_depth, self.depth_exceeded);
                let function = match (callee, self.cfg.nesting.called.get(&instr.id)) {
                    (CallTarget::Dynamic(rv), _) => {
                        let function = self.eval_rval(rv, env);
                        ret_shape.join(&function, self.max_shape_depth, self.depth_exceeded);
                        function
                    }
                    (_, Some(&var)) => env.value(VarBase::Local(var)),
                    _ => SymShape::bot(),
                };
                let returned =
                    function.read_shape(&[result()], self.max_shape_depth, self.depth_exceeded);
                ret_shape.join(&returned, self.max_shape_depth, self.depth_exceeded);
                if let Some(guessed) = guessed_ret {
                    ret_shape.join(&guessed, self.max_shape_depth, self.depth_exceeded);
                }

                if let Some(d) = dst {
                    self.write_to(d, ret_shape, env);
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
                    self.write_to(d, out, env);
                } else if !is_sanitized {
                    for input in inputs {
                        let input = self.eval_rval(input, env);
                        self.note_handed_over(&input);
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use octo_core::{ByteSpan, FuncMeta, OriginSpan};

    /// Far more functions than a walk could take on `STACK`, if it called itself for each.
    const FUNCTIONS: u32 = 10_000;
    const STACK: usize = 64 << 10;

    fn on_a_small_stack<T: Send>(walk: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            let thread = std::thread::Builder::new().stack_size(STACK);
            thread.spawn_scoped(scope, walk).unwrap().join().unwrap()
        })
    }

    /// `FUNCTIONS` functions, each calling the next. With `is_ring` the last calls the first.
    fn chain(is_ring: bool) -> ProgramModel {
        let mut model = ProgramModel::default();
        for i in 0..FUNCTIONS {
            model.funcs.push(FuncMeta {
                id: FuncId(i),
                file: FileId(0),
                callable: CallableId(i),
                name: None,
                qualified_name: None,
                param_count: 0,
                param_names: Vec::new(),
                is_method: false,
                is_pointer_receiver: false,
                is_decorated: false,
                is_module: false,
                origin: OriginSpan::direct(FileId(0), ByteSpan::new(0, 1)),
            });
            if i + 1 < FUNCTIONS || is_ring {
                let next = vec![FuncId((i + 1) % FUNCTIONS)];
                model.call_graph.caller_callees.insert(FuncId(i), next);
            }
        }
        model
    }

    #[test]
    fn a_very_long_chain_of_calls_is_grouped_without_recursion() {
        let model = chain(false);
        let groups = on_a_small_stack(|| compute_tarjan_sccs(&model));
        let callees_first: Vec<_> = (0..FUNCTIONS).rev().map(|i| vec![FuncId(i)]).collect();
        assert_eq!(groups, callees_first);
    }

    #[test]
    fn a_very_long_ring_of_calls_is_ordered_without_recursion() {
        let model = chain(true);
        let group: Vec<_> = (0..FUNCTIONS).map(FuncId).collect();
        let order = on_a_small_stack(|| callees_first(&model, &group));
        assert_eq!(order, (0..FUNCTIONS).rev().map(FuncId).collect::<Vec<_>>());
    }
}
