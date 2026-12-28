use crate::compiled_plan::{
    AST_KIND_COUNT, CallBucketId, CallBucketPlan, CallTrieNode, CompiledFormulaPlan,
    CompiledPattern, CompiledPlan, CompiledRulePlan, DispatchSpec, PatternId, PatternRef,
    TokenBitSet, ast_kind_bit, ast_kind_index, op_words,
};
use crate::compiler::CompiledRuleSet;
use crate::matcher::{FileMatchOutput, MatchLimits, StructuralMatch, is_joined_late};
use crate::names::{
    Binding, Doubt, Same, bindings_equal, doubts_between, imported_matches, is_doubted,
    same_import, text_matches,
};
use crate::semantics::{
    Gap, Shape, Step, align, align_loose, details_agree, drop_shorter_sinks, has_statement_gap,
    identifiers_match, is_ellipsis_literal, is_fstring_wildcard, is_gap, is_go_declaration,
    is_loop_else, is_placeholder, is_searched, is_template_name, is_text_hole, keywords_allow,
    literal_nodes_match, match_span, matched_declarator, may_start_at, metavariable_target,
    shorter_chains, sources_taken, statement_alternatives, string_content_matches, template_base,
    wildcard_container_matches, written_around_children,
};
use octo_core::limits::REGEX_BYTES_PER_STATE;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, FileId, FocusTarget, HoleKind,
    IncompleteCode, IncompleteSiteKey, IndirectSinkHint, LanguageId, NormalizedAst, RawSpecMatch,
    RuleId, RuleMode, TaintClauseKind, literal_equal,
};
use rustc_hash::FxHashSet;
use std::cmp::Reverse;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Instant;

/// Compact binding vector indexed by dense formula-local or pattern-canonical numeric slot IDs.
type Slots = Box<[Option<Binding>]>;

/// What a match binds and how sure it is.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct SlotEnv {
    slots: Slots,
    /// Sorted. None if the match is sure.
    doubts: Box<[Doubt]>,
}

#[derive(Clone, Debug)]
struct CachedPatternHit {
    node: AstNodeId,
    span: ByteSpan,
    env: SlotEnv,
}

type MatchHit = crate::matcher::MatchHit<SlotEnv>;

/// Reusable mutable capture-slot array with rollback log for allocation-free backtracking.
struct SlotScratch {
    slots: Vec<Option<Binding>>,
    rollback: Vec<u16>,
    /// Those of what is matched so far.
    doubts: Vec<Doubt>,
}

impl SlotScratch {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            rollback: Vec::new(),
            doubts: Vec::new(),
        }
    }

    fn reset(&mut self, slot_count: usize) {
        self.slots.clear();
        self.slots.resize(slot_count, None);
        self.rollback.clear();
        self.doubts.clear();
    }

    #[inline]
    fn mark(&self) -> usize {
        self.rollback.len()
    }

    #[inline]
    fn rollback_to(&mut self, mark: usize) {
        while self.rollback.len() > mark {
            let slot = self.rollback.pop().expect("len > mark");
            self.slots[slot as usize] = None;
        }
    }

    #[inline]
    fn snapshot(&self) -> SlotEnv {
        SlotEnv {
            slots: self.slots.as_slice().into(),
            doubts: sorted(self.doubts.clone()),
        }
    }
}

/// Per-callee indexed Call entries supporting O(1) keyword-bitmask discrimination trie lookup.
struct CallBucketIndex {
    all: Vec<AstNodeId>,
    by_kw: Vec<Vec<(AstNodeId, u64)>>,
}

impl CallBucketIndex {
    fn new(plan: &CallBucketPlan) -> Self {
        let tracked_kws = plan.kw_slot_count.min(64);
        Self {
            all: Vec::new(),
            by_kw: vec![Vec::new(); tracked_kws],
        }
    }

    #[inline]
    fn record_call(
        &mut self,
        ast: &NormalizedAst,
        compiled_plan: &CompiledPlan,
        bucket_plan: &CallBucketPlan,
        call_id: AstNodeId,
        args: &[AstNodeId],
    ) {
        if bucket_plan.has_no_kw_pattern {
            self.all.push(call_id);
        }
        if bucket_plan.kw_to_slot.is_empty() {
            return;
        }
        let mut kw_mask = 0u64;
        for &arg in args {
            if ast.node(arg).kind == AstNodeKind::KeywordArg
                && let Some(&kname) = ast.child_ids(arg).first()
                && ast.node(kname).kind == AstNodeKind::Identifier
                && let Some(tok) = compiled_plan.token_id(ast.node_text(kname))
                && let Some(&slot) = bucket_plan.kw_to_slot.get(&tok)
                && slot < 64
            {
                kw_mask |= 1u64 << (slot as usize);
            }
        }
        let mut bits = kw_mask;
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            self.by_kw[slot].push((call_id, kw_mask));
            bits &= bits - 1;
        }
    }
}

/// Single-pass per-file conservative prefilter and discrimination trie index.
struct FileIndex {
    present_kinds: u64,
    present_tokens: TokenBitSet,
    call_buckets: Vec<CallBucketIndex>,
    by_kind: Vec<Vec<AstNodeId>>,
    all_matchable: Vec<AstNodeId>,
    blocks: Vec<AstNodeId>,
    cancelled: bool,
    timed_out: bool,
}

#[inline]
fn is_call_node(kind: AstNodeKind) -> bool {
    matches!(kind, AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast)
}

#[inline]
fn is_decl_node(kind: AstNodeKind) -> bool {
    matches!(
        kind,
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
    )
}

impl FileIndex {
    fn build(
        ast: &NormalizedAst,
        plan: &CompiledPlan,
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Self {
        let mut present_kinds = 0u64;
        let mut present_tokens = TokenBitSet::new(plan.token_words);
        let mut call_buckets: Vec<CallBucketIndex> =
            plan.call_buckets.iter().map(CallBucketIndex::new).collect();
        let mut by_kind = vec![Vec::new(); plan.num_kind_buckets];
        let mut all_matchable = Vec::new();
        let mut blocks = Vec::new();
        let mut cancelled = false;
        let mut timed_out = false;
        let mut buckets: Vec<CallBucketId> = Vec::new();

        if !ast.names.is_empty() {
            // An imported name also stands for the parts of its full name.
            present_kinds |= ast_kind_bit(AstNodeKind::Attribute);
            present_kinds |= ast_kind_bit(AstNodeKind::Container);
            for token in ast.names.parts().filter_map(|part| plan.token_id(part)) {
                present_tokens.set(token);
            }
        }

        let track_tokens = !plan.token_map.is_empty();
        let needs_calls = plan.needs_any_call_index;
        let needs_all_matchable = plan.needs_all_matchable;
        let needs_blocks = plan.needs_blocks;
        let needs_kinds = plan.needs_any_kind_index;

        for idx in 0..ast.nodes.len() {
            if (idx & 0x3FF) == 0 {
                if cancel.is_some_and(|c| c.load(AtomicOrdering::Relaxed)) {
                    cancelled = true;
                    break;
                }
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    timed_out = true;
                    break;
                }
            }

            let id = AstNodeId(idx as u32);
            let node = &ast.nodes[idx];
            let kind = node.kind;
            let kidx = ast_kind_index(kind);
            present_kinds |= 1u64 << kidx;

            if needs_blocks && kind.is_block_scope() {
                blocks.push(id);
            }

            if track_tokens && kind == AstNodeKind::Identifier {
                let text = ast.slice(node.span);
                if let Some(tid) = plan.token_id(text) {
                    present_tokens.set(tid);
                }
                // `f<T>` is also an occurrence of `f`.
                if is_template_name(ast, text)
                    && let Some(tid) = plan.token_id(template_base(text))
                {
                    present_tokens.set(tid);
                }
            }

            // What follows are the places where a pattern can match.
            if !is_searched(ast, id) {
                continue;
            }
            if needs_all_matchable {
                all_matchable.push(id);
            }

            if needs_calls && is_call_node(kind) {
                let kids = ast.child_ids(id);
                let args = kids.get(1..).unwrap_or(&[]);
                buckets.clear();
                buckets.extend(plan.any_call_bucket);
                if let Some(&callee_id) = kids.first() {
                    plan.callee_buckets(ast, callee_id, &mut buckets);
                }
                buckets.sort_unstable();
                buckets.dedup();
                for bucket in &buckets {
                    let b = bucket.0 as usize;
                    call_buckets[b].record_call(ast, plan, &plan.call_buckets[b], id, args);
                }
            } else if needs_kinds
                && kidx < AST_KIND_COUNT
                && let Some(b) = plan.kind_buckets[kidx]
            {
                by_kind[b as usize].push(id);
            }
            // `run` may be `subprocess.run`, which rules write as an attribute.
            if needs_kinds
                && kind == AstNodeKind::Identifier
                && let Some(b) = plan.kind_buckets[ast_kind_index(AstNodeKind::Attribute)]
                && ast
                    .names
                    .of(id)
                    .any(|found| ast.names.parent(found.name).is_some())
            {
                by_kind[b as usize].push(id);
            }
            // `m.alias` may be `lib`, which rules write as an identifier.
            if needs_kinds
                && kind == AstNodeKind::Attribute
                && let Some(b) = plan.kind_buckets[ast_kind_index(AstNodeKind::Identifier)]
                && ast
                    .names
                    .of(id)
                    .any(|found| ast.names.parent(found.name).is_none())
            {
                by_kind[b as usize].push(id);
            }
            // An `elif` is also a candidate for `if` rules.
            if needs_kinds
                && ast.language == LanguageId::Python
                && node.detail == AstNodeDetail::Clause(ClauseKind::Elif)
                && let Some(b) = plan.kind_buckets[ast_kind_index(AstNodeKind::If)]
            {
                by_kind[b as usize].push(id);
            }
        }

        Self {
            present_kinds,
            present_tokens,
            call_buckets,
            by_kind,
            all_matchable,
            blocks,
            cancelled,
            timed_out,
        }
    }

    #[inline]
    fn call_bucket(&self, id: CallBucketId) -> &CallBucketIndex {
        &self.call_buckets[id.0 as usize]
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct ArgMemoKey {
    p_pos: u32,
    s_pos: u32,
    slots: SlotEnv,
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct StmtMemoKey {
    block_id: u32,
    p_pos: u32,
    s_pos: u32,
    last_end: Option<u32>,
    require_exact_end: bool,
    slots: SlotEnv,
}

struct OptRuleMatcher<'a> {
    ast: &'a NormalizedAst,
    plan: &'a CompiledPlan,
    index: &'a FileIndex,
    pattern_cache: &'a mut [Option<Vec<CachedPatternHit>>],
    scratch: &'a mut SlotScratch,
    max_states: u64,
    states_used: u64,
    budget_exceeded: bool,
    deadline: Option<Instant>,
    cancel: Option<&'a AtomicBool>,
    timed_out: bool,
    cancelled: bool,
}

impl<'a> OptRuleMatcher<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ast: &'a NormalizedAst,
        plan: &'a CompiledPlan,
        index: &'a FileIndex,
        pattern_cache: &'a mut [Option<Vec<CachedPatternHit>>],
        scratch: &'a mut SlotScratch,
        max_states: u64,
        deadline: Option<Instant>,
        cancel: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            ast,
            plan,
            index,
            pattern_cache,
            scratch,
            max_states,
            states_used: 0,
            budget_exceeded: false,
            deadline,
            cancel,
            timed_out: false,
            cancelled: false,
        }
    }

    #[inline]
    fn aborted(&self) -> bool {
        self.budget_exceeded || self.timed_out || self.cancelled
    }

    #[inline]
    fn tick(&mut self) -> bool {
        if self.aborted() {
            return false;
        }
        if self.states_used >= self.max_states {
            self.budget_exceeded = true;
            return false;
        }
        if (self.states_used & 0xFF) == 0 {
            if self.cancel.is_some_and(|c| c.load(AtomicOrdering::Relaxed)) {
                self.cancelled = true;
                return false;
            }
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                self.timed_out = true;
                return false;
            }
        }
        self.states_used += 1;
        true
    }

    /// `surely` leaves out what only may match, as for a sanitizer, which then hides nothing.
    fn eval_formula(&mut self, formula: &CompiledFormulaPlan, surely: bool) -> Vec<MatchHit> {
        if self.aborted() {
            return Vec::new();
        }
        match formula {
            CompiledFormulaPlan::Pattern {
                slot_count,
                patterns,
                surrounds,
                ordered,
            } => {
                let Some(pref) = patterns.iter().find(|p| p.language == self.ast.language) else {
                    return Vec::new();
                };
                let mut hits = self.eval_pattern_ref(pref, *slot_count as usize);
                hits.retain(|hit| !surely || hit.env.doubts.is_empty());
                hits.iter_mut().for_each(|hit| hit.surrounds = *surrounds);
                // The later ones come first, and the longer ones of those that start together.
                if *ordered {
                    hits.sort_by_key(|hit| Reverse(hit.span));
                }
                hits
            }
            CompiledFormulaPlan::Either {
                slot_count,
                alternatives,
            } => {
                let mut found = Vec::new();
                let sc = *slot_count as usize;
                for (alt_plan, remap) in alternatives {
                    if self.aborted() {
                        break;
                    }
                    // Branch-local binding environments stay strictly isolated per alternative.
                    let hits = self.eval_formula(alt_plan, surely).into_iter();
                    found.extend(hits.map(|h| remap_hit(h, remap, sc)));
                }
                found
            }
            CompiledFormulaPlan::Conjunction {
                slot_count,
                positives,
                insides,
                nots,
                not_insides,
                regexes,
                focus_slot,
            } => {
                let sc = *slot_count as usize;
                // 1. Of two positive terms, one has to match inside the other. They are joined from last
                // to first, which only counts where two matches overlap and neither lies in the other.
                let mut unjoined: Vec<(bool, Vec<MatchHit>)> =
                    vec![(false, Vec::new()); positives.len()];
                // What is left lies in a match of each term, so those that share no code with the
                // term before are of no use. Only this matcher drops them; the naive one shows that
                // nothing gets lost. The broad terms wait until this leaves out the most.
                let mut order: Vec<usize> = (0..positives.len()).collect();
                order.sort_by_key(|&at| self.is_broad(&positives[at].0));
                let mut before = None;
                for at in order {
                    let (pos_plan, remap) = &positives[at];
                    let hits = self.eval_formula(pos_plan, surely).into_iter();
                    let mut hits: Vec<_> = hits.map(|h| remap_hit(h, remap, sc)).collect();
                    let is_late = is_joined_late(&hits);
                    if let Some(before) = before.replace(at) {
                        retain_overlapping(&mut hits, &unjoined[before].1);
                    }
                    if self.aborted() || hits.is_empty() {
                        return Vec::new();
                    }
                    unjoined[at] = (is_late, hits);
                }
                unjoined.sort_by_key(|&(is_late, _)| !is_late);
                let (_, mut matches) = unjoined.pop().unwrap_or_default();
                while let Some((_, hits)) = unjoined.pop() {
                    // First what lies in `hits`, then what lies in `matches`.
                    let mut joined = self.join_nested(&matches, &hits, |inner, _| inner);
                    joined.extend(self.join_nested(&hits, &matches, |_, outer| outer));
                    if self.aborted() || joined.is_empty() {
                        return Vec::new();
                    }
                    // One range can lie in many others, and the same one in both. What a sink checks
                    // depends on more than the range.
                    let mut seen = FxHashSet::default();
                    joined.retain(|hit| seen.insert(hit.clone()));
                    matches = joined;
                }

                // 2. `pattern-inside` has to match around the result.
                for inside_refs in insides {
                    let Some(iref) = inside_refs.iter().find(|p| p.language == self.ast.language)
                    else {
                        return Vec::new();
                    };
                    let mut inside_hits = self.eval_pattern_ref(iref, sc);
                    inside_hits.retain(|hit| !surely || hit.env.doubts.is_empty());
                    matches = self.join_nested(&matches, &inside_hits, |inner, _| inner);
                    if self.aborted() || matches.is_empty() {
                        return Vec::new();
                    }
                }

                // Two patterns can each be sure of their match, but not that a name is the same.
                matches.retain(|hit| !surely || hit.env.doubts.is_empty());

                // 3. `pattern-not` exact-range exclusions via sorted binary-search join.
                for not_refs in nots {
                    if matches.is_empty() {
                        return matches;
                    }
                    let Some(nref) = not_refs.iter().find(|p| p.language == self.ast.language)
                    else {
                        continue;
                    };
                    let mut neg_hits = self.eval_pattern_ref(nref, sc);
                    if self.aborted() {
                        return Vec::new();
                    }
                    if neg_hits.is_empty() {
                        continue;
                    }
                    sort_hits_by_range(&mut neg_hits);

                    let mut retained = Vec::with_capacity(matches.len());
                    for m in matches {
                        let start_idx = neg_hits.partition_point(|n| n.range() < m.range());
                        let mut excluded = false;
                        for neg in &neg_hits[start_idx..] {
                            if neg.range() != m.range() {
                                break;
                            }
                            if !self.tick() {
                                return Vec::new();
                            }
                            if excludes(self.ast, &neg.env, &m.env, surely) {
                                excluded = true;
                                break;
                            }
                        }
                        if !excluded {
                            retained.push(m);
                        }
                    }
                    matches = retained;
                }

                // 4. `pattern-not-inside` excludes what lies inside.
                for not_refs in not_insides {
                    if matches.is_empty() {
                        return matches;
                    }
                    let Some(nref) = not_refs.iter().find(|p| p.language == self.ast.language)
                    else {
                        continue;
                    };
                    let around = self.eval_pattern_ref(nref, sc);
                    let mut excluded = vec![false; matches.len()];
                    let ast = self.ast;
                    self.for_nested(&matches, &around, |at, neg| {
                        excluded[at] = excludes(ast, &around[neg].env, &matches[at].env, surely);
                        excluded[at]
                    });
                    if self.aborted() {
                        return Vec::new();
                    }
                    let mut excluded = excluded.into_iter();
                    matches.retain(|_| excluded.next() == Some(false));
                }

                // 5. `metavariable-regex` sees what the positive terms bind.
                for (slot, regex) in regexes {
                    let ast = self.ast;
                    matches.retain(|hit| {
                        let bound = slot.and_then(|slot| hit.env.slots[slot as usize]);
                        bound.is_some_and(|bound| {
                            // Many long texts take time as well.
                            let steps = 1 + ast.node_text(bound.node).len() / REGEX_BYTES_PER_STATE;
                            (0..steps).all(|_| self.tick()) && text_matches(ast, bound, regex)
                        })
                    });
                    if self.aborted() {
                        return Vec::new();
                    }
                }

                // 6. `focus-metavariable` applied strictly after positives and exclusions.
                if let Some(fslot) = *focus_slot {
                    let focused = matches.into_iter().filter_map(|m| {
                        let node = m.env.slots.get(fslot as usize).copied().flatten()?.node;
                        let span = self.ast.node(node).span;
                        m.focused_on(FocusTarget { node, span })
                    });
                    matches = focused.collect();
                }

                matches
            }
        }
    }

    /// Whether a formula may match in very many places: all but a single node with a name in it.
    fn is_broad(&self, formula: &CompiledFormulaPlan) -> bool {
        let CompiledFormulaPlan::Pattern { patterns, .. } = formula else {
            return true;
        };
        let mut patterns = patterns
            .iter()
            .map(|p| &self.plan.patterns[p.pattern_id.0 as usize]);
        patterns.any(|p| p.single_target.is_none() || p.required_tokens.is_empty())
    }

    /// The hits of `inner` that lie in a hit of `outer` and bind the same, once for each such hit.
    /// They come in the order of the places that `by` takes, `inner` or `outer`, then of the others.
    fn join_nested(
        &mut self,
        inner: &[MatchHit],
        outer: &[MatchHit],
        by: impl Fn(usize, usize) -> usize,
    ) -> Vec<MatchHit> {
        let ast = self.ast;
        let mut joined = Vec::new();
        self.for_nested(inner, outer, |at, around| {
            let (hit, other) = (&inner[at], &outer[around]);
            if hit.may_lie_in(other)
                && let Some(env) = merge_slots(ast, &hit.env, &other.env)
            {
                joined.push((at, around, hit.inside(other, env)));
            }
            false
        });
        joined.sort_unstable_by_key(|&(at, around, _)| (by(at, around), at, around));
        joined.into_iter().map(|(_, _, hit)| hit).collect()
    }

    /// Calls `visit` with the place of each hit of `inner` and of each hit of `outer` that it lies in,
    /// until `visit` says that this one is settled. Sweeps over both by range.
    fn for_nested(
        &mut self,
        inner: &[MatchHit],
        outer: &[MatchHit],
        mut visit: impl FnMut(usize, usize) -> bool,
    ) {
        if outer.is_empty() {
            return;
        }
        let by_range = |hits: &[MatchHit]| {
            let mut places: Vec<_> = (0..hits.len()).map(|at| (hits[at].range(), at)).collect();
            places.sort_unstable();
            places
        };
        // Those that start before the current hit and reach it.
        let mut active: Vec<(ByteSpan, usize)> = Vec::new();
        let mut upcoming = by_range(outer).into_iter().peekable();
        for (range, at) in by_range(inner) {
            while let Some(around) = upcoming.next_if(|(outer, _)| outer.start <= range.start) {
                active.push(around);
            }
            active.retain(|(outer, _)| outer.end >= range.start);
            for &(outer, around) in &active {
                if !self.tick() {
                    return;
                }
                if outer.contains(range) && visit(at, around) {
                    break;
                }
            }
        }
    }

    fn eval_pattern_ref(&mut self, pref: &PatternRef, target_slots: usize) -> Vec<MatchHit> {
        let pid = pref.pattern_id;
        let p_idx = pid.0 as usize;

        if self.pattern_cache[p_idx].is_none() {
            let pat = &self.plan.patterns[p_idx];
            // Conservative mandatory-kind and mandatory-token prefilter per clause.
            // Sound for cross-file taint: each source/sanitizer/sink clause filters independently.
            let prefilter_hit = (pat.required_kinds & self.index.present_kinds)
                == pat.required_kinds
                && pat.required_tokens.is_subset_of(&self.index.present_tokens);
            if !prefilter_hit {
                self.pattern_cache[p_idx] = Some(Vec::new());
                return Vec::new();
            }

            let computed = self.match_compiled_pattern(pid);
            if self.aborted() {
                // Do not poison cross-rule cache with truncated results.
                return computed
                    .iter()
                    .map(|ch| remap_cached_hit(ch, &pref.slot_map, target_slots))
                    .collect();
            }
            self.pattern_cache[p_idx] = Some(computed);
        } else if !self.tick() {
            return Vec::new();
        }

        let cached = self.pattern_cache[p_idx].as_ref().expect("populated above");
        let mut out = Vec::with_capacity(cached.len());
        for ch in cached {
            out.push(remap_cached_hit(ch, &pref.slot_map, target_slots));
        }
        out
    }

    fn try_candidate(
        &mut self,
        pat: &CompiledPattern,
        pat_target: AstNodeId,
        src_id: AstNodeId,
        hits: &mut Vec<CachedPatternHit>,
    ) {
        if !may_start_at(&pat.ast, pat_target, self.ast, src_id) {
            return;
        }
        let src_span = match_span(&pat.ast, pat_target, self.ast, src_id);
        let mark = self.scratch.mark();
        let first = hits.len();
        self.match_node(pat, pat_target, src_id, &mut |this| {
            // Unordered elements can reach the same bindings in several ways.
            let env = this.scratch.snapshot();
            if hits[first..].iter().all(|hit| hit.env != env) {
                hits.push(CachedPatternHit {
                    node: src_id,
                    span: src_span,
                    env,
                });
            }
        });
        self.scratch.rollback_to(mark);
    }

    fn match_call_candidates(
        &mut self,
        pat: &CompiledPattern,
        pat_target: AstNodeId,
        trie_node: &CallTrieNode,
        min_args: usize,
        has_arg_ellipsis: bool,
        hits: &mut Vec<CachedPatternHit>,
    ) {
        let bucket_idx = self.index.call_bucket(trie_node.bucket);
        let check_arity = |this: &Self, call_id: AstNodeId| -> bool {
            let sk = this.ast.child_ids(call_id);
            if sk.is_empty() {
                return false;
            }
            let arg_count = sk.len() - 1;
            arg_count >= min_args && (has_arg_ellipsis || arg_count == min_args)
        };

        if trie_node.kw_slots.is_empty() {
            for &src_id in &bucket_idx.all {
                if !self.tick() {
                    break;
                }
                if !check_arity(self, src_id) {
                    continue;
                }
                self.try_candidate(pat, pat_target, src_id, hits);
                if self.aborted() {
                    break;
                }
            }
            return;
        }

        if !trie_node.overflow_kw_tokens.is_empty() {
            for &src_id in &bucket_idx.all {
                if !self.tick() {
                    break;
                }
                if !check_arity(self, src_id) {
                    continue;
                }
                let args = &self.ast.child_ids(src_id)[1..];
                if !call_has_exact_keywords(
                    self.ast,
                    self.plan,
                    args,
                    &trie_node.overflow_kw_tokens,
                ) {
                    continue;
                }
                self.try_candidate(pat, pat_target, src_id, hits);
                if self.aborted() {
                    break;
                }
            }
            return;
        }

        // Shared keyword trie dispatch: pick the smallest tracked keyword list and check
        // all remaining required keywords via a single bitwise AND.
        let Some(best_list) = trie_node
            .kw_slots
            .iter()
            .filter_map(|&s| bucket_idx.by_kw.get(s as usize))
            .min_by_key(|list| list.len())
        else {
            return;
        };
        let req_mask = trie_node.kw_mask;
        for &(src_id, call_kw_mask) in best_list {
            if !self.tick() {
                break;
            }
            if (call_kw_mask & req_mask) != req_mask || !check_arity(self, src_id) {
                continue;
            }
            self.try_candidate(pat, pat_target, src_id, hits);
            if self.aborted() {
                break;
            }
        }
    }

    /// Whether `id` may match the name `token`: it is written so, `f<T>` being an `f`, or it
    /// may stand for an import of that name.
    fn may_be_named(&self, id: AstNodeId, token: u32) -> bool {
        let text = self.ast.node_text(id);
        self.plan.token_id(text) == Some(token)
            || is_template_name(self.ast, text)
                && self.plan.token_id(template_base(text)) == Some(token)
            || self.ast.names.has(id)
    }

    fn match_compiled_pattern(&mut self, pid: PatternId) -> Vec<CachedPatternHit> {
        let pat = &self.plan.patterns[pid.0 as usize];
        if pat.root_children.is_empty() {
            return Vec::new();
        }

        let mut hits = Vec::new();
        self.scratch.reset(pat.slot_count as usize);

        match &pat.dispatch {
            DispatchSpec::Call {
                trie_node,
                min_args,
                has_arg_ellipsis,
            } => {
                let pat_target = pat.single_target.expect("Call dispatch has single target");
                let node = &self.plan.call_trie[trie_node.0 as usize];
                self.match_call_candidates(
                    pat,
                    pat_target,
                    node,
                    *min_args,
                    *has_arg_ellipsis,
                    &mut hits,
                );
            }
            DispatchSpec::Node {
                kind_bucket,
                root_ident,
                root_op,
            } => {
                let pat_target = pat.single_target.expect("Node dispatch has single target");
                let candidates = &self.index.by_kind[*kind_bucket as usize];
                for &src_id in candidates {
                    if !self.tick() {
                        break;
                    }
                    if let Some(req_tok) = *root_ident
                        && !self.may_be_named(src_id, req_tok)
                    {
                        continue;
                    }
                    if let Some(op) = root_op.as_deref()
                        && self.ast.op_text(src_id) != op
                    {
                        continue;
                    }
                    self.try_candidate(pat, pat_target, src_id, &mut hits);
                    if self.aborted() {
                        break;
                    }
                }
            }
            DispatchSpec::AnyMatchable => {
                let pat_target = pat
                    .single_target
                    .expect("AnyMatchable dispatch has single target");
                // A Go declaration matches one, or a line of its group.
                let only_declared = is_go_declaration(&pat.ast, pat_target);
                let is_declaration = |id| self.ast.node(id).kind == AstNodeKind::Declaration;
                for &src_id in &self.index.all_matchable {
                    if only_declared
                        && !is_declaration(src_id)
                        && !self.ast.node(src_id).parent.is_some_and(is_declaration)
                    {
                        continue;
                    }
                    if !self.tick() {
                        break;
                    }
                    self.try_candidate(pat, pat_target, src_id, &mut hits);
                    if self.aborted() {
                        break;
                    }
                }
            }
            DispatchSpec::MultiStmt { first_stmt_kind } => {
                let mut stmt_memo: FxHashSet<StmtMemoKey> = FxHashSet::default();
                let mut seen_out: FxHashSet<(u32, SlotEnv)> = FxHashSet::default();
                let root_children = &pat.root_children;

                'blocks: for &block_id in &self.index.blocks {
                    if !self.tick() {
                        break;
                    }
                    let src_stmts = self.ast.child_ids(block_id);
                    for start_si in 0..src_stmts.len() {
                        if self.aborted() {
                            break 'blocks;
                        }
                        let first_src = src_stmts[start_si];
                        if let Some(req_kind) = *first_stmt_kind
                            && ast_kind_index(self.ast.node(first_src).kind)
                                != ast_kind_index(req_kind)
                            // A Go `var` holds assignments.
                            && !(req_kind == AstNodeKind::Assign
                                && pat.ast.language == LanguageId::Go
                                && self.ast.node(first_src).kind == AstNodeKind::Declaration)
                        {
                            continue;
                        }
                        let start_byte = self.ast.node(first_src).span.start;
                        stmt_memo.clear();
                        seen_out.clear();
                        let mark = self.scratch.mark();
                        self.match_stmt_sequence(
                            pat,
                            root_children,
                            0,
                            block_id,
                            src_stmts,
                            start_si,
                            None,
                            false,
                            &mut stmt_memo,
                            &mut |this, end_byte| {
                                let snap = this.scratch.snapshot();
                                if seen_out.insert((end_byte, snap.clone())) {
                                    hits.push(CachedPatternHit {
                                        node: first_src,
                                        span: ByteSpan::new(start_byte, end_byte),
                                        env: snap,
                                    });
                                }
                            },
                        );
                        self.scratch.rollback_to(mark);
                        if self.aborted() {
                            break 'blocks;
                        }
                    }
                }
            }
        }

        hits
    }

    fn match_node(
        &mut self,
        pat: &CompiledPattern,
        pat_id: AstNodeId,
        src_id: AstNodeId,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        if let Some(shape) = align_loose(&pat.ast, pat_id, self.ast, src_id) {
            match shape {
                Shape::Steps(steps) => self.run_steps(pat, &steps, cont),
                Shape::Any(alternatives) => {
                    for steps in alternatives {
                        self.run_steps(pat, &steps, cont);
                    }
                }
                // A loose comparison names its steps or fails.
                Shape::Mismatch | Shape::Exact => {}
            }
            return;
        }

        for filled in imported_matches(&pat.ast, pat_id, self.ast, src_id, &pat.template_holes) {
            let before = self.scratch.doubts.len();
            self.scratch.doubts.extend(filled.doubt);
            self.bind_filled(pat, &filled.holes, cont);
            self.scratch.doubts.truncate(before);
        }
        self.match_plain(pat, pat_id, src_id, cont)
    }

    fn bind_filled(
        &mut self,
        pat: &CompiledPattern,
        filled: &[(u32, Binding)],
        cont: &mut dyn FnMut(&mut Self),
    ) {
        let Some((&(hole, bound), rest)) = filled.split_first() else {
            cont(self);
            return;
        };
        if let Some(&slot) = pat.hole_to_slot.get(hole as usize)
            && slot != u16::MAX
        {
            self.bind_slot(slot, bound, &mut |this| this.bind_filled(pat, rest, cont));
        }
    }

    fn match_plain(
        &mut self,
        pat: &CompiledPattern,
        pat_id: AstNodeId,
        src_id: AstNodeId,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        if !self.tick() {
            return;
        }

        let pnode = pat.ast.node(pat_id);
        let snode = self.ast.node(src_id);

        // Unwrap ExprStmt when comparing statements inside a sequence/block.
        if pnode.kind == AstNodeKind::ExprStmt && snode.kind == AstNodeKind::ExprStmt {
            let pk = pat.ast.child_ids(pat_id);
            let sk = self.ast.child_ids(src_id);
            if pk.len() == 1 && sk.len() == 1 {
                self.match_node(pat, pk[0], sk[0], cont);
                return;
            }
        }

        if is_ellipsis_literal(&pat.ast, pat_id) {
            cont(self);
            return;
        }

        if let AstNodeKind::Hole { kind, index } = pnode.kind {
            if is_placeholder(self.ast, src_id) {
                return;
            }
            match kind {
                HoleKind::Metavariable => {
                    let slot = match pat.hole_to_slot.get(index as usize).copied() {
                        Some(s) if s != u16::MAX => s,
                        _ => return,
                    };
                    if let Some(bind_target) = metavariable_target(self.ast, src_id) {
                        self.bind_slot(slot, Binding::node(bind_target), cont);
                    }
                }
                HoleKind::Ellipsis | HoleKind::StatementEllipsis => {
                    cont(self);
                }
                HoleKind::StringContent => {
                    let slot = match pat.hole_to_slot.get(index as usize).copied() {
                        Some(s) if s != u16::MAX => s,
                        _ => return,
                    };
                    if !string_content_matches(&pat.ast, pat_id, self.ast, src_id) {
                        return;
                    }
                    self.bind_slot(slot, Binding::content(src_id), cont);
                }
                HoleKind::ParameterEllipsis | HoleKind::ArgumentEllipsis => {}
            }
            return;
        }

        if snode.kind == AstNodeKind::FormatString && is_fstring_wildcard(&pat.ast, pat_id) {
            cont(self);
            return;
        }

        if wildcard_container_matches(&pat.ast, pat_id, self.ast, src_id) {
            cont(self);
            return;
        }

        let compat = (is_call_node(pnode.kind) && is_call_node(snode.kind))
            || (is_decl_node(pnode.kind) && is_decl_node(snode.kind));
        if (pnode.kind != snode.kind && !compat)
            || !details_agree(&pat.ast, pat_id, self.ast, src_id)
        {
            return;
        }

        if !keywords_allow(&pat.ast, pat_id, self.ast, src_id) {
            return;
        }

        match pnode.kind {
            AstNodeKind::Identifier => {
                if identifiers_match(&pat.ast, pat_id, self.ast, src_id, &pat.template_holes) {
                    cont(self);
                }
            }
            AstNodeKind::Literal => {
                if literal_nodes_match(&pat.ast, pat_id, self.ast, src_id) {
                    cont(self);
                }
            }
            AstNodeKind::Operator => {
                if operators_equal(pat.ast.node_text(pat_id), self.ast.node_text(src_id)) {
                    cont(self);
                }
            }
            AstNodeKind::BinaryOp
            | AstNodeKind::UnaryOp
            | AstNodeKind::BoolOp
            | AstNodeKind::AugAssign
            | AstNodeKind::Attribute => {
                if pat.ast.op_text(pat_id) != self.ast.op_text(src_id) {
                    return;
                }
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                let mut matched = false;
                self.match_exact_children(pat, pk, sk, 0, &mut |this| {
                    matched = true;
                    cont(this);
                });
                if !matched {
                    for shorter in shorter_chains(&pat.ast, pat_id, self.ast, src_id) {
                        let sk = self.ast.child_ids(shorter);
                        self.match_exact_children(pat, pk, sk, 0, &mut |this| {
                            matched = true;
                            cont(this);
                        });
                        if matched {
                            break;
                        }
                    }
                }
            }
            AstNodeKind::Block => {
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                let mut stmt_memo: FxHashSet<StmtMemoKey> = FxHashSet::default();
                self.match_stmt_sequence(
                    pat,
                    pk,
                    0,
                    src_id,
                    sk,
                    0,
                    None,
                    !has_statement_gap(&pat.ast, pat_id),
                    &mut stmt_memo,
                    &mut |this, _end_byte| {
                        cont(this);
                    },
                );
            }
            AstNodeKind::Module => {}
            _ => {
                let ast = self.ast;
                match align(&pat.ast, pat_id, ast, src_id) {
                    Shape::Mismatch => {}
                    Shape::Exact => {
                        let pk = pat.ast.child_ids(pat_id);
                        let sk = ast.child_ids(src_id);
                        self.match_exact_children(pat, pk, sk, 0, cont);
                    }
                    Shape::Steps(steps) => self.run_steps(pat, &steps, cont),
                    Shape::Any(alternatives) => {
                        for steps in alternatives {
                            self.run_steps(pat, &steps, cont);
                        }
                    }
                }
            }
        }
    }

    fn run_steps(
        &mut self,
        pat: &CompiledPattern,
        steps: &[Step<'_>],
        cont: &mut dyn FnMut(&mut Self),
    ) {
        let Some((step, rest)) = steps.split_first() else {
            cont(self);
            return;
        };
        let mut next = |this: &mut Self| {
            if !this.aborted() {
                this.run_steps(pat, rest, cont);
            }
        };
        match step {
            Step::Node(p, s) => self.match_node(pat, *p, *s, &mut next),
            Step::Name(p, s) => self.match_plain(pat, *p, *s, &mut next),
            Step::Statements {
                pattern,
                source,
                within,
                exact,
            } => {
                let mut stmt_memo: FxHashSet<StmtMemoKey> = FxHashSet::default();
                self.match_stmt_sequence(
                    pat,
                    pattern,
                    0,
                    *within,
                    source,
                    0,
                    None,
                    *exact,
                    &mut stmt_memo,
                    &mut |this, _end_byte| next(this),
                );
            }
            Step::Arguments(args, sources) => {
                let mut memo = FxHashSet::default();
                self.match_arguments(pat, args, sources, &mut memo, &mut next);
            }
            Step::Body(block, statement) => {
                let mut stmt_memo: FxHashSet<StmtMemoKey> = FxHashSet::default();
                self.match_stmt_sequence(
                    pat,
                    pat.ast.child_ids(*block),
                    0,
                    *statement,
                    std::slice::from_ref(statement),
                    0,
                    None,
                    !has_statement_gap(&pat.ast, *block),
                    &mut stmt_memo,
                    &mut |this, _end_byte| next(this),
                );
            }
            Step::List {
                keyed,
                ordered,
                sources,
                gap,
                open,
            } => self.match_list(pat, keyed, ordered, sources, *gap, *open, &mut next),
        }
    }

    /// Gives every `keyed` pattern its own source, then matches `ordered` against the rest.
    #[allow(clippy::too_many_arguments)]
    fn match_list(
        &mut self,
        pat: &CompiledPattern,
        keyed: &[AstNodeId],
        ordered: &[AstNodeId],
        sources: &[AstNodeId],
        gap: Gap,
        open: bool,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        let Some((&first, more)) = keyed.split_first() else {
            self.run_seq_with_ellipsis(pat, ordered, sources, gap, open, cont);
            return;
        };
        for (taken, &source) in sources.iter().enumerate() {
            if !self.tick() {
                return;
            }
            self.match_node(pat, first, source, &mut |this| {
                let mut left = sources.to_vec();
                left.remove(taken);
                this.match_list(pat, more, ordered, &left, gap, open, cont);
            });
        }
    }

    /// Takes the rule's arguments in turn, each from what the call has left. `memo` holds the
    /// states already tried, so several ellipses do not multiply each other.
    fn match_arguments(
        &mut self,
        pat: &CompiledPattern,
        args: &[AstNodeId],
        left: &[AstNodeId],
        memo: &mut FxHashSet<(usize, Vec<AstNodeId>, SlotEnv)>,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        if !self.tick() {
            return;
        }
        let Some((&first, more)) = args.split_first() else {
            if left.is_empty() {
                cont(self);
            }
            return;
        };
        if !memo.insert((args.len(), left.to_vec(), self.scratch.snapshot())) {
            return;
        }
        if is_gap(&pat.ast, first, Gap::Arguments) {
            // A last `...` takes whatever is left.
            if more.is_empty() {
                cont(self);
                return;
            }
            for taken in 0..=left.len() {
                if self.aborted() {
                    return;
                }
                self.match_arguments(pat, more, &left[taken..], memo, cont);
            }
            return;
        }
        // A positional argument can only take the first one left.
        let choices = if pat.ast.node(first).kind == AstNodeKind::KeywordArg {
            left.len()
        } else {
            left.len().min(1)
        };
        for taken in 0..choices {
            if self.aborted() {
                return;
            }
            self.match_node(pat, first, left[taken], &mut |this| {
                let mut rest = left.to_vec();
                rest.remove(taken);
                this.match_arguments(pat, more, &rest, memo, cont);
            });
        }
    }

    /// Runs `cont` with `slot` bound to `bound`, if that agrees with any earlier binding.
    fn bind_slot(&mut self, slot: u16, bound: Binding, cont: &mut dyn FnMut(&mut Self)) {
        if let Some(existing) = self.scratch.slots[slot as usize] {
            let before = self.scratch.doubts.len();
            if agree(self.ast, existing, bound, &mut self.scratch.doubts) {
                cont(self);
            }
            self.scratch.doubts.truncate(before);
        } else {
            let mark = self.scratch.mark();
            self.scratch.slots[slot as usize] = Some(bound);
            self.scratch.rollback.push(slot);
            cont(self);
            self.scratch.rollback_to(mark);
        }
    }

    fn match_exact_children(
        &mut self,
        pat: &CompiledPattern,
        pk: &[AstNodeId],
        sk: &[AstNodeId],
        idx: usize,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        if pk.len() != sk.len() {
            return;
        }
        if idx == pk.len() {
            cont(self);
            return;
        }
        self.match_node(pat, pk[idx], sk[idx], &mut |this| {
            if !this.aborted() {
                this.match_exact_children(pat, pk, sk, idx + 1, cont);
            }
        });
    }

    fn run_seq_with_ellipsis(
        &mut self,
        pat: &CompiledPattern,
        pk: &[AstNodeId],
        sk: &[AstNodeId],
        gap: Gap,
        open: bool,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        // Neither `...` nor a text of an f-string takes exactly one source.
        let is_wide = |&p: &AstNodeId| is_gap(&pat.ast, p, gap) || is_text_hole(&pat.ast, p);
        if !pk.iter().any(is_wide) && !open {
            if !self.tick() {
                return;
            }
            self.match_exact_children(pat, pk, sk, 0, cont);
            return;
        }
        let mut memo: FxHashSet<ArgMemoKey> = FxHashSet::default();
        self.match_seq_with_ellipsis(pat, pk, 0, sk, 0, gap, open, &mut memo, cont);
    }

    #[allow(clippy::too_many_arguments)]
    fn match_seq_with_ellipsis(
        &mut self,
        pat: &CompiledPattern,
        pk: &[AstNodeId],
        p_pos: usize,
        sk: &[AstNodeId],
        mut s_pos: usize,
        gap: Gap,
        open: bool,
        memo: &mut FxHashSet<ArgMemoKey>,
        cont: &mut dyn FnMut(&mut Self),
    ) {
        // An element that `...` skips is the next turn of this loop and not a call, since a list
        // can be as long as its file.
        loop {
            if !self.tick() {
                return;
            }
            if p_pos == pk.len() {
                if s_pos == sk.len() || open {
                    cont(self);
                }
                return;
            }

            // Memoize `(p_pos, s_pos, live_bindings)` to eliminate exponential ellipsis backtracking
            // while preserving distinct valid binding environments.
            let key = ArgMemoKey {
                p_pos: p_pos as u32,
                s_pos: s_pos as u32,
                slots: self.scratch.snapshot(),
            };
            if !memo.insert(key) {
                return;
            }

            let first_p = pk[p_pos];
            if is_gap(&pat.ast, first_p, gap) {
                // Match 0 elements.
                self.match_seq_with_ellipsis(pat, pk, p_pos + 1, sk, s_pos, gap, open, memo, cont);
                // Or consume 1 element and keep ellipsis active.
                if s_pos == sk.len() || self.aborted() {
                    return;
                }
                s_pos += 1;
                continue;
            }

            if s_pos == sk.len() {
                return;
            }
            let end = s_pos + sources_taken(&pat.ast, first_p, self.ast, &sk[s_pos..]);
            for &source in &sk[s_pos..end] {
                self.match_node(pat, first_p, source, &mut |this| {
                    if !this.aborted() {
                        this.match_seq_with_ellipsis(
                            pat,
                            pk,
                            p_pos + 1,
                            sk,
                            end,
                            gap,
                            open,
                            memo,
                            cont,
                        );
                    }
                });
            }
            return;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_stmt_sequence(
        &mut self,
        pat: &CompiledPattern,
        pat_stmts: &[AstNodeId],
        p_pos: usize,
        block_id: AstNodeId,
        src_stmts: &[AstNodeId],
        mut s_pos: usize,
        mut last_end: Option<u32>,
        require_exact_end: bool,
        memo: &mut FxHashSet<StmtMemoKey>,
        cont: &mut dyn FnMut(&mut Self, u32),
    ) {
        // A statement that `...` skips is the next turn of this loop and not a call, since a
        // function can be as long as its file.
        loop {
            if !self.tick() {
                return;
            }

            if p_pos == pat_stmts.len() {
                if require_exact_end && s_pos < src_stmts.len() {
                    return;
                }
                let end = last_end.unwrap_or(0);
                cont(self, end);
                return;
            }

            // Normalize `last_end` to `None` when a non-ellipsis statement follows (since `last_end`
            // will be overwritten before any result is emitted).
            let keep_last_end = pat_stmts[p_pos..].iter().all(|&id| {
                matches!(
                    pat.ast.node(id).kind,
                    AstNodeKind::Hole {
                        kind: HoleKind::StatementEllipsis,
                        ..
                    }
                )
            });
            let memo_key = StmtMemoKey {
                block_id: block_id.0,
                p_pos: p_pos as u32,
                s_pos: s_pos as u32,
                last_end: if keep_last_end { last_end } else { None },
                require_exact_end,
                slots: self.scratch.snapshot(),
            };
            if !memo.insert(memo_key) {
                return;
            }

            let first_p = pat_stmts[p_pos];
            let is_ellipsis = matches!(
                pat.ast.node(first_p).kind,
                AstNodeKind::Hole {
                    kind: HoleKind::StatementEllipsis,
                    ..
                }
            );

            if is_ellipsis {
                // Trailing ellipsis matches remaining statements in this block.
                if p_pos + 1 == pat_stmts.len() {
                    let end = src_stmts[s_pos..]
                        .last()
                        .map(|&id| self.ast.node(id).span.end)
                        .or(last_end)
                        .unwrap_or(0);
                    cont(self, end);
                    return;
                }

                // Option 1: match 0 statements here.
                self.match_stmt_sequence(
                    pat,
                    pat_stmts,
                    p_pos + 1,
                    block_id,
                    src_stmts,
                    s_pos,
                    last_end,
                    require_exact_end,
                    memo,
                    cont,
                );
                if s_pos < src_stmts.len() && !self.aborted() {
                    let stmt_id = src_stmts[s_pos];
                    let stmt_end = self.ast.node(stmt_id).span.end;
                    // Option 2: descend into nested blocks inside `stmt_id` (downward-only!).
                    let mut inner_blocks = Vec::new();
                    self.collect_descendant_blocks(stmt_id, &mut inner_blocks);
                    if self.aborted() {
                        return;
                    }
                    for inner_block in inner_blocks {
                        if self.aborted() {
                            break;
                        }
                        let inner_stmts = self.ast.child_ids(inner_block);
                        if !inner_stmts.is_empty() {
                            self.match_stmt_sequence(
                                pat,
                                pat_stmts,
                                p_pos,
                                inner_block,
                                inner_stmts,
                                0,
                                last_end,
                                require_exact_end,
                                memo,
                                cont,
                            );
                        }
                    }
                    // Option 3: skip `stmt_id` and stay at this block level.
                    if !self.aborted() {
                        (s_pos, last_end) = (s_pos + 1, Some(stmt_end));
                        continue;
                    }
                }
                return;
            }

            if s_pos >= src_stmts.len() {
                return;
            }
            let stmt_id = src_stmts[s_pos];
            let stmt_end = self.ast.node(stmt_id).span.end;
            let mut next = |this: &mut Self| {
                if !this.aborted() {
                    this.match_stmt_sequence(
                        pat,
                        pat_stmts,
                        p_pos + 1,
                        block_id,
                        src_stmts,
                        s_pos + 1,
                        Some(stmt_end),
                        require_exact_end,
                        memo,
                        cont,
                    );
                }
            };
            self.match_node(pat, first_p, stmt_id, &mut next);
            for (p, s) in statement_alternatives(&pat.ast, first_p, self.ast, stmt_id) {
                self.match_node(pat, p, s, &mut next);
            }
            return;
        }
    }

    /// Collects descendant `Block` nodes strictly inside `root_stmt` (never escaping upward).
    fn collect_descendant_blocks(&mut self, node_id: AstNodeId, out: &mut Vec<AstNodeId>) {
        for &child in self.ast.child_ids(node_id) {
            if !self.tick() {
                return;
            }
            if is_loop_else(self.ast, child) {
                continue;
            }
            if self.ast.node(child).kind == AstNodeKind::Block {
                out.push(child);
            } else {
                self.collect_descendant_blocks(child, out);
            }
        }
    }
}

/// Overflow-only fallback when a single callee bucket tracks > 64 distinct required keywords.
fn call_has_exact_keywords(
    ast: &NormalizedAst,
    plan: &CompiledPlan,
    args: &[AstNodeId],
    required: &[u32],
) -> bool {
    'req: for &req_tok in required {
        for &arg in args {
            if ast.node(arg).kind == AstNodeKind::KeywordArg
                && let Some(&kname) = ast.child_ids(arg).first()
                && ast.node(kname).kind == AstNodeKind::Identifier
                && plan.token_id(ast.node_text(kname)) == Some(req_tok)
            {
                continue 'req;
            }
        }
        return false;
    }
    true
}

#[inline]
fn sort_hits_by_range(hits: &mut [MatchHit]) {
    if hits.len() > 1 {
        hits.sort_unstable_by_key(MatchHit::range);
    }
}

#[inline]
/// Keeps the hits that share code with one of `others`.
fn retain_overlapping(hits: &mut Vec<MatchHit>, others: &[MatchHit]) {
    let mut covered: Vec<ByteSpan> = others.iter().map(MatchHit::range).collect();
    covered.sort_unstable();
    covered.dedup_by(|next, last| {
        let is_joined = next.start <= last.end;
        if is_joined {
            last.end = last.end.max(next.end);
        }
        is_joined
    });
    hits.retain(|hit| {
        let at = covered.partition_point(|part| part.end < hit.range().start);
        covered
            .get(at)
            .is_some_and(|part| part.start <= hit.range().end)
    });
}

fn remap_hit(h: MatchHit, remap: &[u16], target_slots: usize) -> MatchHit {
    if target_slots == 0 && h.env.slots.is_empty() {
        return h;
    }
    MatchHit {
        env: remap_env(&h.env, remap, target_slots),
        ..h
    }
}

#[inline]
fn remap_cached_hit(ch: &CachedPatternHit, remap: &[u16], target_slots: usize) -> MatchHit {
    MatchHit {
        node: ch.node,
        span: ch.span,
        focus: None,
        surrounds: false,
        env: remap_env(&ch.env, remap, target_slots),
    }
}

#[inline]
fn remap_env(env: &SlotEnv, remap: &[u16], target_slots: usize) -> SlotEnv {
    let mut slots = vec![None; target_slots];
    for (src_i, &dst_i) in remap.iter().enumerate() {
        if let Some(Some(nid)) = env.slots.get(src_i) {
            slots[dst_i as usize] = Some(*nid);
        }
    }
    SlotEnv {
        slots: slots.into_boxed_slice(),
        doubts: env.doubts.clone(),
    }
}

fn sorted(mut doubts: Vec<Doubt>) -> Box<[Doubt]> {
    doubts.sort_unstable();
    doubts.dedup();
    doubts.into()
}

#[inline]
fn merge_slots(ast: &NormalizedAst, a: &SlotEnv, b: &SlotEnv) -> Option<SlotEnv> {
    let mut doubts = [&*a.doubts, &*b.doubts].concat();
    if !slots_agree(ast, &a.slots, &b.slots, &mut doubts) {
        return None;
    }
    let len = a.slots.len().max(b.slots.len());
    let slot = |env: &SlotEnv, at: usize| env.slots.get(at).copied().flatten();
    Some(SlotEnv {
        slots: (0..len).map(|at| slot(a, at).or(slot(b, at))).collect(),
        doubts: sorted(doubts),
    })
}

/// Whether a match that binds `env` is excluded by one that binds `neg`. What only may be excluded
/// stays, unless the match itself takes the same for granted.
fn excludes(ast: &NormalizedAst, neg: &SlotEnv, env: &SlotEnv, surely: bool) -> bool {
    let mut doubts = neg.doubts.to_vec();
    let is_known = |&doubt: &Doubt| is_doubted(ast, &env.doubts, doubt);
    slots_agree(ast, &env.slots, &neg.slots, &mut doubts) && (surely || doubts.iter().all(is_known))
}

/// Whether the slots that both have agree, perhaps with more `doubts`.
fn slots_agree(
    ast: &NormalizedAst,
    a: &[Option<Binding>],
    b: &[Option<Binding>],
    doubts: &mut Vec<Doubt>,
) -> bool {
    a.iter().zip(b).all(|slots| match slots {
        (Some(a), Some(b)) => agree(ast, *a, *b, doubts),
        _ => true,
    })
}

#[inline]
fn operators_equal(a: &str, b: &str) -> bool {
    op_words(a).eq(op_words(b))
}

fn children_equal(
    ast: &NormalizedAst,
    a: AstNodeId,
    b: AstNodeId,
    doubts: &mut Vec<Doubt>,
) -> bool {
    let (ca, cb) = (ast.child_ids(a), ast.child_ids(b));
    let mut pairs = ca.iter().zip(cb);
    ca.len() == cb.len() && pairs.all(|(&x, &y)| nodes_equal(ast, x, y, doubts))
}

/// Whether two bindings of one metavariable agree, perhaps with more `doubts`.
fn agree(ast: &NormalizedAst, a: Binding, b: Binding, doubts: &mut Vec<Doubt>) -> bool {
    match bindings_equal(ast, a, b) {
        Some(same) => holds(ast, same, a.node, b.node, doubts),
        None => nodes_equal(ast, a.node, b.node, doubts),
    }
}

/// Whether two parts of the code that are the `same` may count as that, perhaps with more
/// `doubts`.
fn holds(
    ast: &NormalizedAst,
    same: Same,
    a: AstNodeId,
    b: AstNodeId,
    doubts: &mut Vec<Doubt>,
) -> bool {
    if same == Same::Perhaps {
        doubts.extend(doubts_between(ast, a, b));
    }
    same != Same::No
}

/// Structural subtree equality ignoring whitespace, comments, spans, and parent pointers. Names
/// inside that only may be the same are added to `doubts`.
fn nodes_equal(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId, doubts: &mut Vec<Doubt>) -> bool {
    if a == b {
        return true;
    }
    let imported = same_import(ast, a, b);
    if imported == Same::Yes {
        return true;
    }
    // `a` and `a` are the same, whatever the name stands for.
    let known = doubts.len();
    if written_equal(ast, a, b, doubts) {
        return true;
    }
    doubts.truncate(known);
    holds(ast, imported, a, b, doubts)
}

fn written_equal(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId, doubts: &mut Vec<Doubt>) -> bool {
    let na = ast.node(a);
    let nb = ast.node(b);
    if na.kind != nb.kind || na.detail != nb.detail {
        return false;
    }
    match na.kind {
        AstNodeKind::Identifier => ast.node_text(a) == ast.node_text(b),
        AstNodeKind::Literal => literal_equal(ast.language, ast.node_text(a), ast.node_text(b)),
        AstNodeKind::Operator => operators_equal(ast.node_text(a), ast.node_text(b)),
        AstNodeKind::BinaryOp
        | AstNodeKind::UnaryOp
        | AstNodeKind::BoolOp
        | AstNodeKind::AugAssign
        | AstNodeKind::Attribute
            if ast.op_text(a) != ast.op_text(b) =>
        {
            false
        }
        AstNodeKind::Slice
        | AstNodeKind::Yield
        | AstNodeKind::Comprehension
        | AstNodeKind::FormatString
        | AstNodeKind::FormatInterpolation
            if written_around_children(ast, a) != written_around_children(ast, b) =>
        {
            false
        }
        _ => children_equal(ast, a, b, doubts),
    }
}

/// Executes compiled optimized rule matching against `ast`, optionally restricted to `mode_filter`.
pub(crate) fn match_file_opt_with_mode(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
    mode_filter: Option<RuleMode>,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> FileMatchOutput {
    let mut output = FileMatchOutput::default();
    if rules.rule_count() == 0 {
        return output;
    }

    let root_span = ast.node(ast.root).span;
    if cancel.is_some_and(|c| c.load(AtomicOrdering::Relaxed)) {
        output.cancelled = true;
        return output;
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        output.timed_out = true;
        if let Some(first_meta) = rules.rules().first() {
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(first_meta.id),
            ));
        }
        return output;
    }

    let plan = rules.plan();
    let index = FileIndex::build(ast, plan, deadline, cancel);
    if index.cancelled {
        output.cancelled = true;
        return output;
    }
    if index.timed_out {
        output.timed_out = true;
        if let Some(first_meta) = rules.rules().first() {
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(first_meta.id),
            ));
        }
        return output;
    }

    let mut pattern_cache: Vec<Option<Vec<CachedPatternHit>>> = vec![None; plan.patterns.len()];
    let mut scratch = SlotScratch::new();
    let mut seen: FxHashSet<(RuleId, ByteSpan)> = FxHashSet::default();
    let mut seen_specs: FxHashSet<RawSpecMatch> = FxHashSet::default();

    for (meta, compiled_plan) in rules.rules().iter().zip(plan.rules.iter()) {
        if cancel.is_some_and(|c| c.load(AtomicOrdering::Relaxed)) {
            output.cancelled = true;
            return output;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            output.timed_out = true;
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(meta.id),
            ));
            return output;
        }
        if !meta.languages.contains(&ast.language) {
            continue;
        }
        if let Some(filter) = mode_filter
            && meta.mode != filter
        {
            continue;
        }

        let mut matcher = OptRuleMatcher::new(
            ast,
            plan,
            &index,
            &mut pattern_cache,
            &mut scratch,
            limits.max_states,
            deadline,
            cancel,
        );

        match compiled_plan {
            CompiledRulePlan::Search { formula } => {
                let hits = matcher.eval_formula(formula, false);
                if matcher.cancelled {
                    output.cancelled = true;
                    return output;
                }
                for hit in hits {
                    let report_span = hit.range();
                    if seen.insert((meta.id, report_span)) {
                        output.findings.push(StructuralMatch {
                            rule_id: meta.id,
                            file: file_id,
                            span: report_span,
                        });
                    }
                }
            }
            CompiledRulePlan::Taint {
                sources,
                sanitizers,
                sinks,
                indirect_hints,
            } => {
                let from = output.raw_taint_specs.len();
                for clause in sources.iter().chain(sanitizers.iter()).chain(sinks.iter()) {
                    let surely = clause.kind == TaintClauseKind::Sanitizer;
                    let hits = matcher.eval_formula(&clause.formula, surely);
                    if matcher.cancelled {
                        output.cancelled = true;
                        return output;
                    }
                    for hit in hits {
                        let report_span = hit.range();
                        let captured = || hit.env.slots.iter().flatten().map(|bound| bound.node);
                        let spec = RawSpecMatch {
                            rule_id: meta.id,
                            role: clause.kind,
                            exact: clause.exact,
                            ast_node: if clause.exact {
                                matched_declarator(ast, hit.node, captured())
                            } else {
                                hit.node
                            },
                            match_span: hit.span,
                            focus: hit.clause_focus(ast, clause.kind, captured()),
                            report_span,
                        };
                        if seen_specs.insert(spec) {
                            output.raw_taint_specs.push(spec);
                        }
                    }
                    if matcher.timed_out || matcher.budget_exceeded {
                        break;
                    }
                }
                drop_shorter_sinks(ast, &mut output.raw_taint_specs, from);
                if !matcher.timed_out && !matcher.budget_exceeded {
                    for ih in indirect_hints {
                        if ih.language != ast.language {
                            continue;
                        }
                        let mut inside_spans = Vec::new();
                        if !ih.inside_groups.is_empty() {
                            let mut first = true;
                            for &pat_id in &ih.inside_groups {
                                let cur_spans: Vec<ByteSpan> = matcher
                                    .match_compiled_pattern(pat_id)
                                    .iter()
                                    .map(|h| h.span)
                                    .collect();
                                if first {
                                    inside_spans = cur_spans;
                                    first = false;
                                } else {
                                    inside_spans.retain(|s| {
                                        cur_spans
                                            .iter()
                                            .any(|o| o.start <= s.start && s.end <= o.end)
                                    });
                                }
                            }
                        }
                        output.indirect_sink_hints.push(IndirectSinkHint {
                            rule_id: meta.id,
                            call: ih.call.clone(),
                            focus_arg_index: ih.focus_arg_index,
                            excluded_calls: ih.excluded_calls.clone(),
                            requires_inside: !ih.inside_groups.is_empty(),
                            inside_spans,
                        });
                    }
                }
            }
        }

        if matcher.timed_out {
            output.timed_out = true;
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(meta.id),
            ));
            return output;
        }
        if matcher.budget_exceeded {
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::MatchStateBudgetExceeded,
                Some(meta.id),
            ));
        }
    }

    output
}
