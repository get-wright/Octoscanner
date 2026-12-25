use crate::compiler::CompiledRuleSet;
use crate::matcher_opt::match_file_opt_with_mode;
use octo_core::{
    AstNodeId, ByteSpan, FileId, FocusTarget, IncompleteSiteKey, IndirectSinkHint, NormalizedAst,
    RawSpecMatch, RuleId, RuleMode,
};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

/// Resource limits enforced per `(file, rule)` during structural matching.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MatchLimits {
    /// Maximum backtracking/node-match steps allowed per `(file, rule)`.
    pub max_states: u64,
}

impl Default for MatchLimits {
    fn default() -> Self {
        Self {
            max_states: octo_core::limits::MAX_MATCH_STATES,
        }
    }
}

/// Raw structural match emitted by [`match_file`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct StructuralMatch {
    pub rule_id: RuleId,
    pub file: FileId,
    pub span: ByteSpan,
}

/// Code that a formula matches, with what its metavariables stand for. How the matches of several
/// formulas combine is described under "Ranges" in `docs/research/rule-compatibility-contract.md`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct MatchHit<Env> {
    pub(crate) node: AstNodeId,
    pub(crate) span: ByteSpan,
    pub(crate) focus: Option<FocusTarget>,
    pub(crate) env: Env,
    /// Whether it may only lie around other matches, as that of a `pattern-inside`, and not inside
    /// one that has a range of its own.
    pub(crate) surrounds: bool,
    /// Whether its term may be joined after the others because of it, see [`is_late`].
    pub(crate) late: bool,
}

/// Whether a term with these matches is joined after the others, wherever it is written. That is so
/// if all that is left of it only lies around others, or comes from a `pattern-either` whose first
/// alternative that matches anything does.
pub(crate) fn is_late<Env>(hits: &[MatchHit<Env>]) -> bool {
    hits.iter().all(|hit| hit.late)
}

/// The matches of a `pattern-either`, from those of its alternatives.
pub(crate) fn of_either<Env>(alternatives: Vec<Vec<MatchHit<Env>>>) -> Vec<MatchHit<Env>> {
    let first = alternatives.iter().find(|hits| !hits.is_empty());
    let late = first.is_some_and(|hits| is_late(hits));
    let mut hits: Vec<_> = alternatives.into_iter().flatten().collect();
    hits.iter_mut().for_each(|hit| hit.late |= late);
    hits
}

impl<Env> MatchHit<Env> {
    /// The code that this match reports and that other patterns are compared with.
    pub(crate) fn range(&self) -> ByteSpan {
        self.focus.map_or(self.span, |focus| focus.span)
    }

    /// Whether this match can be the smaller one of the two.
    pub(crate) fn may_lie_in(&self, around: &Self) -> bool {
        !self.surrounds || around.surrounds
    }

    /// This match as one that lies in `around`, where both together bind `env`. A focus on the same
    /// code is kept, whichever of the two has it.
    pub(crate) fn inside(&self, around: &Self, env: Env) -> Self {
        let same = around.focus.filter(|focus| focus.span == self.range());
        Self {
            focus: self.focus.or(same),
            env,
            ..*self
        }
    }

    /// Narrows the range to `target`. There is no match left if the two lie apart.
    pub(crate) fn focused_on(mut self, target: FocusTarget) -> Option<Self> {
        if self.range().contains(target.span) {
            self.focus = Some(target);
            (self.surrounds, self.late) = (false, false);
        } else if !target.span.contains(self.range()) {
            return None;
        }
        Some(self)
    }
}

/// Result of matching a [`CompiledRuleSet`] against a single file's [`NormalizedAst`].
#[derive(Clone, Debug, Default)]
pub struct FileMatchOutput {
    pub findings: Vec<StructuralMatch>,
    pub raw_taint_specs: Vec<RawSpecMatch>,
    /// Direct-call sink hints resolved against this file (including `pattern-inside` spans)
    /// for local C function-pointer bindings.
    pub indirect_sink_hints: Vec<IndirectSinkHint>,
    pub incomplete: Vec<IncompleteSiteKey>,
    pub cancelled: bool,
    pub timed_out: bool,
}

/// Runs all matching structural `search` rules in `rules` against `ast`.
///
/// Pure, thread-safe, and free of global state. Enforces `limits.max_states` per `(file, rule)`
/// and emits `IncompleteCode::MatchStateBudgetExceeded` (**Analysis degradation**) on exhaustion.
pub fn match_file(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
) -> FileMatchOutput {
    match_file_with_control(rules, ast, file_id, limits, None, None)
}

/// Runs all matching structural `search` rules with optional soft deadline and cooperative cancellation.
pub fn match_file_with_control(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> FileMatchOutput {
    match_file_with_mode(rules, ast, file_id, limits, None, deadline, cancel)
}

/// Runs rules filtered by optional `mode_filter` (used for strict ADR 0002 / ADR 0004 dual-view C matching).
pub fn match_file_with_mode(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
    mode_filter: Option<RuleMode>,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> FileMatchOutput {
    match_file_opt_with_mode(rules, ast, file_id, limits, mode_filter, deadline, cancel)
}
