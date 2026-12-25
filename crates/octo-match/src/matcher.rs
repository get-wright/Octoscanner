use crate::compiler::CompiledRuleSet;
use crate::matcher_opt::match_file_opt_with_mode;
use octo_core::{
    AstNodeId, ByteSpan, FileId, FocusTarget, IncompleteSiteKey, IndirectSinkHint, NormalizedAst,
    RawSpecMatch, RuleId, RuleMode, TaintClauseKind,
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
}

/// Whether a term with these matches is joined after the others, wherever it is written: if its
/// first match may only lie around others. The order of the matches is that of Semgrep and OpenGrep,
/// described under "Ranges" as well.
pub(crate) fn is_joined_late<Env>(hits: &[MatchHit<Env>]) -> bool {
    hits.first().is_some_and(|hit| hit.surrounds)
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

    /// The focus that this match has as a source, sink or sanitizer, where `bound` is what its
    /// metavariables stand for. Where a metavariable stands for all the code of a sink, as `$Y` does
    /// with `pattern: $Y`, that code is the sink as if the rule focused on it, not a call around it.
    /// Only a sink: a focused source also picks out the declaration of a parameter, so `$P` in
    /// `def f($P)` would start a trace at the parameter too.
    pub(crate) fn clause_focus(
        &self,
        ast: &NormalizedAst,
        role: TaintClauseKind,
        mut bound: impl Iterator<Item = AstNodeId>,
    ) -> Option<FocusTarget> {
        let named = || {
            let node = bound.find(|&node| ast.node(node).span == self.span)?;
            let span = self.span;
            Some(FocusTarget { node, span })
        };
        match role {
            TaintClauseKind::Sink => self.focus.or_else(named),
            _ => self.focus,
        }
    }

    /// Narrows the range to `target`. There is no match left if the two lie apart.
    pub(crate) fn focused_on(mut self, target: FocusTarget) -> Option<Self> {
        if self.range().contains(target.span) {
            self.focus = Some(target);
            self.surrounds = false;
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
