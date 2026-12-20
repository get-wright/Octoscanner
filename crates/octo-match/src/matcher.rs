use crate::compiler::CompiledRuleSet;
use crate::matcher_opt::match_file_opt_with_control;
use octo_core::{ByteSpan, FileId, IncompleteSiteKey, NormalizedAst, RawSpecMatch, RuleId};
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
            max_states: 200_000,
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

/// Result of matching a [`CompiledRuleSet`] against a single file's [`NormalizedAst`].
#[derive(Clone, Debug, Default)]
pub struct FileMatchOutput {
    pub findings: Vec<StructuralMatch>,
    pub raw_taint_specs: Vec<RawSpecMatch>,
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
    match_file_opt_with_control(rules, ast, file_id, limits, deadline, cancel)
}
