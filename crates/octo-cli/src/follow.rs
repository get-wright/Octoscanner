//! Follows the imports of a project's files into its other files, and matches a file again
//! where that changes what a rule finds.
//!
//! Every file is first matched with the names its own imports show. That is the whole answer
//! for most files, and lets each one be dropped before the next is read. What a name means in
//! the project is known when all files are; only the rules that can tell the difference are then
//! run again. The others find the same either way, so no rule depends on which others there are.

use octo_core::{FileCfgs, FileId, LanguageId, PathExistenceProbe, RuleId};
use octo_lang::{
    FollowedFile, FollowedImports, GoWorkspaceMetadata, ImportFacts, ParseLimits,
    PythonIndexConfig, follow_imports, lower_file_to_cfgs, parse_and_lower_file_in_project,
};
use octo_match::{CompiledRuleSet, FileMatchOutput, MatchLimits, match_file_with_control};
use octo_taint::unanalyzed_matches;
use rustc_hash::FxHashSet;
use std::collections::BTreeSet;
use std::sync::Arc;

/// `files` are those that were parsed, with what they import.
pub(crate) fn follow_project<'a>(
    files: impl Iterator<Item = (FileId, &'a str, &'a ImportFacts)>,
    python_roots: &[String],
    go: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    compiled: &CompiledRuleSet,
    pool: Option<&rayon::ThreadPool>,
) -> FollowedImports {
    let python = PythonIndexConfig {
        explicit_roots: python_roots.to_vec(),
        ..PythonIndexConfig::default()
    };
    let rules_that_tell = |language: LanguageId, changed: &BTreeSet<&str>| {
        compiled.rules_that_tell(language, changed)
    };
    follow_imports(files, &python, go, probe, &rules_that_tell, pool)
}

/// The rules that any of `files` needs, compiled together once.
pub(crate) fn rules_to_run_again<'a>(
    compiled: &CompiledRuleSet,
    files: impl Iterator<Item = &'a FollowedFile>,
) -> CompiledRuleSet {
    let rules: FxHashSet<RuleId> = files.flat_map(|file| &file.rules).copied().collect();
    let rules: Vec<RuleId> = rules.into_iter().collect();
    compiled.subset_by_ids(&rules)
}

/// Matches a file again with the names its imports have in the project. The output holds only
/// what `followed.rules` found, out of `compiled`, and what kept the file from being read whole.
/// The file is not parsed if its words already show that none finds anything. The functions of the
/// file are only there if a taint rule found something.
pub(crate) fn match_again(
    file: FileId,
    language: LanguageId,
    text: Arc<str>,
    followed: &FollowedFile,
    compiled: &CompiledRuleSet,
    limits: &ParseLimits<'_>,
    match_limits: &MatchLimits,
) -> (Option<FileCfgs>, FileMatchOutput) {
    let names = followed.targets.names().flat_map(|name| name.split('.'));
    let in_text = text.split(|c: char| !c.is_alphanumeric() && c != '_');
    let words: FxHashSet<&str> = in_text.chain(names).collect();
    if !compiled.may_find(&followed.rules, language, &words) {
        return (None, FileMatchOutput::default());
    }
    let lowered = parse_and_lower_file_in_project(file, language, text, &followed.targets, limits);
    if lowered.cancelled || lowered.timed_out {
        let stopped = FileMatchOutput {
            incomplete: lowered.incomplete,
            cancelled: lowered.cancelled,
            timed_out: lowered.timed_out,
            ..FileMatchOutput::default()
        };
        return (None, stopped);
    }
    let mut found = match_file_with_control(
        compiled,
        &lowered.ast,
        file,
        match_limits,
        limits.deadline,
        limits.cancel,
    );
    let runs = |rule: RuleId| followed.rules.binary_search(&rule).is_ok();
    found.findings.retain(|hit| runs(hit.rule_id));
    found.raw_taint_specs.retain(|spec| runs(spec.rule_id));
    // Running out of time in another file's rule leaves this file's rules unrun as well.
    let timed_out = found.timed_out;
    found
        .incomplete
        .retain(|site| timed_out || site.rule.is_none_or(runs));
    if found.raw_taint_specs.is_empty() {
        return (None, found);
    }
    let cfgs = lower_file_to_cfgs(&lowered.ast, file);
    let lost = unanalyzed_matches(&cfgs, &lowered.ast, &found.raw_taint_specs);
    found.incomplete.extend(lost);
    (Some(cfgs), found)
}
