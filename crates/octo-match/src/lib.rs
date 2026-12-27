//! Rule compilation and structural matching module for Octoscanner.

mod compiled_plan;
mod compiler;
mod matcher;
#[cfg(feature = "naive-reference")]
mod matcher_naive;
mod matcher_opt;
mod names;
mod semantics;
mod text_regex;
mod yaml_util;

pub use compiler::{
    CompiledRuleMeta, CompiledRuleSet, CompiledTaintClauseMeta, RuleSetDiff, RuleSource,
    compile_rules,
};
pub use matcher::{
    FileMatchOutput, MatchLimits, StructuralMatch, match_file, match_file_with_control,
    match_file_with_mode,
};
#[cfg(feature = "naive-reference")]
pub use matcher_naive::match_file_naive;
