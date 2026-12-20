//! Rule compilation and structural matching module for Octoscanner.

mod compiled_plan;
mod compiler;
#[cfg(test)]
mod differential_tests;
mod matcher;
#[cfg(test)]
mod matcher_naive;
mod matcher_opt;
mod yaml_util;

pub use compiler::{
    CompiledRuleMeta, CompiledRuleSet, CompiledTaintClauseMeta, RuleSource, compile_rules,
};
pub use matcher::{
    FileMatchOutput, MatchLimits, StructuralMatch, match_file, match_file_with_control,
};
