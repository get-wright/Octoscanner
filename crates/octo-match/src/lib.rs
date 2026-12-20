//! Rule compilation and structural matching module for Octoscanner.

mod compiler;
mod matcher;
mod yaml_util;

pub use compiler::{
    CompiledRuleMeta, CompiledRuleSet, CompiledTaintClauseMeta, RuleSource, compile_rules,
};
pub use matcher::{
    FileMatchOutput, MatchLimits, StructuralMatch, match_file, match_file_with_control,
    match_file_with_mode,
};
