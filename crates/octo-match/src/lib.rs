//! Rule compilation and structural matching module for Octoscanner.

mod compiler;
mod yaml_util;

pub use compiler::{
    CompiledRuleMeta, CompiledRuleSet, CompiledTaintClauseMeta, RuleSource, compile_rules,
};
