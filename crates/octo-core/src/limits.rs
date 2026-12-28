//! Default resource limits, shared by the command line, the watch engine and the crates that
//! enforce them.

/// Source file size in bytes above which a file is skipped.
pub const MAX_FILE_BYTES: u64 = 2_097_152;
/// Size in bytes above which a build file such as `compile_commands.json` is not read. This is
/// room for 100,000 entries of 5 kB each.
pub const MAX_BUILD_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Size in bytes above which a file such as `.gitignore` is not used.
pub const MAX_IGNORE_FILE_BYTES: u64 = 1024 * 1024;
/// AST nesting depth allowed during lowering.
pub const MAX_SYNTAX_DEPTH: u32 = 256;
/// Lowered AST nodes allowed per file.
pub const MAX_SYNTAX_NODES: u32 = 250_000;
/// Matcher backtracking states allowed per `(file, rule)`.
pub const MAX_MATCH_STATES: u64 = 200_000;
/// Times any basic block may be processed during the CFG fixpoint.
pub const MAX_CFG_ITERS: u32 = 100;
/// About the bytes that the taint analysis of one function may use for one rule. It is an estimate
/// from the number of entries, which is the same in every scan. For the functions that need the
/// most in large projects, it is 0.6 to 0.8 of the real bytes, and for generated ones 0.4 to 1.8.
/// With ordinary rules, none in large projects needs a tenth of this limit. With a rule that has
/// very many sources, it loses none of 10,332 findings in Prometheus, and 256 MiB would lose 102.
pub const MAX_FUNCTION_MEMORY: usize = 320 * 1024 * 1024;
/// Fixed-point rounds for cyclic or mutually recursive SCCs.
pub const MAX_SCC_ROUNDS: u32 = 16;
/// Recursive field and container taint shape depth.
pub const MAX_SHAPE_DEPTH: u32 = 8;
/// Targets joined at a polymorphic call site.
pub const MAX_POLYMORPHIC_TARGETS: u32 = 32;
/// Trace steps retained per taint origin.
pub const MAX_TRACE_HOPS: u32 = 32;
/// Length in bytes that the expression of a `metavariable-regex` may have. This and the next limit
/// bound the memory and the time that a rule can take: a longer or larger one is an error of it.
pub const MAX_REGEX_LENGTH: usize = 4096;
/// Size in bytes of one compiled expression. Counted repetitions make a short one large.
pub const MAX_REGEX_BYTES: usize = 256 * 1024;
/// What one expression may remember on one thread to be faster, in bytes. When this is full it
/// starts again or becomes slower, but its answers stay the same.
pub const MAX_REGEX_CACHE_BYTES: usize = 64 * 1024;
/// Bytes of text for which a `metavariable-regex` uses one of the [`MAX_MATCH_STATES`].
pub const REGEX_BYTES_PER_STATE: usize = 1024;
