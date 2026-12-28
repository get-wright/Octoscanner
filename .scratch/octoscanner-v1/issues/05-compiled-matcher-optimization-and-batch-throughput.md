# 05: Compiled matcher optimization and cold-batch throughput gate

**What to build:** High-throughput structural rule matching inside `octo-match` behind its unchanged `compile_rules` and `match_file` interface, achieving parity with or faster cold-batch wall time than pinned Semgrep on Django-scale Python repositories while staying within the 1 GiB peak RSS budget and guaranteeing zero semantic drift.

**Blocked by:** 04: Python within-function taint analysis, exactness, and collapsed traces

**Status:** ready-for-agent

- [ ] `octo-match` replaces naive traversal with private compiled optimizations: conservative mandatory-token prefilters (never skipping a file for cross-file taint solely because it lacks both source and sink tokens), cross-rule pattern clause deduplication, root/callee/keyword discrimination trie dispatch, numeric capture-slot arrays with rollback logs, memoized ellipsis sequence states, and sorted interval/binding range joins.
- [ ] Runs the `NormalizedAst` vs flat CST cursor microbenchmark on Django-scale inputs and retains whichever internal substrate wins without changing `octo-match`'s external interface.
- [ ] A dual-implementation differential test suite comparing the naive verified matcher against the optimized matcher behind the same `match_file` interface asserts identical findings, exact UTF-8 byte spans, `RawSpecMatches`, and `MatchStateBudgetExceeded` diagnostics across all conformance, OSS, and adversarial wildcard/ellipsis stress fixtures.
- [ ] Under the equal-resource, equivalent-semantics benchmark contract on Django-scale Python repositories (~500k LOC / ~3k files, 10–100 rules), cold `octoscanner scan` achieves ≤ 1.0× pinned Semgrep median wall time on single-worker (`--jobs 1`) and default multi-worker runs, with peak RSS ≤ 1 GiB.
- [ ] Batch execution drops `tree_sitter::Tree`, `NormalizedAst`, and `FunctionCfg` arenas immediately after each file/unit completes so peak memory scales with active workers rather than total repository size.
