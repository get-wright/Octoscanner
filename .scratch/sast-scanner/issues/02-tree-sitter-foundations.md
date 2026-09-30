# Establish tree-sitter parsing and pattern-lowering constraints

Type: research
Status: resolved
Claimed by: none
Blocked by: none

## Question

What does tree-sitter provide for Rust parsing and matching, and what additional machinery is necessary for Semgrep-style patterns across the target languages?

## Resolution evidence

- Cite current Rust parser, node, query, language-ABI, and error-recovery APIs from primary sources.
- Identify grammar packages and compatible runtime versions for Python, Go, C, and C++; distinguish runtime Rust bindings from the tree-sitter grammar for the Rust language.
- Investigate why raw language grammars do not directly accept every `$METAVARIABLE` and ellipsis pattern position. Compare grammar extensions, token-aware rewriting with position maps, and fragment wrappers; record limitations rather than selecting a method without evidence.
- Distinguish CST candidate selection from structural pattern semantics and language normalization.
- Cover byte spans, named/anonymous nodes, missing/error nodes, fragment parsing, and source-location preservation.
- State the options the prototype must test. This research does not itself validate pattern rewriting by running a prototype.

## Initial observations

Official Rust bindings expose parser language-ABI checks and recovered-tree error/missing-node detection. These facilities do not implement metavariable unification or program taint analysis. See [Initial parser and rule evidence](../../../docs/research/parser-and-rule-foundations.md) for primary-source links and remaining gaps.

## Comments

The exactness decision was recorded before starting this investigation. The user then redirected the conversation to matcher speed. Current query/cursor documentation was consulted for [the matcher design proposal](../../../docs/research/matcher-engine-design.md), but compatible grammar/runtime pins and pattern-lowering constraints have not been completed. That unfinished claim was released; the subsequent verification below is the parser evidence, not the performance design note.

## Answer

Completed [Verified tree-sitter foundations and pattern-lowering constraints](../../../docs/research/tree-sitter-foundations.md) using Context7, checksum-verified published crate sources, and a retained [Rust parser probe](../../../tools/parser-probe/README.md).

- Verified runtime 0.27.0 with Python 0.25.0, Go 0.25.0, C 0.24.2, and C++ 0.23.4. The runtime accepts ABI 13–15; grammar ABIs are 15/15/15/14. All four load and parse the small ordinary programs.
- Nine Rust tests, formatting checks, and Clippy with warnings denied pass on Rust 1.92.0/macOS ARM64. This does not test the runtime's minimum declared Rust 1.90 or other platforms.
- Pinned sources and compilation verify the current capture accessor `QueryMatch::captures()`, streaming queries, source byte locations, and recovery-node handling. Pins, Context7 queries, observations, and code hashes are linked from the investigation.
- Raw pattern tests show Python/Go reject `$VALUE`, C/C++ accept it merely as an identifier, and ellipsis needs contextual pattern semantics. Compared grammar extensions, annotated token-aware rewriting, and fragment wrappers without claiming any pattern-lowering implementation has been validated.
- A text-only identifier edit can produce no changed syntax ranges; watch invalidation must include actual edits, not rely solely on structural changed ranges.
- The small incremental check compares tree shape, not general matcher or taint equivalence. Cancellation/exhaustion stress tests and actual pattern semantics remain prototype work.

This resolves the foundation investigation, not the final architecture or scanner capabilities. The next ready human decision is [Select the Python prototype's analysis policy](03-prototype-analysis-policy.md).
