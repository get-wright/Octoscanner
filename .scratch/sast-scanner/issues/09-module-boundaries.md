# Choose module seams and the buildable architecture

Type: grilling
Status: open
Claimed by: none
Blocked by: 05, 06, 07, 08

## Question

Which small interfaces should encapsulate rule compilation, language adaptation, structural matching, program indexing, taint solving, and reporting so the agreed behavior can be built and tested in vertical slices?

## Evidence and completion

- Read the codebase-design vocabulary before proposing seams.
- Use prototype evidence and the accepted semantic/CLI contracts rather than starting from a speculative crate inventory.
- Keep tree-sitter trees, grammar-specific normalization, and source-span mapping behind clear boundaries.
- Define ownership/lifetimes and stable intermediate representations only where evidence warrants them.
- Establish adapters for imports/build metadata and call models without making every language share inaccurate semantics.
- State the behavior-level test seam for matcher conformance, local analysis, cross-file summaries, and CLI reporting.
- Record meaningful hard-to-reverse trade-offs as ADRs; link them instead of duplicating their detail.
- Finish with architecture decisions sufficient for `to-spec`, then tracer-bullet implementation tickets. This ticket does not implement the scanner.

## Assets

[Fast rule matching: design proposal and benchmark contract](../../../docs/research/matcher-engine-design.md) proposes a small compile/match interface hiding multi-rule dispatch, captures, sequence state, and range joins. It is a candidate to evaluate with prototype/profile evidence, not an approved architecture or demonstrated speedup.
