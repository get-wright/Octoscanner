# Agreed destination and prototype scope

Type: grilling
Status: resolved
Claimed by: none
Blocked by: none

## Question

What scanner is being designed, and what should the first runnable evidence gate prove?

## Answer

Recorded from the user's live answers in the originating conversation:

- Implement from the ground up in Rust, with tree-sitter as the parsing foundation for structural matching.
- Target Python first, then Go and C/C++. All four languages remain production targets.
- Provide both structural matching and taint analysis.
- Production taint traversal must cross function and file boundaries throughout a project. A within-function prototype is acceptable as an initial evidence gate, not as fulfillment of that release requirement.
- Rules use a documented Semgrep/OpenGrep-style YAML compatibility subset. Supported rules run unchanged within the declared subset; unsupported features produce explicit diagnostics. Full behavior parity is outside the agreed scope.
- Initial subset: `pattern`, `patterns`, `pattern-either`, `pattern-inside`, `pattern-not`, named metavariables, ellipses, taint sources/sinks/sanitizers, and `focus-metavariable`. Exact supported pattern forms and semantic edge cases still require investigation.
- CLI-first, suitable for CI, with readable terminal output, JSON findings, and source-to-sink explanations for taint findings. Later answers confirmed both repository-throughput and repeated-scan latency goals, plus a persistent CLI watch mode alongside batch scanning; details remain in [Set release acceptance and CLI contracts](08-release-acceptance.md).
- Prototype evidence: structural matching; request input through assignments and branches to a dangerous call; sanitization suppressing a finding; reassignment killing taint; unsupported-rule diagnostics.
- Use real OSS examples as regression inputs in addition to behavior-isolating fixtures.
- Track planning locally under `.scratch/`. The user delegated remaining setup choices; default triage labels, a single domain context, and `AGENTS.md` were selected.

## Assets

- [Initial OSS corpus research](../../../docs/research/python-oss-test-corpus.md): pinned PyGoat positive cases and Django parameterized-query counterexamples; remaining corpus gaps are explicit.
- [Domain glossary](../../../GLOSSARY.md).

## Remaining decisions

This agreement does not settle unknown-call propagation, sanitizer scope, import/call resolution, aliasing, C/C++ preprocessing, performance budgets, final release vulnerability coverage, or the architecture. Those are map tickets or fog, not hidden defaults.
