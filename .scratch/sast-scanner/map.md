# Find the route to a Rust SAST scanner

## Destination

An approved, buildable spec for a Rust scanner using tree-sitter, with Semgrep/OpenGrep-style structural rules and project-wide, cross-file taint analysis for Python, Go, C, and C++. Establish a Python-only, within-function prototype as an evidence gate before committing to the production design. Planning ends at a spec ready for tracer-bullet implementation tickets, not at shipped software.

## Notes

- Consult `AGENTS.md`, `docs/agents/issue-tracker.md`, and `GLOSSARY.md` before working a ticket.
- Decisions already agreed with the user live in [Agreed destination and prototype scope](issues/00-agreed-scope.md). The user delegated setup defaults; this does not make untested analysis behavior a demonstrated capability.
- Use grilling and domain modeling for decision tickets, research for primary-source investigations, and prototype for the runnable evidence gate. Use codebase-design when selecting module seams. Implementation later uses TDD and standards/spec review.
- This map contains decision tickets, not implementation tasks. Their types, claims, blocking edges, and resolution convention follow `docs/agents/issue-tracker.md`.
- Reference scanners are external research/conformance dependencies, not scanner runtime dependencies. Pinned versions and observations live in the compatibility investigation; the fixture suite preserves disagreements instead of masking them.
- Only run source analysis on vulnerable fixtures; application execution requires a separate, isolated procedure.

## Decisions so far

- [Agreed destination and prototype scope](issues/00-agreed-scope.md): Rust/tree-sitter, Python first, rule subset including focus, batch/watch CLI, project-wide release taint, within-function prototype, and OSS-backed tests.
- [Establish the rule compatibility contract](issues/01-rule-compatibility.md): pinned two runnable references and a 16-rule/24-finding oracle; one sanitizer-result disagreement became an explicit decision.
- [Establish tree-sitter parsing and pattern-lowering constraints](issues/02-tree-sitter-foundations.md): Context7 plus compiled Rust probes verify four compatible grammars; pattern lowering needs its own implementation, and structural changed ranges can omit text edits.
- [Select the Python prototype's analysis policy](issues/03-prototype-analysis-policy.md): user approved flow-sensitive local control flow, conservative unknown-call results, and visible incomplete analysis for unmodeled code.
- [Complete the pinned Python OSS regression corpus](issues/04-oss-corpus.md): nine offline cases, retained licenses/provenance, and seven source-reviewed findings matched by both references; the pure reassignment-kill case is explicitly derived.
- [Select exactness semantics at the reference divergence](issues/10-exactness-semantics.md): user approved exact sanitizer results without hiding nested sinks, explicit `exact` booleans, and fixed omitted defaults.
- [Investigate Go and C/C++ analysis prerequisites](issues/07-language-adapters.md): no language resolves cross-file callees from the tree alone; C/C++ trees can be error-free and wrong under macros; 18 decisions carried to the project-wide taint ticket.
- [Define project-wide taint precision and boundaries](issues/06-project-wide-taint.md): standalone metadata-driven scanning (no external toolchains), context-sensitive summaries with named-field/container granularity, explicit per-language precision tiers (bounded C/C++ macro resolver, Go structural interfaces, C++ CHA/known-type constructors), stitched cross-file traces, and mandatory site-deduplicated incomplete-analysis reporting.
- [Validate Python matching and within-function taint with a prototype](issues/05-python-prototype.md): passed throwaway evidence gate (24/24 reference, 7/7 OSS, 19/19 control); user approved collapsed statement-level default traces, category/count-summarized default incomplete-analysis CLI output, and replacing throwaway CST-walk internals with a staged CST → AST → IL → CFG → summary pipeline.
- [Set release acceptance and CLI contracts](issues/08-release-acceptance.md): `octoscanner` CLI (`scan`/`watch`/`validate-rules`), exit `3` on hard Analysis degradation vs `0` on routine Precision-tier gaps (`--strict-complete` override, ADR 0003), deterministic `text`/`json`/SARIF 2.1.0 outputs, four v1 vulnerability classes, ≤ 1.0× Semgrep batch / ≤ 250 ms local watch p95 / ≤ 1 GiB RSS budgets, in-memory watch only, strictly offline with permissive-only runtime dependencies.
- [Choose module seams and the buildable architecture](issues/09-module-boundaries.md): 5-crate virtual workspace (`octo-core`/`octo-lang`/`octo-match`/`octo-taint`/`octo-cli`), `tree-sitter` quarantined in `octo-lang`, two public IRs (`NormalizedAst`+`FileSymbols` overlay and `FunctionCfg(IlInstr)`), C/C++ `OriginSpan`+`SpanMap` dual view, immutable pre-SCC `ProgramModel` (ADR 0004), handwritten 5-stage `WorkspaceEngine` over `salsa` (ADR 0005), strict OSI-only `FileWatchAdapter` excluding `notify` (`CC0-1.0`), and 7-slice tracer-bullet build order.

## Not yet specified

- Framework and library model coverage beyond the first verified Python flows.
- Packaging, licensing of the scanner itself, and sustainable grammar/model upgrades once the dependency and corpus investigation establishes the alternatives.
- Performance optimizations, caching, and concurrency after analysis precision and measurable acceptance budgets are selected.
- Vulnerability coverage beyond the initial command-injection and SQL-injection evidence cases.

## Out of scope

- Full Semgrep/OpenGrep behavioral parity and silent acceptance of unsupported rule features.
- Cloud service, dashboard, and editor integration in this CLI-first planning effort.
- Executing vulnerable OSS applications to establish static-analysis fixtures.
- Claiming that a within-function prototype satisfies project-wide analysis.
- Treating every potential issue in an OSS project as manually verified ground truth.
- Invoking external compilers, build scripts, `go`, or Python interpreters at scan time; whole-program pointer alias analysis, SMT path sensitivity, cgo Go-to-C call graphs, C++20 modules, and scanning third-party dependencies by default ([Define project-wide taint precision and boundaries](issues/06-project-wide-taint.md)).
- Persistent on-disk derived caches across separate one-shot CLI runs and copyleft runtime dependencies in v1 ([Set release acceptance and CLI contracts](issues/08-release-acceptance.md)).

## Finding the frontier

Enumerate `issues/` and follow the tracker rules; open tickets are not duplicated in this index. Resolved tickets are linked above by name. The next phase after this map is an approved spec, then implementation tickets with explicit blocking edges.
