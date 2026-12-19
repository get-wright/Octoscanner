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
- [The native Python experiment](../../docs/research/python-analysis-prototype.md) is retained on `prototype/python-local-analysis`, outside `main`; the prototype ticket remains claimed pending human feedback. Selected-case evidence does not approve production architecture or demonstrate speed.
- [The preserved engine comparison and Django profile](../../docs/research/engine-comparison-eval.md) reproduce a 6.12× single-worker wall gap against Semgrep; repository-wide linear warning deduplication is the dominant measured cost. An isolated file-local lookup control preserves full output while reducing the prototype median from 15.54 s to 5.21 s. No runtime optimization, release budget, or module seam is approved; CodeQL evidence is excluded at user request.

## Decisions so far

- [Agreed destination and prototype scope](issues/00-agreed-scope.md): Rust/tree-sitter, Python first, rule subset including focus, batch/watch CLI, project-wide release taint, within-function prototype, and OSS-backed tests.
- [Establish the rule compatibility contract](issues/01-rule-compatibility.md): pinned two runnable references and a 16-rule/24-finding oracle; one sanitizer-result disagreement became an explicit decision.
- [Establish tree-sitter parsing and pattern-lowering constraints](issues/02-tree-sitter-foundations.md): Context7 plus compiled Rust probes verify four compatible grammars; pattern lowering needs its own implementation, and structural changed ranges can omit text edits.
- [Select the Python prototype's analysis policy](issues/03-prototype-analysis-policy.md): user approved flow-sensitive local control flow, conservative unknown-call results, and visible incomplete analysis for unmodeled code.
- [Complete the pinned Python OSS regression corpus](issues/04-oss-corpus.md): nine offline cases, retained licenses/provenance, and seven source-reviewed findings matched by both references; the pure reassignment-kill case is explicitly derived.
- [Select exactness semantics at the reference divergence](issues/10-exactness-semantics.md): user approved exact sanitizer results without hiding nested sinks, explicit `exact` booleans, and fixed omitted defaults.
- [Investigate Go and C/C++ analysis prerequisites](issues/07-language-adapters.md): no language resolves cross-file callees from the tree alone; C/C++ trees can be error-free and wrong under macros; 18 decisions carried to the project-wide taint ticket.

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

## Finding the frontier

Enumerate `issues/` and follow the tracker rules; open tickets are not duplicated in this index. Resolved tickets are linked above by name. The next phase after this map is an approved spec, then implementation tickets with explicit blocking edges.
