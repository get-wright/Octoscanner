# Fast rule matching: design proposal and benchmark contract

## Status

A proposed architecture, not an approved implementation plan or measured speedup. The user asked how a Rust/tree-sitter matcher could outperform the OCaml-based reference engines. This note concerns matching; parsing, rule loading, output, and project-wide taint solving need separate measurements.

Rust is not a speed guarantee. OCaml can compile to native code, and the reference engines already optimize matching. A narrower semantic surface, fewer findings, or silent timeouts must not be presented as equivalent-semantics performance gains.

## Evidence from the existing baseline

At Semgrep commit `2f122b2feb38cc06272b1dde5b482e85eaf3adad`:

- [Analyze_rule.mli](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/prefiltering/Analyze_rule.mli) describes extracting necessary textual predicates and explicitly accounting for interfile naming/type information when generating prefilters.
- [Match_patterns.ml](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/matching/Match_patterns.ml#L316-L441) applies file prefilters, partitions patterns by category, and iterates expression rules at visited expressions. Its comments identify matching combinatorics and allocations as potentially more expensive than traversal.
- The [statement/sequence matching path](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/matching/Match_patterns.ml#L501-L572) iterates statement rules and describes trying sequences with early pattern checks before ellipsis work.

These identify design opportunities, not a measured diagnosis that dispatch is the dominant bottleneck for every rule pack. No corresponding OpenGrep performance profile has been collected; its matching implementation must be measured independently before generalizing the source observations.

[The pinned tree-sitter Rust binding](https://github.com/tree-sitter/tree-sitter/blob/6070dbfefd326bd735e5683eb128cc1b57dad0c0/lib/binding_rust/lib.rs), checked in [the parser investigation](tree-sitter-foundations.md), provides cursor-based query matching and range restrictions. Ordinary range restriction means intersection, whereas containing ranges require all captured nodes to lie within the range. Query captures are not a replacement for source-pattern semantics, binding unification, or the rule formula evaluator.

No upstream matcher implementation was copied into this project.

## Accepted performance objectives

The user selected **both** repository-scan throughput and low-latency repeated scans, and approved a persistent CLI watch mode alongside batch scanning. Neither goal replaces the other. Numeric budgets, representative workloads, and cache formats remain undecided; these requirements do not approve every proposed optimization or imply implemented capabilities.

## Proposed pipeline

```text
YAML rules
  -> schema and capability validation
  -> per-language pattern parsing and normalization
  -> deduplicated structural pattern plans
  -> compiled candidate dispatch + rule formula plans

Source file
  -> parse once with tree-sitter
  -> indexed syntax view and cheap summaries
  -> candidate dispatch
  -> structural verification with captures
  -> range/binding joins, exclusions, and focus
  -> matches and explicit completeness status
```

The matcher produces structural matches and taint source/sink/sanitizer matches. Taint propagation and project-wide summaries remain a separate module, consuming those events rather than rescanning the syntax tree separately for every taint clause.

### Deep module interface

Conceptual interface, not committed Rust types:

```text
compile(rule_documents, language_capabilities) -> CompiledRuleSet | Diagnostics
match_file(compiled_rules, parsed_file, limits) -> Matches + Completeness
```

The module owns pattern planning, candidate indexing, verification, formula evaluation, and binding semantics. Keep these details out of callers. Language adapters are real variation at an internal seam; avoid speculative plugin registries or a crate per optimization.

## Optimization order

### 1. Candidate reduction before expensive matching

Build conservative dispatch keys from necessary structural properties: language, root node kind, callee/attribute identity when sound, argument requirements, and required keyword names. Use a shared discrimination trie/DAG where compatible patterns share tests.

For example, `subprocess.Popen($COMMAND, ..., shell=True, ...)` should only reach expensive verification for structurally plausible calls. A rule with an unknown callee metavariable goes into an appropriate fallback bucket rather than getting incorrectly filtered out.

The goal is closer to traversal/index construction plus candidate attempts, not every relevant rule attempted against every node. Wildcard-heavy rules can still have broad candidate sets, and emitting many real matches has an unavoidable output cost.

File-level mandatory-token filters may eliminate obviously irrelevant structural patterns before parsing or verification. Prove each filter necessary for the declared semantics: import aliases, normalized names, propagated constants, or type information can invalidate a naive raw-text filter. An uncertain predicate must retain the candidate.

For cross-file taint, never skip a file merely because it lacks both source and sink tokens. Source matching and sink matching are independently required in different files; program-wide flow connects them later.

### 2. Compile plans once, share reusable work

- Compile patterns into typed instruction plans such as kind/field tests, literal checks, binding, equality checks, and sequence matching. Measure a compact bytecode/enum plan before introducing native-code generation.
- Intern identifiers/literals and use numeric node/kind/field IDs where useful.
- Deduplicate identical pattern clauses within the same language, normalization capabilities, and semantic configuration. Reuse their structural matches across search and taint formulas.
- Share compatible prefixes, but retain per-rule capture-slot mappings and contexts. Similar textual patterns with different binding environments are not interchangeable.
- Cache compiled rule sets by rule content, grammar version, profile, and normalization version. Do not let stale caches change behavior.

A fully compiled plan is an implementation choice, not an assumption that tree-sitter queries are slow. Benchmark a combined-query candidate backend against a cursor-built dispatch index on the same inputs; retain whichever wins without exposing it to callers.

### 3. Keep the successful hot path allocation-light

Benchmark raw tree-sitter cursor traversal against a compact indexed node view. A flat view can improve locality and avoid repeated cross-interface navigation, but converting every tree costs time and memory and is not automatically worthwhile.

Use borrowed source spans and worker-local reusable buffers. Bind metavariables into numeric slots and use rollback logs for speculative branches rather than cloning hash maps at every alternative. Copy captures only when retaining a successful match. Materialize source text, messages, and terminal formatting after matching.

Structural fingerprints can reject unequal repeated bindings quickly, but hash equality is not proof of structural equivalence: verify equal hashes, and derive fingerprints from the declared normalization/equality policy rather than raw text.

### 4. Control sequence combinatorics

Use anchor-driven sequence searches, skip paths, and memoized state exploration for ellipses. A sequence state includes the pattern position, target position, starting block/context, and relevant live metavariable bindings. Memoizing only positions would merge incompatible captures and lose valid matches.

Preserve the verified scope rule: sequence ellipses may enter descendant blocks but may not escape their starting inner block. Preserve distinct valid binding environments and match spans; choosing only the first match is not an equivalent optimization.

State-space growth can still be large with repeated bindings, broad alternatives, and many matches. Enforce explicit work/memory limits and report incomplete matching. Resource bounds are safeguards, not proof of polynomial complexity for the entire rule language or permission to claim a clean scan.

### 5. Evaluate formulas like range-and-binding queries

Represent leaf matches as source intervals plus capture environments, sorted for joins:

- Positive conjunctions join compatible ranges and metavariable bindings.
- Inside relationships use interval indexes/ancestor information.
- `pattern-not` and containing exclusions remain distinct operations.
- Alternatives preserve their own binding environments.
- Focus runs after positive matching and filtering.

Selectivity-based scheduling is allowed only when it preserves binding/range semantics and YAML-order independence. Avoid naive Cartesian products of all leaf matches. Track intermediate-result counts because formula joins can dominate even when structural verification is fast.

### 6. Parallelize with bounded memory

Share immutable compiled rules and schedule files dynamically across workers. Each worker owns parser/cursor state, captures, and temporary buffers. Batch results and sort deterministically after matching; avoid a global lock or allocator bottleneck in the node loop.

Set explicit worker and memory budgets. A handful of huge files can dominate tail latency, so benchmark work distribution and cancellation as well as aggregate throughput. Project-wide analysis is a separate phase with its own scheduling constraints.

## Two workloads, one matching core

Recommend one compiled matcher and two execution strategies, rather than separate engines with drifting semantics:

| Strategy | Main objective | Proposed work reuse |
| --- | --- | --- |
| Cold batch | Repository throughput | Shared compiled patterns, indexed dispatch, parallel file jobs, bounded temporary memory |
| Repeated/incremental | Edit-to-result latency | Retained compiled patterns, syntax/index state, prior matches, and later dependency-aware analysis summaries |

The approved resident CLI watch mode can retain native tree state and avoid process/rule startup costs. It remains CLI-local, without requiring a cloud service or editor integration. Persistent derived caches across separate one-shot invocations are a possible later optimization, not an approved requirement. Watch command spelling, event handling, and cache implementation still need specification.

Persistent caches must be versioned by source content, rules, grammar, normalization/semantic profile, and relevant models/build context. Do not assume native tree-sitter trees can simply be serialized. Keep native trees in a resident session; investigate separately which portable derived indexes, matches, or summaries are worth storing on disk.

The [retained parser probe](../../tools/parser-probe/README.md) demonstrates that a text edit can yield no structural changed ranges. Track actual edits as well as syntax changes. For the first correct incremental implementation, invalidate at least the affected enclosing function/file context rather than matching only edited byte ranges. A change can alter statement-sequence matches, inside constraints, bindings, imports, or source locations beyond the edited text. Introduce finer-grained reuse only after proving equivalence to a fresh scan.

Project-wide taint requires dependency-aware invalidation: recompute affected function summaries, propagate changed summaries through callers, and converge recursive call groups. Changes to imports, build context, or call resolution may require rebuilding indexes and conservatively invalidating the project. Account for removed as well as added dependencies; uncertainty triggers broader recomputation rather than stale results.

Test every incremental update against a fresh full scan after the same edit, including additions, deletions, renames, sanitizer changes, and cross-file dependency changes. Matching-result reuse must preserve finding spans and traces, not merely finding counts.

Bound retained memory and evict cache entries safely. Measure file discovery, content hashing, cache validation, dependency invalidation, and final result production in user-visible repeated-scan latency; a warm matching-only microbenchmark is not the same metric.

## Benchmark contract before a speed claim

Measure on the same machine, CPU budget, source revisions, and rule semantics:

- Cold CLI end-to-end scans, including rule loading, parsing, matching, and the same output format.
- Warm matching-only runs on already parsed files and compiled rules, labeled separately from CLI results.
- User-visible repeated scans: unchanged project, local one-function edit, rule edit, and cross-file dependency/import edit. Measure p50/p95 edit-to-final-result latency and retained memory, comparing every result with a fresh scan.
- Single-worker comparisons first; equal-worker comparisons next. Avoid claiming an algorithmic win solely from different parallelism.
- Sparse/selective rule packs and wildcard/ellipsis-heavy adversarial packs at 10, 100, and 1,000 rules initially. Adjust the sizes to the user's expected workload.
- Real pinned OSS inputs plus independently authored stress cases, including large files, many equivalent bindings, and many emitted findings.
- Wall/CPU time, peak memory, parse/compile time, candidate attempts, structural states, allocation volume, join cardinality, emitted results, incomplete analyses, and per-file tail latency.
- Repeated trials with documented cache state and distribution summaries. Keep profiling overhead separate from headline times.

Run the existing conformance suite first, preserving [ADR-0001's exactness policy](../adr/0001-rule-exactness-semantics.md). Extend it with optimization-specific false-negative cases before enabling each prefilter or memoization scheme.

Useful provisional cost model:

```text
T = rule compilation + parsing/indexing
    + candidate verification + formula joins + result production
```

Speedup is possible only by reducing a substantial term, not by optimizing a small fraction of the measured runtime. Do not assign a numeric speedup target until a representative workload and baseline have been selected with the user.

## Recommended first experiment

Once parser foundations and the Python policy are settled, compare two tiny matcher implementations behind the same interface:

1. A straightforward verified matcher with conservative candidate traversal.
2. The same semantics plus root/callee/keyword dispatch, reusable capture slots, and pattern deduplication.

Start with expression/call patterns and the reference fixtures. Measure actual candidate reduction and allocations, then introduce sequence-state and range-join optimizations where profiles justify them. Defer JIT, SIMD-specific scanning, GPU work, and sophisticated global automata until simpler plans have a demonstrated bottleneck.

## Decisions still open

- Watch-mode details, whether to persist derived caches across one-shot invocations, and representative rule/project sizes and edit scenarios.
- Numeric speed/memory budgets and comparison conditions.
- Pattern-plan representation and whether a flat syntax view pays for its construction.
- The precise normalization/call-resolution contract that makes filters sound.

This proposal supplies evidence to [Set release acceptance and CLI contracts](../../.scratch/sast-scanner/issues/08-release-acceptance.md) and [Choose module seams and the buildable architecture](../../.scratch/sast-scanner/issues/09-module-boundaries.md); it does not resolve those decisions.
