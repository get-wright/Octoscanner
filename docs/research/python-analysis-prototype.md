# Native Python matcher/local-taint experiment

## Question, provenance, and status

The user approved a bounded Rust/tree-sitter CLI experiment to validate structural
matching, within-function taint, traces, and visible incomplete analysis. Code and
observations live on local branch `prototype/python-local-analysis`; `main` is the
planning/research baseline at `5cdafce`. The
[standalone prototype README](../../tools/python-analysis-prototype/README.md)
gives one-command reproduction and explicit limitations.

This is **throwaway evidence**, not a production engine, approved architecture,
complete Python analysis, or a performance result. Human feedback on output and
trace usefulness is pending in the
[prototype ticket](../../.scratch/sast-scanner/issues/05-python-prototype.md).
No fixture module, vulnerable application, or upstream Django test was executed.

A later [preserved engine comparison and Django profile](engine-comparison-eval.md)
adds comparative throughput evidence without changing the prototype runtime or
approving production seams. It separates recovered original measurements from
fresh profiles and an output-preserving diagnostic-only control.

## Observations

The [native summary](../../tools/python-analysis-prototype/evidence/summary.json)
records source/config/oracle/lockfile hashes and the observed toolchain.

| Independent oracle | Findings and byte spans |
| --- | --- |
| Existing structural/local-taint reference suite | 24/24; no missing or unexpected findings |
| Pinned, licensed OSS corpus | 7/7; no missing or unexpected findings |
| Isolated control/lowering walkthrough | 19/19; no missing or unexpected findings |

All normal scans report **incomplete analysis**, including a per-file warning
for opaque call effects. This is intentional, not suppressed by the checker.
The extra walkthrough demonstrates loop-carried values, zero-iteration paths,
strong reassignment kills, terminated return paths, branch joins,
break/continue/loop-else, conservative handlers, finally after return,
receiver/callable propagation, chained/walrus assignments, retained mutation
findings, and dynamic-code warnings. Lexical cases exercise marker collisions,
ordinary quoted ellipses/dollars, pattern/source comments, normalized repeated
bindings, and UTF-8 focus spans.

Six existing proposed configuration diagnostics now execute against the
prototype. Six additional probes reject duplicate YAML keys, literal
metavariables, nonboolean exactness, nonexact sinks, statement-shaped sources,
and unsupported languages. Invalid configurations reject **before a deliberately
nonexistent source path is read**. These are experimental profile checks, not
approval of every restriction as a release contract.

[Forced one-iteration loop exhaustion](../../tools/python-analysis-prototype/evidence/loop-exhaustion.json)
produces exit 3 and `W_LOOP_BUDGET`, retaining findings. The verifier also checks
trace source/sink endpoints and every trace step's actual source byte slice.
The PyGoat SQL finding covers both request-input origins.

The existing manual oracles and pinned OSS source bytes were not rewritten.
The known Semgrep-only exact-sanitizer finding remains in
[the reference investigation](rule-compatibility-contract.md); the prototype
matches the approved OpenGrep-observed result semantics at that boundary.

## What this taught us

1. **Annotated rewriting is viable for the selected Python forms.** Tracking
   placeholder spans, rather than identifier prefixes, handles a real marker-name
   collision. Rewriting parameter ellipses makes native grammar parsing usable;
   matching still owns sequence semantics. Strings/comments must remain lexical
   boundaries. This does not validate all contextual fragments or other languages.
2. **Pattern composition belongs above the parser.** Compatible bindings,
   context containment, equal-range exclusion, nested alternatives, final focus,
   and scoped downward statement sequences reproduce the current independent
   oracles. The parser alone does none of that.
3. **Local flow can be inspected without committing to production seams.** The
   experiment uses structured control transfer and finite source labels, not a
   final CFG/worklist architecture. Loop convergence must ignore growing trace
   explanations. Normal and terminating exits need separate state to prevent
   returned branches from contaminating later statements.
4. **Exactness and value-specific sinks matter on real code.** Prefix removal
   preserves shell taint. HTML encoding is a sanitizer only for its HTML rule.
   Tainted parameters do not make a constant SQL query string tainted. Exact
   sanitizer results are clean while earlier nested sinks remain observable.
5. **Completeness cannot be inferred from a matching finding count.** Heap aliases,
   containers, descriptors/callbacks, decorators, and exception precision are
   not established. The artifact reports these gaps rather than returning a
   whole-file clean verdict. One example trace per origin is useful evidence,
   not enumeration of all feasible execution paths.

## Verification route

- Context7: resolved tree-sitter to `/websites/rs_tree-sitter`; queried native
  parser/node/field/byte APIs and checked them against the already pinned sources
  and actual compilation.
- YAML lookup returned `/yaml/yaml-serde`, a different fork. The experiment does
  **not** treat those snippets as serde_yaml_ng API evidence. Instead, inspected
  the checksum-verified serde_yaml_ng 0.10.0 archive and compiled the actual API.
  SHA-256: `7b4db627b98b36d4203a7b458cf3573730f2bb591b28871d916dfa9efabfd41f`;
  published source revision: `45bce7bd7efb754ffc9dc910f3d1bae7edd0adf4`.
- Native build used Rust/Cargo 1.92.0 on macOS ARM64. Direct pins and transitive
  dependencies are retained in the prototype's Cargo files. Declared minimum
  1.90 and other platforms remain untested.
- Formatting and Clippy with warnings denied pass. The existing checker/parser
  tooling is separate from this experiment; native correctness evidence comes
  from the retained oracle comparisons, not a claim of production test coverage.

## Handoff and non-conclusions

[The terminal walkthrough](../../tools/python-analysis-prototype/evidence/terminal.txt)
is available for human review. The ticket stays claimed until the user reviews
trace clarity and incomplete-analysis behavior. Preserve this branch as a
primary source; absorb validated conclusions into planning without importing the
throwaway engine into `main`.

Do not infer full rule parity, complete YAML/pattern diagnostic span maps,
import/type/constant normalization, precise predicates/exceptions, cross-file
traversal, alias-sensitive heap analysis, additional language semantics, watcher
correctness, or speed from these results. The owned-node/binding clones are for
inspectability; indexes, shared compilation, caches, parallel workers, and
performance budgets still need their separate decisions and evidence.
