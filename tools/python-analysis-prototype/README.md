# THROWAWAY Rust/tree-sitter Python analysis experiment

**Question:** Can a native Rust/tree-sitter CLI reproduce the independently
specified structural/local-taint findings, explain source-to-sink flows, and
surface incomplete analysis without executing the scanned code?

This answers a bounded design question, not the release requirements. It is a
standalone package on branch `prototype/python-local-analysis`, outside the
production design. Python only; no cross-file call traversal, watch mode,
production packaging, or demonstrated speedup. A browser simulation would not
validate native parsing/matching, so this experiment uses the approved CLI shape.

## One-command evidence gate

From the repository root, with Cargo/Rust installed:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 tools/python-analysis-prototype/verify.py
```

This builds with `Cargo.lock`, invokes **only the native executable**, and
compares exact rule/file/UTF-8 spans with independent manual oracles. It does not
install/invoke Semgrep/OpenGrep, import fixture modules, run vulnerable
applications, or rewrite expectations. First build needs registry dependencies;
subsequent checks can use the local Cargo cache. An already-built executable can
be supplied with `--binary /absolute/path/to/sast-python-prototype`.

Observed on Rust 1.92.0, macOS ARM64:

| Gate | Observed |
| --- | --- |
| Existing 16-rule reference suite | 24/24 findings, no missing/unexpected spans |
| Existing pinned OSS corpus | 7/7 findings, no missing/unexpected spans |
| Additional control/lowering walkthrough | 19/19 findings, no missing/unexpected spans |
| Existing proposed invalid configurations | 6/6 rejected before source reads |
| Additional schema/unsupported-form probes | 6/6 rejected before source reads |
| Forced loop exhaustion | Exit 3, explicit warning, other findings retained |

All three normal scans are **incomplete**, deliberately: opaque effects,
containers, and other limitations remain visible. Matching the finding oracle
is not equivalent to a complete security verdict. The evidence checker exits 0
when the bounded experiment matches expectations; it does **not** turn the
scanner's incomplete status into a clean scan.

[Summary](evidence/summary.json) retains source/oracle/lockfile hashes. Full
[reference](evidence/reference.json), [OSS](evidence/oss.json),
[control/state](evidence/control.json), and
[loop-exhaustion](evidence/loop-exhaustion.json) observations are retained.
The original Semgrep exact-sanitizer disagreement remains in the separate
[reference investigation](../../docs/research/rule-compatibility-contract.md);
this experiment follows the approved oracle, not Semgrep's extra finding.

## Human walkthrough

```bash
cargo run --locked --manifest-path tools/python-analysis-prototype/Cargo.toml -- demo
```

Or inspect [the retained terminal walkthrough](evidence/terminal.txt): a real
PyGoat request source passes through prefix removal and shell formatting;
Django-style parameter binding produces no query-taint finding. The SQL positive
case includes a trace for each request-input origin.

Exercise local control state and JSON explicitly:

```bash
cargo run --locked --manifest-path tools/python-analysis-prototype/Cargo.toml -- \
  scan --config tools/python-analysis-prototype/cases/rules.yaml \
  --json --state tools/python-analysis-prototype/cases/control.py
```

`--state` exposes normal-path local bindings (including empty taint sets),
return/raise/break/continue exit states, statement byte spans, and loop iteration
numbers. `locals: null` means no normal successor, not an empty environment.
`dump FILE.py` exposes the owned syntax/fields; `validate --config RULES --json`
compiles without reading any source. Source inputs must be explicit `.py` paths.

Temporary prototype exit codes (not an approved release CLI contract):

- `0`: no findings and complete within the restricted experiment model.
- `1`: findings and complete within that restricted model.
- `2`: invalid configuration, CLI, or I/O failure.
- `3`: incomplete analysis; findings remain in terminal/JSON output.

Opaque calls trigger a per-file incomplete warning even when returned-value
propagation is modeled. **Do not use this experiment as a production CI gate.**

## What the code actually does

- `syntax.rs`: Python grammar parsing and an owned concrete-syntax view. Special
  pattern tokens are rewritten only outside comments/strings and annotated by
  transformed byte spans, with an original-byte map. Ordinary identifiers with
  marker-like names are not placeholders. Parameter ellipses become parseable
  identifiers, then explicit sequence operators.
- `rules.rs`: atomic YAML/profile compilation. Unknown fields/operators,
  unsupported forms/languages, invalid modes/types, duplicate IDs/keys, negative
  roots, and unbound focus fail before any input is read. Metadata is inert,
  JSON-compatible data. YAML parser errors have parser locations; semantic
  diagnostics currently use **best-effort key locations**, not a YAML source map.
- `matcher.rs`: repeated structural bindings, argument/parameter ellipses,
  function contexts, positive binding/range joins, equal-range exclusions,
  nested alternatives, and final focus. Statement-sequence search can descend
  into control blocks but cannot start in a child block and escape its scope.
  Punctuation/operators participate; comments do not. Plain-string delimiters
  and redundant expression parentheses are normalized.
- `taint.rs`: structured local control transfer, strong local-binding writes,
  branch joins, finite source-span labels, bounded loop fixed points, normal and
  terminating exits, conservative exception-handler entry, and finally paths.
  Unknown results inherit arguments and receiver/callable values. Sanitizers
  affect results, not the original variables; exact sanitizers do not hide
  sinks evaluated inside arguments. Nonexact source/sanitizer coverage follows
  the approved rule semantics, not an application-security guarantee.
- Traces are real source byte slices, one example path per source origin.
  Alternative paths for the same origin are not all displayed. Loop convergence
  compares finite label environments, not increasingly long trace strings.

The verifier additionally checks required OSS source endpoints, trace slice
integrity, sink endpoints, marker-name collisions, quoted ellipses/dollars,
comment handling and parenthesis-insensitive bindings, multibyte
focus offsets, receiver/callable propagation, chained/walrus assignments,
return termination, for/while fixed points, break/continue/else, finally,
mutation warnings, dynamic-code warnings, and forced exhaustion. These are
**retained experiments**, not a new production unit-test suite.

## Unrelated repository smoke scan

[The Starlette smoke investigation](../../docs/research/starlette-repository-smoke-scan.md)
records a random draw from a disclosed repository pool, immutable source pin,
six separate review rules, and a release-build scan of all 84 Python files.
It returned zero matches with no parser/budget failures, but **11,290 incomplete
warnings**, exposing a reporting-noise problem. No upstream code was executed.
This is neither a clean security verdict nor a comparative performance result.
`scan_starlette.py` reproduces the pinned input scan without modifying the
retained observations; see the investigation for commands and limitations.

## Explicit limits

- Grammar forms are not automatically pattern capabilities. The admitted pattern
  forms are those explicitly handled in `syntax.rs`; patterns with escaped/raw/
  triple/f-string literals, literal metavariables, anonymous/ellipsis/typed
  metavariables, unsupported syntax nodes, or advanced rule options fail.
- Taint positives must be expression-shaped. Statement/function-definition
  sources, list/multiple focus, side-effect rules, propagators, labels/control
  taint, and nonexact sinks require separate experiments; they are rejected.
  These are **prototype-only restrictions**, not a silently approved release
  compatibility profile.
- Name/import/type normalization is absent; keyword ordering follows this
  experiment's explicit sequence matching. Constant propagation and predicate
  feasibility are absent. This is not arbitrary Semgrep/OpenGrep equivalence.
- Containers/unpacking use value unions, not element-sensitive heap analysis.
  Visible mutable writes/mutators conservatively contaminate local bindings and
  report a gap; arbitrary aliasing, descriptors, callbacks, and hidden effects
  remain unmodeled. Nested functions are analyzed independently, with a closure
  warning. Local call bodies are not followed.
- Exception handlers receive joined pre/post try-statement snapshots, without
  exception-type resolution. This intentionally overapproximates paths and
  reports incomplete analysis. Comprehensions, suspension, match/case, context
  managers, deletion, decorators, globals/nonlocals, and class semantics are
  incomplete where encountered. No Python execution validates them.
- Limits: 128 KiB raw rule file, 1 MiB source/pattern text, 100,000 owned nodes,
  depth 256, 200,000 structural states per rule/file, 200,000 expression steps
  per taint rule/file, and default 100 loop iterations (`--loop-limit 1..1000`).
  These are experimental guards, not release performance budgets. Parsing is
  not yet time-canceled; no adversarial resource/sandbox guarantee is claimed.
- Owned subtrees/text and binding clones favor inspectability, not throughput.
  No multi-rule index, sharing optimization, parallelism, incremental cache, or
  benchmark is demonstrated. Do not lift these file seams into the final design
  without the module-boundary decision.

## Dependencies, provenance, handoff

Direct dependencies are exact-pinned, with a separate lockfile: tree-sitter
0.27.0, Python grammar 0.25.0, serde 1.0.229, serde_json 1.0.151, and
serde_yaml_ng 0.10.0 (imported as `serde_yaml`). The declared Rust minimum 1.90
has not been tested; the observed toolchain is 1.92.0. Other platforms are untested.

Context7 Rust tree-sitter retrieval was checked against the existing pinned
crate evidence and compilation. YAML retrieval pointed to a **different fork**,
so serde_yaml_ng signatures were verified from its checksum-verified 0.10.0
published archive instead of treating retrieved fork examples as authoritative.
Archive SHA-256: `7b4db627b98b36d4203a7b458cf3573730f2bb591b28871d916dfa9efabfd41f`.
No reference-engine implementation/tests were copied. Existing borrowed Python
inputs retain [their upstream notices](../../tests/fixtures/python/oss/README.md).
The project still has not selected its own code license.

Human feedback is pending: are the terminal traces and incomplete-analysis
warnings useful, and what needs changing? The
[prototype ticket](../../.scratch/sast-scanner/issues/05-python-prototype.md)
remains claimed until that feedback settles the experiment. Do not promote this
code to production. Retain this branch as a primary source; `main` remains the
planning/research baseline until validated conclusions are absorbed.
