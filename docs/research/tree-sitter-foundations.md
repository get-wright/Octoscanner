# Verified tree-sitter foundations and pattern-lowering constraints

## Conclusion and scope

Context7 documentation, immutable crate sources, and a retained Rust parser probe establish a compatible dependency matrix for all four target grammars. **The grammar ABI, not equality of crate version numbers, determines runtime compatibility.**

The probe is research evidence, not a rule matcher, a taint solver, a production workspace, or a speed benchmark. Python remains the first scanner implementation target. Loading the other grammars does not establish cross-file analysis or complete language semantics.

## Verification route

1. Resolved `tree-sitter` through Context7 and selected `/websites/rs_tree-sitter`, the Rust binding documentation, rather than the Rust-language grammar.
2. Queried parser/language ABI, nodes, streaming queries, budgets, incremental editing, and byte positions. Exact lookup queries are retained in [the pin manifest](evidence/tree-sitter-pins.json).
3. Retrieved current non-yanked stable crate versions from the crates.io API, verified their archive SHA-256 checksums, and inspected manifests, Rust bindings, grammar exports, licenses, and `.cargo_vcs_info.json` source revisions.
4. Compiled the [standalone parser probe](../../tools/parser-probe/README.md) with exact direct pins and a retained Cargo lockfile; ran nine tests, formatting checks, and Clippy with warnings denied.
5. Retained [generated observations and source hashes](evidence/tree-sitter-parser-probe.json). No scanned source application was executed.

Context7 examples are not uniformly pinned to 0.27.0. An initial compile correctly rejected the older public `QueryMatch.captures` access. The pinned source exposes `QueryMatch::captures()`; switching to that method made the probe compile and pass. Current-source verification is therefore part of the evidence, not a silent assumption that every retrieved snippet fits the chosen version.

## Compatible pinned matrix

| Dependency | Version | Observed grammar ABI |
| --- | --- | --- |
| tree-sitter runtime/Rust bindings | 0.27.0 | Accepts ABI 13–15 |
| tree-sitter-python | 0.25.0 | 15 |
| tree-sitter-go | 0.25.0 | 15 |
| tree-sitter-c | 0.24.2 | 15 |
| tree-sitter-cpp | 0.23.4 | 14 |

All four load through `Parser::set_language` and parse a small ordinary program without recovery errors. The C++ crate advertises a 0.24 development dependency, but the exported language function loads successfully into the tested 0.27 runtime; that development dependency is not a requirement that a consumer use runtime 0.24.

The runtime declares Rust 1.90. Actual checks used Rust 1.92.0 and Cargo 1.92.0 on macOS ARM64. The minimum toolchain and other platforms have not been tested; this investigation does not select the scanner's final minimum Rust version.

Registry primary sources: [runtime](https://crates.io/crates/tree-sitter/0.27.0), [Python](https://crates.io/crates/tree-sitter-python/0.25.0), [Go](https://crates.io/crates/tree-sitter-go/0.25.0), [C](https://crates.io/crates/tree-sitter-c/0.24.2), and [C++](https://crates.io/crates/tree-sitter-cpp/0.23.4). Exact archive hashes and source commits are in the pin manifest. The probe's `Cargo.lock` pins all transitive packages.

### Immutable implementation sources

- [Runtime Rust binding, published source revision](https://github.com/tree-sitter/tree-sitter/blob/6070dbfefd326bd735e5683eb128cc1b57dad0c0/lib/binding_rust/lib.rs).
- [Python Rust grammar export](https://github.com/tree-sitter/tree-sitter-python/blob/293fdc02038ee2bf0e2e206711b69c90ac0d413f/bindings/rust/lib.rs).
- [Go Rust grammar export](https://github.com/tree-sitter/tree-sitter-go/blob/1547678a9da59885853f5f5cc8a99cc203fa2e2c/bindings/rust/lib.rs).
- [C Rust grammar export](https://github.com/tree-sitter/tree-sitter-c/blob/b780e47fc780ddc8da13afa35a3f4ed5c157823d/bindings/rust/lib.rs).
- [C++ Rust grammar export](https://github.com/tree-sitter/tree-sitter-cpp/blob/f41e1a044c8a84ea9fa8577fdd2eab92ec96de02/bindings/rust/lib.rs).

The implementation is Rust, but target grammars are Python/Go/C/C++; no `tree-sitter-rust` target grammar is needed for the agreed scanner languages.

## Verified facilities and implications

### Parsing and source locations

Grammar crates expose `LANGUAGE` as a `LanguageFn`, converted to a binding `Language`. `Parser::set_language` validates ABI compatibility and parseability. `Parser::parse` returns an optional syntax tree; a returned tree can still contain recovery errors.

`Node::has_error`, `is_error`, and `is_missing` distinguish recovered syntax from complete parsing. The probe verifies a missing C semicolon represented as a zero-width missing node. Rule compilation must not accept malformed patterns merely because parsing returned a tree.

Node byte ranges and point columns refer to bytes, not Unicode character counts. The multibyte probe verifies the offset of an identifier after `é`. Keep canonical byte spans internally and specify any character-column conversion at the reporting interface.

Named/anonymous nodes, named fields, and cursor traversal provide a syntax view. Punctuation can be an anonymous node while meaningful tokens/operators and language-specific structure may still matter to matching. Do not implement normalization by indiscriminately dropping all anonymous children. The pinned binding documents `child(i)`/`named_child(i)` lookup cost as logarithmic in the index and recommends cursor-backed child iteration for long child lists.

### Queries and resource bounds

The probe compiles a Python call query and iterates `QueryCursor::matches` through `StreamingIterator`. Capture access in 0.27.0 is `found.captures()`. Capture storage is cursor-borrowed; retain deliberate span/node references or owned index records, not borrowed capture lists across cursor advancement or tree replacement.

`set_match_limit` bounds **in-progress query states**, not the total number of emitted results. Its documented valid range is greater than zero through 65,536. `did_exceed_match_limit` makes state exhaustion observable. The probe verifies the non-exhausted case; deliberate exhaustion and cancellation remain stress-test work, not claimed coverage.

The pinned source provides parsing/query progress callbacks via `ParseOptions` and `QueryCursorOptions`, with `ControlFlow` cancellation. A production worker must propagate incomplete/canceled status and handle parser reuse correctly rather than converting missing output into a clean scan.

The runtime also provides ordinary and containing byte-range query restrictions. Ordinary restrictions select intersecting matches; containing restrictions require all relevant nodes to be contained. These do not implement `pattern-inside`, negation, focus, binding joins, or Semgrep-style statement ellipses by themselves.

### Incremental parsing and watch correctness

The verified API sequence is:

1. Describe a source edit with `InputEdit`, including byte and point coordinates.
2. Edit the old tree with `Tree::edit`.
3. Parse the new source with the edited old tree as the reuse hint.
4. Compare old-edited and new trees using `changed_ranges` if structural-change information is useful.

The probe changes `value = alpha` to `value = omega`. Incremental and fresh parsing produce the same tree shape, and **`changed_ranges` is empty despite the source text changing**. The API describes changes to syntactic structure, not every literal/name/content change relevant to rules.

Therefore watch-mode invalidation must consider actual source edits/content changes, enclosing matching contexts, rule changes, and later project dependencies. A syntax-only changed-range cache would miss rules that distinguish the two identifiers. The retained test is a narrow parser-shape check, not proof that incremental matcher findings or cross-file summaries are equivalent to a fresh scan.

## Raw grammar behavior is not pattern semantics

Observed using complete small source wrappers where relevant:

| Probe | Python | Go | C | C++ |
| --- | --- | --- | --- | --- |
| `sink($VALUE)` | Recovery error | Recovery error | Identifier accepted | Identifier accepted |
| `sink(...)` | Ordinary `ellipsis` expression | Recovery error | Recovery error | Recovery error |

Python `def f(...): ...` also produces a recovery error in the parameter list. Thus no single assumption such as "tree-sitter already accepts our patterns" works across the target languages.

C/C++ accepting `$VALUE` does not give it metavariable semantics; it is parsed as an identifier. Only **pattern compilation mode** can classify it as a rule placeholder. Source parsing must not treat an ordinary scanned identifier as a placeholder just because it has the same spelling.

Python accepting an ellipsis call argument also does not implement zero-or-more argument matching. The scanner must explicitly lower the pattern token into sequence semantics rather than comparing it with a target's ordinary `Ellipsis` expression.

The grammars also permissively parse tested standalone return/expression fragments, including constructs that would not form valid complete programs. Recovery-free parsing is not type checking or full language/context validation. Choose a supported fragment kind deliberately; do not guess "expression versus declaration" solely from whether a program-root parse succeeds.

## Pattern parsing options to test

### A. Pattern-specific grammar extensions

Extend grammars to accept metavariables, sequence placeholders, and contextual fragments. This makes special syntax explicit and can yield precise diagnostics, but introduces a maintained grammar variant for each language. Generated-parser ABI, upstream grammar updates, licensing attribution, and normalization between pattern/source node kinds become responsibilities.

### B. Token-aware rewriting with annotated placeholders

Recognize admitted special tokens in their lexical context, replace them with parseable markers, and attach metadata mapping those marker spans to metavariable/ellipsis operators in a pattern intermediate representation.

This reuses upstream grammars but must handle:

- Strings/comments and unsupported literal-metavariable forms without accidental replacement.
- Marker collisions with ordinary identifiers using annotations/spans, not prefix matching alone.
- Distinct contexts for expression, argument-sequence, parameter-sequence, and statement-sequence ellipses.
- Original-to-transformed byte-span mapping for bindings and diagnostics.
- Any artificial wrappers and separators without admitting their nodes into real match results.
- Grammar recovery and unsupported constructs: report them, rather than accepting a partially understood pattern.

A regex replacement of `$NAME` and `...` is not sufficient. This investigation deliberately does not implement rewriting or claim that the method has been validated.

### C. Fragment wrappers

Use synthetic function/expression contexts where a grammar needs them, then extract the intended fragment and retain an original-span map. Wrapping alone does not implement placeholder syntax or binding semantics. Permissive grammar-root parsing means wrappers should be selected by declared fragment kind, not applied blindly to every pattern.

### Recommended experiment, not an architecture decision

For the Python prototype, test annotated token-aware rewriting plus a small explicit pattern representation first, comparing tricky forms with a minimal grammar-extension alternative if rewriting becomes fragile. Pattern parsing is primarily compile-time work; it should be selected for correctness and diagnostics before assuming it determines steady-state matcher throughput.

The experiment must cover every supported position of `$VALUE` and `...`, context patterns, repeated bindings, nested formulas, collisions, comments/strings, error locations, and extraction spans. The existing reference suite supplies behavior oracles; the parser probe only supplies constraints.

## Matcher and language seams

Tree-sitter supplies syntax trees and query captures. The scanner still owns pattern compilation, normalized structural comparison, binding environments, sequence search, formula joins, focused match ranges, and taint-role classification. Project indexing, call resolution, control flow, and propagation are further requirements, not parser facilities.

Language-specific node/field interpretation belongs behind adapters. Cache identity includes grammar/runtime and normalization versions; native node identifiers or borrowed syntax references are not timeless keys across reparses. The [matcher design proposal](matcher-engine-design.md) remains a proposal and its speedups remain unmeasured.

## Licensing

The published manifests identify all five packages as MIT. Runtime, Python, Go, and C archive licenses were inspected; C++'s crate include list omits the license file, so its upstream license was inspected at the pinned source revision. Retain required notices if distributing these dependencies or modified generated parsers. This is dependency-level evidence, not a complete license audit or selection of a license for the project's own code.

## Remaining decisions and evidence

- Agree the within-function Python propagation policy, supported constructs, and incomplete-analysis behavior in [the prototype-policy ticket](../../.scratch/sast-scanner/issues/03-prototype-analysis-policy.md).
- Complete the OSS oracle corpus and its explicitly labeled derived cases.
- Run the actual matcher/taint prototype before approving a pattern-lowering design.
- Verify additional language/compiler/build-context semantics separately.
- Add cancellation/exhaustion, broader incremental edits, optimization correctness, and throughput/latency benchmarks before corresponding release claims.
