# Parser and rule foundations: initial evidence

## Status

Historical initial documentation lookup supporting the decision map; it was not runnable proof. Subsequent work completed [rule compatibility research](rule-compatibility-contract.md) and [verified parser foundations](tree-sitter-foundations.md), including pinned dependencies and runnable evidence. Follow those investigations for current conclusions; the open questions below describe what was unknown at this initial stage.

## Verified tree-sitter facilities

The [official Rust binding README](https://github.com/tree-sitter/tree-sitter/blob/master/lib/binding_rust/README.md) shows assigning a grammar with `Parser::set_language`, parsing source into a tree, and inspecting node kinds and positions.

The [official Rust binding implementation](https://github.com/tree-sitter/tree-sitter/blob/master/lib/binding_rust/lib.rs) exposes:

- Grammar/runtime language-ABI checks when assigning a language.
- Named and anonymous child traversal.
- `has_error`, `is_error`, and `is_missing` to inspect recovered syntax trees.
- Byte offsets for source spans.

These are parsing and syntax-tree facilities. The scanner still needs a rule compiler, metavariable binding/unification, ellipsis semantics, language normalization, and data-flow analysis. Successful parsing or a tree-sitter capture is not equivalent to a supported Semgrep rule or a verified taint flow.

### Open investigation

Pin compatible Python, Go, C, and C++ grammar/runtime packages before writing Rust code. Evaluate fragment parsing and special pattern tokens using runnable experiments; do not assume replacing `$X` with an identifier implements all pattern forms. Preserve a mapping back to original source spans and define how recovered syntax affects findings and completeness diagnostics.

See [Establish tree-sitter parsing and pattern-lowering constraints](../../.scratch/sast-scanner/issues/02-tree-sitter-foundations.md).

## Verified rule semantics relevant to the corpus

The [Semgrep advanced taint documentation](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/advanced) describes focusing a sink on one argument:

```yaml
pattern-sinks:
  - patterns:
      - pattern: sink($SINK, ...)
      - focus-metavariable: $SINK
```

The [rule syntax documentation](https://semgrep.dev/docs/writing-rules/rule-syntax) documents `focus-metavariable`, `pattern-not`, and `pattern-inside`. Focus narrows the relevant matched range; inside and exclusions involve relationships between matches, not just independent text searches.

The [pattern syntax documentation](https://semgrep.dev/docs/writing-rules/pattern-syntax) distinguishes metavariable unification in search patterns from unification between taint sources and sinks, which is not enabled by default. Sharing a metavariable name across a source and sink is therefore not automatically a requirement that the same expression appear at both endpoints.

These observations support focused SQL sinks and a structured rule-expression evaluator. They do not establish behavioral parity with either Semgrep or OpenGrep, nor settle source/sanitizer exactness and side effects.

### Open investigation

Pin a reproducible reference release and document the full accepted subset, including field validation, pattern-position restrictions, negative-range semantics, ellipsis sequences, repeated bindings, source/sanitizer defaults, and explicit unsupported-feature errors. Verify OpenGrep behavior independently rather than assuming its current behavior always equals Semgrep's.

See [Establish the rule compatibility contract](../../.scratch/sast-scanner/issues/01-rule-compatibility.md).

## Local environment observations

Initial executable inspection returned:

- Rust: `rustc 1.92.0 (ded5c06cf 2025-12-08)`.
- Cargo: `cargo 1.92.0 (344c4567c 2025-10-21)`.
- Semgrep present at `/Library/Frameworks/Python.framework/Versions/3.12/bin/semgrep`; not yet version-checked or executed.
- No OpenGrep executable found on PATH.

These are environment observations, not a minimum supported Rust version or a compatibility reference selection.

## Sources and reproducibility

Documentation was retrieved through Context7 using the official tree-sitter and Semgrep documentation repositories. The links above identify primary owners but include moving documentation branches. Dependency and semantic references still need immutable versions/commits in the corresponding research tickets before implementation or conformance claims.
