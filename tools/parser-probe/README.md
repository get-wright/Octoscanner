# Tree-sitter parser probe

Standalone Rust **research evidence**, not the production scanner or the matcher prototype. It verifies runtime/grammar loading, native syntax behavior, query captures, recovery nodes, UTF-8 byte positions, and a small incremental parse.

## Pinned dependencies

| Crate | Version | Grammar ABI |
| --- | --- | --- |
| tree-sitter | 0.27.0 | Runtime accepts 13–15 |
| tree-sitter-python | 0.25.0 | 15 |
| tree-sitter-go | 0.25.0 | 15 |
| tree-sitter-c | 0.24.2 | 15 |
| tree-sitter-cpp | 0.23.4 | 14 |

The manifest pins direct dependencies; `Cargo.lock` pins transitive dependencies. The runtime declares Rust 1.90; the probe was actually tested on Rust 1.92.0/macOS ARM64. No claim is made that the minimum toolchain or other platforms have been tested.

See [dependency provenance and Context7 queries](../../docs/research/evidence/tree-sitter-pins.json).

## Run

From the repository root:

```bash
CARGO_TARGET_DIR=/tmp/sast-parser-probe-target \
  cargo test --locked --manifest-path tools/parser-probe/Cargo.toml

CARGO_TARGET_DIR=/tmp/sast-parser-probe-target \
  cargo run --locked --quiet --manifest-path tools/parser-probe/Cargo.toml

cargo fmt --manifest-path tools/parser-probe/Cargo.toml -- --check

CARGO_TARGET_DIR=/tmp/sast-parser-probe-target \
  cargo clippy --locked --manifest-path tools/parser-probe/Cargo.toml \
  --all-targets -- -D warnings
```

Using an external target directory keeps generated build artifacts out of the research source tree. `cargo run` prints observations as JSON; it does not execute any scanned source program. First-time dependency fetching/building requires the usual trusted Cargo toolchain and registry dependencies; runtime probes themselves require no network.

## Verified behavior

Nine tests pass for the pinned versions:

- Every grammar loads into the runtime and parses a simple program without recovery errors.
- Raw Python metavariables and function-parameter ellipses need pattern-specific parsing.
- Python call ellipsis parses as an ordinary expression, not a pattern operator.
- Streaming queries work with `QueryMatch::captures()` in 0.27.0.
- Source byte offsets and point columns account for multibyte UTF-8.
- A small incremental identifier edit has the same tree shape as a fresh parse.
- That text edit can have **no changed syntax ranges**.
- Missing C punctuation produces a recovery node rather than a fully valid tree.

The report also records raw metavariable/ellipsis behavior for all four languages and permissive standalone fragment parsing. These observations are not matcher conformance tests, type checking, complete language support, or a speed benchmark. The incremental test compares this example's tree shape; it is not proof of general incremental matching equivalence.

## Result artifacts

- [Generated observations](../../docs/research/evidence/tree-sitter-parser-probe.json).
- [Parser and pattern-lowering investigation](../../docs/research/tree-sitter-foundations.md).

The probe contains independently authored code and snippets. Upstream grammars remain registry dependencies; no reference-engine matcher code was copied. The project has not selected its own code license.
