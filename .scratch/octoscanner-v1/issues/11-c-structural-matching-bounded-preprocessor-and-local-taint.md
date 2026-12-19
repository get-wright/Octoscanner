# 11: C structural matching, bounded preprocessor with `OriginSpan`, and within-function taint

**What to build:** C structural matching, bounded scanner-owned preprocessing with `OriginSpan` + `SpanMap` provenance, and **Within-function analysis** inside `octo-lang` plugged into the shared `octo-match` and `octo-taint` engines. Structural search rules match original unpreprocessed C source while taint rules and IL lowering operate over bounded `#include`, `#ifdef`/`#if`, and simple `#define` expansions mapped cleanly back to original UTF-8 spans.

**Blocked by:** 04: Python within-function taint analysis, exactness, and collapsed traces

**Status:** ready-for-agent

- [ ] C `LanguageAdapter` wraps pinned `tree-sitter-c` (0.24.2) privately inside `octo-lang`, implementing annotated C pattern rewriting (`$METAVAR` disambiguated from ordinary identifiers and `...` ellipses) that fails closed on invalid rule patterns.
- [ ] Private bounded C preprocessor expands local `#include`, `#ifdef`/`#if`, and simple object-/function-like `#define` macros under explicit expansion depth and token budgets, producing an `ExpandedBuffer` + binary-searchable `SpanMap` that maps every expanded AST/IL node back to its original UTF-8 `OriginSpan` (recording macro call-site and def-site provenance in `ExpansionTable`) before dropping the expanded buffer.
- [ ] Dual-view matching honors ADR 0002 and ADR 0004: `mode: search` structural rules match the original unpreprocessed `NormalizedAst`, while C taint-spec patterns and `FunctionCfg` lowering run on the bounded expanded view so macro-wrapped sinks (such as `#define RUN(x) system(x)`) match and report at original source spans.
- [ ] Complex preprocessor constructs (`##` token pasting, split-brace `#ifdef` conditionals, missing headers, or macro budget exhaustion) stop cleanly without crashing and emit site-deduplicated **Incomplete analysis** diagnostics.
- [ ] Single-pass lowering builds `FunctionCfg` accurately modeling C `goto` + labels, `switch` fallthrough, loops, pointers/struct fields (`->` and `.`), and local direct/struct-field function-pointer bindings, passing paired vulnerable and safe/sanitized C local fixtures for command injection, path traversal, and unsafe format-string / memory-copy sinks.
