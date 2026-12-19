# 09: Go structural matching and within-function taint

**What to build:** Go structural matching and **Within-function analysis** via a Go `LanguageAdapter` in `octo-lang` plugged directly into the shared `octo-match` and `octo-taint` engines, enabling `octoscanner scan` and `octoscanner validate-rules` to check Go files for structural patterns and local data-flow vulnerabilities.

**Blocked by:** 04: Python within-function taint analysis, exactness, and collapsed traces

**Status:** ready-for-agent

- [ ] Go `LanguageAdapter` wraps pinned `tree-sitter-go` (0.25.0) privately inside `octo-lang`, implementing annotated token-aware Go pattern rewriting (`$METAVAR` and `...`) that fails closed on invalid rule patterns.
- [ ] Single-pass `TreeCursor` lowering produces `'static` `NormalizedAst` + `FileSymbols` and `FunctionCfg` of 3-address `IlInstr`s accurately modeling Go assignments, multi-return values, `switch` (no implicit fallthrough; explicit `fallthrough` modeled), labeled `break`/`continue`, loops, `defer` (eager argument evaluation + LIFO cleanup blocks before function exit), and `AmbiguousCallOrCast` nodes (`T(x)` vs generic call `G[T](x)`).
- [ ] Shared `octo-match` and `octo-taint` execute Go search and taint rules unchanged with ADR 0001 exactness, field/container shapes, and collapsed terminal / JSON / SARIF traces.
- [ ] Paired vulnerable and safe/sanitized Go regression fixtures pass for structural matching and local command-injection, SQL-injection, and path-traversal flows.
