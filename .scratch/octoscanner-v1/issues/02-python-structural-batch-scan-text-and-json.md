# 02: Python structural batch scanning with deterministic text and JSON output

**What to build:** End-to-end Python batch structural scanning via `octoscanner scan --format text|json`. Users can scan a Python file or project directory with `.gitignore`, optional `.octoscannerignore`, `--include`/`--exclude` globs, and default dependency/test exclusions, receiving accurate structural **Finding**s with exact UTF-8 spans, O(1) site-deduplicated **Incomplete analysis** summaries separating **Analysis degradation** from **Precision-tier gap**s, ADR 0003 exit codes (`0`/`1`/`2`/`3` plus `--strict-complete`), and worker-count-independent deterministic JSON `1.0` output.

**Blocked by:** 01: Fail-closed rule validation CLI and workspace scaffold

**Status:** ready-for-agent

- [ ] `octo-lang` parses Python files using worker-local reusable `Parser` instances and lowers each file in one `TreeCursor` pass into `'static`, `u32`-indexed `NormalizedAst` arenas referencing immutable source text via `ByteSpan` (never leaking `tree_sitter::Tree` or `Node<'tree>` past `octo-lang` and never allocating per-node `String` copies).
- [ ] `octo-match`'s `match_file` implements verified structural matching for `pattern`, `patterns`, `pattern-either`, `pattern-inside`, `pattern-not`, repeated **Metavariable** unification, branch-local `pattern-either` bindings, downward-scoped statement/argument ellipses (`...`), and post-filter `focus-metavariable`.
- [ ] Passes 15/15 structural findings in the pinned reference conformance suite and the structural finding in the pinned Python OSS corpus with exact UTF-8 byte spans and zero false positives on negative cases.
- [ ] Target discovery honors `.gitignore`, `.octoscannerignore`, repeatable `--include`/`--exclude`, `--no-gitignore`, `--include-tests`, and default exclusions (`site-packages`, `vendor`, system headers, Go `testdata`/tests).
- [ ] Worker-local lock-free O(1) `IncompleteSiteKey` deduplication classifies `AnalysisDegradation`, `PrecisionTierGap`, and `SkippedScope`; default `--format text` prints a concise category/count summary (full site list under `--verbose-incomplete`), and `--format json` emits versioned `schema_version: "1.0"` output that is byte-for-byte identical between `--jobs 1` and `--jobs N`.
- [ ] Exit codes honor ADR 0003: `0` when zero findings and zero **Analysis degradation** (even with routine **Precision-tier gap**s), `1` on findings (taking precedence over `3`), `2` on fail-closed CLI/rule/config/fatal I/O errors, and `3` on **Analysis degradation** with zero findings or any **Incomplete analysis** under `--strict-complete`.
