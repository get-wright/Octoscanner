# 01: Fail-closed rule validation CLI and workspace scaffold

**What to build:** A working `octoscanner validate-rules` CLI command backed by the 5-crate virtual Cargo workspace (`octo-core`, `octo-lang`, `octo-match`, `octo-taint`, `octo-cli`) with `tree-sitter` strictly quarantined in `octo-lang` and an OSI-permissive, span-preserving YAML parser. Running `octoscanner validate-rules` against one or more YAML rule files or directories validates the documented Semgrep/OpenGrep rule subset atomically and fails closed with exit code `2` and actionable YAML locations before any target source file is read.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Virtual Cargo workspace compiles cleanly with the acyclic 5-crate dependency graph (`octo-cli` depends on `octo-lang`, `octo-match`, `octo-taint`, `octo-core`; the three middle crates depend only on `octo-core`, and only `octo-lang` depends on `tree-sitter` and the four pinned MIT grammar crates).
- [ ] `octoscanner validate-rules` loads repeatable `--rules <path>` files or directories offline and returns exit `0` on valid supported rules and exit `2` (error output strictly on stderr) on any invalid or unsupported rule configuration without reading target source files.
- [ ] `octo-match`'s `compile_rules` atomically rejects all six pre-authored invalid-config rejection cases (`E_UNSUPPORTED_OPERATOR`, `E_UNSUPPORTED_OPTION`, `E_FOCUS_UNBOUND`, `E_PATTERN_PARSE`, `E_RULE_SHAPE`, `E_DUPLICATE_RULE_ID`) with rule ID (when available), YAML location, offending key/pattern span, and clear explanation.
- [ ] Optional boolean `exact` fields on **Taint source**, **Sanitizer**, and **Taint sink** clauses validate strictly and normalize omitted defaults to `source: false`, `sanitizer: false`, `sink: true` per ADR 0001.
- [ ] Python pattern lowering via annotated token-aware rewriting (preserving strings and comments as lexical boundaries) fails closed on any tree-sitter syntax error or missing-node recovery in a rule pattern.
- [ ] Automated dependency license check confirms all compiled runtime dependencies use permissive OSI-approved licenses (no GPL/LGPL/AGPL and no `CC0-1.0`).
