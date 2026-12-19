# 07: Incremental watch engine (`WorkspaceEngine`) and batch-equivalence gate

**What to build:** Resident in-memory incremental scanning inside `WorkspaceEngine` (ADR 0005), coordinating all five pipeline stages across source edits, file additions/deletions/renames, rule edits, and project metadata changes while staying within memory bounds and producing findings, stitched traces, and completeness summaries identical to a cold `octoscanner scan`.

**Blocked by:** 03: SARIF 2.1.0 reporting, resource limits, and graceful signal cancellation; 06: Shared interprocedural summary solver and Python cross-file taint

**Status:** ready-for-agent

- [ ] `WorkspaceEngine` implements the handwritten 5-stage incremental coordinator with Early Cutoff #1 (`FileExportSummary` structural equality with zero byte offsets so in-body edits skip `ProgramIndex`/`CallGraph` rebuilds) and Early Cutoff #2 (span-decoupled semantic `FunctionSummary` equality paired with per-file `FileSpanMap` so whitespace/sibling edits halt caller cascades while Stage 5 materializes exact updated spans).
- [ ] Negative-existence path tracking (`probed_missing_paths`) automatically invalidates dependent importers/translation units when a newly created file shadows a previously missing module or header; file renames execute atomically as a single `(Delete, Add)` revision.
- [ ] Rule edits recompile affected rules atomically (handling presentation-only edits without re-matching, and isolating pattern/exactness edits to the changed rule), and invalid mid-watch rule or metadata edits report errors cleanly without crashing or corrupting resident state, recovering on the next valid save.
- [ ] Heavy artifacts (`tree_sitter::Tree`, `NormalizedAst`, `FunctionCfg`, `RawSpecMatches`) are managed behind a byte-capped LRU/SIEVE cache within the 1 GiB RSS budget (never relying on empty tree-sitter `changed_ranges` alone for invalidation).
- [ ] Differential test harness driven through an in-memory `FileWatchAdapter` verifies exact equivalence (findings, UTF-8 byte spans, stitched traces, `Incomplete analysis`, and exit classification) against cold `octoscanner scan` across local edits (including empty `changed_ranges` identifier edits), whitespace shifts, cross-file signature edits, file add/shadowing/delete/rename, rule/metadata edits, invalid-edit recovery, and forced cache eviction (`cap = 0` and small caps).
- [ ] Meets repeated-scan latency targets on Django-scale Python repositories: p95 ≤ 250 ms for a single-file local edit and p95 ≤ 1.5 s for a cross-file signature or import edit.
