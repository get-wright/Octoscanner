# Choose module seams and the buildable architecture

Type: grilling
Status: resolved
Claimed by: none
Blocked by: 05, 06, 07, 08

## Question

Which small interfaces should encapsulate rule compilation, language adaptation, structural matching, program indexing, taint solving, and reporting so the agreed behavior can be built and tested in vertical slices?

## Evidence and completion

- Read the codebase-design vocabulary before proposing seams.
- Use prototype evidence and the accepted semantic/CLI contracts rather than starting from a speculative crate inventory.
- Keep tree-sitter trees, grammar-specific normalization, and source-span mapping behind clear boundaries.
- Define ownership/lifetimes and stable intermediate representations only where evidence warrants them.
- Establish adapters for imports/build metadata and call models without making every language share inaccurate semantics.
- State the behavior-level test seam for matcher conformance, local analysis, cross-file summaries, and CLI reporting.
- Record meaningful hard-to-reverse trade-offs as ADRs; link them instead of duplicating their detail.
- Finish with architecture decisions sufficient for `to-spec`, then tracer-bullet implementation tickets. This ticket does not implement the scanner.

## Assets

[Fast rule matching: design proposal and benchmark contract](../../../docs/research/matcher-engine-design.md) proposes a small compile/match interface hiding multi-rule dispatch, captures, sequence state, and range joins. It is a candidate to evaluate with prototype/profile evidence, not an approved architecture or demonstrated speedup.

[Validate Python matching and within-function taint with a prototype](05-python-prototype.md) and [Prototype evaluation and CST-to-taint pipeline feasibility](../../../docs/research/prototype-ast-to-taint-evaluation.md) record the user-approved verdict to replace the prototype's direct CST-walk/flat-env/unindexed internals with a staged *CST → normalized AST → named AST → IL → CFG → summary-based taint* pipeline.

[Module seams and buildable architecture research](../../../docs/research/module-seams-and-architecture.md) synthesizes primary-source evidence from `tree-sitter`, `rust-analyzer`, `salsa`, `ruff`/`ruff_db`, `oxc`, `ast-grep`, `ripgrep`, `semgrep`, and `opengrep` into candidate deep-module seams, a 5-crate workspace layout, O(1) completeness modeling, watch-mode early-cutoff invalidation, vertical-slice test seams, and ADR candidates (including the `notify` `CC0-1.0` licensing finding).

## Answer

Approved by the user, grounded in [Module seams and buildable architecture research](../../../docs/research/module-seams-and-architecture.md) and recorded in [ADR 0004](../../../docs/adr/0004-five-crate-seams-and-two-ir-pipeline.md) and [ADR 0005](../../../docs/adr/0005-handwritten-incremental-engine-over-salsa.md).

### 1. Five-crate virtual Cargo workspace & compiler-enforced seams

Strict acyclic dependency graph: `octo-cli → {octo-lang, octo-match, octo-taint, octo-core}`, and `{octo-lang, octo-match, octo-taint} → octo-core` only (so the three core engines compile in parallel and `tree-sitter` physically cannot leak past `octo-lang`; zero speculative micro-crates):

- **`octo-core`:** Pure shared domain types (`FileId`, `ByteSpan`, `OriginSpan`, `ExpansionTable`, `NormalizedAst`, `FileSymbols`, `FunctionCfg`, `ProgramModel`, lock-free worker-local O(1) `IncompleteSiteKey` collector separated into `AnalysisDegradation` / `PrecisionTierGap` / `SkippedScope`, `ScanReport`, pure `text`/`json`/`sarif` renderers, and exit-code classifier). Zero `tree-sitter`, zero OS/CLI dependencies.
- **`octo-lang`:** `tree-sitter` 0.27.0 + four grammar crates (Python, Go, C, C++), worker-local `ParserPool`, private watch `TreeCache`, four `LanguageAdapter`s (real seam), bounded C/C++ preprocessor + `SpanMap`, IR/CFG lowering, and `ProgramIndex` (`build_program_model` via four `LanguageIndexAdapter`s + `PathExistenceProbe`).
- **`octo-match`:** Deep module combining atomic fail-closed rule compilation (`compile_rules`) and structural matching (`match_file`) behind one opaque `Send + Sync` `CompiledRuleSet`, keeping mandatory-token prefilters, cross-rule clause deduplication, dispatch tries, capture-slot rollback, memoized sequence exploration, and range/binding joins strictly private.
- **`octo-taint`:** Language-agnostic `TaintSolver` (`bind_taint_specs`, field/container taint shapes, intraprocedural CFG worklist fixpoint, bottom-up Tarjan SCC context-sensitive summary fixpoint with bounded `max_rounds`/`max_shape_depth`, `LibraryModelCatalog`, and span-decoupled trace materialization).
- **`octo-cli`:** `octoscanner` binary (`scan`, `watch`, `validate-rules`), `WorkspaceEngine` (batch + watch coordinator), `rayon` pool, `ignore` discovery, and `FileWatchAdapter`.

### 2. Syntax ownership, minimal public IRs, and C/C++ `OriginSpan` dual view

- `tree_sitter::Tree`, `Node<'tree>`, `TreeCursor<'tree>`, and grammar `kind_id`s stay strictly private inside `octo-lang`. Each file lowers in one `TreeCursor` pass into `'static`, `u32`-indexed arena structures referencing `Arc<str>` via `ByteSpan(u32, u32)` (eliminating per-node `String` copies).
- **Two public IR seams only:**
  1. Immutable `NormalizedAst` + immutable `FileSymbols` side-table overlay (no cloned `NamedAst` tree).
  2. Per-callable `FunctionCfg` of linearized 3-address `IlInstr`s with explicit `Lval`/`Rval`, typed edges, separate closure CFGs, and precomputed temporary liveness (structured `IlStmt` stays private inside CFG construction).
- **`OriginSpan` + `SpanMap` provenance:** C/C++ structural `mode: search` rules match original unpreprocessed source (`SpanMap::Identity`), while C/C++ taint-spec matching and IL lowering run over bounded macro-expanded `NormalizedAst` mapped back to original UTF-8 spans via `SpanMap` (preserving macro call-site and definition-site provenance). Benchmark single-pass `NormalizedAst` construction vs a flat CST view on Django before freezing matcher internals (per [matcher-engine-design.md](../../../docs/research/matcher-engine-design.md)).

### 3. `ProgramIndex` → `TaintSolver` and Matcher → Taint seams

- `ProgramIndex` runs a cheap, taint-independent local binding pre-pass (local Python receiver MRO, local C function-pointer/struct bindings, C++ constructor disambiguation) once per file to produce an immutable multi-target `ProgramModel` (`Direct`, `PolymorphicMayTaint`, `FireAndForget`, `External`, `Unresolved`) before `TaintSolver` starts—sharing work across all rules and keeping Tarjan SCCs static.
- `octo-match` emits `RawSpecMatches` (with [ADR 0001](../../../docs/adr/0001-rule-exactness-semantics.md) `exact` defaults already normalized at rule compilation) once per file; `octo-taint`'s private `bind_taint_specs` pre-pass binds matches onto `IlNodeId`s once per `(FunctionCfg, RuleId)` using `AstNodeId` correspondence plus largest-contained-non-synthetic-`IlNodeId` selection when `exact == true` (zero float-overlap heuristics, zero CST rescanning).

### 4. Incremental watch engine (`WorkspaceEngine`) & strict OSI `FileWatchAdapter`

- Implement resident watch-mode incrementality as a lightweight handwritten 5-stage coordinator inside `WorkspaceEngine` rather than `salsa` (`0.29.0`) (per [ADR 0005](../../../docs/adr/0005-handwritten-incremental-engine-over-salsa.md)):
  - **Early Cutoff #1 (`FileExportSummary: Eq`, zero byte offsets):** In-body edits skip `ProgramIndex`/`CallGraph` rebuilds.
  - **Early Cutoff #2 (span-decoupled `FunctionSummary: Eq` + `FileSpanMap`):** Whitespace/sibling edits skip caller cascades while Stage 5 materializes exact updated spans.
  - **Negative-existence tracking (`probed_missing_paths`):** File additions invalidate shadowed imports/headers; renames apply atomically.
  - **Bounded memory:** Batch mode drops heavy `Tree`/`IL`/`CFG` arenas immediately per file/SCC (≤ 1 GiB RSS); watch mode retains them under a byte-capped LRU/SIEVE cache.
- **Strict OSI-approved-only `FileWatchAdapter`:** Exclude `notify` (`CC0-1.0`, not OSI-approved). Isolate OS watching behind `FileWatchAdapter` in `octo-cli`, implementing a thin OSI-permissive production adapter (direct MIT/Apache-2.0 OS watch bindings such as `inotify`/`kqueue`/Windows directory watch + portable mtime+hash polling fallback) alongside an in-memory test adapter.

### 5. Behavior-level testing seams & 7-slice tracer-bullet handoff order

Every test crosses a module's external interface (replace, don't layer) and survives internal refactors:
1. Rule compilation (`octo_match::compile_rules` vs 6 invalid-config fixtures + ADR-0001 defaults).
2. Structural matching (`octo_match::match_file` vs reference/OSS structural oracles + dual-matcher differential suite + forced `MatchStateBudgetExceeded`).
3. Local taint & IR lowering (`octo_lang` + `octo_match` + `octo_taint` vs 24/24 reference + 7/7 OSS + isolated CFG/shape/exactness tests).
4. Cross-file precision tiers (`octo_lang::build_program_model` + `octo_taint::solve_taint_rule` vs all 16+ positive/negative Python/Go/C/C++ scenarios + parser-free synthetic `TaintSolver` tests).
5. Watch-vs-batch equivalence (`WorkspaceEngine::scan_batch` vs `apply_delta` via in-memory `FileWatchAdapter` across edits, whitespace shifts, adds/shadowing, deletes, atomic renames, rule/metadata edits, and forced heavy-cache eviction).
6. Reporting & black-box CLI (`octo_core::report` + `octoscanner` binary determinism, `--jobs=1` vs `--jobs=N` byte-for-byte JSON/SARIF 2.1.0 parity, exit codes `0`/`1`/`2`/`3` + `--strict-complete`, offline execution).

**Tracer-bullet sequence for `to-spec` → implementation tickets:**
1. **Slice 1:** Python structural matching + fail-closed invalid configs (`octo-core`, `octo-lang` Python, naive verified `octo-match`, `octo-cli` batch `text`/`json`/`sarif`).
2. **Slice 2:** Python local taint on `NormalizedAst` + `FunctionCfg` (`octo-taint` intra + field/container shapes + ADR-0001 exactness + O(1) completeness) → 24/24 reference + 7/7 OSS.
3. **Slice 3:** Optimized matcher internals behind unchanged `octo-match` seam (dispatch trie, capture rollback, sequence memoization, range joins) → differential suite + Django throughput gate (≤ 1.0× Semgrep, ≤ 1 GiB RSS).
4. **Slice 4:** Python cross-file summaries (`ProgramIndex` + SCC `TaintSolver`) + `octoscanner watch` (`WorkspaceEngine` + OSI `FileWatchAdapter` + batch-equivalence gate + ≤ 250 ms local / ≤ 1.5 s cross-file p95).
5. **Slices 5–7:** Go, C, and C++ vertical slices behind `LanguageAdapter` + `LanguageIndexAdapter` covering all 16+ cross-file scenarios and four core vulnerability classes.
