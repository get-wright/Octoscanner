# Module seams and buildable architecture research

## Status and conclusion

This research note synthesizes three primary-source architectural investigations supporting [Choose module seams and the buildable architecture](../../.scratch/sast-scanner/issues/09-module-boundaries.md). It uses the `codebase-design` vocabulary (**Module**, **Interface**, **Implementation**, **Depth**, **Seam**, **Adapter**, **Leverage**, **Locality**) and [GLOSSARY.md](../../GLOSSARY.md) domain terms. It records primary-source evidence and concrete proposals for grilling; it does not approve production architecture or resolve ticket 09.

Every claim carries one of three epistemic labels: **Observed** (directly verified in a pinned repository file, official documentation, or cited source), **Inferred** (logical consequence of observed facts), or **Proposed** (candidate design choice awaiting user confirmation). Unverified items are isolated in [Unverified claims and open risks](#unverified-claims-and-open-risks).

**Core recommendations (Proposed):**

1. **Encapsulate `tree_sitter::Tree`, `Node<'tree>`, `TreeCursor<'tree>`, and `Parser` strictly inside `octo-lang`.** Lower each file in a single `TreeCursor` pass into compact, `'static`, `u32`-indexed arena structs referencing `Arc<str>` via `ByteSpan(u32, u32)`—eliminating the throwaway prototype's 12.08M per-node `String` allocations and preventing `'tree` lifetimes from leaking across the codebase.
2. **Expose only two public IR seams:** (a) an immutable `NormalizedAst` (with an immutable `FileSymbols` side-table overlay rather than a cloned `NamedAst` tree) and (b) per-callable `FunctionCfg` basic blocks containing linearized 3-address-code `IlInstr`s (keeping structured `IlStmt` private inside CFG construction). Use `OriginSpan` + `SpanMap` so C/C++ structural search rules match original source while bounded macro/conditional expansion maps taint spans back to original UTF-8 spans.
3. **Separate `ProgramIndex` from `TaintSolver` at an immutable `ProgramModel` seam.** Run a taint-independent local call-binding pre-pass before finalizing `CallGraph`, so the shared four-language `TaintSolver` consumes an immutable multi-target `CallGraph` (`Direct`, `PolymorphicMayTaint`, `FireAndForget`, `External`, `Unresolved`) and never inspects language syntax or dispatch rules. Bind `RawSpecMatches` onto `IlNodeId`s once per callable (enforcing [ADR 0001](../adr/0001-rule-exactness-semantics.md) by construction via IL linearization + maximal contained node matching).
4. **Keep Rule Compilation and Structural Matching behind one deep `octo-match` module (`compile_rules` + `match_file`) with an opaque `CompiledRuleSet`**, and model **Incomplete analysis** with `Copy` `IncompleteSiteKey`s separated into `AnalysisDegradation`, `PrecisionTierGap`, and `SkippedScope` ([ADR 0003](../adr/0003-exit-codes-and-incomplete-analysis-tiers.md)) using worker-local O(1) `HashSet` deduplication.
5. **Use a lightweight handwritten 5-stage incremental coordinator (`WorkspaceEngine`) rather than `salsa` (`0.29.0`) for v1 watch mode**, using two early-cutoff barriers (`FileExportSummary` and span-decoupled `FunctionSummary` + `FileSpanMap`), negative-existence path tracking, and byte-capped heavy-artifact eviction.
6. **Organize the Rust repository as a 5-crate coarse-grained virtual workspace** (`octo-core`, `octo-lang`, `octo-match`, `octo-taint`, `octo-cli`) with strictly acyclic dependencies, and isolate OS file watching behind a narrow `FileWatchAdapter` seam (**critical license finding:** Rust's `notify` crate is `CC0-1.0`, which is **not** OSI-approved).

---

## Pinned primary sources

External sources were inspected on 2026-12-19.

### Local repository sources (Observed)

| Source | Path / Revision |
| --- | --- |
| Domain glossary & ADRs | `GLOSSARY.md`, `docs/adr/0001-rule-exactness-semantics.md`, `docs/adr/0002-standalone-tiered-project-wide-taint.md`, `docs/adr/0003-exit-codes-and-incomplete-analysis-tiers.md` (`main`) |
| Settled planning decisions | `.scratch/sast-scanner/issues/{05-python-prototype,06-project-wide-taint,08-release-acceptance,09-module-boundaries}.md` (`main`) |
| Parser & grammar pins | `docs/research/tree-sitter-foundations.md`, `docs/research/evidence/tree-sitter-pins.json`, `tools/parser-probe/src/main.rs` (`main`) |
| Prototype & matcher research | `docs/research/prototype-ast-to-taint-evaluation.md` (citing `origin/prototype/python-local-analysis` at `8af57eb3209a29bc107e3208e3d3501658b79189`), `docs/research/matcher-engine-design.md`, `docs/research/rule-compatibility-contract.md`, `docs/research/language-analysis-prerequisites.md` |

### External primary sources (Observed)

| Project | Revision / Version | Files / Docs Inspected |
| --- | --- | --- |
| `tree-sitter/tree-sitter` | `0.27.0` (`6070dbfefd326bd735e5683eb128cc1b57dad0c0`) | `lib/binding_rust/lib.rs`, `docs/src/using-parsers/2-basic-parsing.md`, `https://docs.rs/tree-sitter/0.27.0/` |
| Tree-sitter grammars | `tree-sitter-python` `0.25.0`, `tree-sitter-go` `0.25.0`, `tree-sitter-c` `0.24.2`, `tree-sitter-cpp` `0.23.4` | Pinned manifests & ABI evidence in `docs/research/evidence/tree-sitter-pins.json` (all MIT) |
| `rust-lang/rust-analyzer` | `04c127c1e851ed20238566e3c131d7097a664766` | `docs/book/src/contributing/architecture.md` (L1–260), `crates/hir-def/src/item_tree.rs` (L1–100), `crates/hir-def/src/nameres.rs` (L1–120), `crates/base-db/src/lib.rs` (L1–120); `crates/span/src/{lib,map}.rs` & `expr_store.rs` (unpinned web summaries) |
| `salsa-rs/salsa` | `032864f6af722ccade00705b47c2144cf7290239` (`v0.29.0`) | `Cargo.toml`, `src/durability.rs` (L1–90), `book/src/cycles.md` (L1–73), `book/src/tuning.md` (L1–87), `book/src/how_salsa_works.md` (L1–45) |
| `astral-sh/ruff` | `a816d2b41efc2dae71026ef7177e20b8aaa251db` | `crates/ruff_db/src/parsed.rs` (L1–120), `crates/ruff_db/src/files.rs` (L1–110), `Cargo.toml`; `ruff_text_size` & `ty_python_semantic` (unpinned web summaries) |
| `opengrep/opengrep` | `efe383962ff9135c9e3b71a5d95eec94c81d1405` (`1.30.0` at `acf67b45...`) | `src/tainting/{Callee_resolution.mli,Sig_fixpoint.mli,Shape_and_sig.ml,Dataflow_tainting.mli,Dataflow_tainting.ml,Taint_spec_match.mli}`, `src/engine/Match_taint_spec.ml` |
| `semgrep/semgrep` | `2f122b2feb38cc06272b1dde5b482e85eaf3adad` | `src/engine/Match_taint_spec.{mli,ml}`, `src/tainting/Taint.mli`, `src/il/IL.ml`, `src/analyzing/CFG_build.{ml,mli}`, `src/prefiltering/Analyze_rule.mli`, `src/matching/Match_patterns.ml` |
| `oxc-project/oxc` | Unpinned `main` / `docs.rs` | `Cargo.toml`, `crates/{oxc_allocator,oxc_span,oxc_semantic,oxc_cfg}` |
| `ast-grep/ast-grep` | `v0.51.3` (`main`) | `Cargo.toml` (`crates/{core,config,language,cli}`) |
| `BurntSushi/ripgrep` | `main` | `Cargo.toml`, `crates/ignore/Cargo.toml` (`ignore` `0.4.33`–`0.4.35`, `Unlicense OR MIT`) |
| Rust Cargo & crate references | Official docs & crate manifests | `doc.rust-lang.org/cargo/reference/{workspaces,profiles}.html`, `doc.rust-lang.org/reference/visibility-and-privacy.html`, `rayon` (`1.10`/`1.11`, `MIT OR Apache-2.0`), `notify-debouncer-mini` (`0.8.0`, `MIT OR Apache-2.0`), `notify` (`8.x`/`9.0.0`, **`CC0-1.0`**), `https://opensource.org/faq#cc-zero` |

---

## 1. Syntax Ownership, Language Adaptation, and Minimal IR Seams

### 1.1 Containing `tree_sitter::Tree` and `'tree` Lifetimes

**Observed constraints (`tree-sitter` 0.27.0 & prototype profiling):**
- `Parser::parse(&mut self, ...)` requires `&mut self`, while `Node<'tree>` and `TreeCursor<'tree>` borrow lifetime `'tree` from `Tree`. `Node::child(i)` is $O(\log i)$, whereas `TreeCursor` walks sequentially in $O(1)$ per step; grammars expose `u16` `kind_id()` and `Option<NonZeroU16>` `field_id_for_name()`.
- `Node::id()` is unique only within one `Tree` (not across fresh reparses), and `tools/parser-probe/src/main.rs:148–174` proved that editing `value = alpha` to `value = omega` yields an **empty** `changed_ranges` iterator—so incremental watch invalidation cannot trust `changed_ranges` alone.
- In the throwaway prototype (`origin/prototype/python-local-analysis` at `8af57eb`), allocating `Parser::new()` per file and cloning the CST into heap `Syn` nodes with owned `String` text caused **12.08M allocations / 1.37 GB churn** on Django.
- Both `oxc` (`Semantic::into_scoping`, `oxc_cfg::ControlFlowGraph` referencing `Copy` `AstNodeId`s) and `rust-analyzer` (`la_arena::Arena<Expr>` + `ExpressionStoreSourceMap` in `hir-def`) deliberately **sever syntax/arena lifetimes** at the frontend seam, while `ruff_text_size` represents spans as 8-byte `Copy` UTF-8 `TextRange(u32, u32)`.

**Recommended seam (Proposed):**
- Keep `Parser`, `Tree`, `Node<'tree>`, `TreeCursor<'tree>`, and all grammar-specific `u16` ID tables **strictly private inside `octo-lang`**.
- Each worker thread reuses a thread-local `ParserPool` (one `Parser` per grammar) and lowers each file in **one linear `TreeCursor` pass** into `'static`, `Send + Sync`, `u32`-indexed arena structures referencing immutable `Arc<str>` source text via `ByteSpan(u32, u32)`.
- In cold batch mode, `tree_sitter::Tree` (and C/C++ expanded text buffers) are dropped immediately before `parse_and_lower` returns. In watch mode, `octo-lang` privately retains `Tree`s in a byte-capped cache behind the same interface.

### 1.2 Four-Language Adaptation and `OriginSpan` / `SpanMap` Provenance

Per `codebase-design`, four concrete target languages (`Python`, `Go`, `C`, `Cpp`) form a **real seam** (`LanguageAdapter`), not a hypothetical abstraction. `language-analysis-prerequisites.md` (**Observed**) establishes sharp divergences:
- `tree-sitter-cpp` `0.23.4` (ABI 14) depends on `tree-sitter-c ^0.23.1`, distinct from `tree-sitter-c` `0.24.2` (ABI 15).
- Go `G[string]("x")` parses as `type_conversion_expression`; C++ `Widget w(src);` parses error-free as a function declaration; C macros like `#define RUN(x) system(x)` parse `RUN(argv[1])` as an unknown call to `RUN`.
- [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md) requires C/C++ **structural search rules** to match **original unpreprocessed source** while **taint analysis** (and taint-spec matching!) runs over bounded `#include`, `#ifdef`/`#if`, and simple `#define` expansion mapped back to original UTF-8 spans, with `.h` headers analyzed in each including translation unit's language.

**Design rules at the `LanguageAdapter` seam (Proposed):**
- **No leaked grammar kinds and no bloated `OtherExpr` soup:** Language-specific desugaring stays *inside* each adapter (`with ... as` / `except ... as` / `elif` walrus in Python; `defer` LIFO cleanup & `go f(x)` fire-and-forget in Go; `goto`, `switch` fallthrough, `static` linkage, and RAII scope exits in C/C++). Syntactic ambiguities that require project symbols (`AmbiguousCallOrCast` in Go, `AmbiguousDeclOrCtor` in C++) remain explicit AST nodes resolved during naming/indexing without re-parsing.
- **Unmodeled constructs become structured `Opaque` nodes:** Constructs outside a language's **Precision tier** (Python decorators/reflection, Go `import "C"`/channels, C `##` token pasting/split-brace `#ifdef`, C++20 modules) lower to `AstNode::Opaque { code: IncompleteCode, children, origin }` / `IlInstr::Opaque`, preserving child traversal so nested sinks/sources are never silently hidden while recording site-deduplicated **Incomplete analysis**.
- **`OriginSpan` + `SpanMap` provenance (modeled on `rust-analyzer`'s `crates/span/src/map.rs`):**
  ```rust
  pub struct FileId(u32);
  pub struct ByteSpan { pub start: u32, pub end: u32 } // UTF-8 byte offsets
  pub struct ExpansionId(u32);
  pub struct OriginSpan { pub file: FileId, pub range: ByteSpan, pub expansion: Option<ExpansionId> }
  ```
  Python and Go use an identity `SpanMap` (zero allocation, `expansion: None`). The C/C++ adapter runs a private bounded preprocessor emitting an `ExpandedBuffer` + sorted `Vec<(u32, OriginSpan)>` `SpanMap`, resolves every expanded CST span into an `OriginSpan` during single-pass `TreeCursor` lowering, and immediately drops `ExpandedBuffer` and `Tree`. Downstream modules never see preprocessor buffers or `#line` markers.

### 1.3 Minimal Public IRs (Applying the Deletion Test)

| Candidate IR | Decision (Proposed) | Rationale |
| --- | --- | --- |
| **Raw `tree_sitter::Tree`** | **Private** in `octo-lang` | Leaks `'tree` lifetimes and C/C++ grammar-version skew. |
| **`NormalizedAst`** | **Public Seam #1** (see ADR Candidate 2) | Owned flat arena (`Vec<AstNode>`, `AstNodeId(u32)`, `OriginSpan`, `Arc<str>`). Shared by structural matching, indexing, and lowering; gives direct `AstNodeId` correspondence between matched taint specs and IL. |
| **Separate `NamedAst` tree** | **Deleted → `FileSymbols` side-table overlay** | Mirrors `oxc_semantic::Scoping` and `rust-analyzer::BodySourceMap`: avoids cloning the entire AST just to attach `SymbolId`/`ScopeId` and resolved Go/C++ ambiguities. |
| **Structured `IlStmt`** | **Private** inside `octo-lang` CFG builder | Passes deletion test: in Semgrep (`IL.ml` → `CFG_build.ml`), structured `IlStmt` exists solely to be flattened into CFG blocks; no downstream solver reads it. |
| **`FunctionCfg` of 3-address `IlInstr`s** | **Public Seam #2** | Minimal language-agnostic graph (`BasicBlock`s, `IlInstr::{Assign, Call, Opaque}`, explicit `Lval(VarBase, SmallVec<[Offset; 2]>)`, typed edges `Normal|Branch|Exception|Cleanup|BackEdge`, separate closure CFGs, optional precomputed temporary liveness per OpenGrep `with_liveness`). Handles C `goto`/`switch` fallthrough, Go `defer`, C++ RAII, and [ADR 0001](../adr/0001-rule-exactness-semantics.md) evaluation order cleanly—unlike Python-only `UseDefMap` (Ruff `ty`). |

---

## 2. Program Indexing, Taint Solving, and Matcher-to-Taint Seams

### 2.1 `ProgramIndex` → `TaintSolver` Seam: Immutable `ProgramModel`

**Observed contrast:** In OpenGrep (`Callee_resolution.mli:48–83`), `identify_callee` takes `lang: Lang.t` and raw `AST_generic.expr` and returns a single `fn_id option`. That couples callee lookup to language syntax and cannot represent multi-target polymorphic calls natively.

**Proposed Seam (`ProgramModel`):**
- **`ProgramIndex`** (inside `octo-lang`, backed by 4 real `LanguageIndexAdapter`s + a `PathExistenceProbe` for deterministic in-memory testing and negative-existence tracking) ingests per-file `FileExportSummary`s, `LocalCallHints`, and standalone metadata (`go.mod`, `go.work`, `compile_commands.json`, `compile_flags.txt`, Python source roots).
- A **cheap, taint-independent local binding pre-pass** resolves ADR-0002's locally known Python receiver classes (static C3 MRO), locally tracked C function pointers/struct fields (`o.exec = helper`), and C++ constructor disambiguations (`Widget w(src);`) *once per file* before finalizing `CallGraph`—so work is shared across all 10–1,000 rules and `TaintSolver` receives a strictly immutable `ProgramModel`:
  - `CallableCatalog`: `CallableId -> CallableMeta` (params, receiver, linkage, language, file, origin).
  - `CallGraph`: `CallSiteId -> CallResolution` + precomputed reverse caller adjacency:
    - `Resolved(SmallVec<[CallableId; 4]>, ResolutionKind)` where `ResolutionKind` is `Direct`, `PolymorphicMayTaint` (Go structural interfaces, C++ CHA, ambiguous `#ifdef`, C++ overload ties), or `FireAndForget` (Go `go f(x)`).
    - `External(ExternalSymbolId)` (consults `LibraryModelCatalog`, else conservative unknown-call propagation).
    - `Unresolved(IncompleteCode)` (records site-deduplicated **Incomplete analysis** and applies conservative unknown-call propagation).
  - `probed_missing_paths: BTreeSet<VirtualPath>` (feeds watch-mode negative-existence tracking).
- **Leverage & Locality:** `TaintSolver` (`octo-taint`) has **zero dependency on `tree-sitter` or language adapters** and can be unit-tested purely against synthetic `ProgramModel` + `FunctionCfg` fixtures.

### 2.2 Structural Matcher → Taint Solver Seam & ADR-0001 Exactness

**Observed pitfalls:**
- Semgrep (`Match_taint_spec.ml:27–65, 665–705`) documents that statement-vs-expression token mismatches (`foo(x);` vs `foo(x)`) break exact span equality and forced a fragile `overlap > 0.99` heuristic; OpenGrep (`Taint_spec_match.mli:40–58`, `Dataflow_tainting.ml:4015–4042`) solves this via `Best_matches` (selecting the largest contained CFG node per exact spec match).
- Running C/C++ taint-spec patterns only on unpreprocessed source fails on `#define RUN(x) system(x)`.

**Proposed Seam (`RawSpecMatches` → one-shot `bind_taint_specs`):**
1. **`octo-match` (`compile_rules` + `match_file`):** Normalizes omitted `exact` defaults once at rule compilation (`source: false`, `sanitizer: false`, `sink: true` per [ADR 0001](../adr/0001-rule-exactness-semantics.md)), shares deduplicated structural pattern plans across search and taint rules, and emits `FileMatchOutput { structural_findings, raw_taint_specs, incomplete_events }` in a single pass. For C/C++, `mode: search` rules match `OriginalView` while taint-spec clauses match `AnalysisView` (the bounded macro-expanded `NormalizedAst` carrying `OriginSpan`s back to original source).
2. **`bind_taint_specs` (private pre-pass inside `octo-taint`):** Binds `RawSpecMatches` onto `IlNodeId`s once per `(FunctionCfg, RuleId)` using `AstNodeId` correspondence plus largest-contained-non-synthetic-`IlNodeId` selection when `exact == true` (generalizing OpenGrep's `Best_matches` without float heuristics), and binds all contained non-synthetic `IlNodeId`s when `exact == false`.
3. **ADR-0001 by construction:** Because 3-address-code IL linearizes `y = sanitize(sink(src))` into `t0 = src; t1 = sink(t0); t2 = sanitize(t1); y = t2;` with `exact: true` on `sanitize` bound only to `t2 = sanitize(t1)`, `sink(t0)` fires before `sanitize` cleans `t2` without mutating arguments. During CFG fixpoint iteration, `TaintSolver` does only O(1) integer lookups on `IlNodeId`.

### 2.3 Bottom-Up SCC Summary Fixpoint & Field-Sensitive Shapes

Modeled directly on OpenGrep's `Sig_fixpoint.mli` and `Shape_and_sig.ml` (**Observed**) and ticket 06's contract:
- **Shapes:** Recursive field/container shapes (`Bot | Obj { fields, dynamic_index } | Arg(base, offsets)`) with explicit `Clean` vs inherited cells—eliminating the prototype's whole-environment mutation contamination while matching ADR-0002's named-field + container-level granularity.
- **Bounded SCC convergence:** Tarjan SCCs run callees-first in deterministic order; cyclic SCCs (mutual recursion and indirect interface/CHA cycles) iterate up to `max_scc_rounds` (default `16` per ticket 08) and cut recursive shapes at `max_shape_depth` (default `8`), retaining discovered findings and emitting `AnalysisDegradation` diagnostics rather than panicking.
- **Span-decoupled summaries:** `FunctionSummary` stores only semantic transfer facts and callable-local `TraceStepRef(CallableId, StepId)`—**never** absolute file byte offsets—so `FunctionSummary: Eq` enables watch-mode early cutoff while Stage 5 materializes exact spans from `FileSpanMap`.

---

## 3. Incremental Watch Mode: Handwritten 5-Stage Coordinator vs `salsa`

### 3.1 Primary-Source Evidence on `salsa` (`0.29.0`), `rust-analyzer`, and `ruff_db` (Observed)

- **`rust-analyzer` (`04c127c`):** `ItemTree` (`item_tree.rs:1–31`, `architecture.md:165–176`) strips function bodies so typing inside a body never invalidates `DefMap`; `hir-*` crates are explicitly coupled to Salsa (`"not an api boundary"`, `architecture.md:158–171`).
- **`salsa` (`032864f`, `v0.29.0`):** Marked `"experimental"` (`Cargo.toml:9`). Panics on cycles by default and **panics if a cycle exceeds 200 fixpoint iterations** (`book/src/cycles.md:3, 34`). LRU/SIEVE evicts memoized values but **not query keys, dependency metadata, or input IDs** (`book/src/tuning.md:60–62`), and **never evicts parsed ASTs within the same revision** (`ruff_db/src/parsed.rs:35`).
- **`ruff_db` (`a816d2b`):** Tracks `FileStatus::NotFound` inputs (`files.rs:37–49, 70–74`) so newly created files automatically invalidate shadowed imports, and disables eviction/uses `Durability::NEVER_CHANGE` (`Files::freeze`) in batch runs (`files.rs:68, 86–101`).

### 3.2 Recommendation: Handwritten 5-Stage Coordinator Behind `WorkspaceEngine` (Proposed)

| Dimension | `salsa` (`0.29.0`) | Handwritten 5-Stage `WorkspaceEngine` (Recommended) |
| --- | --- | --- |
| **Bounded SCC fixpoint** | Clashes with 200-round panic cap; SCC solver must still run inside one coarse query. | Runs bounded Tarjan SCC fixpoint directly on the dirty subgraph with non-panicking `AnalysisDegradation` reporting. |
| **Batch peak RSS (≤ 1 GiB gate)** | Never evicts within a single revision and retains query metadata until DB drop. | Same pure pipeline drops `Tree`/`IL`/`CFG` immediately per file/SCC in batch mode; watch mode caps heavy artifacts in an explicit LRU/SIEVE cache. |
| **Module Depth & testability** | `&dyn Db` spreads across internal crates; unit tests must spin up a Salsa DB. | `octo-lang`, `octo-match`, and `octo-taint` remain pure, DB-free modules taking immutable inputs and returning values. |
| **Soundness risk** | Automatic dependency tracking. | Manual 5-stage graph + negative-existence tracking, **verified by a mandatory differential fresh-vs-incremental test suite** (covering edits, whitespace shifts, adds/shadowing, deletes, atomic renames, rule/metadata edits, and forced cache eviction). |

**Two Early-Cutoff Barriers inside `WorkspaceEngine`:**
1. **Early Cutoff #1 (`FileExportSummary: Eq`, zero byte offsets):** In-body edits never rebuild `ProgramIndex` or `CallGraph`.
2. **Early Cutoff #2 (`FunctionSummary: Eq`, zero byte offsets + `FileSpanMap`):** Edits that leave a callee's taint summary unchanged stop caller cascades; Stage 5 re-materializes exact trace spans from updated `FileSpanMap`s in microseconds—guaranteeing byte-for-byte parity with cold `octoscanner scan`.

---

## 4. Rule Compilation, Reporting/Completeness, Workspace Layout, and Licensing

### 4.1 Deep Matcher Seam (`octo-match`)

Keep **Rule Compilation** and **Structural Matching** behind **one deep module** with **two public entry points** and an opaque, `Send + Sync` `CompiledRuleSet`:
- `compile_rules(sources: &[RuleSource<'_>], host: &dyn PatternLanguageHost) -> Result<CompiledRuleSet, Vec<RuleConfigError>>` (atomic fail-closed before reading target source; enforces the 6 invalid-config codes and ADR-0001 `exact` defaults).
- `match_file(rules: &CompiledRuleSet, view: &NormalizedAstView<'_>, limits: &MatchLimits, scratch: &mut MatchScratch) -> FileMatchOutput` (pure, thread-safe, zero global locks).

Keeping the compiled pattern plan private preserves **Locality**: prefilter extraction, cross-rule clause deduplication, root/callee/keyword discrimination tries, numeric capture-slot rollback logs, memoized ellipsis sequence states, and sorted interval/binding joins can all be optimized or swapped (and differentially tested against a simple reference matcher) without touching any caller.

### 4.2 O(1) Site-Deduplicated Incomplete Analysis & Pure Reporting (`octo-core`)

To eliminate the prototype's 9.82 s O(N²) cross-file dedup bottleneck and 140,169-warning Django dump while honoring [ADR 0003](../adr/0003-exit-codes-and-incomplete-analysis-tiers.md) and ticket 08's `text`/`json`/`sarif` contracts:
- **`IncompleteClass`** directly encodes the glossary taxonomy: `AnalysisDegradation` (hard parse/budget/timeout/missing-configured-metadata failures → exit `3` when zero findings), `PrecisionTierGap` (routine documented gaps → exit `0` unless `--strict-complete`), and `SkippedScope` (excluded build-tag/vendor files).
- **Compact `Copy` dedup key (`IncompleteSiteKey`):** `(FileId, ByteSpan, IncompleteCode, Option<RuleId>)` (~24 bytes). Each Rayon worker collects into a lock-free local `FxHashSet<IncompleteSiteKey>` (**O(1) amortized**), merged deterministically in `build_scan_report`. Because field/container taint shapes model collections directly, ordinary literals never emit per-node `W_CONTAINER` spam.
- **Pure reporting interface (`octo-core::report`):** `build_scan_report(...) -> ScanReport` owns deterministic sorting (independent of `--jobs`), finding deduplication (`(rule_id, source_site, sink_site)` keeping shortest trace), default statement-level trace collapsing (omitting raw byte offsets for `text`), and category/count completeness aggregation. Pure writers `render_human`, `render_json` (`schema_version: "1.0"`), `render_sarif` (SARIF 2.1.0 with `codeFlows` + `invocations`), and `classify_exit_code` write to `&mut dyn Write` with zero global stdout/stderr coupling.

### 4.3 Critical Crate License Finding: `notify` Is `CC0-1.0` (Not OSI-Approved)

Ticket 08 requires **permissive OSI-approved runtime dependencies** (no GPL/LGPL/AGPL linked into `octoscanner`). Primary-source audit (**Observed**):
- `tree-sitter` `0.27.0` and all four grammars: **MIT** (OSI-approved).
- `rayon` `1.10`/`1.11`: **MIT OR Apache-2.0** (OSI-approved).
- `ignore` `0.4.33`–`0.4.35`: **Unlicense OR MIT** (OSI-approved via MIT).
- `notify-debouncer-mini` `0.8.0`: **MIT OR Apache-2.0**, **BUT** depends transitively on `notify` (`8.x`/`9.0.0`), whose license is **`CC0-1.0`**. Per `https://opensource.org/faq#cc-zero`, Creative Commons withdrew CC0 from OSI approval in 2012 due to its patent-rights disclaimer (Clause 4(a)).

**Architectural action (Proposed):** Isolate OS file watching behind a narrow `FileWatchAdapter` seam in `octo-cli` (which we already need for deterministic in-memory watch tests). During ticket 09 grilling, confirm whether `CC0-1.0` is acceptable for `notify` or whether `octo-cli` should bind an OSI-approved OS watcher / polling adapter behind `FileWatchAdapter`—either way, zero analysis or `WorkspaceEngine` code changes.

### 4.4 Recommended Rust Cargo Workspace Layout: 5 Coarse-Grained Crates (Proposed)

Comparing single-crate monolith vs 5-crate coarse workspace (matching `ast-grep`'s `core`/`config`/`language`/`cli` discipline) vs 15–30+ micro-crates (`ruff`/`oxc` multi-product monorepos):

```text
                  octo-cli  (binary, WorkspaceEngine, clap, rayon, ignore, FileWatchAdapter)
                ╱    │    ╲
               ▼     ▼     ▼
       octo-lang  octo-match  octo-taint
               ╲     │     ╱
                ▼    ▼    ▼
                 octo-core  (IDs, OriginSpan, NormalizedAst, FunctionCfg, ProgramModel,
                             IncompleteAnalysis, ScanReport, text/JSON/SARIF renderers)
```

- **Why 5 crates (and no speculative micro-crates):**
  1. **Compiler-enforced seams:** Only `octo-lang` links `tree-sitter` C grammars; `octo-taint` physically cannot depend on `tree-sitter` or language adapters; `octo-cli` isolates OS/CLI/watcher dependencies.
  2. **Parallel compilation:** `octo-lang`, `octo-match`, and `octo-taint` have zero mutual dependencies and compile in full parallel once `octo-core` compiles.
  3. **High Depth & Locality:** No crate-per-optimization sprawl (`octo-prefilter`, `octo-cfg`, `octo-yaml`, etc.).

---

## 5. Behavior-Level Testing Seams for Vertical-Slice Delivery (Proposed)

Every vertical slice tests **through** a module's external interface (`DEEPENING.md`: *"The interface is the test surface"*):

1. **Rule compilation (`octo_match::compile_rules`):** 6 invalid-config fixtures (`tests/conformance/invalid/expected.json`) + ADR-0001 `exact` defaults & atomic pre-read rejection.
2. **Structural matching (`octo_match::match_file`):** Reference structural suite (`structural.py`, 15 findings) + OSS structural rule + **dual-implementation differential test** (naive verified matcher vs optimized indexed/memoized matcher) + forced `MatchStateBudgetExceeded`.
3. **Local taint & IR lowering (`octo_lang` + `octo_match` + `octo_taint`):** Reference taint suite (`taint.py`, 9 findings honoring ADR-0001), pinned Python OSS corpus (7 findings), and isolated CFG/shape tests (loops + forced budget, `with`/`try`/`finally`, Go `defer`, C `goto`/fallthrough, field/container shapes without whole-env contamination).
4. **Cross-file precision tiers (`octo_lang::build_program_model` + `octo_taint::solve_taint_rule`):** All 16+ positive and negative Python/Go/C/C++ scenarios from ticket 06 plus pure parser-free `TaintSolver` fixture tests (SCC recursion, polymorphic may-taint, context sensitivity, cross-file sanitization).
5. **Watch-vs-batch equivalence (`WorkspaceEngine::scan_batch` vs `apply_delta`):** Deterministic in-memory `FileWatchAdapter` driving local edits (including empty tree-sitter `changed_ranges`), whitespace shifts, file add/shadowing/delete/rename, rule/metadata edits, and forced heavy-cache eviction—asserting identical findings, traces, and completeness summaries.
6. **Reporting & black-box CLI (`octo_core::report` + `octoscanner` binary):** Shuffled-input determinism, `--jobs=1` vs `--jobs=N` byte-for-byte JSON/SARIF parity, OASIS SARIF 2.1.0 schema validation, exit codes `0`/`1`/`2`/`3` + `--strict-complete`, offline execution, and external conformance check without mutating independent oracles.

---

## 6. Candidate Hard-to-Reverse Decisions (ADR Candidates for Ticket 09)

1. **No `tree-sitter` lifetimes past `octo-lang` + minimal two-IR pipeline (`NormalizedAst` + `FileSymbols` overlay + `FunctionCfg` of 3-address `IlInstr`s).**
2. **Structural matching substrate (`NormalizedAst` vs flat CST arena):** Unified `NormalizedAst` gives single-pass lowering and direct `AstNodeId` taint binding; benchmark against a flat CST cursor walk on Django for search-only scans before freezing matcher internals.
3. **`OriginSpan` + `SpanMap` dual-view C/C++ provenance:** Search rules match original source; taint specs and IL match bounded macro-expanded view mapped back to original UTF-8 spans.
4. **Handwritten 5-stage `WorkspaceEngine` (with `FileExportSummary` + span-decoupled `FunctionSummary`/`FileSpanMap` early cutoffs) vs `salsa` (`0.29.0`).**
5. **Pre-SCC finalized immutable `ProgramModel` (with taint-independent local binding pre-pass) vs interleaved call-graph discovery.**
6. **5-crate virtual Cargo workspace + `FileWatchAdapter` licensing boundary (`notify` `CC0-1.0` policy).**

---

## Unverified claims and open risks

1. **Exact commit SHAs/line numbers for unpinned upstream summaries:** `oxc` (`oxc_allocator`, `oxc_semantic`, `oxc_cfg`), `rust-analyzer` (`crates/span/src/map.rs`, `expr_store.rs`), `ruff` (`ruff_text_size`, `ty_python_semantic`), and Semgrep `AST_generic` `OtherExpr` counts were inspected via web summaries on 2026-12-19 rather than local pinned checkouts; `rust-analyzer` (`04c127c`), `salsa` (`032864f`), `ruff_db` (`a816d2b`), `opengrep` (`efe3839`), and `semgrep` (`2f122b2`) were inspected at pinned commits.
2. **Rust runtime benchmarks not yet measured:** Neither `NormalizedAst` vs flat CST arena overhead, nor Salsa vs handwritten 5-stage RSS on Django-scale repos, nor 1-crate vs 5-crate `cargo build --timings` has been empirically measured in Rust yet.
3. **`tree-sitter-c` `0.24.2` vs `tree-sitter-cpp` `0.23.4` (`tree-sitter-c ^0.23.1`) node-kind diff:** The version skew is observed, but an exhaustive grammar diff has not been generated; C++ may need small lowering shims where the bundled C grammar differs from `0.24.2`.
4. **Transitive dependency license audit & YAML/watcher crate selection:** Only top-level licenses for `rayon`, `ignore`, `notify-debouncer-mini`, and `notify` were audited. Full `cargo deny` auditing is needed once `Cargo.lock` exists; a span-preserving YAML parser crate (e.g., `saphyr` vs `serde_yml`, since `serde_yaml` is deprecated) and an OSI-approved watcher alternative (if `CC0-1.0` is disallowed) remain to be selected before implementation.
5. **C/C++ header deduplication cache key:** Keying bounded header expansion by `(HeaderFileId, TuCompileContextHash)` is proposed, but real-repo hit rates across multi-TU C/C++ builds have not been measured.
