# Runtime and Memory Optimization Routines for Octoscanner

## Status

Research report and prioritized optimization roadmap grounded in Octoscanner's current codebase, architectural constraints ([ADR 0001](../adr/0001-rule-exactness-semantics.md)–[ADR 0005](../adr/0005-handwritten-incremental-engine-over-salsa.md), `deny.toml`), and primary-source systems/compiler/SAST literature. Projected RAM and latency reductions are engineering estimates derived from exact struct layouts and code-path audits; every change must be validated before and after using the measurement routine in Section 2 and the mandatory cold-vs-incremental differential test suite (ADR 0005).

---

## 1. Executive Summary & Measured Bottleneck Map

Octoscanner's measured full-Django baselines (2,791 Python files / ~475k LOC) expose three distinct optimization fronts, each tracing to verified root causes in the current source tree:

| Measured Workload | Current Baseline | Primary Root Causes Verified in Codebase |
|---|---|---|
| **Cold-batch search-only** | 17–19 MiB RSS | Already lean: `NormalizedAst` and `Arc<str>` are dropped per file (`crates/octo-cli/src/scan.rs:1285,1345`). |
| **Cold-batch taint (Django)** | **560–586 MiB RSS**, 2.89s (1 job) / 0.90s (12 jobs) | (1) All 2,791 `FileCfgs` held simultaneously in `WorkerResult::taint_files` (`scan.rs:1244-1262,1453-1479`) despite `compute_relevant_funcs` (`crates/octo-taint/src/interproc.rs:1136-1219`) pruning to a small source-to-sink subgraph. (2) Uncompacted `IlInstr` (~344–360 B inline/instr), `Rval` (~96–104 B), `Lval` (64 B), `BasicBlock` (136 B) in `crates/octo-core/src/ir.rs:76-226`. (3) Unused `FileSymbols` retained inside every `FileCfgs` (`ir.rs:306-310`) even though `octo-taint` never reads it. (4) `BTreeMap`/`BTreeSet` hot-loop overhead in `octo-taint` + glibc multi-arena RSS retention under 12-thread Rayon churn. |
| **Watch mode peak memory (Django)** | **641 MiB VmHWM** | (1) `estimate_cfgs_bytes` (`crates/octo-cli/src/engine.rs:516-525`) hardcodes `96 B/instr` vs actual ~344–360 B inline + heap (`args`, `Lval.offsets`, `String`s, `FileSymbols`, `live_out`) — a **4–6× undercount** defeating the 256 MiB `ByteLruCache` cap. (2) Cold watch init holds all 2,791 `Arc<FileCfgs>` simultaneously in `fresh_cfgs` + `transient_cfgs` outside the LRU cap (`engine.rs:2447,2847-2936`). (3) `FileSpanMap` (`engine.rs:820,2405`) retains every `IlNodeId` + `Rval` span for all 2,791 files permanently on `FileRecord`, even for irrelevant files. |
| **Watch mode local edit latency** | **244.6 ms p95** (~145 ms work past 100 ms debounce) | (1) `materialize_report` (`engine.rs:3722-3987`) scans all 2,791 `FileRecord`s, clones 2,791 path `String`s, re-filters & re-sorts all `program_model.incomplete` precision-tier gaps on every single edit. (2) `compute_relevant_funcs` rebuilds the full ~40k-node reverse call graph **twice per rule** (`plan_needed_files` at `engine.rs:2887` and `solve_taint_rule_incremental` at `interproc.rs:2044`). (3) Stage 4 taint rules solve **sequentially** (`engine.rs:2979`) instead of in parallel. (4) `is_ignored_by_ignore_files` (`crates/octo-cli/src/watch.rs:289-325`) constructs a new `ignore::WalkBuilder` and walks from `probe_root` on every event. |
| **Watch mode cross-file edit latency** | **484.2 ms p95** (~384 ms work past 100 ms debounce) | All local-edit costs PLUS: export/signature change triggers `need_index_rebuild = true` (`engine.rs:2771-2793`), which deep-clones all 2,791 `FileIndexSummary` structs and runs `build_program_model_with_state` (`crates/octo-lang/src/python_index.rs:1391-1723`) **single-threaded across all 2,791 files** instead of parallelizing call resolution or incrementally re-resolving only importers/subclasses of the edited file. |

---

## 2. Measurement-First Profiling Routine (Measure Before Optimizing)

Per *The Rust Performance Book* ([Profiling](https://nnethercote.github.io/perf-book/profiling.html)), never optimize blind. Establish a repeatable harness on the Django fixture before changing any data structure or algorithm:

### 2.1 Exact Type-Size Audit (`-Zprint-type-sizes`)
Run on nightly `rustc` (or add a `#[test]` printing `std::mem::size_of::<T>()` in `octo-core` and `octo-taint`) to get exact compiler-verified sizes, padding, and enum discriminants:

```bash
RUSTFLAGS="-Zprint-type-sizes" cargo +nightly build --release -p octo-core -p octo-taint \
  | grep -E "type: \`(octo_core|octo_taint)::"
```

Target types to track in CI/regression checks: `AstNode`, `OriginSpan`, `Lval`, `Rval`, `CallTarget`, `IlInstrKind`, `IlInstr`, `Terminator`, `BasicBlock`, `FunctionCfg`, `FileSymbols`, `FuncMeta`, `CallSiteMeta`, `SymShape`, `TaintShape`.

### 2.2 Peak Heap & Allocation Site Profiling (`dhat-rs` and `heaptrack`)
- **`dhat-rs`** ([docs.rs/dhat](https://docs.rs/dhat/), [github.com/nnethercote/dhat-rs](https://github.com/nnethercote/dhat-rs), `MIT OR Apache-2.0`): Gate behind an optional Cargo feature `dhat-heap` in `octo-cli` (zero cost when disabled). Produces `dhat-heap.json` showing exact **bytes live at `t-gmax` (peak heap)**, total allocations, and short-lived allocation churn by call stack.
- **`heaptrack`** ([github.com/KDE/heaptrack](https://github.com/KDE/heaptrack)): Zero-code-change Linux heap profiler that intercepts `malloc`/`free` and demangles Rust symbols:
  ```bash
  # Build with debug info in release mode (or a dedicated [profile.profiling] inherits="release", debug=true)
  heaptrack ./target/profiling/octoscanner scan --rules <taint-rules> <django-dir> --jobs 1
  heaptrack_print heaptrack.octoscanner.*.zst --print-peaks 1
  ```
- **OS Peak RSS / `VmHWM` check** (captures allocator fragmentation & glibc arena overhead that `dhat` does not see):
  ```bash
  /usr/bin/time -v ./target/release/octoscanner scan --rules <taint-rules> <django-dir> --jobs 12
  # For watch mode, read VmHWM and VmRSS from /proc/<pid>/status after cold load and after 20 edits.
  ```

### 2.3 CPU Flamegraphs (`samply` / Linux `perf`)
- **`samply`** ([github.com/mstange/samply](https://github.com/mstange/samply), `MIT OR Apache-2.0`) records sampling profiles with zero instrumentation overhead and opens the Firefox Profiler UI (with per-thread Rayon timelines):
  ```bash
  samply record ./target/profiling/octoscanner scan --rules <taint-rules> <django-dir> --jobs 12
  ```
- **Per-stage wall-clock breakdown in `WorkspaceEngine::run_revision` and `scan.rs`**: Add an opt-in env flag (e.g., `OCTOSCANNER_PROFILE=1`) logging microsecond durations for Stage 0 (discovery / ignore-check), Stage 1–2 (parse + match + CFG lower + summary extract), Stage 3 (`ProgramIndex` rebuild vs patch), Stage 4 (`plan_needed_files` + `solve_taint_rule_incremental`), and Stage 5 (`materialize_report` + `build_scan_report` + serialization).

---

## 3. Memory Optimization Routines (Batch 560–586 MiB & Watch 641 MiB VmHWM)

### 3.1 Demand-Driven Two-Pass CFG Retention & Early `FileSymbols` Release

**Primary-source precedent:**
- **IFDS / Demand-Driven Interprocedural Analysis** (Reps, Horwitz, Sagiv, *Precise Interprocedural Dataflow Analysis via Graph Reachability*, POPL 1995) and **FlowDroid** (Arzt et al., PLDI 2014) demonstrate that only procedures on call-graph paths between sources and sinks affect taint results.
- **Meta Infer** ([fbinfer.com](https://fbinfer.com/), [github.com/facebook/infer](https://github.com/facebook/infer)) decouples capture/summary generation from on-demand procedure CFG loading so unused CFGs are never kept resident in RAM simultaneously.

**Octoscanner diagnosis:**
1. **`FileCfgs.symbols` is dead weight after index extraction.** Across the entire workspace (`rg "\.symbols\b" crates/`), `octo-taint` **never accesses `FileCfgs.symbols`**. It is read exclusively by `extract_file_index_summary` (`crates/octo-lang/src/python_index.rs:398,420`), `extract_go_file_summary` (`go_index.rs:1142,1609`), `extract_c_file_index_summary` (`c_index.rs:787-815`), and `cpp_index.rs:191`. Yet every `FileCfgs` retained in `scan.rs` (`TaintFileData.cfgs`) and in `engine.rs`'s `ByteLruCache` keeps `FileSymbols` (`scopes`, `symbols: Vec<SymbolInfo>` with a heap `String` per variable, `node_symbols: FxHashMap<AstNodeId, SymbolId>` with an entry for every identifier AST node, and `callable_params`) alive in memory!
   - **Fix (Quick Win):** Clear or drop `file_cfgs.symbols` immediately after `extract_*_index_summary` finishes (or return `FileSymbols` separately from `lower_file_to_cfgs` so `FileCfgs` only stores `cfgs` + `incomplete`). Zero semantic change; ADR 0004 still keeps `FileSymbols` as the public side-table overlay during lowering/indexing.
2. **All 2,791 `FileCfgs` are retained in RAM in `scan.rs` despite call-graph reachability pruning.** In `crates/octo-cli/src/scan.rs:1244-1262`, every Python/Go worker pushes `TaintFileData { cfgs, summary, raw_specs }` into `acc.taint_files`. Then `solve_taint_rule_with_bound_specs` (`crates/octo-taint/src/interproc.rs:1299`) immediately calls `compute_relevant_funcs(model, &src_funcs, &sink_funcs)` — discarding ~85–95% of Django's functions without ever touching their CFGs!
   - **Fix (Two-Pass Demand-Driven CFG Lowering in `scan.rs` & watch cold init):**
     - **Pass 1 (Parallel across all 2,791 files):** Parse -> match rules (`raw_taint_specs`) -> lower `FileCfgs` -> extract `FileIndexSummary` -> identify which `(FileId, CallableId)` pairs contain a `Source` or `Sink` spec (using `bind_taint_specs` for the tiny set of files with non-empty `raw_taint_specs`, or checking `span_contains(func.origin.range, spec.match_span)` directly!) -> **immediately `drop(file_cfgs)`** for files without specs (or for *all* files). Keep only the lightweight `FileIndexSummary` + `Vec<RawSpecMatch>` + `src_funcs`/`sink_funcs`.
     - **Build `ProgramModel`** from summaries, then compute the union of `relevant_funcs` across all active taint rules via `compute_relevant_funcs`.
     - **Pass 2 (Parallel strictly over `relevant_files`, typically 5–15% of the repo):** Re-read, parse, and lower `FileCfgs` ONLY for files containing at least one `FuncId ∈ relevant_funcs` (or even better, lower only the `FunctionDef`s in `relevant_funcs`!).
     - **Optional per-SCC CFG release:** For massive repos where even `relevant_files` is large, process Tarjan SCCs in callees-first order (`interproc.rs:1307`) and drop a file's `FileCfgs` once all SCCs referencing its `FuncId`s have converged, retaining only its compact `FunctionSummary` + `SummaryTraceData`.
   - **Expected impact:** Cuts cold-batch Django taint RSS from **560–586 MiB down to ~60–110 MiB** (an ~80–85% reduction!) at the cost of re-parsing only ~5–15% of files (~40–80 ms on 12 cores). Same pattern eliminates the cold-start `VmHWM` spike in `WorkspaceEngine::initialize` (`engine.rs:2847-2936`), where `any_rule_fresh` currently forces all 2,791 Python `FileCfgs` into `fresh_cfgs` and `transient_cfgs` simultaneously.

---

### 3.2 Data-Oriented IR, CFG, and AST Compaction

**Primary-source precedent:**
- *The Rust Performance Book* ([Type Sizes](https://nnethercote.github.io/perf-book/type-sizes.html)): Types > **128 bytes** trigger out-of-line `memcpy` calls instead of inline register moves; boxing outsized enum variants and replacing immutable `Vec<T>` with `Box<[T]>` or `ThinVec` yields major RAM and cache-locality wins.
- **Rust Standard Library (`std::num::NonZero`)** ([doc.rust-lang.org/std/num/struct.NonZero.html](https://doc.rust-lang.org/std/num/struct.NonZero.html)): Niche optimization guarantees `size_of::<Option<NonZeroU32>>() == 4` (vs 8 bytes for `Option<u32>`).
- **`rust-analyzer` (`la-arena`, `SmolStr`)** ([rust-analyzer.github.io](https://rust-analyzer.github.io/)) and **`Oxc` (`oxc_allocator`)** ([oxc.rs](https://oxc.rs/)): Dense `u32`-indexed flat arenas eliminate pointer-chasing, drop cascades, and oversized nested structs.
- **`Ruff` / `ty`** ([github.com/astral-sh/ruff](https://github.com/astral-sh/ruff)): Uses small-string optimization (`compact_str::CompactString`, `MIT`) for short identifiers/names to avoid heap fragmentation and global interner lock contention across Rayon threads.

#### Exact Layout Audit of Octoscanner's Hot Types (`x86_64-unknown-linux-gnu`)

| Type & Location | Current Estimated Size | Primary Waste | Compacted Target |
|---|---:|---|---:|
| `OriginSpan` (`crates/octo-core/src/span.rs:34-38`) | **20 B** | `Option<ExpansionId>` = 8 B (`ExpansionId(u32)` lacks niche) | **16 B** (`NonZeroU32` or `u32::MAX` sentinel) |
| `AstNode` (`crates/octo-core/src/ast.rs:165-175`) | **44 B** | `kind: AstNodeKind` = 8 B (due to `Hole { kind, index: u32 }` used only in patterns); `parent: Option<AstNodeId>` = 8 B; `op_span: ByteSpan` = 8 B (empty on ~90% of nodes) | **24 B** (1 B `kind` tag + sparse side tables on `NormalizedAst` for `Hole`/`Opaque`/`op_span` + sentinel `parent: u32`) |
| `Lval` (`crates/octo-core/src/ir.rs:84-89`) | **64 B** | `offsets: Vec<LvalOffset>` = 24 B (empty on >85% of lvals); `origin_ast: Option<AstNodeId>` = 8 B; `origin: OriginSpan` = 20 B | **32–40 B** (`ThinVec<LvalOffset>` = 8 B or offset-slice `(u32, u16)` into CFG pool + niche `Option<AstNodeId>` + 16 B `OriginSpan`) |
| `Rval` (`crates/octo-core/src/ir.rs:117-142`) | **96–104 B** | Embeds `Lval` (64 B) inline in `RvalKind::Var(Lval)` + 20 B `OriginSpan` + 8 B `Option<AstNodeId>` | **24–32 B** (store `Rval`s in flat `FunctionCfg::rvals: Box<[Rval]>` indexed by `RvalId(u32)`, or box/pool `Lval`) |
| `CallTarget` (`crates/octo-core/src/ir.rs:146-154`) | **96–104 B** | `Dynamic(Rval)` inflates every `Direct` call (98% of calls) to 96+ B | **16–32 B** (`Dynamic(RvalId)` or `Dynamic(Box<Rval>)`) |
| `IlInstr` (`crates/octo-core/src/ir.rs:158-188`) | **344–360 B** | `IlInstrKind::Call` embeds `Option<Lval>` (64 B) + `CallTarget` (96 B) + `Option<Rval>` (96 B) + two `Vec`s (48 B) inline! Even simple `Assign` pays **~350 B** (nearly **3×** the 128 B `memcpy` threshold!) | **48–64 B** (Box `CallInstr` / `OpaqueInstr`, or pool `Rval`s + `Lval`s per `FunctionCfg` via `u32` IDs) |
| `Terminator` (`crates/octo-core/src/ir.rs:192-202`) | **104 B** | Embeds `Rval` (96 B) inline in `Branch`/`Return`/`Throw` even for `Goto(bb)` / `Unreachable` | **16 B** (`RvalId` or `Option<Box<Rval>>`) |
| `BasicBlock` (`crates/octo-core/src/ir.rs:206-210`) | **136 B** | `Terminator` (104 B) + `Vec<IlInstr>` (24 B + geometric capacity slack) | **24–32 B** (flat `cfg.instrs: Box<[IlInstr]>` + `instr_range: (u32, u32)` per block) |

#### Highest-Leverage Compaction Steps (in order of ROI)

1. **Box `IlInstrKind::Call` (and `CallTarget::Dynamic(Box<Rval>)` / `Terminator` `Box<Rval>`) — Immediate 3–4× `IlInstr` Shrink:**
   - Wrapping `IlInstrKind::Call(Box<CallInstr>)` and `Terminator::Branch { cond: Box<Rval>, .. }` / `Return(Option<Box<Rval>>)` immediately collapses `IlInstr` from ~350 B down to ~192 B (and boxing `RvalKind::Var(Box<Lval>)` or pooling `Rval`s drops `IlInstr` under 64 B!).
   - *Better yet (zero extra heap pointers):* Add a flat `rvals: Box<[Rval]>` and `lvals: Box<[Lval]>` (or `rval_args: Box<[RvalId]>`) pool inside `FunctionCfg` (matching ADR 0004's existing `u32`-indexed arena design on `NormalizedAst`). That reduces `IlInstr` to **~48 bytes**, eliminates *every* per-instruction `Vec<Rval>` (`args`), `Box<Rval>` (`Unary`/`Binary`), and `Vec<LvalOffset>` heap allocation, and makes cloning/dropping a `FunctionCfg` a single contiguous allocation!
2. **Niche-Pack ID Types (`AstNodeId`, `ExpansionId`, `ScopeId`, `RuleId`):**
   - Backing `ExpansionId`, `AstNodeId`, etc., with `NonZeroU32` (storing `idx + 1`, with accessor `index(self) -> usize { (self.0.get() - 1) as usize }`) or a `const NONE: u32 = u32::MAX` wrapper eliminates 4 bytes of tag+padding on every `Option<Id>` across `AstNode`, `OriginSpan`, `IlInstr`, `Rval`, `Lval`, and `IncompleteSiteKey`.
3. **Flatten `FunctionCfg::live_out: Vec<Vec<u64>>` (`crates/octo-core/src/ir.rs:223`):**
   - Currently allocates a separate heap `Vec<u64>` for every basic block of every function. Replace with a single flat `live_out_bits: Box<[u64]>` plus `live_out_words_per_block: u16` (or `enum LiveOut { Inline64(Box<[u64]>), Wide { words: u16, bits: Box<[u64]> } }`). For the >95% of functions with `temp_count <= 64`, one flat allocation stores 1 `u64` per block with zero inner `Vec` headers.
4. **Convert Immutable IR `Vec<T>`s to `Box<[T]>` (or `.shrink_to_fit()`):**
   - `Vec<T>` has a 24-byte header and up to ~50% unused capacity slack from geometric doubling. Converting finalized `NormalizedAst::{nodes, children}`, `FunctionCfg::{blocks, edges, params}`, and `ProgramModel::funcs` to `Box<[T]>` saves 8 bytes per slice header and eliminates all trailing slack.
5. **Replace `Vec<LvalOffset>` with `ThinVec<LvalOffset>` (`thin-vec`, `MIT OR Apache-2.0`) and `String` field/callee names with `CompactString` (`compact_str`, `MIT`) or `SmolStr` (`smol_str`, `MIT OR Apache-2.0`):**
   - Empty `ThinVec` is **8 bytes** (single static header pointer, zero heap allocation) vs 24 bytes for `Vec`.
   - Short field/variable/callee names (`self`, `id`, `get`, `request`, `POST`, `execute` — nearly all ≤ 24 bytes) stored in `CompactString` / `SmolStr` avoid separate heap allocations in `LvalOffset::Field`, `CallTarget::Direct`, `SymbolInfo`, `PyCallHint`, and `FuncMeta`.
   - **License caution:** Do **not** adopt `ustr` (`BSD-2-Clause-Patent`), which is outside Octoscanner's `deny.toml` allowlist. For concurrent global/per-pass interning, `lasso` (`MIT OR Apache-2.0`) or a 40-line crate-local `StringPool` (`Vec<Box<str>>` + `FxHashMap`) is fully compliant.

---

### 3.3 Watch-Mode `ByteLruCache` Accounting & Resident State Trim (`engine.rs`)

**Octoscanner diagnosis:**
1. **Fix `estimate_cfgs_bytes` (`crates/octo-cli/src/engine.rs:516-525`):**
   - Currently estimates `64 + bb.instrs.len() * 96` per block, omitting `FileSymbols`, actual `size_of::<IlInstr>()` (~350 B), heap `args`/`kwargs`/`Lval.offsets`, `CallTarget::Direct.name`, `live_out` inner `Vec`s, and `indirect_call_targets`.
   - Replace with an exact recursive `heap_bytes(&self) -> usize` method on `FileCfgs` using `std::mem::size_of` + `.capacity() * size_of::<T>()` for every owned `Vec`, `String`, `FxHashMap`, and `BTreeMap` (or account via `dhat` calibration factor).
2. **Stop bypassing `ByteLruCache` during cold initialization (`engine.rs:2447, 2847-2936`):**
   - `fresh_cfgs` holds `Arc<FileCfgs>` for every parsed file in a revision, AND `any_rule_fresh` inserts ALL 2,791 Python files into `needed_cfg_files` -> `transient_cfgs`, pinning every CFG in RAM simultaneously regardless of `CacheConfig::max_bytes`!
   - **Fix:** Apply the same two-pass reachability filter as cold-batch (`scan.rs`): during cold `initialize()`, compute `src_funcs`/`sink_funcs` from `RawSpecMatch` + `FuncMeta.origin`, run `compute_relevant_funcs`, and ONLY populate `transient_cfgs` (and `ByteLruCache`) for `relevant_files`!
3. **Make `FileSpanMap` lazy (`engine.rs:820, 2405`):**
   - Currently `FileSpanMap::from_file_cfgs(&cfgs)` (`interproc.rs:1395-1429`) is eagerly computed and permanently retained on `FileRecord.span_map` for **all 2,791 files**, storing `(IlNodeId, ByteSpan)` and `(IlNodeId, u32, ByteSpan)` for every instruction and every `Rval` in Django!
   - **Fix:** Only retain `FileSpanMap` for files that currently participate in at least one rule's `relevant_funcs` (or compute `old_sm` on demand from cached `FileCfgs` / evict with `ByteLruCache`). For the ~90% of irrelevant files, `FileSpanMap` is never needed for Early Cutoff #2 span rematerialization.
4. **Compact `ProgramModel::call_graph` (`crates/octo-core/src/program.rs:88-120`):**
   - `CallGraph::sites: BTreeMap<CallSiteKey, CallSiteMeta>` allocates B-tree nodes and heap `Vec<FuncId>`s (24 B + heap slice) for every single call site in all 475k LOC (often 80,000–150,000 call sites in Django).
   - **Fix:** Store `sites` as a sorted flat `Box<[(CallSiteKey, CallSiteMeta)]>` (indexed by `partition_point` for the `lo..=hi` range scans in `interproc.rs:2084` and `python_index.rs:1333`) — or per-file `Vec`s so `patch_file_in_model` swaps one file's slice in O(1) without touching a global `BTreeMap`! And optimize `CallResolution` so single-target direct calls (`ResolvedOne(FuncId)`) store a `FuncId` inline (4 B) with zero heap `Vec<FuncId>` allocation (95%+ of resolved calls have exactly 1 target!).

---

### 3.4 High-Performance Global Allocator (`mimalloc` / `tikv-jemallocator`)

**Primary-source precedent:**
- *The Rust Performance Book* ([Heap Allocations](https://nnethercote.github.io/perf-book/heap-allocations.html), [Build Configuration](https://nnethercote.github.io/perf-book/build-configuration.html)): Switching from glibc `malloc` to `mimalloc` or `jemalloc` often cuts both runtime (5–20%) and RSS fragmentation under multi-threaded Rust workloads.
- **Microsoft `mimalloc`** ([github.com/microsoft/mimalloc](https://github.com/microsoft/mimalloc), [microsoft.github.io/mimalloc/group__options.html](https://microsoft.github.io/mimalloc/group__options.html), `MIT`): Free-list sharding per thread/page avoids lock contention across Rayon's 12 workers; `MIMALLOC_PURGE_DELAY` controls eager OS page return (`madvise(MADV_DONTNEED)`) to keep watch-mode RSS low after cold-load bursts.
- **`tikv-jemallocator` / `jemalloc`** ([github.com/tikv/jemallocator](https://github.com/tikv/jemallocator), `MIT OR Apache-2.0`; [jemalloc/TUNING.md](https://github.com/jemalloc/jemalloc/blob/dev/TUNING.md)): `MALLOC_CONF="background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000"` runs asynchronous purging so watch-mode processes return burst pages to Linux even while idle waiting for `inotify` events.

**Octoscanner fit:**
- Quarantine `#[global_allocator]` strictly inside `crates/octo-cli/src/main.rs` (binary crate only — library crates stay allocator-agnostic per ADR 0004).
- Benchmark both `mimalloc` (`MIT`, zero C build complexity on Linux/macOS/Windows) and `tikv-jemallocator` (`MIT OR Apache-2.0`, Linux/Unix) on Django 1-job, 12-job, and watch `VmHWM`/`VmRSS` after idle decay.

---

## 4. Runtime CPU & Watch-Mode Latency Optimization Routines

### 4.1 Watch-Mode Local Edit Latency (244.6 ms p95 -> Target ~115–135 ms incl. 100 ms Debounce)

With `--debounce-ms 100`, ~145 ms of the 244.6 ms p95 local edit latency is spent inside Octoscanner itself. Four verified hotspots account for almost all of those ~145 ms:

1. **Incremental `materialize_report` (`crates/octo-cli/src/engine.rs:3722-3987` + `crates/octo-core/src/report.rs:173-387`):**
   - *Current behavior:* On every single-file edit, `materialize_report` loops over all 2,791 `FileRecord`s, clones 2,791 `rel_path` strings into a fresh `FxHashMap<FileId, String>`, builds a fresh `spec_spans_by_file` across all 2,791 files, re-filters every diagnostic in `self.program_model.incomplete` (tens of thousands of `DynamicDispatchOrReflection` sites on Django!), re-inserts all of them into `IncompleteCollector`, clones a `String` path for every single `IncompleteDiagnostic` (`report.rs:344`), and sorts all diagnostics from scratch (`report.rs:372`).
   - *Optimization:*
     - Maintain a persistent `file_paths: FxHashMap<FileId, Arc<str>>` (updated only on file add/remove/rename — zero per-revision 2,791-entry map rebuild).
     - Cache the filtered `program_model.incomplete` per `FileId` (re-filtering only `actually_dirty_files` when `ProgramIndex` was patched in place, or only on index rebuild).
     - Cache per-file `Vec<IncompleteDiagnostic>` (or `Arc<str>` paths inside `IncompleteDiagnostic`) and maintain sorted findings/diagnostics incrementally — or pass `&FxHashMap<FileId, Arc<str>>` to `build_scan_report` and only rebuild the slice of diagnostics belonging to dirty files!
     - Also inspect `emit_cycle_output` (`watch.rs:766-820`): in JSON/SARIF watch mode, serializing tens of thousands of `IncompleteDiagnostic` entries on every edit takes measurable time; avoid cloning strings during serialization and reuse a single `Vec<u8>` output buffer.
2. **Eliminate Duplicate `compute_relevant_funcs` & Full Reverse-Call-Graph Rebuilds (`engine.rs:2887`, `interproc.rs:1136-1219, 2044`):**
   - *Current behavior:* On every edit, for *every* taint rule, `plan_needed_files` calls `compute_relevant_funcs` — which allocates `rev: Vec<Vec<FuncId>>` over **all ~40,000 `model.funcs`** (`interproc.rs:1145-1153`) and runs 3 full BFS passes! Then `solve_taint_rule_incremental` calls `compute_relevant_funcs` **a second time** (`interproc.rs:2044`), builds `reverse_callers` again (`interproc.rs:2079`), range-scans `BTreeMap` for every relevant function (`interproc.rs:2084`), and clones cached summaries/traces.
   - *Optimization:*
     - Precompute and store `callee_callers` (reverse adjacency list, flat CSR `offsets: Box<[u32]>` + `callers: Box<[FuncId]>`) once inside `ProgramModel::call_graph` (or update incrementally in `patch_file_in_model`), eliminating O(|E|) reverse-graph allocation on every edit × every rule.
     - Pass the already-computed `relevant_funcs` set from `plan_needed_files` directly into `solve_taint_rule_incremental` instead of recomputing it twice.
     - **Fast-path zero-work cutoff:** When `need_index_rebuild == false`, if none of `actually_dirty_files` are in `cache.prev_relevant_files` AND `sync_file_spec_presence` did not change `fn_has_source`/`fn_has_sink` AND `patch_file_in_model` did not add a call edge into `relevant_funcs`, skip Stage 4 for that rule in **O(1)**!
3. **Parallelize Stage 4 Multi-Rule Solving in `engine.rs:2979`:**
   - `scan.rs:2065` solves taint rules in parallel with `rule_ids.par_iter()`, but `engine.rs:2979` runs `for rule_name in rules_to_solve` **sequentially** on a single thread! Switching to `par_iter_mut()` over `(rule_name, &mut cache)` entries (using a persistent `rayon::ThreadPool` owned by `WorkspaceEngine` instead of global pool) parallelizes multi-rule watch cycles immediately.
4. **Cache Compiled Ignore Matchers in `FsWorkspaceSource::is_ignored_by_ignore_files` (`crates/octo-cli/src/watch.rs:289-325`):**
   - Currently constructs a fresh `ignore::WalkBuilder` and traverses from `probe_root` down to the edited file on *every* `Modified`/`Created` event.
   - Replace with a cached `ignore::gitignore::Gitignore` hierarchy (same `ignore` crate already in `Cargo.toml`, `MIT OR Unlicense`), invalidated only when `batch.ignore_dirty` fires! Turns a multi-millisecond filesystem walk into a <5 µs in-memory glob check.

---

### 4.2 Watch-Mode Cross-File Edit Latency (484.2 ms p95 -> Target ~140–180 ms incl. 100 ms Debounce)

The ~240 ms delta between local (244.6 ms) and cross-file (484.2 ms) watch edits comes directly from `need_index_rebuild = true` at `crates/octo-cli/src/engine.rs:2771-2793`:

1. **Eliminate 2,791-File Deep Clone Before Indexing (`engine.rs:2772-2776`):**
   - `r.py_summary.clone()` deep-clones every `FileIndexSummary`, `PyFuncSummary`, `PyCallHint`, `LocalBindingFact`, and every heap `String` across all 2,791 files before calling `build_program_model_with_state`.
   - Change `build_program_model_with_state` (`python_index.rs:1391`) to take `&[&FileIndexSummary]` (zero clones!).
2. **Parallelize Step 6 Call Resolution in `build_program_model_with_state` (`python_index.rs:1711-1719`):**
   - Step 6 (`resolve_file_calls_into`) resolves every call site across all 2,791 files on a **single thread** while mutating `model.call_graph` (`BTreeMap`) and `probe`.
   - `PythonIndexState` (imports, MROs, top-level funcs/classes) is **immutable** during Step 6! Only `missing_modules` / `probed_missing_paths` need synchronization (which can be worker-local `FxHashSet`s + read-only `PathExistenceProbe` or cached snapshot of existing paths from `files_by_path`, merged deterministically after `par_iter()`). Parallelizing Step 6 over 12 cores cuts full index rebuild time by ~5–8× (and also directly speeds up cold-batch 12-job scans!).
3. **Fine-Grained Reverse-Importer Patching in `PythonIndexState` (Structural Win):**
   - Currently any edit that fails `callable_structure_eq` (e.g., adding a helper function or changing a parameter name in `foo.py`) rebuilds the `ProgramModel` for all 2,791 files.
   - Maintain a lightweight reverse dependency map inside `PythonIndexState`: `module_importers: FxHashMap<FileId, FxHashSet<FileId>>` and `class_subclasses: FxHashMap<ClassId, FxHashSet<ClassId>>`. When file `A`'s exports change (without changing module paths/roots), re-resolve MROs and call sites **strictly for `A` ∪ direct/transitive importers of `A` ∪ subclasses of classes in `A`** (typically 1–20 files instead of 2,791!). Keep `FuncId`s stable across edits using a free-list or monotonic ID allocator (matching how `FileId`s are already interned in `WorkspaceEngine`).

---

### 4.3 Cold-Batch CPU Throughput (2.89s 1-Job / 0.90s 12-Job)

1. **Replace `BTreeMap`/`BTreeSet` with `FxHashMap` / Dense Indexed `Vec` in `octo-taint` Inner Fixpoint Loops:**
   - `crates/octo-taint/Cargo.toml` currently does **not** depend on `rustc-hash` (even though `rustc-hash = "2"` is already in `[workspace.dependencies]`).
   - Consequently, every intraprocedural & interprocedural CFG transfer step (`crates/octo-taint/src/solver.rs:64,173`, `interproc.rs:172,462,2627`, `shape.rs:28,90`) allocates and traverses `BTreeMap<VarBase, TaintShape>`, `BTreeMap<SymOrigin, Vec<TaintTraceStep>>`, and `BTreeMap<String, SymShape>`!
   - **Fix:** Add `rustc-hash.workspace = true` to `crates/octo-taint/Cargo.toml`. Inside `analyze_local_taint` and `analyze_function_summary`, replace `Env = BTreeMap<VarBase, TaintShape>` with a dense `Vec<TaintShape>` (indexed by local/temp/global slot, or `FxHashMap<VarBase, TaintShape>` when sparse) and use `FxHashMap` for `SymShape::fields` / `TaintShape::fields`. Sort keys only when emitting `FunctionSummary` / `InterprocFinding` to preserve 100% deterministic output (ADR 0005).
2. **Eliminate Per-Block / Per-Node `Vec` Clones and `String` Keys in `octo-lang` (`python_cfg.rs`, `c_preproc.rs`):**
   - `crates/octo-lang/src/python_cfg.rs:27,94,107,112,169` calls `ast.child_ids(...).to_vec()` on every module, block, class, decorated node, and control-flow statement, creating thousands of temporary heap `Vec<AstNodeId>`s even though `ast` is immutably borrowed for the entire function! Passing `&[AstNodeId]` directly eliminates all of those allocations.
   - `ScopeFrame` (`python_cfg.rs:206-210`) uses `FxHashMap<String, SymbolId>` — cloning a heap `String` on every variable declaration/lookup! Since `SymbolResolver<'a>` borrows `ast: &'a NormalizedAst`, keying by `&'a str` (`FxHashMap<&'a str, SymbolId>`) eliminates 100% of lexical-scope string allocations during CFG lowering.
   - Similarly, in `crates/octo-lang/src/c_preproc.rs:117-123`, `PpToken.text: String` allocates a heap `String` for every C/C++ preprocessor token! Switching `PpToken.text` to `CompactString` or `Cow<'a, str>` (borrowing verbatim tokens from source/header `Arc<str>`) dramatically reduces C/C++ preprocessing heap churn.
3. **Reuse Per-Worker Scratch Buffers in `octo-match` (`matcher_opt.rs`) via Rayon `map_init`:**
   - Currently `match_file_with_mode` allocates a fresh `FileIndex` (`call_buckets`, `by_kind`, `blocks`), `pattern_cache: Vec<Option<Vec<CachedPatternHit>>>`, and `SlotScratch` for every file (`crates/octo-match/src/matcher_opt.rs:146-277`).
   - Passing a reusable `&mut MatcherScratch` initialized once per Rayon worker thread via `rayon::iter::ParallelIterator::map_init` (just like `parser_pool.rs` already reuses `tree_sitter::Parser` per thread!) clears and reuses backing vectors across all 2,791 files with zero steady-state allocations.
4. **SIMD Raw-Byte Prefiltering Before Tree-Sitter Parsing (Search-Only Mode):**
   - **Primary-source precedent:** Semgrep's `Analyze_rule.mli` ([github.com/semgrep/semgrep](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/prefiltering/Analyze_rule.mli)) extracts mandatory literal needles to skip parsing irrelevant files; BurntSushi's `memchr` (`MIT OR Unlicense`) and `aho-corasick` (`MIT OR Unlicense`) execute AVX2/NEON SIMD multi-pattern byte scans at multi-GB/s.
   - **Octoscanner nuance (CRITICAL):**
     - In **search-only mode** (when every active rule has at least one mandatory non-hole identifier/literal token in `CompiledPlan`), a pre-parse `aho-corasick` byte scan over `&str` can soundly skip `tree-sitter` parsing and `NormalizedAst` lowering entirely for files containing none of the required tokens (still respecting ADR 0003: only safe if no syntax-error completeness guarantee requires parsing clean non-matching files — verify against ADR 0003 contract before enabling!).
     - In **taint mode**, you **cannot** skip parsing files lacking sources/sinks, because helper files participate in cross-file call graphs (`ProgramIndex`). However, the two-pass CFG strategy in Section 3.1 already eliminates ~85–95% of CFG retention without sacrificing cross-file soundness.
5. **Why `tree_sitter::Tree::edit` Incremental Parsing Is *Not* Recommended Right Now (Honest Tradeoff):**
   - Official `tree-sitter` docs ([docs.rs/tree-sitter](https://docs.rs/tree-sitter/)) support incremental reparsing via `Tree::edit(&InputEdit)` + `Parser::parse(new_src, Some(&old_tree))`.
   - **Why to defer for Octoscanner:**
     1. `crates/octo-lang/src/parser_pool.rs:46-66` **already** reuses one `tree_sitter::Parser` per `(thread, LanguageId)`.
     2. In watch mode, single-file full re-parsing of a typical Python file takes ~1–5 ms — <3% of the 145 ms local / 384 ms cross-file work (dominated by `materialize_report`, `compute_relevant_funcs`, and `ProgramIndex`).
     3. Retaining `tree_sitter::Tree` (C heap memory outside Rust's allocator!) for 2,791 files would significantly *increase* watch-mode RSS (violating ADR 0005's mandate to drop `Tree` immediately), and `watch.rs` receives whole-file saves (requiring an O(N) text diff to construct `InputEdit`, and ADR 0005 explicitly warns against trusting empty `changed_ranges`).
   - *Verdict:* Only revisit `Tree::edit` if Octoscanner adds an LSP editor protocol sending incremental keystroke edits on single >50k-LOC files.
6. **Compiler & Post-Link Build Optimizations (`Cargo.toml`, PGO, BOLT):**
   - `Cargo.toml:47-49` already enables `lto = "thin"` and `codegen-units = 1` — excellent baseline.
   - **Profile-Guided Optimization (PGO)** ([The rustc book: Profile-guided Optimization](https://doc.rust-lang.org/rustc/profile-guided-optimization.html), [The Rust Performance Book](https://nnethercote.github.io/perf-book/build-configuration.html#profile-guided-optimization)): Instrument with `-Cprofile-generate`, train on representative Python/Go/C/C++ scans (e.g., Django + mixed corpora), merge via `llvm-profdata`, and rebuild with `-Cprofile-use` (streamlined via `cargo-pgo`). Parser/matcher/solver workloads with deep branchy loops typically gain **10–18% wall-clock speed** with **zero source changes and zero new dependencies**.
   - **LLVM BOLT** (post-link binary layout optimization via `cargo-pgo bolt`): Adds another **3–8%** on top of PGO for release Linux binaries by optimizing I-cache layout across `tree-sitter` C tables and Rust hot paths.
   - **Note on `lto = "fat"`:** Worth benchmarking vs `"thin"`, typically +1–3% CPU at higher release compile time.

---

## 5. Dependency License & ADR Compliance Matrix

Every optional dependency considered above has been verified against Octoscanner's `deny.toml` allowlist (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `BSL-1.0`) and ADR 0004/0005:

| Crate | Verified Primary SPDX License | `deny.toml` Compliant? | Crate Placement (ADR 0004) | Notes / Zero-Dep Alternative |
|---|---|---|---|---|
| `rustc-hash` (already in workspace!) | `Apache-2.0 OR MIT` | **Yes** (already used) | Add to `octo-taint` | Zero new external deps; already in `Cargo.toml`. |
| `mimalloc` | `MIT` | **Yes** | `octo-cli` binary only | Cross-platform; tune `MIMALLOC_PURGE_DELAY` for watch mode. |
| `tikv-jemallocator` | `MIT OR Apache-2.0` | **Yes** | `octo-cli` (`cfg(unix)`) only | Strong Linux RSS decay with `background_thread:true`. |
| `thin-vec` | `MIT OR Apache-2.0` | **Yes** | `octo-core` | 8 B empty `Lval.offsets` vs 24 B `Vec`; zero-dep alt: flat CFG offset pool. |
| `compact_str` | `MIT` | **Yes** | `octo-core` / `octo-lang` | 24 B inline SSO (used by Ruff/ty); zero-dep alt: `&str` / `Arc<str>` slices. |
| `smol_str` | `MIT OR Apache-2.0` | **Yes** | `octo-core` / `octo-lang` | Immutable O(1)-clone SSO (`Arc<str>` spillover, used by `rust-analyzer`). |
| `smallvec` | `MIT OR Apache-2.0` | **Yes** | `octo-core` / `octo-taint` | Use carefully: avoid inflating enum variants (>128 B copy penalty). |
| `lasso` | `MIT OR Apache-2.0` | **Yes** | `octo-core` / `octo-lang` | Threaded/read-only `Rodeo` string interning (`u32` `Spur` keys). |
| `dhat` | `MIT OR Apache-2.0` | **Yes** (dev/feature-gated) | `octo-cli` optional feature | Profiling only; zero impact on default release builds. |
| `memchr` / `aho-corasick` | `Unlicense OR MIT` | **Yes** (`MIT` branch) | `octo-match` | Already transitive via `ignore`/`globset`; SIMD prefiltering for search-only. |
| `ustr` | `BSD-2-Clause-Patent` | **NO** (not in allowlist) | **Do not adopt** | Use `lasso` or `compact_str` / `smol_str` instead. |

---

## 6. Prioritized Adoption Roadmap

### Tier 1 — Quick Wins (1–3 days each, minimal diff, zero architectural risk)

| # | Optimization | Exact Files & Symbols | Expected Impact | Effort / Risk | ADR & License |
|---|---|---|---|---|---|
| **Q1** | **Drop `FileCfgs.symbols` right after index summary extraction** | `crates/octo-core/src/ir.rs:306-310`, `crates/octo-cli/src/scan.rs:1244-1262`, `crates/octo-cli/src/engine.rs:2402-2408` | **−15–25% taint RSS** (~85–140 MiB on Django) in both batch & watch | Low / Very Low (`octo-taint` never reads `.symbols`) | ADR 0004/0005 compliant; 0 new deps |
| **Q2** | **Fix `estimate_cfgs_bytes` accuracy + stop pinning all 2,791 CFGs in `fresh_cfgs`/`transient_cfgs` on watch init** | `crates/octo-cli/src/engine.rs:516-525, 2447, 2847-2936` | **Watch `VmHWM`: 641 MiB -> ~300–350 MiB** (respects 256 MiB LRU cap) | Low / Low | ADR 0005 compliant; 0 new deps |
| **Q3** | **Add `#[global_allocator]` (`mimalloc` or `tikv-jemallocator`) in `octo-cli`** | `crates/octo-cli/Cargo.toml`, `crates/octo-cli/src/main.rs` | **−10–25% multi-thread RSS** (eliminates glibc arena retention), **−8–15% 12-job wall time** | Very Low / Low | ADR 0004 compliant; `MIT` / `MIT OR Apache-2.0` |
| **Q4** | **Eliminate 2,791-file `FileIndexSummary` deep-clone + parallelize Stage 4 rules in `engine.rs` + cache `.gitignore` matcher in `watch.rs`** | `crates/octo-cli/src/engine.rs:2772-2776, 2979`, `crates/octo-lang/src/python_index.rs:1391`, `crates/octo-cli/src/watch.rs:289-325` | **−40–80 ms cross-file watch latency**; **−10–30 ms local latency** on multi-rule packs | Low / Low | ADR 0005 compliant; 0 new deps |
| **Q5** | **Replace `BTreeMap` with `FxHashMap` in `octo-taint` inner loops + borrow `&str`/`&[AstNodeId]` in `python_cfg.rs`** | `crates/octo-taint/Cargo.toml`, `solver.rs:64`, `interproc.rs:172,462`, `shape.rs:28,90`, `crates/octo-lang/src/python_cfg.rs:27,206` | **−15–25% taint solve & CFG lowering CPU time** | Low / Low (sort at output boundaries for determinism) | ADR 0004/0005 compliant; reuses workspace `rustc-hash` |
| **Q6** | **Release build PGO pipeline (`-Cprofile-generate` -> `llvm-profdata` -> `-Cprofile-use`)** | CI / release build script only | **−10–18% wall-clock time** across all commands | Low / Zero code risk | 0 deps |

### Tier 2 — Medium Effort (3–7 days each, high ROI on peak RAM & watch latency)

| # | Optimization | Exact Files & Symbols | Expected Impact | Effort / Risk | ADR & License |
|---|---|---|---|---|---|
| **M1** | **Two-Pass Demand-Driven CFG Lowering in `scan.rs` (and watch cold init)** | `crates/octo-cli/src/scan.rs:1244-1262, 1453-1479, 2033-2080`, `crates/octo-cli/src/engine.rs:2842-2936` | **Cold-batch taint RSS: 560–586 MiB -> ~70–120 MiB (−80%!)**; watch `VmHWM` -> **~180–240 MiB**; ~+40–80 ms re-lower cost on 12 cores (offset by Q3/Q5/M4) | Medium / Low (verified by differential test suite) | ADR 0004/0005 compliant; 0 new deps |
| **M2** | **Incremental `materialize_report` + cached reverse call graph + O(1) irrelevant-file Stage 4 skip** | `crates/octo-cli/src/engine.rs:2887, 3722-3987`, `crates/octo-taint/src/interproc.rs:1136-1219, 2044`, `crates/octo-core/src/report.rs:173-387` | **Watch local p95: 244.6 ms -> ~115–135 ms** (~15–35 ms work past 100 ms debounce!) | Medium / Low–Medium (must preserve exact ADR 0005 cold equivalence) | ADR 0005 compliant; 0 new deps |
| **M3** | **Compact `IlInstr` / `Terminator` / `OriginSpan` / `live_out` (box `Call` & `Terminator` Rvals, niche `NonZeroU32` IDs, flat `live_out`, `Box<[T]>`)** | `crates/octo-core/src/ir.rs:76-226`, `crates/octo-core/src/span.rs:34-38`, `crates/octo-core/src/ids.rs` | **−50–65% per-CFG memory** (shrinks `IlInstr` ~350 B -> ~64–128 B, `BasicBlock` 136 B -> ~40 B); **+10–20% CFG traversal cache speed** | Medium / Low | ADR 0004 compliant; 0 new deps (optional `thin-vec`) |
| **M4** | **Parallelize `build_program_model_with_state` Step 6 call resolution across Rayon workers** | `crates/octo-lang/src/python_index.rs:1711-1719` | **−40–60% `ProgramIndex` wall time** (helps both cross-file watch edits and 12-job cold-batch) | Medium / Low (merge per-file results in `FileId` order for determinism) | ADR 0004/0005 compliant; reuses workspace `rayon` |
| **M5** | **Lazy `FileSpanMap` (retain only for `relevant_funcs` files) + single-target `CallResolution::ResolvedOne(FuncId)`** | `crates/octo-cli/src/engine.rs:820, 2405`, `crates/octo-core/src/program.rs:33-45` | **−30–60 MiB resident watch RAM** | Medium / Low | ADR 0005 compliant; 0 new deps |
| **M6** | **Reuse per-worker `MatcherScratch` (`FileIndex`, `pattern_cache`, `SlotScratch`) across files via Rayon `map_init`** | `crates/octo-match/src/matcher_opt.rs:146-277, 1550-1680` | **−10–20% search & spec-match CPU time**, lower allocator churn | Low–Medium / Low | ADR 0004 compliant; 0 new deps |

### Tier 3 — Structural (1–3 weeks, pursue only if profiling after Tiers 1–2 shows remaining gap)

| # | Optimization | Exact Files & Symbols | Expected Impact | Effort / Risk | ADR & License |
|---|---|---|---|---|---|
| **S1** | **Flat `Rval`/`Lval` Arena Pool inside `FunctionCfg` + Compact 24 B `AstNode`** | `crates/octo-core/src/ir.rs`, `crates/octo-core/src/ast.rs:101-175`, all `octo-lang/*_lower.rs` & `*_cfg.rs`, `octo-taint` | `IlInstr` -> **~48 B** (7× smaller than today), `AstNode` 44 B -> **24 B**; near-zero per-node heap allocations | High / Medium (touches public IR seams across all 4 languages) | ADR 0004 compliant; 0 new deps |
| **S2** | **Reverse-Importer Dependency Graph in `PythonIndexState` (Incremental Cross-File Index Patching)** | `crates/octo-lang/src/python_index.rs`, `crates/octo-cli/src/engine.rs:2771-2805` | **Watch cross-file p95: 484.2 ms -> ~130–170 ms** (re-resolves only importers/subclasses instead of all 2,791 files) | High / Medium–High (subtle wildcard/`__init__.py`/MRO invalidation edge cases — gated by ADR 0005 differential tests) | ADR 0005 compliant; 0 new deps |
| **S3** | **SSO Strings (`CompactString` / `SmolStr`) in `FileIndexSummary`, `FuncMeta`, `LvalOffset`, and `PpToken`** | `crates/octo-core/src/ir.rs`, `program.rs`, `crates/octo-lang/src/python_index.rs`, `c_preproc.rs` | **−20–35% resident index/summary RAM** & faster C/C++ preprocessing | Medium–High / Low | `MIT` / `MIT OR Apache-2.0` |
| **S4** | **Search-Only Pre-Parse SIMD Literal Prefilter (`aho-corasick`)** | `crates/octo-match/src/compiled_plan.rs`, `crates/octo-cli/src/scan.rs` | **2–4× faster search-only cold-batch** on huge repos (skips tree-sitter parse on non-matching files) | Medium / Medium (verify ADR 0003 `SyntaxParseError` completeness contract first!) | `Unlicense OR MIT` (already transitive) |

### Recommended Execution Sequence
1. **Profile baseline first** (Section 2: `dhat-heap`, `-Zprint-type-sizes`, `samply`, stage timers) so exact percentages for Django batch and watch are recorded.
2. **Ship Q1 + Q2 + Q3 + M1 first**: Together these directly crush the #1 memory problem (**560–586 MiB batch RSS -> ~70–120 MiB**, **641 MiB watch VmHWM -> ~180–240 MiB**) with low risk and full ADR 0005 differential-test verification.
3. **Ship Q4 + Q5 + M2 + M4 next**: Directly crushes watch latency (**244.6 ms local -> ~115–135 ms**, **484.2 ms cross-file -> ~180–230 ms**) and speeds up cold-batch CPU by ~25–40%.
4. **Ship M3 + Q6 (PGO)**: Compacts IR memory by another ~50% and adds a free ~10–18% release CPU speedup.
5. **Re-profile** before investing in Tier 3 (`S1`–`S4`).

---

## 7. Primary Sources & References

### External Primary Sources
1. Nicholas Nethercote et al., *The Rust Performance Book* — Type Sizes, Heap Allocations, Profiling, Build Configuration (PGO & Allocators): https://nnethercote.github.io/perf-book/
2. Rust Official Documentation — *The rustc book: Profile-guided Optimization*: https://doc.rust-lang.org/rustc/profile-guided-optimization.html
3. Rust Standard Library — `std::num::NonZero` niche layout guarantees: https://doc.rust-lang.org/std/num/struct.NonZero.html
4. `dhat-rs` Official Documentation & Source: https://docs.rs/dhat/ and https://github.com/nnethercote/dhat-rs
5. `samply` CPU Profiler: https://github.com/mstange/samply
6. `heaptrack` Linux Heap Profiler: https://github.com/KDE/heaptrack
7. Microsoft `mimalloc` Repository & Runtime Options (`MIMALLOC_PURGE_DELAY`, `MIT`): https://github.com/microsoft/mimalloc and https://microsoft.github.io/mimalloc/group__options.html
8. `tikv-jemallocator` (`MIT OR Apache-2.0`) & `jemalloc` Official Tuning Guide (`background_thread`, `dirty_decay_ms`): https://github.com/tikv/jemallocator and https://github.com/jemalloc/jemalloc/blob/dev/TUNING.md
9. `Oxc` (Oxidation Compiler) Arena Allocation & AST Memory Layout: https://oxc.rs/ and https://github.com/oxc-project/oxc
10. `rust-analyzer` Architecture (`la-arena`, `SmolStr`, early cutoff): https://rust-analyzer.github.io/ and https://github.com/rust-lang/rust-analyzer
11. Astral `Ruff` / `ty` AST & `CompactString` Usage: https://github.com/astral-sh/ruff
12. `tree-sitter` Official Rust Binding Docs (`Tree::edit`, `Parser::parse`): https://docs.rs/tree-sitter/
13. Thomas Reps, Susan Horwitz, Mooly Sagiv, *"Precise Interprocedural Dataflow Analysis via Graph Reachability"* (IFDS), POPL 1995.
14. Meta Infer Static Analyzer Architecture & On-Demand Summary Scheduler: https://fbinfer.com/ and https://github.com/facebook/infer
15. Semgrep Prefiltering Source (`Analyze_rule.mli`, `Match_patterns.ml`): https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/prefiltering/Analyze_rule.mli
16. Crate SPDX License Verifications (crates.io / GitHub): `thin-vec` (`MIT OR Apache-2.0`), `smallvec` (`MIT OR Apache-2.0`), `compact_str` (`MIT`), `smol_str` (`MIT OR Apache-2.0`), `lasso` (`MIT OR Apache-2.0`), `memchr` (`Unlicense OR MIT`), `aho-corasick` (`Unlicense OR MIT`), `ustr` (`BSD-2-Clause-Patent` — disallowed by `deny.toml`).

### Local Octoscanner Codebase Primary References
- Architecture & Licensing: `deny.toml`, `Cargo.toml`, `docs/adr/0002-standalone-tiered-project-wide-taint.md`, `docs/adr/0004-five-crate-seams-and-two-ir-pipeline.md`, `docs/adr/0005-handwritten-incremental-engine-over-salsa.md`
- Core IR & AST Structs: `crates/octo-core/src/ast.rs:101-175`, `crates/octo-core/src/ir.rs:34-226,305-311`, `crates/octo-core/src/span.rs:9-39`, `crates/octo-core/src/program.rs:33-137`, `crates/octo-core/src/report.rs:173-387`
- Cold-Batch Pipeline: `crates/octo-cli/src/scan.rs:1244-1350,1453-1479,2033-2080`
- Watch Mode & Incremental Engine: `crates/octo-cli/src/engine.rs:516-525,810-822,2402-2474,2771-2985,3722-3987`, `crates/octo-cli/src/watch.rs:289-325,766-820,1195-1260`
- Language Frontends & Indexing: `crates/octo-lang/src/parser_pool.rs:46-66`, `crates/octo-lang/src/python_cfg.rs:27-210`, `crates/octo-lang/src/python_index.rs:398-420,1313-1723`, `crates/octo-lang/src/c_preproc.rs:117-123`
- Matcher & Taint Solver: `crates/octo-match/src/matcher_opt.rs:146-277,1550-1680`, `crates/octo-taint/Cargo.toml`, `crates/octo-taint/src/solver.rs:64-240`, `crates/octo-taint/src/shape.rs:28-100`, `crates/octo-taint/src/interproc.rs:172,462,1136-1307,1395-1431,1599-1738,1984-2495`
