# Taint Analysis: Bounded Memory and Full Multi-threading

## Status

Research report, 2026-12-23, against `develop` at `6371d85`. It follows [runtime-and-memory-optimization.md](runtime-and-memory-optimization.md), which was tuned on Django; [section 2.4](#24-what-the-earlier-report-got-right-and-wrong) says what still holds. The body describes that commit; the note below says what has been built since.

**Note, 2026-12-23: what was built.** The [diagnosis](taint-blowup-diagnosis.md#9-what-was-implemented-2026-12-23) tested these ideas on Prometheus and Redis. Implemented since:

- **Shared taint sets and linked traces** (option 1). Alone they take the Go pack from 117 s to 22.5 s but do not fix Redis, which was still killed at 4 GB.
- **A cap on facts** (part of option 3): 128 paths per parameter and sink in a function summary. These facts were what grew on Redis. There is no cap on sources, which would lose findings.
- **A time check before every instruction** (defect 1 in [section 2.3](#23-three-defects-to-fix-on-the-way)), and **better traces are passed on** inside a function (defect 2; not yet across the rounds of a recursion).
- **Plain reverse post-order**, against the advice below, with first-in-first-out as a fallback.

The advice against plain reverse post-order rests on one published outlier, 26 times more iterations on redis-server. It did not appear here. With everything else equal, block visits over all rules were [measured]:

| | First-in-first-out | Reverse post-order |
|---|---|---|
| Redis 7.4.1, C pack | 1,516,180 visits, 5 functions cut short, 64.7 s | 702,329 visits, none cut short, 26.0 s |
| Prometheus 0.308.0, Go pack | 643,639 visits, 5 functions cut short, 21.7 s | 173,995 visits, none cut short, 2.6 s |

The likely reason is that the order only applies inside one function here [inferred]: callees are solved first and used as summaries, so no order has to serve a whole program, and a block is visited at most 100 times. The weakness itself is real. In nested loops the inner loop settles again on every pass of the outer one, and generated programs ran out of visits that way. Such a function is therefore solved once more in first-in-first-out order. No function of the two projects needs that.

How claims are marked:

- **Measured**: run for this report (method in [section 8.3](#83-measurements-made-for-this-report)). These are small synthetic programs, not Prometheus or Redis, which were off limits because another investigation was measuring them.
- **Inferred**: my reasoning from the code or sources, not tested.
- **Abstract only**: the full paper was not available to me.
- Everything else is cited to code, a paper or official documentation.

The Prometheus, Redis and Django timings quoted as "the problem" were supplied with the task and were not re-run.

---

## 1. The answer

**Make the solver's state smaller first, put hard limits on it second, parallelise third. Spill to disk last, and only finished data.**

From the code, the memory that grows is most likely the solver's *live* state: the taint held for every variable at every block of the function being analysed. This is not yet confirmed on Redis or Prometheus. Disk does not help with data that is read again on the next step. It is also far larger than it needs to be. Every taint origin carries its own copy of its full trace, and every assignment, call and block entry copies all of it.

| Order | Do this | Why now |
|---|---|---|
| **First** | **Share taint sets and traces instead of copying them.** Put each origin map behind an `Arc`, and store a trace as a linked list whose steps are shared. Then share field shapes and block environments the same way. In the same change, check the deadline inside the per-function loop. | A 106-line trial patch to `interproc.rs` ran synthetic functions **40 to 340 times faster with 16 to 420 times less memory** when taint sat in plain variables, and **6 to 14 times faster with 6 to 13 times less** when it sat in struct fields. Reports were byte-identical on the four targets tried, and the crate's `interproc` and `solve_stop` tests pass. It needs no new dependency, ADR change or precision loss. |
| **Second** | **Bound what is left.** Cap sources per set and facts per function by *count*, so the outcome does not depend on threads or timing. Add a process memory budget that pauses new work, then stops with an explicit incomplete report. Then replace origin maps with bitsets, and drop each component's working data when it is finished. | `Source` origins have no cap today. Sharing lowers the growth; only a cap ends it. Published work attributes most of its gain on C/C++ to bitsets. |
| **Third** | **Schedule (rule, component) pairs on one ready-queue**, then add deterministic rounds inside large recursive components. | Today the only parallelism in solving is across rules, so 8 rules use at most 8 threads and the slowest rule sets the time. Peak memory rises with threads, so this must follow the first two. |

**Is spilling to disk worth it?** Not for the problem as measured. It is worth having later for finished summaries and trace records if, after steps one and two, those still exceed the budget. An append-only temporary file is enough; an embedded database is not needed.

**What could change this order.** Another investigation is finding the exact cause of the Go and C blow-ups:

| If it finds | Then |
|---|---|
| Trace cloning | Step one may be enough by itself. |
| Too many sources or parameter paths per set | Bring the caps and bitsets forward. |
| Path or shape explosion | Lower the path depth first. It is 8 here; OpenGrep uses 2 for Go and Semgrep uses 1. |
| One giant recursive Go component, or many rounds | Re-analyse only changed members, and narrow interface dispatch, before adding threads. |
| One huge C function | Worklist order, liveness for locals, and the in-loop stop check matter most. |
| A fixpoint that does not settle | Fix that first. Nothing below helps a loop that never ends. |

---

## 2. How memory and work flow today

### 2.1 The flow

1. **Files, in parallel.** Each file is parsed, matched and lowered (`crates/octo-cli/src/scan.rs:1195`).
2. **What is kept.** Python and Go projects of 128 files or more drop their CFGs and rebuild only the relevant ones (`scan.rs:101`, `scan.rs:163`). C and C++ keep every file's CFGs and bound specs until solving, because binding specs needs the AST.
3. **Rules, in parallel.** `rule_ids.par_iter()` (`scan.rs:684`, `scan.rs:2777`). All outputs are collected before any is used.
4. **Within a rule, serial.** `solve` walks components of the call graph callees-first (`crates/octo-taint/src/interproc.rs:1594`), repeats a recursive component for up to 16 rounds (`:1606`), and visits every member in every round.
5. **Within a function, serial.** `analyze_function_summary` (`:3105`) runs a first-in-first-out worklist over blocks, up to 100 visits each.

| Phase | Parallel over | Serial part |
|---|---|---|
| Parse, match, lower | Files | C/C++ index construction |
| Batch solve | Rules | Components, functions, rounds, blocks |
| Watch, Python | Rules, with summary reuse | Components and functions |
| Watch, Go and C/C++ | Nothing | Dirty rules solved one after another, from scratch (`crates/octo-cli/src/engine.rs:3757`, `:4391`) |

### 2.2 Why live state multiplies

For one function, the state is roughly:

> blocks x live variables x shape nodes (up to 32) x origins per node x trace steps (up to 32)

| Factor | In the code | Consequence |
|---|---|---|
| Traces | `origins: FxHashMap<SymOrigin, Vec<TaintTraceStep>>` (`interproc.rs:187`); a step is 40 bytes (measured) | Every origin owns a full copy of its history. |
| Copy per step | `with_step`, `with_steps` (`:322`, `:345`, `:1003`, `:1033`) rebuild the whole map | An assignment costs origins x trace length. |
| Copy per block | One full environment per block; cloned on each visit and for successors (`:3277`, `:3281`) | Unchanged variables are copied too. |
| Origins | `MAX_SYM_PARAM_PATHS_PER_PARAM = 16` (`:183`) applies to `Param` only (`:257`) | **`Source` origins have no limit.** |
| Path depth | Default 8 (`crates/octo-taint/src/solver.rs:42`) | More distinct parameter paths than comparable tools allow. |
| Dead variables | `live_out` prunes temporaries only (`:3262`) | Locals and globals stay to the end of the function. |
| Results | `summaries` and `trace_data` are kept for every component until the rule ends | Grows with the program, times the rules running at once. |

Measured on the real `octo-taint` crate: one synthetic function with 128 sources, 40 branches and a loop, about 340 instructions, peaks at **757 MiB and takes 1.0 s**. Cutting the trace limit from 32 to 2 brings it to 96 MiB and 0.13 s. In that program, traces are most of the cost.

This fits the reported stack samples (cloning, joining and dropping `SymShape`, `SymTaintSet` and traces). That it is *the* cause on Prometheus and Redis is inferred.

### 2.3 Three defects to fix on the way

As of `6371d85`. The first is fixed, the second inside a function; see the note at the top.

1. **Late stop.** `should_stop()` is called between components and between functions (`:1595`, `:1609`), never inside the block loop. Measured: with a 20 ms deadline, a single large function returned after **3.4 s**. This probably explains `--timeout 10` taking 58 s (inferred).
2. **Trace choice depends on visit order.** When `union_from` (`:285`) finds a better trace for an origin it already has, it swaps the trace but does not report a change, so blocks and callers already processed keep the old one. That is repeatable only because the order is serial. Any parallel scheme inside a component must fix this first.
3. **Recursive Tarjan.** `strongconnect` (`:1255`) recurses once per call-chain link, so a very long chain could overflow the stack (inferred). `callee_first_file_batches` in `lost.rs:425` already has a non-recursive version.

### 2.4 What the earlier report got right and wrong

| Its recommendation | Status now |
|---|---|
| Q1 drop symbols, Q2 heap estimates, Q3 jemalloc on Unix, M4 parallel Python call resolution | Done |
| M1 two-pass CFGs | Done for Python and Go. **Still useful for C and C++.** |
| Q4 parallel rules in watch | Done for Python only |
| Q5 faster hash maps, M3 smaller IR | Partly done |
| Free CFGs per component; pools; short-string storage; compact reverse call graph; PGO | Not done. Still useful, but secondary here. |
| Its premise that retained CFGs and IR are *the* memory problem | **Right for Django, wrong for this problem.** For Go and C the solver's live state grows, and none of its items shrink that. |

---

## 3. Memory options

### 3.1 Comparison

Effort: S = contained change in one module; M = several modules or a new internal type; L = redesign of the solver core. "Identical" means the same result for any thread count. All crates named have licences on the `deny.toml` list unless stated.

| # | Option | Expected gain | Precision cost | Effort | Risk | Licence | Watch | Determinism |
|---|---|---|---|---|---|---|---|---|
| 1 | **Shared taint sets and linked traces** (`Arc`) | Measured 6-340x time, 6-420x memory on synthetic functions | None | S | Low | std | Same results | Identical |
| 2 | **Shared shapes and environments**, joins skip identical pointers | Next largest where fields dominate (inferred; OpenGrep did this) | None | M | Low | std | Same results | Identical |
| 3 | **Count-based caps** on sources and facts | Turns unbounded into bounded | Findings beyond the cap are lost and reported | S | Medium: caps need tuning | std | Same caps in both modes | Identical, because counts do not depend on timing |
| 4 | **Interned ids and bitsets for origins** | Published: hash sets need 2.05x the memory and 4.21x the time | None | L | Medium | std | Ids must not leak into cached summaries | Identical if ids follow source order |
| 5 | **One hop per fact, trace rebuilt on demand** | Removes traces from the solver state | None for findings; trace text may change once | M-L | Medium | std | Hop records need the span remapping used today | Makes parallel solving safe |
| 6 | Hybrid worklist order | Published: 4.96x average speed-up over FIFO | None | S-M | Low; published as much worse in one case with plain reverse postorder, which did not happen here (see the note at the top) | std | None | Identical |
| 7 | Liveness for locals | Depends on function length | None if captures and escapes are respected | M | Medium: unsound if wrong | std | None | Identical |
| 8 | Lower path depth per language | Large where fields nest deeply | More field confusion, so more false positives | S | Medium | none | None | Identical |
| 9 | Drop finished component state; C/C++ file batches | Cuts retained data, not the live peak | None | M | Low | std | Watch must keep summaries | Identical |
| 10 | Sparse analysis over def-use chains | Published: 22.0x speed on Android apps | None in principle | L | High with aliasing and fields | std | Def-use chains become another cached artifact | Identical |
| 11 | BDDs | Uncertain | None | L | High | `oxidd`, `biodivine-lib-bdd`: permissive | Hard to cache | Needs fixed variable order |
| 12 | Spill finished data | Bounds retained data only | None | M | Low-medium | std or `tempfile` | Not needed at first | Identical |
| 13 | Spill live solver state | Postpones the failure | None | L | High | std | Threatens the 250 ms target | Identical |

### 3.2 Smaller state: evidence

**Sharing (options 1 and 2).** Trial patches to a copy of `octo-taint`, one function per row, times in ms and peak heap in MiB:

| Sources / branches / loop / fields | Today | Today, trace limit 2 | Shared sets | Shared sets + linked traces |
|---|---|---|---|---|
| 8 / 40 / no / 0 | 12.1 / 7.9 | 3.1 / 3.6 | 0.4 / 0.6 | **0.3 / 0.5** |
| 64 / 40 / no / 0 | 162 / 174 | 20.5 / 24.9 | 5.6 / 4.1 | **1.0 / 1.0** |
| 64 / 80 / no / 0 | 688 / 671 | 91.8 / 95.9 | 9.3 / 8.6 | **2.0 / 2.4** |
| 128 / 40 / yes / 0 | 1,012 / 757 | 131 / 95.9 | 15.6 / 8.0 | **3.4 / 1.8** |
| 64 / 40 / no / 16 | 49.4 / 58.4 | 31.9 / 36.6 | 8.0 / 10.7 | **8.4 / 10.2** |
| 128 / 40 / yes / 16 | 349 / 254 | 162 / 119 | 25.2 / 21.8 | **24.2 / 19.8** |

- Findings and full traces were identical in every row.
- With 16 fields, linked traces add almost nothing: copying the shape itself is now the cost. That is why sharing shapes and environments comes next.
- On Django (8 rules) the patched binary made **no difference**: 1.00 s against 1.01 s, 289 against 293 MiB at 4 threads. The change pays only where taint state is large.

Other tools do the same. OpenGrep 2.2.0 lists faster taint analysis because "joins share the environments of their operands and dead temporaries are dropped" ([changelog, line 18][og-change]); its joins return the shared map when both sides are the same pointer ([`Taint_lval_env.ml:110-154`][og-env]).

**Bitsets (option 4).** The closest published design is MonoIFDS, a bottom-up taint analysis for C and C++ ([Schiebel and Bodden, ECOOP 2026][mono]). Each block maps a target fact to a bitset of source facts.

- Average speed-up over a sparse IFDS solver was 3.23x, using 51.3% of the memory (section 5.3.1). With the hybrid worklist the average speed-up was 6.17x (section 5.3.3).
- Replacing bitsets with hash sets cost 4.21x time and 2.05x memory on average, and 11.2x time on redis-server. The authors attribute most of the gain to bitsets (section 5.3.3).
- The same bottom-up algorithm *without* the encoding ran at 0.99x speed (section 5.3.1).
- At most 269 source facts were needed in any procedure (section 5.3.2), so a bitset is a few machine words.

Octoscanner already has a small version: `lost.rs:26` uses a `u64` mask as `Origins`. A prototype for this report (bitsets plus rebuilt traces, no calls, sanitizers or field shapes) ran the 128-source loop in 0.4 ms and 0.23 MiB. Treat that as a lower bound, not a forecast. It does suggest that step one takes most of the available gain, so bitsets need fresh measurements to justify them.

An ECOOP 2024 study of IDE solvers agrees that layout matters most: better data structures cut memory by 6.9x and 2.7x for two of its analyses, while garbage-collecting jump functions gave about 12% and 0.4% for the ones reported ([paper][e24]).

**Traces outside the solver (option 5).** Three independent tools keep one hop and rebuild the rest:

- Pysa frames store a call site, port and distance, not a path ([`domains.ml:18-35`][pysa-dom]).
- FlowDroid keeps a predecessor pointer and "neighbours" for alternatives, and builds paths after solving ([`Abstraction.java:49-50`][fd-abs]).
- Infer's trace is either immediate or "via this call, then that trace" ([`PulseTrace.mli`][infer-trace]).

**Worklist order (option 6).** In MonoIFDS, plain reverse postorder averaged 5.32x faster than first-in-first-out, but needed **26x more iterations on redis-server**. Its hybrid order averaged 4.96x and avoided those outliers (section 5.3.3). That suggested the hybrid; the note at the top says why plain reverse post-order with a fallback was built instead.

**Path depth (option 8).** Semgrep limits polymorphic offsets to 1 ([`Limits_semgrep.ml:81`][sg-lim]). OpenGrep allows 4 in general but 2 for Go. Its source says set width "grows combinatorially with this bound" and that at 4 Grafana "crawled for minutes" ([`Limits_semgrep.ml:58-67`][og-lim], [`Taint_shape.ml:98-111`][og-shape]). Going from 1 to 2 there cost about 4x the time and removed 22 false positives out of 806 findings. The spec sets 8 here. After step one, try 2, 3 and 4 for Go and C before changing the default.

**Garbage collection and sparse solvers.** These improve top-down solvers that keep path edges for the whole program:

| System | Result | Traded away |
|---|---|---|
| [CleanDroid, ICSE 2021][clean] (abstract only) | 63-78% less memory, up to 66% faster, 600 apps | Edges may be recomputed (inferred) |
| [FPC, ISSTA 2023][fpc] | 1.4x less memory and 1.7x faster than CleanDroid | More bookkeeping |
| [SparseDroid, ASE 2019][sparse] | 22.0x faster on average, 3.7x memory ratio, 40 apps | Building sparse graphs |
| [Synchronized pushdown systems, POPL 2019][spds] (abstract only) | About the speed of k=1 with unlimited field depth | A different solver altogether |

A bottom-up solver gets most of the garbage-collection benefit simply by dropping a component's working data once its summary is final (option 9). Adopting pushdown systems would replace the engine; it is not justified yet.

### 3.3 How real tools bound memory

| Tool | Mechanism |
|---|---|
| Semgrep | At most 50 tainted variables and 25 taints per set, 0.2 s per fixpoint ([source, lines 60-81][sg-lim]). A comment there notes timeouts should be reported and are not. The Pro engine caches intermediate data on disk and defaults to 90% of the cgroup limit ([changelog, lines 584 and 799][sg-change]); its engine source is not public. Too many parallel cross-file jobs caused memory failures in 1.120.0 (line 1892). |
| OpenGrep | 1,000 variables, 25 taints per set, at most 4 visits per node ([source, lines 33-67][og-lim]) |
| CodeQL | `--ram` is a target, not a guarantee: file-backed maps may exceed it. Separate limit for the disk cache ([docs][codeql]) |
| Infer | Summaries in SQLite with a 2,000-entry in-memory cache ([`Config.ml`][infer-config]). `--oom-threshold` stops handing out work when free memory is low ([`ProcessPool.ml:180-228`][infer-pool]) |
| Pysa | Models in a compressed shared-memory table, plus limits on trace length and tree width |
| FlowDroid | A watcher stops solvers at 90% of the heap and records that in the results ([`FlowDroidMemoryWatcher.java`][fd-mem]) |
| Joern | Work-stealing pool with one task per sink and a shared result table ([`Engine.scala`][joern]). I found no memory limit in that file. |

The common pattern is small counted caps for normal operation and a coarse memory watcher as a backstop.

### 3.4 Moving data to disk

**What the research shows:**

- [DiskDroid (CGO 2021)][disk] ran 19 apps that need 10-128 GB in 10 GB, 8.6% faster on average, with individual apps from 58.1% faster to 54.5% slower. Of 162 apps needing over 128 GB, only **21 finished in three hours**; the rest timed out. It extends the range, then fails as slowness.
- A 2023 technical report on [DStream][dstream] tested DiskDroid on 36 apps: 15 timed out and 3 ran out of memory in garbage collection. It blames fine-grained disk access. (The authors were promoting their own system.)
- [Graspan (ASPLOS 2017)][graspan] shows disk can work well when the whole algorithm is built around large sequential partitions. That is a different engine.

**What could be spilled here:**

| Data | Spill? | When | Reason |
|---|---|---|---|
| Live block environments | **No** | - | Read and rewritten at every step. This is the set that grows. |
| ASTs | No | - | Already dropped in batch; can be re-parsed. |
| CFGs | No | - | Re-lowering already exists (`scan.rs:163`), needs no disk, and cannot go stale within a run. |
| Finished summaries | Later | After every member of a component has converged | Small and read by callers. Spill only those with callers still to come. |
| Trace hop records | **Best candidate** | Once their component is finished | Large, written once, read only for reported findings. |

**Spilling only postpones failure** when the live state of one component exceeds the budget by itself. No finished data is left to evict. Only caps handle that case.

**How to store it.** Measured with 200,000 random records of about 1 KiB on a ZFS disk, with the file mostly in the page cache:

| Store | Write | Random read |
|---|---|---|
| **Append-only file with an in-memory offset table** | 0.12 s (0.41 s with sync) | **3.0 us** |
| `redb` 5.0.1, no durability, 32 MiB cache | 1.14 s | 8.9 us |
| `fjall` 3.1, 32 MiB cache | 1.92 s | 7.6 us |

These are not cold-disk latencies. They show software overhead only. The records are write-once and need no transactions, so the file wins on simplicity as well as speed.

| Candidate | Licence | Verdict |
|---|---|---|
| Plain file + `read_at`, `tempfile` 3.27 | MIT/Apache-2.0 | **Use this** |
| `memmap2` 0.9 | MIT/Apache-2.0 | Not needed. Its docs warn of undefined behaviour if the file changes, and mapped pages are harder to budget. |
| `redb` 5.0 | MIT/Apache-2.0 | Sound and maintained; more than needed. |
| `fjall` 3.1 | MIT/Apache-2.0 | Suited to many small writes; more than needed. |
| `rusqlite` 0.44, `rocksdb` 0.25 | MIT, Apache-2.0 | C and C++ builds for no gain here. |
| `heed` (LMDB) | MIT wrapper, but LMDB itself is under the OpenLDAP licence | Not on the `deny.toml` list. |
| `sled` | MIT/Apache-2.0 | Last stable release 2021. |
| `persy` | MPL-2.0 | Excluded. |
| Encoding: `postcard` 1.2, `bitcode` 0.6, `rkyv` 0.8 | MIT or MIT/Apache-2.0 | `postcard` is the simplest fit. |
| Encoding: `bincode` | MIT | **Unmaintained**: [RUSTSEC-2025-0141][bincode]. |

Two traps:

- **A temporary directory may be RAM.** On the machine used here `/tmp` is a memory filesystem, so spilling there saves nothing. Let the user choose the directory, and warn if it is `tmpfs`.
- **Page cache counts towards a cgroup's usage** ([kernel docs][cgroup]). It can normally be reclaimed, but readings of `memory.current` will rise.

### 3.5 Staying under a limit

**Failure must be predicted, not caught.** Rust's default response to a failed allocation is to abort the process ([docs][rust-oom]). Under Linux's default overcommit mode, allocation often succeeds and the process is killed later when it touches the memory ([docs][overcommit]).

| Signal | Use | Caveat |
|---|---|---|
| Counts of facts, origins and hops | **Primary limit** | Approximates bytes; the only signal that is the same on every run |
| jemalloc `stats.allocated` and `stats.resident` | Process budget on Unix | Cached until the `epoch` is advanced ([docs][jemalloc]). Needs `tikv-jemalloc-ctl` (MIT/Apache-2.0). |
| cgroup `memory.max`, `memory.current` | Choose the default budget in containers | Going over `memory.max` invokes the OOM killer; `memory.high` throttles instead ([docs][cgroup]) |
| RSS | Fallback, macOS | Includes freed pages not yet returned |
| Windows private bytes, job objects | Windows | The build uses the system allocator there, so no jemalloc statistics |

**The determinism problem.** A decision based on real memory use differs between runs and thread counts, which breaks the identical-findings rule. So there are two layers:

1. **Counted limits decide results.** They are per function and per set, so they give the same answer with 1 or 12 threads.
2. **The process budget decides only pace**: how many tasks run at once. It may end a scan only as a last resort, and then the report says so.

A paused task changes nothing. A task that is abandoned and re-run alone also changes nothing, because tasks only read finished summaries. The last resort is as time-dependent as `--timeout` is today, and needs the same exemption from the parity rule.

---

## 4. Parallelism options

### 4.1 Comparison

| # | Option | Expected gain | Precision cost | Effort | Risk | Licence | Watch | Determinism |
|---|---|---|---|---|---|---|---|---|
| A | **One ready-queue of (rule, component) tasks** | Removes the "one thread per rule" ceiling | None | M | Low | Rayon (in use) or std | Usable for Go and C/C++ too | Identical: tasks read only finished callees |
| B | **Re-analyse only changed members** of a component | Fewer repeats; helps with one thread too | None | S-M | Low | std | Speeds up watch | Identical with a fixed order |
| C | **Rounds with a barrier in large components** | Up to the component's width, less extra rounds | None, but the round limit may be hit sooner | M | Medium | Rayon or std | Same results if both modes use it | Identical if every member reads the previous round |
| D | Weak partial order inside a component | Published: 2.06x average, 3.63x at best, on 4 cores | None | L | Medium | Own code | Same results | Proven equal to the sequential order |
| E | Asynchronous iteration | Highest use of cores | None if everything is monotone | M | **High** | - | - | **Not guaranteed** with widening and trace choice |
| F | Share one solve between rules | Saves repeated propagation | Sanitizers and propagators differ per rule | L | High | std | Editing one rule invalidates all | Identical in principle |
| G | Parallel blocks inside a function | Small | None | L | High | - | - | Hard |
| H | Separate findings pass, in parallel by file | Simple parallel work, less data in the fixpoint | None | M | Low | Rayon | Good fit | Identical: merge in file order |

### 4.2 How much parallelism the call graphs offer

A name-based script estimated the call graphs of Redis and Prometheus. **It is an approximation, not Octoscanner's own graph.** It ignores calls through function pointers. "Work = lines squared" is a pessimistic model in which large functions cost far more.

| Graph | Largest component | Ideal speed-up on 4 / 8 / 12 threads (work = lines) | Same (work = lines squared) |
|---|---|---|---|
| Redis, 5,833 functions | 47 functions | 4 / 8 / 12 | 4 / 5.9 / 5.9 |
| Prometheus, unique method names only | 8 | 4 / 8 / 12 | 4 / 6.9 / 6.9 |

For Prometheus, everything depends on how interface calls resolve:

| Candidates allowed per call | Largest component | Best possible speed-up, lines | Lines squared |
|---|---|---|---|
| 8 | 326 | 5.3 | 1.3 |
| 32 (Octoscanner's limit) | 1,223 | 2.5 | **1.2** |

- **C:** scheduling components is enough.
- **Go:** if one component holds a quarter of the program, scheduling components gives almost nothing. The work inside it must shrink (B, or more precise dispatch) or be split (C).
- **Next step:** log Octoscanner's real component sizes before building C. It is a small change and settles the question.

These figures are per rule. Running 8 rules together adds parallel work on top.

### 4.3 What others achieved

| Work | Result |
|---|---|
| [IFDS-A, CC 2011][ifdsa] | On 8 cores, 6.12x over itself on one core but **3.35x over the ordinary serial solver** |
| [BOLT, PLDI 2012][bolt] (abstract only) | 3.71x average, 7.4x best, on 8 cores |
| [Pipelined bottom-up analysis, ICSE 2020][pipe] (abstract only) | "Significant speedup" over conventional bottom-up parallelism. A search summary put it at 2-3x; I could not confirm that. |
| [Pikos, POPL 2020][pikos] | Deterministic; 4 cores 2.06x average, 16 cores 10.97x at best |

Expect about 3 to 4x on 8 cores. Step one gave more than that on *one* core in every synthetic case tried.

**How tools schedule:**

- **OpenGrep** runs rules in parallel with no shared mutable state, computes signatures serially within each rule, then runs findings in parallel over file chunks ([`Interfile_dispatch.ml:1-5`][og-disp]). That is Octoscanner's design plus option H.
- **Pysa** uses global rounds with a barrier, and only changed functions and their callers run again. Within a round it reads the *new* model if one exists ([`fixpointAnalysis.ml:269-276`][pysa-fix]), so what is read depends on timing. Do not copy that detail.
- **Infer** schedules leaves first, and leaves procedures "in, or reaching, cycles" to another stage ([`CallGraphScheduler.ml:62`][infer-cg]). It has special restart logic to keep recursive cycles deterministic ([`ondemand.ml:440-480`][infer-od]).

### 4.4 Shared data and contention

Measured: 2 million lookups per thread in a table of 50,000 sets, second run:

| Threads | One lock | 64 locked shards | Per thread, then ordered merge |
|---|---|---|---|
| 1 | 36 ms | 65 ms | 70 + 4 ms |
| 4 | **978 ms** | 168 ms | **73 + 15 ms** |

- Give each task its own table. Translate to stable values when the summary is committed.
- Do not let ids from a shared table affect output, because they depend on arrival order.
- `Arc` counters are also shared memory. Keep `Arc` values inside one task, and copy into a compact form at commit.
- jemalloc already gives threads separate caches. On Windows the system allocator is used, so measure there before claiming a speed-up.

### 4.5 Threads and memory

Peak memory is about *retained data + the sum of all running tasks*. Eight tasks at 700 MiB fail where one succeeds. Semgrep's 1.120.0 regression was exactly this. So the scheduler needs a memory allowance, and per-task state must be small before threads are added.

---

## 5. Recommended design

### 5.1 Data structures

1. **Trace:** a linked list of steps behind `Arc`, compared by pointer first. Later, one hop record per fact.
2. **Taint set:** `Arc`-shared map now. Later, a bitset over a per-function table of sources and parameter paths, numbered in source order.
3. **Shape and environment:** shared, copied on first write. Joins return early when both sides are the same pointer and report "changed" only for new facts.
4. **Finished summary:** immutable and compact, with stable keys and no task-local ids. This keeps ADR 0005's second early cutoff.

### 5.2 Scheduling

- Count unfinished callees for each (rule, component). A component becomes ready at zero.
- Workers take ready tasks, longest remaining path first. Results do not depend on the order.
- Commit by component id. When the last caller of a component finishes, free its summary (batch only).
- Small recursive components stay serial with a fixed member order. Large ones use barrier rounds: every member reads the previous round, and results are joined in function order.
- **Choose between those by component size, never by thread count**, so `--jobs 1` takes the same path.
- Report findings in a separate pass after summaries are final.

### 5.3 Memory budget

| Level | Trigger | Action | Affects findings? |
|---|---|---|---|
| 0 | Always | Counted caps per set, function and summary | Yes: identically on every run, with an incomplete report naming the function |
| 1 | 70% of budget | Start no new tasks while others run | No |
| 2 | 80% | Drop CFGs that can be re-lowered; spill finished traces, if built | No |
| 3 | 90% | Abandon the largest task and re-run it alone later | No |
| 4 | Still over with one task | Stop that function, record it, use a conservative summary for callers | Yes, reported |

- The percentages are starting points to tune, not measured values.
- Default budget: the smaller of 1 GiB and 90% of the cgroup limit, with a `--max-memory` option. Projects larger than Django may need more, so the default is an open question.
- Check the budget and the deadline every few hundred instructions inside the block loop.
- Add an incomplete code such as `MemoryBudgetExceeded`, classed as analysis degradation under ADR 0003.
- **No program can promise it will never be killed**, since other processes use memory too. The promise is that Octoscanner stays within its own budget.

### 5.4 Build order and gates

| Step | Build | Measure | Go on if |
|---|---|---|---|
| 0 | Counters: component sizes, origins per set, shape nodes, steps, visits, rounds, bytes per function | Prometheus and Redis under a memory cap | The counters name the dominant factor. If it is not traces or copies, reorder using the table in section 1. |
| 1 | Shared sets and linked traces; stop check in the block loop | Time, peak memory, stop delay; reports byte-identical | Output is unchanged, and stopping takes under 1 s |
| 2 | Shared shapes and environments; worklist order (built: reverse post-order with a fallback); changed members only | As above, plus visits per block | Redis finishes. If not, step 3 is urgent. |
| 3 | Counted caps, memory code, process budget | Findings lost per cap value; peak against budget | Redis and Prometheus complete or report incomplete within budget |
| 4 | Ready-queue; findings pass; C/C++ file batches | Speed-up at 1, 4, 8 and 12 threads; peak per thread count | Go is still limited by one component: do 5. Otherwise skip it. |
| 5 | Barrier rounds in large components | Rounds needed; speed-up; parity | Rounds stay under the limit |
| 6 | Bitsets and one-hop traces | Against step 2 on the same inputs | At least 1.5x in time or memory; otherwise stop |
| 7 | Spill finished traces and summaries | Share of peak held by finished data | Build only if that share is over about a third |

At each step run the watch-against-cold suite, compare `--jobs 1` with `--jobs N`, and check Django for regressions. Step 4 should also bring Go and C/C++ watch onto the incremental path. They re-solve from scratch today, so the 250 ms target cannot be assumed for them.

---

## 6. What not to do

| Avoid | Why |
|---|---|
| Spilling live environments, or relying on swap | Slow failure instead of fast failure (section 3.4) |
| More threads first | Multiplies peak memory; published gains are 3-4x on 8 cores |
| An embedded database for spill | Slower than a plain file here, and unused features |
| `im` or `imbl` for persistent maps | MPL-2.0, excluded. `rpds` (MIT) is allowed, but `Arc` with copy-on-write is probably enough. |
| LMDB, `sled`, `persy`, `bincode` | Licence or maintenance |
| Catching allocation failure | Rust aborts by default, and Linux usually kills later instead |
| Limits based on time or RSS as the *normal* control | Results would vary by machine and thread count |
| Asynchronous iteration in recursive components | Widening makes the result depend on order ([Pikos, section 2][pikos]) |
| Plain reverse postorder without a fallback | 26x more iterations on redis-server in the MonoIFDS study. Not seen here (see the note at the top), but nested loops can run out of visits |
| BDDs before bitsets | At most 269 sources per procedure were observed; a bitset is simpler |
| One solve shared by all rules, now | Sanitizers differ by rule, and it widens the state that is already too large |
| `salsa` | Rejected by ADR 0005; nothing here changes that |

---

## 7. Conflicts and open questions

### 7.1 ADRs and the spec

| Document | Tension | Suggestion |
|---|---|---|
| ADR 0004: `octo-taint` depends only on `octo-core` | A parallel solver needs threads | Expose "solve this component" from `octo-taint` and schedule in `octo-cli`, which already uses Rayon. No ADR change for step 4; step 5 needs the same seam per member. |
| ADR 0005: early cutoff on span-free summaries | Hop records contain spans | Keep them outside the compared summary, as trace data is now |
| Spec: shape depth 8 | Much deeper than comparable tools | Measure first, then possibly set it per language. This is a spec change. |
| Spec: no on-disk caches between runs | Temporary spill is within one run, so it is allowed | State this in the spec if spill is built |
| Spec: drop arenas after each file or component | C/C++ keep all CFGs until solving | Current code falls short; step 4 fixes it |
| Spec: keep the shortest trace | Better traces are not passed on (section 2.3) | Fixing this may change some expected traces once |
| Spec: byte-for-byte parity across `--jobs` | Level 4 of the budget depends on real memory | Exempt it explicitly, as for timeouts |

### 7.2 Open questions

1. What is the dominant factor on Prometheus and Redis? Step 0 answers it.
2. How large is the biggest component in Octoscanner's own Go graph?
3. How many findings does each source cap lose? Semgrep and OpenGrep both use 25 per set, but their sets are not directly comparable with ours.
4. Should the default budget scale with the machine, or stay at 1 GiB?
5. Is a one-time change to expected traces acceptable?

### 7.3 Not verified

- The effect of any change here on Prometheus or Redis.
- The trial patch on the full workspace test suite. Only two `octo-taint` test files and four scan targets were checked, and two of the targets had no findings.
- Speed-up from any parallel design. None was built.
- Behaviour on macOS and Windows, and cold-disk spill latency.
- Papers marked "abstract only", and Semgrep's proprietary engine. The BOLT and pushdown-system links refuse automated requests, so they were not re-checked when this report was finished.

---

## 8. Sources

### 8.1 Papers

- [MonoIFDS, ECOOP 2026][mono]; [IDE solver study, ECOOP 2024][e24]
- [DiskDroid, CGO 2021][disk]; [DStream, technical report NJU-SEG-2023-IC-004][dstream]; [Graspan, ASPLOS 2017][graspan]
- [SparseDroid, ASE 2019][sparse]; [FPC, ISSTA 2023][fpc]; [CleanDroid, ICSE 2021][clean]; [Synchronized pushdown systems, POPL 2019][spds]
- [IFDS-A, CC 2011][ifdsa]; [BOLT, PLDI 2012][bolt]; [Pipelining bottom-up analysis, ICSE 2020][pipe]; [Pikos, POPL 2020][pikos]

### 8.2 Source code and documentation

Tool source was read at these commits: Semgrep `1ddf676`, OpenGrep `8feda29`, Infer `2015dd4`, Pyre `d5614e0`, FlowDroid `477aead`, Joern `3d82f3c`. Crate versions and licences come from crates.io, checked 2026-12-23.

Local code: `crates/octo-taint/src/{interproc,solver,lost}.rs`, `crates/octo-cli/src/{scan,engine}.rs`, `deny.toml`, `docs/adr/0003` to `0005`, `.scratch/sast-scanner/spec.md` lines 62-66, 108, 116, 128-130, 149 and 172.

### 8.3 Measurements made for this report

Machine: 12 cores, 16 GB RAM, no swap, shared with other work. At most 4 threads.

- **Solver:** the real `octo-taint` crate and two patched copies, on generated single functions. S sources are merged into one variable or spread over 16 fields, then copied through D two-way branches to a sink, optionally in a loop. Peak heap was counted at the allocator. Two runs; the table shows the second.
- **Whole scanner:** an unmodified build and one with the trial patch, on Django, a Juliet C subset, a CASTLE C subset and go-test-bench, with 1 and 4 threads, three runs each, 2 GiB data limit. All output was byte-identical. Django and go-test-bench had 0 findings, Juliet 3 and CASTLE 36, so trace parity rests on the C sets and the synthetic functions.
- **Spill:** 200,000 records, 195 MiB, on ZFS. The file was deleted afterwards.
- **Call graphs:** a regular-expression script over Redis `74b289a` and Prometheus `e44ed35`, without tests.

[mono]: https://drops.dagstuhl.de/storage/00lipics/lipics-vol372-ecoop2026/LIPIcs.ECOOP.2026.23/LIPIcs.ECOOP.2026.23.pdf
[e24]: https://drops.dagstuhl.de/storage/00lipics/lipics-vol313-ecoop2024/LIPIcs.ECOOP.2024.36/LIPIcs.ECOOP.2024.36.pdf
[disk]: https://leehaofeng.github.io/papers/2021-DiskDroid.pdf
[dstream]: https://seg.nju.edu.cn/uploadPublication/copyright/123-1669282708.pdf
[graspan]: https://aftabhussain.github.io/documents/pubs/asplos17-graspan.pdf
[sparse]: https://leehaofeng.github.io/papers/2019-SparseDroid.pdf
[fpc]: https://plc-cqu.github.io/papers/ISSTA23-FPC.pdf
[clean]: https://2021.icse-conferences.org/details/icse-2021-papers/113/Sustainable-Solving-Reducing-The-Memory-Footprint-of-IFDS-Based-Data-Flow-Analyses-U
[spds]: https://doi.org/10.1145/3290361
[ifdsa]: https://plg.uwaterloo.ca/~olhotak/pubs/cc11b.pdf
[bolt]: https://www.microsoft.com/en-us/research/publication/parallelizing-top-down-interprocedural-analyses/
[pipe]: https://2020.icse-conferences.org/details/icse-2020-papers/109/Pipelining-Bottom-up-Data-Flow-Analysis
[pikos]: https://arxiv.org/abs/1909.05951
[sg-lim]: https://github.com/semgrep/semgrep/blob/1ddf67633d7d8330ca701918e1904a750772017c/src/configuring/Limits_semgrep.ml#L60-L81
[sg-change]: https://github.com/semgrep/semgrep/blob/1ddf67633d7d8330ca701918e1904a750772017c/CHANGELOG.md
[og-lim]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/configuring/Limits_semgrep.ml#L28-L67
[og-shape]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/tainting/Taint_shape.ml#L96-L111
[og-env]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/tainting/Taint_lval_env.ml#L93-L154
[og-change]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/CHANGELOG.md
[og-disp]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/engine/Interfile_dispatch.ml#L1-L5
[infer-config]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/base/Config.ml#L2241
[infer-pool]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/base/ProcessPool.ml#L180-L228
[infer-cg]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/backend/CallGraphScheduler.ml#L62
[infer-od]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/backend/ondemand.ml#L440-L480
[infer-trace]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/pulse/PulseTrace.mli#L15
[pysa-dom]: https://github.com/facebook/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/domains.ml#L18-L35
[pysa-fix]: https://github.com/facebook/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural/fixpointAnalysis.ml#L269-L276
[fd-abs]: https://github.com/secure-software-engineering/FlowDroid/blob/477aead7d875b7dc7b248bb2b8ac6242d6828300/soot-infoflow/src/soot/jimple/infoflow/data/Abstraction.java#L49-L50
[fd-mem]: https://github.com/secure-software-engineering/FlowDroid/blob/477aead7d875b7dc7b248bb2b8ac6242d6828300/soot-infoflow/src/soot/jimple/infoflow/memory/FlowDroidMemoryWatcher.java
[joern]: https://github.com/joernio/joern/blob/3d82f3c74b12268fcbbdbecd3c492dc44ca6343a/dataflowengineoss/src/main/scala/io/joern/dataflowengineoss/queryengine/Engine.scala#L28
[codeql]: https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-run-queries
[bincode]: https://rustsec.org/advisories/RUSTSEC-2025-0141.html
[cgroup]: https://docs.kernel.org/admin-guide/cgroup-v2.html
[overcommit]: https://docs.kernel.org/mm/overcommit-accounting.html
[jemalloc]: https://jemalloc.net/jemalloc.3.html
[rust-oom]: https://doc.rust-lang.org/std/alloc/fn.handle_alloc_error.html
