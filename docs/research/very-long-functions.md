# Very long functions: how the taint solver can handle them

## Status

Research report, 2026-12-25, against `develop` at `94aa714`, for issue #149. It follows [taint-memory-and-parallelism.md](taint-memory-and-parallelism.md) and [taint-blowup-diagnosis.md](taint-blowup-diagnosis.md); [section 7](#7-what-this-confirms-and-corrects-in-the-earlier-notes) says what it confirms and what it corrects. Nothing described here is in the product. The trial patches were made on `94aa714` and removed afterwards.

How claims are marked:

- **[M]** measured for this report, with the method in [section 8](#8-measurements).
- **[R]** read in code, in a paper or in documentation, with the link.
- **[I]** inferred, not tested.

---

## 1. The answer

The crash has one cause and two layers.

1. **The program in #149 crashes because of variables that hold no taint.** All of `p0` to `p3999` are clean, but the solver stores an empty value for each of them in every block. Leaving out empty values is a change of about ten lines. With it, 4,000 branches need 40 MiB instead of crashing, and the report on Prometheus and Redis stays byte for byte the same [M].
2. **The same function with tainted variables still crashes after that** [M]. There the copies themselves are the problem: every block has its own map of all variables, although it differs from the block before in one or two of them. The fix is a map whose copies share what has not changed. With it, 4,000 branches need 86 MiB or less, also in a loop and in a `switch` [M].

**Recommendation**

| | Step | What it gives |
|---|---|---|
| **(a)** | Count the memory that one function uses, check it before every instruction, and stop that function at a fixed limit with `LOCAL_FIXPOINT_BUDGET_EXCEEDED`. | No function can use up the memory in the solver. Every other file keeps its results. |
| **(b)** | Store only tainted variables, in a map with shared copies (`rpds`, MIT). | Long functions are analysed in full. Peak memory on Prometheus falls by about 30% [M]. |

**(a) is still needed after (b).** A function that adds thousands of sources to one variable has a large state even without copies: 648 MiB for 4,000 sources, with and without (b) [M].

**Build (b) first, then (a).** Alone and with a limit of 64 MiB, (a) stops functions from about 500 branches on that are analysed in full today [M]. After (b), the same limit is far above what such functions need. If the crash has to be gone at once, the first part of (b), leaving out empty values, is the smallest useful change: it settles the example of #149 but is no guarantee.

---

## 2. What happens today

### 2.1 Where the memory goes

`analyze_function_summary` keeps `in_envs: Vec<Option<SymEnv>>`, the state on entry to every block (`crates/octo-taint/src/interproc.rs:3302`). A state is a hash map from variable to value. Each visit clones the whole map, and each first visit of a successor stores another clone. `crates/octo-taint/src/lost.rs:589` has a second fixpoint of the same form.

The taint sets inside the values are shared since the last round of work. **The maps around them are not.** So memory is still variables times blocks, at roughly 200 bytes for each pair (294 MiB for 1,000 branches).

| Question | Answer [R] |
|---|---|
| Are the states needed after the fixpoint? | Only the one of the `exit` block, for `record_param_mutations`. Findings, summaries and return values are recorded during the visits. |
| Do traces need them? | No. A trace is a linked list that hangs on the taint. But a better trace found later visits blocks again, so a state may be read again after all taint has settled. |
| Does watch need them? | No. Watch keeps summaries and trace data, not block states. |
| Who depends on an empty value being there? | Nobody. `join_sym_env` already skips empty values, and reading a missing variable gives "clean". `lost.rs` already removes clean variables. |

### 2.2 Kinds of long functions

Peak memory in MiB, 3 GiB address space, 4 jobs [M]. "Crash" means `memory allocation of N bytes failed` and no output for any file.

| Function with n times ... | n | `develop` | Without empty values | Shared states |
|---|---|---|---|---|
| **clean**: `p_i = 1; if x: p_i = 2` (the example of #149) | 1,000 | 294 | 17 | 16 |
| | 2,000 | 1,114 | 23 | 22 |
| | 4,000 | crash | 40 | 32 |
| | 8,000 | crash | 69 | 59 |
| **taint**: `p_i = x; if x: p_i = src()` | 2,000 | 1,130 | 1,130 | 34 |
| | 4,000 | crash | crash | 83 |
| | 8,000 | crash | - | 187 |
| **loop**: the same inside `while x:` | 1,000 | 723 | 723 | 20 |
| | 2,000 | crash | crash | 36 |
| | 4,000 | crash | crash | 86 |
| **cases**: `while x:` around `elif x == i: p_i = src()` | 2,000 | 1,813 | 1,819 | 28 |
| | 4,000 | crash | crash | 56 |
| **sum**: `if x: a = a + src()` | 2,000 | 169 | 162 | 169 |
| | 4,000 | 603 | 603 | 578 |
| **snapshots**: `a = a + src(); p_i = a` | 4,000 | 648 | 647 | 646 |

- Go, C and C++ behave the same. For **clean** with 8,000 branches and shared states: Go 67 MiB, C 56 MiB, C++ 57 MiB; all three crash on `develop`.
- In all runs that gave a result, the finding in the long function and the one in the other file were there.
- **sum** and **snapshots** are not about copies of variables. One variable holds up to n sources, and n different sets of them exist. No method of sharing the variables helps.

### 2.3 A second place that grows with the square

The lowering computes which temporaries are live after each block (`compute_temp_liveness`, `crates/octo-lang/src/python_cfg.rs:2093`). It uses four bit tables of blocks times temporaries. For Python, Go and C this is the larger part once the solver is fixed [M]:

| Same source, with a rule that never starts the solver | 5,000 | 10,000 | 20,000 |
|---|---|---|---|
| C (has the tables) | 74 MiB | 199 MiB | 615 MiB |
| C++ (has none) | 49 MiB | 85 MiB | 152 MiB |

With 20,000 branches in Python, 808 of 810 MiB are used before the solver starts [M]. With 30,000 branches the file goes over the limit of 250,000 syntax nodes, which is reported, and the scan still needs 1.4 GiB [M]. This does not crash today's example, but it breaks the 1 GiB goal for the largest files. Most temporaries are written and read in one block, so numbering only those that live longer should remove the problem [I]. That is a change of its own.

---

## 3. Methods

### 3.1 Maps with shared copies

A persistent map gives a changed copy in O(log n) time and memory and shares the rest.

- **OpenGrep** does exactly this. Its state is an OCaml map ([`Taint_lval_env.ml:36-37`][og-env]). A join keeps the map of one side and adds only what differs, and it skips values that are the same object ([lines 100-125][og-join]). The comment says why: "the joins of environments that differ in a few variables share the rest".
- **The Clang Static Analyzer** keeps expression values in `llvm::ImmutableMap` ([`Environment.h`][csa-env]), which is a tree with shared nodes ([`ImmutableMap.h`][immap]).
- **rustc** shares at a coarser level: a bit set is cut into chunks of 2,048 bits, and each mixed chunk is behind an `Rc`, "because it's surprisingly common to duplicate an entire chunk" ([`bit_set.rs:505-508`][rustc-bits]).

Rust crates, from crates.io on 2026-12-25 [R]:

| Crate | Version | Licence | Verdict |
|---|---|---|---|
| [`rpds`](https://crates.io/crates/rpds) | 1.2.1, May 2026 | MIT | **Allowed by `deny.toml`.** Used in the trial. Needs `archery` (MIT) to name the pointer type. |
| [`imbl`](https://crates.io/crates/imbl) | 7.1.0, December 2026 | MPL-2.0+ | Not allowed by `deny.toml` |
| [`im`](https://crates.io/crates/im) | 15.1.0, April 2022 | MPL-2.0+ | Not allowed, and no release since 2022 |

**One detail decides whether it works.** In a loop, each block gets a second, larger state. If the join adds the new variables to the *old* state of the block, every block builds its own copy again. The first trial did that and still crashed at 4,000 branches in a loop [M]. If the join starts from the *incoming* state, which already holds nearly everything, and adds what only the old one has, the blocks share. That version is the one in the table above.

### 3.2 Freeing the state of finished blocks

A block outside all loops is visited once if the blocks are taken in reverse post-order, so its state can be dropped then. The exact rule for loops is known: Kim, Venet and Thakur free each value as early as is correct under Bourdoncle's loop order, and prove that no earlier point is possible. Their tool needed 4.07% of the memory of IKOS on one task and 43.7% on another, with the same results ([SAS 2020][mikos]).

- Trial: about 25 lines. Reports on Prometheus and Redis were byte for byte the same as those of `develop` [M].
- It fixes **taint** (77 MiB for 4,000) and is the only method that fixes **sum** (68 MiB) [M].
- It does nothing for **loop** and **cases**: both crash as before [M]. Inside a loop every state is needed again.
- The real functions with the largest states are loops: the generated parser of Prometheus and `luaV_execute` in Redis. So this helps where the problem is rare.

### 3.3 Keeping states only at chosen points

Bourdoncle's weak topological order names the loop headers. States could be kept there only, and the blocks between recomputed. OpenGrep, Infer and Pyre use this *order* for their fixpoints, but still store a state for every node: [`Dataflow_core.ml:210-262`][og-wto], [`AbstractInterpreter.ml`][infer-ai], [`fixpoint.ml:36-41`][pyre-fix] [R]. They can afford it because their maps share.

Here it would change the visiting order and with it the visit budget, the second attempt in first-in-first-out order, and the passing on of better traces. That is a new solver loop, not a repair.

### 3.4 Sparse analysis

Values travel along definition-use links instead of through every block, so nothing is stored where a variable does not change.

- Oh et al. made an interval analysis of C 5 to 110 times faster, with 3 to 92% less memory. The links themselves then became the problem: a plain set needed more than 24 GB for vim, a BDD 1 GB ([PLDI 2012, sections 5 and 6][oh]).
- SparseDroid is 22.0 times faster than FlowDroid on average, but saved no memory in five of 40 apps ([ASE 2019][sparse]).
- Pinpoint and SVF build such graphs for C and C++. Pinpoint names the difficulty, the "pointer trap": the links are only as good as the analysis of pointers behind them ([PLDI 2018][pinpoint], [SVF][svf]).

In this code base a call may write to its arguments, to fields, to captured variables and to whatever an inner function touches that may run at any time (`crates/octo-taint/src/inner.rs`). All of that would have to be known *before* solving. Shared maps give nearly the same memory without it: a block costs what it changes.

### 3.5 One fact at a time (IFDS and IDE)

The tabulation algorithm of Reps, Horwitz and Sagiv stores edges between single facts and runs in O(E D³) ([POPL 1995][ifds]). It needs transfer functions that treat each fact alone. Ours do not: a value is widened when it has more than 16 paths of a parameter or more than 32 nodes, and a cleaned field is a statement about the *absence* of a fact. Memory would still be facts times program points, which is why the sparse and garbage-collecting versions in the [memory note](taint-memory-and-parallelism.md#32-smaller-state-evidence) exist. This would replace the engine.

### 3.6 Removing dead variables

A variable that is never read again need not be kept. It is easy for temporaries and done for them already. For ordinary variables, parameters, captured variables and pointers need care. The [diagnosis](taint-blowup-diagnosis.md) measured only a small gain on real code, and it does nothing if the variables are read at the end. The bit tables for it are themselves blocks times variables ([section 2.3](#23-a-second-place-that-grows-with-the-square)).

### 3.7 Other ideas

| Idea | Judgement |
|---|---|
| Store only the difference to the block before | This is a persistent map written by hand, with chains to walk when reading. |
| Merge blocks | Fewer blocks by a constant factor. Memory still grows with the square. |
| Solve backwards from the sinks | Visits only what matters for a sink, but it is a second direction for every transfer rule, and summaries and traces are built forwards. |

---

## 4. What other tools do with a function that is too big

| Tool | Limit | Default | What the user sees |
|---|---|---|---|
| Semgrep | `--timeout` per rule and file; `--timeout-threshold`; `--max-memory`; `--max-target-bytes` ([reference][sg-cli]) | 5 s; 3 rules, then the file is skipped; 0, so none; 1,000,000 bytes | The options are documented. |
| Semgrep, inside | time for one taint fixpoint; tainted variables; taints per value ([`Limits_semgrep.ml:56-78`][sg-lim]) | 0.2 s; 50; 25 | **Not reported.** The source has "TODO: Report these timeouts as errors". |
| OpenGrep | tainted variables; extra rounds per loop ([`Limits_semgrep.ml`][og-lim]) | 1,000; 4 | A variable too many is dropped with a debug message only ([`Taint_lval_env.ml:210-232`][og-env]) |
| Infer (Pulse) | `--pulse-max-cfg-size`, `--timeout` ([`Config.ml:2487, 3709`][infer-cfg]) | 15,000 nodes; 120 s | The function is **skipped**, with a line in the log ([`Procdesc.ml:960-966`][infer-big]) |
| Clang Static Analyzer | `max-nodes` ([`AnalyzerOptions.def:497-501`][csa-opt]) | 225,000 per function; 75,000 in shallow mode | Stops exploring. The count of such functions is a statistic. |
| Clang data flow | `MaxBlockVisits` ([`DataflowAnalysis.h:216`][fs-da]) | 20,000 | An error. A larger function is refused at the start "to avoid running out of memory for massive CFGs" ([lines 522-532][fs-te]) |
| LLVM `LiveDebugValues` | `livedebugvalues-input-bb-limit` and `...-dbg-value-limit` ([source, lines 51-61][ldv]) | 10,000 blocks **and** 50,000 values | The pass does nothing for the function. |
| rustc constant propagation | `BLOCK_LIMIT`, `PLACE_LIMIT` ([source, lines 30-53][rustc-dcp]) | 100; 100, "somewhat random guesses" | Nothing; the pass is left out. |
| CodeQL | `--ram`, `--timeout` for a query ([manual][codeql]) | - | Works on relations in a database. I found no limit per function in the manual. |
| Pysa | Width and depth of models, trace length ([options][pysa]) | set by configuration | I found no limit on the size of a function. |
| `go/ssa` | - | - | SSA form ([package text][go-ssa]). I found no size limit in the files read. |

Two lessons:

- **A limit per function is normal, and so is keeping what other functions give.** No tool lets one function end the run by design.
- Most tools hide it. ADR 0002 forbids that here.

A limit on *blocks* or *variables* would be the simplest check, but it is the wrong quantity. After (b), a **clean** function with 8,000 branches needs 59 MiB, while **snapshots** has no branch at all and needs 646 MiB with 4,000 lines of its kind.

---

## 5. A failed allocation in Rust

| Way | Stable? | Verdict |
|---|---|---|
| Default | - | Prints a message and aborts the process, without unwinding ([docs][rust-hae]). `catch_unwind` does not catch an abort ([docs][rust-catch]). |
| `set_alloc_error_hook`, then panic | **No**, nightly only ([docs][rust-hook], [issue 51245][rust-51245], open) | Not usable |
| `-Z oom=panic` | **Removed** in December 2025 ([PR 147725][rust-zoom]) | Not usable |
| `try_reserve` on `Vec`, `HashMap` | Yes, since 1.57 ([docs][rust-try]) | Covers one collection. `Arc::new`, `clone`, `String` and `rpds` still abort. |
| A child process for each scan or file | Yes | Safe, but a second program model and a protocol between processes, and watch would need it too. |
| **A counted limit** | Yes | **Recommended.** Stops before the allocation fails. |

On Linux an allocation often succeeds and the process is killed later, so reacting to a failure would not be enough anyway (see the [memory note](taint-memory-and-parallelism.md#35-staying-under-a-limit)).

### What to count

| Quantity | Repeatable? | Covers |
|---|---|---|
| Visits, blocks, variables | Yes | Not **sum** or **snapshots** |
| Weight of all values that states do not share | Yes | The states. Needs about 40 lines in the solver, and must be kept up within a block: the trial that checked only after each block let one long block grow to 2.4 GiB [M]. |
| **Bytes that the thread has allocated and not freed since the function began** | Yes, see below | Everything the solver holds for the function: states, summaries, traces |
| Memory of the process | No, depends on other threads | Everything |

A function is solved on one thread from start to end, so the bytes of that thread do not depend on what other threads do. Measured on Prometheus: 22,343 function solves, each with its highest count, gave the same list with 1 job and with 12. The 38,525 solves of Redis did so with 3 jobs and with 12 [M]. The counter is a wrapper around the allocator with one thread-local number. The tests of `octo-taint` already have one, with the same argument (`crates/octo-taint/tests/allocations/mod.rs`).

Trial with a limit of 64 MiB, on top of (b) [M]:

| Function | n | Without limit | With limit |
|---|---|---|---|
| **sum** | 4,000 / 8,000 | 578 / 2,191 MiB | 117 / 191 MiB, reported, other file kept |
| **snapshots** | 4,000 / 8,000 | 646 / 2,387 MiB | 103 / 118 MiB, reported, other file kept |
| **taint**, **loop**, **cases**, **clean** | 4,000 | 32 to 87 MiB | the same, complete, at most 15 MB counted by the limit |

A function that is stopped goes on as one that runs out of visits does today: what was found stays, the summary holds what is known, and the function is reported.

---

## 6. Comparison and recommendation

### 6.1 Candidates

n is the number of branches, v the number of variables, both growing with the function.

| Candidate | Memory for the states | Time for ordinary code | Risk for findings and traces | Lines | Easy to read? |
|---|---|---|---|---|---|
| Leave out empty values | n x tainted v | Same [M] | None: reports identical [M] | ~10 | Yes, simpler than now |
| **Shared maps** (with the line above) | what each block changes | Same or slightly better [M] | Low: same findings and traces, see 6.3 [M] | ~130, one small module | Yes: same solver loop |
| Free finished blocks | n x v in loops, small elsewhere | Same [I] | Low: reports identical [M] | ~25 | Needs an argument about loops |
| States at loop headers only | loop headers x v | More work, blocks are recomputed [I] | Medium: order and budgets change | 150 or more [I] | Harder |
| Dead variables | n x live v | Same [I] | Medium: captures, pointers | ~100 [I] | Fair |
| Sparse analysis | links | Faster [R] | High | 500 or more [I] | A different design |
| IFDS | facts x points | Unknown | High: rules are not per fact | New engine | A different design |
| Counted limit | fixed | Same [I] | Loses findings past the limit, and says so | ~60 | Yes: one check beside the time check |

### 6.2 The two steps

**(b) Analysable: only tainted variables, in shared maps.**

1. A small type `Env<V>` around `rpds::HashTrieMap`, used by `interproc.rs` and `lost.rs`.
2. At the end of a block, keep a variable only if it is tainted, and if a temporary is still live.
3. One join for both files that starts from the incoming state, and skips a variable if both sides hold the same object.

`octo-taint` gets its first dependencies besides `octo-core` and `rustc-hash`. The comment in its `lib.rs` has to say so.

**(a) Safe: a limit on the memory of one function.**

1. The program counts the bytes of each thread in its allocator.
2. `TaintLimits` gets a limit and a way to read the counter. Before every instruction, where the time is checked already, the solver compares.
3. Past the limit the function ends as with too many visits and is reported with the existing code `LOCAL_FIXPOINT_BUDGET_EXCEEDED`. The lost-taint pass does the same.

**Which limit.** After (b), the largest function of Prometheus counts 18 MB and the largest of Redis 12 MB [M]. A limit of 64 MiB is more than three times that. Twelve jobs that all reach it at the same moment hold 768 MiB, on top of what the scan needs otherwise. That is a worst case, but the same rule pack does solve one function in several rules at once. So the limit makes a crash very unlikely; the goal of 1 GiB for the whole scan needs the process budget that the memory note describes [I].

**What (a) does not cover:** a single instruction that allocates very much, because the check comes between instructions; in the trials the overshoot was below 0.1 MB [M]. And parsing, matching and lowering. The bit tables of [section 2.3](#23-a-second-place-that-grows-with-the-square) belong there. The existing limits of 2 MB and 250,000 nodes per file bound them, at about 1.4 GiB in the worst case tried.

### 6.3 Effect of (b) on real projects

Best CPU time and range of the peak in three runs, taint packs, all jobs [M]:

| | `develop` | Without empty values | Shared states |
|---|---|---|---|
| Django | 4.6 s, 336-347 MiB | 4.6 s, 335-341 MiB | 4.7 s, 340-341 MiB |
| Prometheus | 18.5 s, 626-685 MiB | 18.5 s, 658-691 MiB | 18.2 s, **440-446 MiB** |
| Redis | 53.7 s, 864-898 MiB | 62.1 s, 850-871 MiB | 53.7 s, **781-816 MiB** |

With `--report-lost-taint`, one run each: Prometheus 710 and 441 MiB, Redis 835 and 789 MiB, `develop` first [M]. The 62.1 s are most likely load on the machine: the wall time was shorter than that of `develop` [I].

Findings and traces are the same on Prometheus and Redis, with and without `--report-lost-taint`, and all 26 reports of the 13 small vulnerable targets are byte for byte the same [M]. The list of diagnostics differs in `SHAPE_DEPTH_BUDGET_EXCEEDED`, for two reasons that are both faults of today's code:

| Difference | Cause | Checked by |
|---|---|---|
| 12 fewer on Prometheus, 29 fewer on Redis | Today a value of exactly the maximum depth that is joined **with itself** counts as "too deep". A shared value is skipped. | A build that still joins shared values with themselves reports all of them again [M] |
| 58 more on Redis with the first trial, 54 with the final join | #121. A join adds an empty entry for a field that was cleaned below the surface, and does not report a change. The entry hides the taint of the whole. Shared maps drop such unreported changes, so more taint arrives. | `develop` with only this entry left out shows the same 58; shared maps on top of that change nothing, in the build that still joins shared values with themselves [M] |

So (b) also finds a flow that `develop` misses: `if c: pass` / `else: x.a.b = ""`, then `sink(x.a.c)` with a tainted `x` [M]. The mirrored case is still missed. #121 repairs both. It is cleaner to build #121 first, or to leave out the empty entry (three lines) in the same change.

Tests: with (b) and those three lines, the whole test suite passes, including watch against a cold scan, except one test (518 passed) [M]. `a_loop_does_not_copy_its_state_on_every_visit` allows 50 MB allocated in total; (b) needs 54, `develop` 31. This is the sum of all allocations, not the peak. The trial join clones a value twice to compare it in both directions, which a careful version can avoid [I].

### 6.4 Time

Memory is no longer quadratic, but time still is: each join walks over all variables. **loop** with 4,000 branches takes 7 to 17 s of CPU time on a busy machine, with 8,000 45 s [M]. `develop` crashes there, so nothing gets slower. `--timeout` stops such a function between two instructions. If it matters later, a map that can skip equal subtrees would help; `rpds` cannot do that.

---

## 7. What this confirms and corrects in the earlier notes

| Earlier statement | Now |
|---|---|
| "Shared shapes and environments" come next after shared sets ([memory note, option 2](taint-memory-and-parallelism.md#31-comparison)) | **Confirmed.** Only the sets were built. |
| "`rpds` is allowed, but `Arc` with copy-on-write is probably enough" (section 6 there) | **Not for the maps.** A block changes at least one variable, so copy-on-write copies the whole map each time. |
| "Joins return early when both sides are the same pointer" (section 5.1 there) | Right, but not enough. In loops, the side the join starts from decides. |
| Liveness for locals has little effect ([diagnosis, hypothesis 4](taint-blowup-diagnosis.md#41-ranked-hypotheses-and-outcome)) | Fits. Clean variables were the larger part of what a dead one costs [I]. |
| "Counts decide results", because process memory is not repeatable (memory note, section 3.5) | Confirmed. The bytes of one thread are such a count. |
| Catching a failed allocation does not work | Confirmed for today's Rust; `-Z oom=panic` is gone since. |
| Retained syntax trees and CFGs are the problem ([optimization note](runtime-and-memory-optimization.md)) | Not here, except for the bit tables in section 2.3. |

---

## 8. Measurements

Machine: 12 threads, 16 GB, shared with other work, load 5 to 40. **Memory figures repeat well; times do not.** Builds: `--release`, from one worktree at `94aa714`.

- **Long functions**: generated files as in section 2.2, one long function and a second file with one finding, rule `src()` to `sink(...)`, `--jobs 4`, 3 GiB address space. Single runs.
- **Projects**: Django 5.1.15, Prometheus 0.308.0, Redis 7.4.1 with the packs of the [diagnosis](taint-blowup-diagnosis.md#10-rules-and-scanned-code), `--no-gitignore --include-tests`, three runs each. **The Django pack never reaches the solver**, so Django says nothing about this change.
- **How much is shared** [M]: at the end of a solve, the states of `Parse` in Prometheus hold 31,440 variables, of which 676 are different objects. For `malloc_conf_init_helper` in Redis it is 69,900 and 285.

Not tested:

- (a) and (b) on macOS and Windows.
- (a) in watch. A stopped function should behave as one that runs out of visits, since the count repeats [I].
- (b) on Drogon, and on code with very many captured variables.
- A careful version of the join, without the second clone.
- The change to the bit tables of section 2.3.

---

## 9. Sources

Tool source was read at these commits: Semgrep `1ddf676`, OpenGrep `8feda29`, Infer `2015dd4`, Pyre `d5614e0`, LLVM `5230c3e`, Rust `33686a5`. Papers were read in the sections named; Pinpoint only as abstract, and SVF only as its project page.

[og-env]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/tainting/Taint_lval_env.ml#L36-L37
[og-join]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/tainting/Taint_lval_env.ml#L100-L125
[og-wto]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/analyzing/Dataflow_core.ml#L210-L262
[og-lim]: https://github.com/opengrep/opengrep/blob/8feda29d1cb476230e8957b2abac4c24bc8648ac/src/configuring/Limits_semgrep.ml#L28-L36
[sg-lim]: https://github.com/semgrep/semgrep/blob/1ddf67633d7d8330ca701918e1904a750772017c/src/configuring/Limits_semgrep.ml#L56-L78
[sg-cli]: https://semgrep.dev/docs/cli-reference
[csa-env]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/clang/include/clang/StaticAnalyzer/Core/PathSensitive/Environment.h#L59
[immap]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/llvm/include/llvm/ADT/ImmutableMap.h
[csa-opt]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/clang/include/clang/StaticAnalyzer/Core/AnalyzerOptions.def#L497-L501
[fs-da]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/clang/include/clang/Analysis/FlowSensitive/DataflowAnalysis.h#L215-L216
[fs-te]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/clang/lib/Analysis/FlowSensitive/TypeErasedDataflowAnalysis.cpp#L522-L532
[ldv]: https://github.com/llvm/llvm-project/blob/5230c3e2585e1446f2bf5af28570cd7504001509/llvm/lib/CodeGen/LiveDebugValues/LiveDebugValues.cpp#L51-L61
[rustc-bits]: https://github.com/rust-lang/rust/blob/33686a574337fa6c456e59b2b2acad2fc35d68c5/compiler/rustc_index/src/bit_set.rs#L505-L508
[rustc-dcp]: https://github.com/rust-lang/rust/blob/33686a574337fa6c456e59b2b2acad2fc35d68c5/compiler/rustc_mir_transform/src/dataflow_const_prop.rs#L30-L53
[infer-ai]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/absint/AbstractInterpreter.ml#L822
[infer-cfg]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/base/Config.ml#L2487-L2490
[infer-big]: https://github.com/facebook/infer/blob/2015dd450add6149ee415243c5e87ee7073c5e04/infer/src/IR/Procdesc.ml#L960-L966
[pyre-fix]: https://github.com/facebook/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/analysis/fixpoint.ml#L36-L41
[pysa]: https://github.com/facebook/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/client/pyre.py#L567-L618
[codeql]: https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-run-queries
[go-ssa]: https://github.com/golang/tools/blob/master/go/ssa/doc.go
[mikos]: https://arxiv.org/abs/2009.05865
[oh]: https://prosys.kaist.ac.kr/publications/pldi12.pdf
[sparse]: https://leehaofeng.github.io/papers/2019-SparseDroid.pdf
[pinpoint]: https://pldi18.sigplan.org/details/pldi-2018-papers/42/Pinpoint-Fast-and-Precise-Sparse-Value-Flow-Analysis-for-Million-Lines-of-Code
[svf]: https://github.com/SVF-tools/SVF
[ifds]: https://research.cs.wisc.edu/wpis/papers/popl95.pdf
[rust-hae]: https://doc.rust-lang.org/std/alloc/fn.handle_alloc_error.html
[rust-hook]: https://doc.rust-lang.org/std/alloc/fn.set_alloc_error_hook.html
[rust-51245]: https://github.com/rust-lang/rust/issues/51245
[rust-zoom]: https://github.com/rust-lang/rust/pull/147725
[rust-try]: https://doc.rust-lang.org/std/collections/struct.HashMap.html#method.try_reserve
[rust-catch]: https://doc.rust-lang.org/std/panic/fn.catch_unwind.html
