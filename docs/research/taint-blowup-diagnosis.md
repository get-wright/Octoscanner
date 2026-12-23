# Octoscanner taint engine: why it times out, runs out of memory, and reports false positives

Code: 6371d85, called "unmodified" below. Line numbers are in `crates/octo-taint/src/interproc.rs` unless another file is named.
The tools, generated inputs and trial patches named here were temporary and are not in the repository. Machine: i5-13420H, 8 cores / 12 threads, 16 GB cgroup, about 10 GB of it taken by an in-memory temporary directory.
**[M]** = measured. **[I]** = inferred from code. Sections 1 to 8 describe 6371d85 and trial patches on it, not the current code. Section 9 says what has been fixed since, section 10 names the rules and the scanned code, and section 11 explains figures that differ between the tables.

## 1. Result

| Full pack, 12 jobs [M] | Unmodified | Visit order + fact cap (about 60 lines) | `rel-best`: + shared state, sink-id fix, deadline check |
|---|---|---|---|
| Go / Prometheus | 117.1 s, 2011 MB | 8.7 s, 1766 MB | **2.7 s, 586 MB** |
| C / Redis | never finishes; killed at 4 GB after 111 s | **37.8 s, 2191 MB** | 31.3 s, 1958 MB |
| C / Redis, cap 32 instead of 128 | - | - | 14.7 s, 1154 MB (4 more findings) |

- The Go pack keeps the same 7 findings with the same traces.
- On 13 vulnerable-target sets (75 findings) nothing is lost or gained.
- On 750 generated programs with an exact oracle nothing is missed.
- One existing test fails (section 5, fix 1).

Causes: (1) blocks are visited in FIFO order, (2) facts per summary have no limit, (3) state is deep-copied on every visit. Separately there are **two real bugs in recursion**: sink ids get mixed up (false positives) and traces get deleted (reports that stop before the sink).

## 2. One command that shows each problem

A shell script ran these four checks on one binary: about 4 s, deterministic. `clean` is the unmodified build; the `rel-*` builds are trial patches on 6371d85.

```
== clean
RED   A1 one loop with 40 cases converges within the CFG budget (got: 2)
RED   A2 160 fields x 160 sinks x 20 callers stays under 300 MB (got: 1117 MB)
RED   B1 recursion does not report a field that was never tainted (p164) (got: [2, 3])
RED   B2 a trace through recursion ends at its sink (rectrace) (got: call)
== rel-best   A1, A2, B1 green (A2: 1117 MB -> 25 MB); B2 red
== rel-all    all green
```
Real-project loop: the single rule `c-dlopen` (`getenv`-like sources to `dlopen`) on Redis with 12 jobs and a 60 s limit (29-35 s unmodified, 7.0 s with the new visit order).

## 3. How the solver works

1. Parse all files in parallel, match the rule patterns, lower each function to a control-flow graph (CFG), drop the ASTs, and build the call graph.
2. For each rule, keep only functions that lie on a possible source-to-sink call path, plus everything they call. **If there are none, the solver does not run.**
3. Group functions that call each other in a cycle (SCCs) and order the groups callees first. One thread walks that list.
4. Inside one function, every parameter starts as a symbolic value ("parameter 0"). Each block has a state: variable -> shape (fields, elements) -> set of origins (a real source, or a parameter path such as `p0.next.cmd`), each with its own list of trace steps.
5. Take a block from a queue, copy its state, run its instructions, join the result into each successor, and queue every successor that changed. Repeat until nothing changes, or a block has been visited 100 times.
6. Write a summary: parameter -> return, parameter -> sink, parameter -> parameter, source -> return. Callers apply it instead of re-analysing the function.
7. For a cycle, repeat the whole group until the summaries stop changing (at most 16 rounds). Paths that grow each round are folded into `Repeat(steps)`.
8. A finding is a real source origin that reaches a sink.

## 4. Problem A: time and memory

### 4.1 Ranked hypotheses and outcome

| # | Hypothesis and prediction | Outcome |
|---|---|---|
| 1 | Copying state per block visit dominates; sharing it cuts time several-fold with the same visits | Partly. Copy-on-write alone: go-regex solve 78 -> 54.5 s. The sharing patch of the [memory report](taint-memory-and-parallelism.md) (shared sets, linked traces): Go pack 117 -> 22.5 s |
| 2 | FIFO order causes the visits; reverse post-order cuts them 5x and removes LOCAL_FIXPOINT | **Confirmed, the largest effect.** Alone: 78 -> 8.0 s. `Parse`: 47,152 -> 1,565 visits. LOCAL_FIXPOINT events 5 -> 0 |
| 3 | Redis memory is `param_to_sink` facts x traces, copied into every caller; faster state does not help | **Confirmed.** Without a cap every faster build still hits the memory limit, only sooner |
| 4 | Dead locals inflate the state | Weak: 5.0 -> 4.0 s on top of 1 and 2, no memory effect |
| 5 | Rules re-solve functions they do not affect | Confirmed: `Parse` had identical statistics in all 5 rules. After the fixes, 38% of Go solver time is still such repeats |

### 4.2 Question 1: where time and memory go [M]

Go pack, 11,581 function solves: top 1 = 15%, top 5 = 73%, top 10 = 91%, top 100 = 98%.
- `promql/parser` `Parse` (generated yacc parser, 553 blocks) solved once in each of 5 rules: 73%. It allocates 50 GB per solve.
- `promql` `eval` + `rangeEval` (recursive, SCC of 8, 5-6 rounds): 18%.

c-dlopen, 4,037 solves: `luaV_execute` (Lua interpreter loop, 7 rounds) = 78%, top 10 = 90%.

c-copy: `luaV_execute` is 41% of the time, but memory sits in a long tail of command handlers. 302 functions hold 94% of 1.77 million facts (section 11).

### 4.3 Question 2: what grows [M]

`Parse`, FIFO, sampled inside one solve. State is close to full by visit 12,000; the remaining 35,000 visits only repeat work:

| visit | origins | trace steps | state MB | seconds |
|---|---|---|---|---|
| 4,001 | 115,393 | 410,665 | 41 | 1.4 |
| 12,001 | 455,538 | 2,266,387 | 192 | 7.9 |
| 24,001 | 618,285 | 2,692,104 | 243 | 19.7 |
| 44,001 | 547,133 | 2,068,820 | 201 | 42.7 |

c-copy without a cap, traces cut to one step:

| functions solved | param->sink facts | live MB |
|---|---|---|
| 1,000 | 15,568 | 13 |
| 2,500 | 80,814 | 84 |
| 3,500 | 460,554 | 629 |
| 4,500 | 980,008 | 1,349 |

The unmodified engine with `--max-trace-hops 1` does finish c-copy: 123 s, 3.9 GB, **2,471,454 facts**, about 1.4 kB each. So traces are not the root cause; the number of facts is. Each fact is stored twice (summary and trace map), each time with its own heap-allocated path of strings.

- Time per function ~ visits x live variables x origins x trace length. Visits reach the cap of 100 x blocks.
- Memory ~ sum over functions of (paths x sinks) x (key + trace). The product is copied up every call level.

### 4.4 Question 3: why budgets do not bound it, and why `--timeout` overshoots

- **CFG iterations (100)** is per block, so `Parse` may use 55,300 visits of a 200 MB state.
- **16 paths per parameter** (:183, :257) applies to one value. The summary (:3690, :4153) collects paths over all visits, call sites and sinks with no limit.
- **32 shape nodes** is per variable, and **32 hops** limits length, not count.
- **`Source` origins have no limit** (:257-279 counts only `Param`). Confirmed: 50 / 200 / 800 sources give 50 / 200 / 800 origins in one value and 2.3 / 31 / 482 MB allocated (quadratic). It is not what hurts these two packs.
- **Deadline**: checked between SCCs (:1595) and before each function (:1609), never inside `analyze_function_summary`. The uninterruptible section is the block loop, :3210-3302, up to 43 s for one function. With one check per block, `--timeout 10` on go-regex ends at **10.2 s instead of 42.3 s** (c-dlopen unmodified: 17.6 s).

### 4.5 Question 4: why c-cmdi and go-cmdi finish

**The solver never runs for them**: 0 function solves in both. No function can reach both a source and a `system`/`popen`/`exec.Command` sink. `regexp.MustCompile` and `strcpy` are called from widely shared code, which makes 2,069 and 5,531 functions relevant. These rules are fast because they are skipped, not because they are cheap. I expect the same for go-redirect and go-log [I].

### 4.6 Question 5: use of 12 cores [M]

| jobs | 1 | 2 | 4 | 8 | 12 |
|---|---|---|---|---|---|
| Unmodified, Go pack, `--max-cfg-iters 5` | 31.8 s | 20.3 | 12.4 | 10.5 | 10.1 (3.1x) |
| `rel-best`, Go pack | 8.6 s | 5.4 | 3.4 | 2.7 | 2.7 (3.2x) |
| `rel-best`, C pack, cap 32 | 35.6 s | | 15.6 | | 14.7 (2.4x) |

- The only parallel unit in the solve is the rule (`scan.rs`, `rule_ids.par_iter()`). Five rules do work, so at most five cores are busy; a single rule uses 1.04.
- Unmodified C: 5.8 cores while parsing, about 5 until 40 s, then 2 until it dies. `rel-best` C: one core from 15 s on (c-memcpy alone).
- Memory bandwidth adds a second limit: `Parse` takes 43 s when one rule runs and 94-103 s when five do. Fewer copies therefore also improves scaling.
- In-rule parallelism over SCCs: useless before the fixes, because one function is 55% of go-regex. Afterwards the largest group is 10% of c-memcpy and 33% of c-copy, so the ceilings are about 10x and 3x. Call-order dependencies will lower that; not measured.

### 4.7 Question 6: memory at the peak [M]

C, 12 jobs: 511 MB RSS after parsing. CFGs are about 150 MB of that by the engine's own estimate; the rest is file summaries plus memory freed but not returned [I]. The program model adds 54 MB. ASTs are already dropped. The solver then grows without limit: c-copy alone holds 2,746 MB live at 97 s, over 80% of RSS.

Go, 12 jobs: 150 MB after parsing, 215 MB with the model, 313 MB with the re-lowered CFGs (106 MB). Block states of `Parse` are up to 340 MB per rule at the same time, which makes up most of the 2 GB. Summaries are only 12-48 MB per rule.

**Go's peak is block state; C's peak is summaries. They need different fixes.**

### 4.8 Question 7: synthetic inputs [M]

A generator wrote one program per kind and size N.

| Input | N | Unmodified | Reverse post-order + copy-on-write |
|---|---|---|---|
| go-switch: one loop, N cases that copy locals | 10 / 20 / 40 / 80 | 32 / 188 / 413 / 1063 ms; visit cap hit from 20 | 5 / 39 / 122 / 443 ms, no cap hit |
| c-switch: the same in C | 20 / 40 / 80 | 188 / 436 / 1130 ms; cap hit throughout | not run |
| c-fan and go-fan: N fields x N sinks x 20 callers | 5 / 10 / 20 / 40 | 1.2 / 4.6 / 17.9 / 71 MB live, exactly N^2 | unchanged; needs the cap |

## 5. Problem B: false positives

OpenGrep cross-file and Semgrep are **blind, not precise**, on the CASTLE cases. I removed each guard in copies of the 8 files, which makes the bugs real. Both still report **0 of 8**; Octoscanner reports 8 of 8. They do not follow `snprintf`/`strcat` into a buffer. On minimal guard cases (`if (!ok(s)) return; system(s);`) they report the same false positive we do.

| Case | Why taint stays | Where | Verdict | Fix, and risk to true findings |
|---|---|---|---|---|
| CASTLE 22-7, 22-9, 78-9 (`if (!valid(x)) return`) | Both sides of a branch get the same state; a condition is only checked for sinks | :3228-3231, :3273 | Path-insensitive by design | Let a rule name validator functions as sanitizing guards (opt-in). Guessing validators would lose true findings: 22-7 has a known prefix hole |
| 22-8, 78-8 (validation always fails on the constant `/`) | Same, and needs string constants | same | Inherent | None recommended |
| 22-10 (`argv[1][0] = 0`) | A write to an element is joined, never replaces | :963-971 | Can be added narrowly | Clear on a literal 0 at index 0, for C-string sinks only. Unsafe for `memcpy` |
| 78-7 (`atoi`) | No model for `atoi`, so an unknown call returns its argument's taint | `models.rs` `default_c`; :4344-4435 | **Missing model, sound for string sinks** | Register numeric conversions as non-propagating. Proven: removes exactly this one of 75 findings. Rules using `atoi` as a source still work [I] |
| 78-10 (in-place filter) | The filter copies characters, which copies taint | :3826-3862 | Inherent | Rule-level sanitizer for a named function |
| Juliet 82 goodG2B | A virtual call goes to every override of the static type, although the line above says `new ..._goodG2B` | `octo-lang/src/cpp_index.rs:953-974` | **Can be added soundly** | Use the exact class when the pointer has one reaching `new T` and does not escape. Repro: `b->act()` reports [5, 7], `Good g; g.act()` reports [5] |
| Loop widening, leaf never tainted | **Bug.** See 5.1 | :2945-2950, :2991-2997 | **Bug, about 5-line fix** | None lost |
| Remaining walk false positives | `Repeat({b,c})` forgets order: `(b.c)+` also matches `c.c` | `path.rs:35-40` | Approximation | Keep one ordered sequence when only one repeats; low priority |
| Go `return nil, err` -> both results tainted | Results become one merged container | :3598-3605; `octo-lang/src/go_cfg.rs:858, 952-995` | **Can be added soundly** | One slot per position; a value from an unknown call still taints all. Proven on 4 repros |
| Go `T{a: src(), b: "x"}` | Same merge | `go_cfg.rs:1934-1941` | **Can be added soundly** for named keys | Proven. Positional `T{src(), "x"}` also needs the field order from the type |
| Python `a, b = src(), 1` | The whole right side goes to each target | `octo-lang/src/python_cfg.rs:1186-1205` | **Can be added soundly** without `*` | Pair by position; not prototyped. OpenGrep already does this |
| Python `d["b"]` | Any index is "some element" | :707-736 | Out of scope in the spec ("index-level collection tracking") | OpenGrep does constant keys. Sound only if a dynamic write reaches every key |

### 5.1 The two recursion bugs

**Sink ids are remapped twice.** Each round numbers a function's sinks from 0 in the order it meets them. A fact that comes back through a recursive call already has a final id, but `remap_summary_ids` sees "owner = this function" and remaps it as if it were a local id. Sinks 0 and 1 swap, so the taint of one sink is reported at another.

- Repro (`p164`): a 10-line Python program without a loop, in which two functions call each other on deeper fields and only `t.b.y` is tainted.
- Experiment: start each round with the ids of the previous one.
- Result on 1,000 generated Python programs: false positives at never-tainted leaves **59 -> 0**, all false positives 308 -> 226, missed findings 0 before and after. For seeds 1 and 2, C, C++ and Go give identical numbers.
- The cap of 16 paths per parameter is **not** the cause of the leaf cases.

**Traces are deleted.** `rewrite` (:3018-3031) drops a path that a known path covers. From round 2 on, a path covers itself, so `rekey` (:3032) deletes its trace.

- Effect: **313 of 475 Redis findings and 3 of 7 Prometheus findings have a trace that never reaches the sink.** With a 3-line fix: 0 and 0.
- It also merges findings: the report treats a cut-off trace as single-file and joins findings that differ only in source (475 -> 478).
- Repro (`rectrace`): a Python function that calls itself with the same arguments and then passes one of them to the sink.
- **Do not fix it alone.** The bug hides memory use: with the fix, C goes from 38 s / 2.2 GB to 76 s / 4.0 GB. Store summary traces compactly first.

### 5.2 The 7 Prometheus findings, read against the source

| Finding | Verdict |
|---|---|
| tsdb/fileutil/fileutil.go:62 (go-path) | Real data flow, no risk: environment variable in a benchmark test -> `os.ReadFile` |
| tsdb/fileutil/fileutil.go:67 (go-path) | Real, but found by accident: the trace goes through `err`, while the real flow is through a closure that fills `files` |
| web/api/v1/api.go:524 and :648 (go-sqli) | False. `qry.Exec(ctx)` is PromQL, not SQL (rule too broad), and only a timeout is tainted |
| model/labels/regexp.go:70, promql/functions.go:1824, storage/remote/client.go:386 | False. A response header inside an *error message* spreads through `return nil, err`, `errSeriesSet{err: err}`, interface calls, `max(len(..))`, `make(.., len)` and `e.Args[i] = val` |

- Per-position results plus keyed literals do **not** remove the last three; other routes remain. The next candidate is modelling Go `len`/`cap`/`make` as non-propagating (not tested).
- Per-position results **lose** fileutil.go:67, because closures are not followed.
- OpenGrep-only: `reader_test.go:302` is **real and we miss it**: `dir` is captured by a closure passed to `t.Run`. `influxdb/client.go:130` and `opentsdb/client.go:107` are false: one secret in a config literal taints the whole struct.

## 6. Recommended fixes, in order

| # | Fix | Measured gain | Risk | Size | Regression test |
|---|---|---|---|---|---|
| 1 | Visit blocks in reverse post-order | Go 117 -> 8.7 s; c-dlopen 29 -> 7 s | **One existing test fails**: `a_walk_by_recursion_or_over_several_fields...` (`taint_flows.rs:1372`) gets one extra false positive, because more than 16 paths meet at a wide loop. Must be solved by folding new paths against each other before the cap applies. Raising the cap to 64 passes the test but costs 11x on Go | ~35 lines | Synthetic loop with 40 cases: no LOCAL_FIXPOINT |
| 2 | Limit paths per (parameter, sink) in a summary to 128 | C pack finishes; c-copy 2.47 M -> 65 k facts, 14.9 s, 137 MB live | None lost at any size tried (8-256). 4 extra findings at 64 or less, 0 at 128 or more. The cap should raise a budget event; the prototype does not | ~30 lines | c-fan with 160 fields: memory limit |
| 3 | Check the deadline in the block loop | `--timeout 10`: 42.3 -> 10.2 s | None seen. A cut-off function must still report the timeout | 3 lines | Extend `solve_stop.rs` with one large looping function |
| 4 | Keep sink ids stable across rounds | Leaf false positives 59 -> 0 | None seen. Check watch mode, which has its own copy of the loop | ~5 lines | `p164.py` |
| 5 | Share sets, link traces (sharing patch) | With 1 + 2: Go 8.7 -> 2.7 s and 1766 -> 586 MB; C 38 -> 31 s | Go JSON byte-identical when applied alone | ~110 lines | Output equality |
| 6 | Store summaries compactly: group sinks per path, intern paths, reference the callee's trace | Not measured. Targets what still grows: c-memcpy keeps 905 k facts and 1.2 GB with the cap | Medium, changes the summary format and the watch cache | Larger; belongs with the memory design | c-memcpy under 1 GB |
| 7 | Keep traces in recursion | Cut-off traces 313 -> 0 | Doubles C cost unless 6 is done | 3 lines | `rectrace.py` |
| 8 | Precision: `atoi` family, `new T` dispatch, Go per-position results and keyed literals, Python tuple pairs | See section 5 | Go results lose fileutil.go:67 until closures are followed | Small each | One minimal program per case |
| 9 | Run independent SCCs in parallel; share rule-independent summaries | Ceilings about 3-10x per rule; 38% repeated work on Go | Medium | Larger | Equality with 1 job |

1-4 are about 75 lines and make both packs finish. All tests pass with 2, 4 and 7 individually in `taint_flows`; the whole workspace suite with 1-5 and 7 together has exactly the one failure above.

## 7. Trial of the sharing patch

| | Before | After |
|---|---|---|
| Go pack | 117.1 s, 2011 MB, 7 findings | 22.5 s, 732 MB, **byte-identical JSON** |
| C pack | killed at 4 GB after 111 s | killed at 4 GB after 75 s |

It does not fix Redis. What still grows is `param_to_sink` and its trace map, which the patch leaves as separate vectors.

What the memory report concluded from reading the code:
- No cap on `Source` origins: **confirmed** (4.4).
- Deadline not checked in the function loop: **confirmed** (4.4).
- `union_from` replaces a trace without reporting a change, so traces depend on visit order: the code does this (:309-313), but it had **no visible effect**. FIFO and reverse post-order gave the same trace for all 7 Prometheus and all 83 corpus findings compared. A theoretical risk.

## 8. Ruled out, and not determined

Ruled out: traces alone as the cause of C memory; dead locals as a main cause; the 16-path cap as the cause of leaf false positives; sink ids as the cause of the Prometheus false positives; a lower shape depth as a remedy (`--max-shape-depth 3` made go-regex slower: over 70 s).

Not determined:
- Which remaining route keeps the three Prometheus false positives alive.
- Real speed-up from in-rule parallelism.
- Watch mode: only the existing tests ran, no latency measurement.
- Whether the 182 c-copy findings, all at one line (`prof_log.c:193`), are real. They look like taint spreading through shared allocator code [I].
- The unmodified C pack's true peak, since it never finishes.

Notes: timings are single runs at load 1.5-6; the big ones were repeated and agreed within about 10%. Instrumented builds (used for shares and curves) are up to 45% slower than release. One instrumented run was killed by the kernel when the in-memory temporary directory filled the cgroup, and is not used here.

Trial patches, all against 6371d85: visit order (`rel-rpo`), that plus the fact cap (`rel-rpo-cap`), those plus shared state, the sink-id fix and the deadline check (`rel-best`), and those plus kept recursion traces (`rel-all`). Single changes, the precision items, liveness and the instrumentation were separate patches.

## 9. What was implemented (2026-12-23)

Fixes 1 to 5 of section 6. Line numbers above are those of 6371d85, before these changes. Same machine, 12 jobs, release build.

| Full pack [M] | 6371d85 | Fixes 1-5 | Findings |
|---|---|---|---|
| Go / Prometheus | 104 s, 2037 MB | **2.7 s, 600 MB** | the same 7 |
| C / Redis | never finishes | **27 s, 1700 MB** | 475, the same as `rel-best` |
| Python / Django | 0.74 s, 339 MB | 0.76 s, 347 MB | report byte-identical |

- **Visit order (fix 1).** Reverse post-order, and the 16-path problem is solved in the widening: walks a loop or recursion finds together, which differ only in what one part repeats, are joined into one walk over all those fields. That is what the solver already did with the walks of earlier rounds, only sooner. The joined walk describes everything its parts do, so no flow is lost, and the test named in section 6 passes unchanged. The same step ends a second blow-up this report had missed: a recursion over five or more fields did not finish, because every round added more subsets of them.
- **Fact limit (fix 2).** 128 paths per parameter and sink, reported as `SHAPE_DEPTH_BUDGET_EXCEEDED`. The other summary maps were measured on both packs and stay small: at most 605 entries in one function.
- **Iteration budget.** Fix 1 as first built lost findings in nested loops that 6371d85 reports. Reverse post-order settles an inner loop again on every pass of the outer one, and a shorter trace counted as a visit like new taint, so blocks were closed at 100 visits before the last taint arrived. Now only new taint counts, blocks with nothing but a better trace wait until all taint has settled and have a budget of their own, and a function in which a block runs out of visits is solved once more in the old first-in-first-out order. The second attempt visits blocks as 6371d85 did, with the same budget, so given the same callee summaries it is cut short only where 6371d85 was. A block can be processed up to three times as often as `--max-cfg-iters` says: once per order tried, and once for traces. On 1,700 generated programs with two to four nested loops and an exact oracle (1,885 true findings), compared with 6371d85: no finding lost, 8 gained, and no program newly cut short. The messages of commits 70f81d1 and 3f5a75c promise more than they did: the new order can need more visits than the old one, and passing on better traces was not free of effect. bd62094 corrects both.

  | Nested loops, 1,700 programs | 6371d85 | Fix 1 as first built | Now |
  |---|---|---|---|
  | Missed findings | 35 | 171 | 27 |
  | Programs cut short by the budget | 206 | 490 | 205 |

- **Deadline (fix 3).** On Redis `--timeout` 6, 10 and 18 ends after 6.1, 10.2 and 18.4 s, with `SCAN_TIMEOUT_EXCEEDED`. The time is checked before every instruction, because one block can be long: 3,000 calls to a function that passes 120 fields to 60 sinks took 6.5 s with `--timeout 2` when it was checked per block, and take 2.0 s now. The Go pack with 1 job takes 8.3 s with and without a deadline. A function cut short gives no summary, and watch solves it again.
- **Sink ids (fix 4).** On 1,000 generated programs in each of four languages: never-tainted reports 0, all false positives 252 -> 189, missed flows 0 (section 11 on the 308 -> 226 above).
- **Sharing (fix 5).** Reports byte-identical with and without it. A better trace found later is now passed on as well, and a build that visits sibling blocks in the opposite order gives the same findings and traces on both packs.
- Three of the seven Prometheus traces take another route of the same length since fix 1. They are the false positives in `regexp.go`, `functions.go` and `client.go`; both routes are cut off at the hop limit.

Not done:

- Traces that stop early in recursion (fix 7; 310 on Redis, 3 on Prometheus), compact summaries (6), precision (8) and parallel components (9).
- `Source` origins have no limit. One would lose findings, since each source is its own finding.
- Which trace is shown inside a recursion still depends on the visit order: a better trace found in a later round does not start another one. Findings do not depend on it.
- After an edit, watch can show stale positions in trace steps that lie in an unchanged callee. 6371d85 does the same.
- `watch --timeout` does not interrupt a solve that is already running.
- The limit of 128 paths per parameter and sink is not in the v1 spec, which lists the other bounds.

## 10. Rules and scanned code

The packs are small rule files written for this comparison. `$X` in a source or sink stands for any expression; in a sink, `S` marks the argument that must not be tainted.

| Rule | Sources | Sinks | Sanitizer |
|---|---|---|---|
| go-cmdi | *Go sources* | `exec.Command(S, ...)`, `exec.CommandContext(_, S, ...)` | - |
| go-sqli | *Go sources* | `$DB.Query(S, ...)`, `$DB.Exec(S, ...)`, `$DB.QueryRow(S, ...)` | - |
| go-path | *Go sources* | `os.Open(S)`, `os.ReadFile(S)`, `os.Create(S)`, `os.WriteFile(S, ...)` | `filepath.Base` |
| go-ssrf | *Go sources* | `http.Get(S)`, `http.NewRequest(_, S, _)` | - |
| go-xss | *Go sources* | `template.HTML(S)`, `fmt.Fprintf(_, S, ...)` | `html.EscapeString` |
| go-redirect | *Go sources* | `http.Redirect(_, _, S, _)` | - |
| go-log | *Go sources* | `log.Printf(S, ...)` | - |
| go-regex | *Go sources* | `regexp.MustCompile(S)`, `regexp.Compile(S)` | `regexp.QuoteMeta` |
| c-cmdi | *C sources* | `system(S)`, `popen(S, _)`, `execl(S, ...)`, `execvp(S, _)` | - |
| c-fmt | *C sources* | `printf(S)`, `fprintf(_, S)`, `syslog(_, S)` | - |
| c-copy | *C sources* | `strcpy(_, S)`, `strcat(_, S)` | - |
| c-path | *C sources* | `fopen(S, _)`, `open(S, ...)`, `unlink(S)` | - |
| c-memcpy | `atoi($X)`, `strtol(...)`, `strtoul(...)` | `memcpy(_, _, S)`, `malloc(S)` | - |
| c-dlopen | *C sources* | `dlopen(S, _)` | - |

*Go sources*: `$R.URL.Query().Get($X)`, `$R.FormValue($X)`, `$R.Header.Get($X)`, `os.Getenv($X)`. *C sources*: `getenv($X)`, `fgets(...)`, `argv[$I]`.

The Python pack has eight rules from `$R.GET.get(...)` or `$R.POST.get(...)` to `os.system`, `os.popen`, `subprocess.call`, `subprocess.run`, `$QS.raw`, `cursor.execute`, `open` and `eval`. It finds nothing in Django and serves to measure time.

| Project | Version | Commit |
|---|---|---|
| Prometheus | v0.308.0 | `e44ed351cdf0181f9fde56ba096f4d949f9e295d` |
| Redis | 7.4.1 | `74b289a0e12f9f65a6daeec6a66cadc76792f644` |
| Django | 5.1.15 | `6ef1f6fbe33e9882f82dae026b527800ecb78c36` |

All scans used `--no-gitignore --include-tests`.

The 13 vulnerable-target sets are scans of `tests/differential/expectations.json` with the `track2_shared` rules. `tests/differential/manifest.json` pins the commit of each target. Findings per set, 75 in all: `castle-c250-track2` 27, `exploit-me-track2` 18, `go-test-bench-track2` 7, `pygoat-track2` 6, `juliet-c-track2` 4, `juliet-cpp-track2` 4, `oss-django-and-pygoat-track2` 4, `dvg-track2` 1, `dvpwa-track2` 1, `go-xfile-embedded-method` 1, `go-xfile-interface-dispatch` 1, `go-xfile-pointer-and-goroutine` 1, `crapi-community-safe-sql` 0 (the last must stay empty).

## 11. Figures that differ

| Figures | Why |
|---|---|
| Go pack before the fixes: 117 s and 104 s | Single runs of the same binary on two occasions, at different load |
| False positives 308 -> 226 and 252 -> 189 | Different programs. The seeds of the first batch were not recorded. On the second (`walk.py`, seeds 1 to 4, 250 programs each), the sink-id fix alone gives 252 -> 190 and all five fixes 189 |
| `--timeout 10` overshoot: 42.3 s here, 58 s in the memory report | 42.3 s is go-regex alone. The 58 s came with the task of that report and was not re-run |
| 800 sources use 482 MB, 1,600 sources 102 MB | The first is everything a solve of a Go program *allocated*, the second the *peak* memory of a scan of a Python program with 6371d85 (25 MB with sharing) |
| c-copy facts: 0.98 M, 1.77 M and 2.47 M | Only 2,471,454 is a complete count, from the run with traces of one step. 0.98 M is the state after 4,500 of 5,531 functions, 1.77 M a run that did not finish [I]: the unmodified solver only completes c-copy with one-step traces |
