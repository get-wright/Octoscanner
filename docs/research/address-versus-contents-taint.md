# Tainted address or tainted contents: design

Status, 2026-12-23: step 1 is implemented for C and C++, in batch scans and in watch. [Section 6.1.1](#611-step-1-as-built) says how it differs from the design. The pending fixes are merged. Steps 2 and 3 are not implemented.

The rest of the text is the proposal and describes the code before step 1: `develop` at 207fb36, and the same commit with the branch `fix/taint-precision` at b7dec38 where the text says "with the pending fixes".

How claims are marked: **[M]** measured for this document, **[I]** inferred from code or reasoning, **[C]** cited from a primary source (section 7). The prototypes were thrown away.

## 1. The answer on one page

**The problem.** A program looks up its own record about a tainted buffer:

```c
struct rec *r = lookup(line);   /* line is tainted, lookup() is not analysed */
strcpy(buf, r->name);           /* reported, but name was written by the program itself */
```

`line` decides *which* record is found. It does not decide *what is in it*. Octoscanner cannot tell these apart when it has no body for `lookup`: it assumes the result carries the taint of every argument, and that everything reachable from the result is tainted too.

**What the investigation found.** 215 of the 475 taint findings on Redis (182 at `prof_log.c:193`, 33 at `prof_log.c:155`) come from one such call, and that call should not have been unknown. Its body is in the scanned code, in a header. The `#include` that leads to the header could not be found, so the call was treated as a call to code nobody has. When the body is used, the existing engine gets the case right: the address only selects a table slot, and Octoscanner already ignores the taint of an index.

So the largest part of the problem is a call that is not resolved, not a missing kind of taint.

**Recommendation.** Two steps now, one held back.

| Step | What | Effect on Redis [M] |
|---|---|---|
| 1. Find the body | When an `#include` cannot be found, look for the header among the scanned files by the end of its path, and let calls reach the `static` functions in it | 475 -> 260; with the pending fixes 360 -> **144**. No other place changes |
| 2. Argument roles in the function table | Mark arguments that only measure or select: the length of a copy, the size of an allocation | About 6 more findings. Fixes the small cases `memcpy` length, `malloc(n)`, Go `make([]byte, n)` |
| 3. "Value only" taint. **Not now** | A pointer converted to an integer keeps its own taint but no longer taints fields found through it | Alone it also removes the 215. After step 1 it removes 2 more |

**What it could miss.** Step 1 replaces a guess by the real body, so it can lose a flow only where the engine does not follow the body, as with any other call. It also *finds* flows that are missed today: a sink inside such a header function is invisible now. Step 2 loses flows where a length really is the data, which matters for no rule we have. Step 3 would lose a record whose address is stored in an integer variable and turned back into a pointer.

**What stays wrong.** `lookup(line)->name` when there is truly no body. The same syntax is right for `parse(line)->host`, and nothing in the code tells them apart. Every engine I read either accepts this or needs a table entry.

**Your decisions**

1. Do step 1, although it changes call resolution (`octo-lang`) and not the taint engine? I recommend yes.
2. Do step 2 on top of the pending table work? I recommend yes. It is small, and its value is correctness of the small cases, not the Redis count.
3. Hold step 3 until a project shows findings that steps 1 and 2 leave? I recommend holding it.

Decided on 2026-12-23: the user approved step 1 as a fix of its own, without a separate issue.
4. Keep the rule that a call without a body passes on everything? I recommend yes. Weakening it loses `url.Parse(t).Host` and `urlparse(t).netloc` (section 4).

## 2. Evidence: where the taint crosses

### 2.1 The route [M]

The full traces go from a tainted buffer through `zfree`, `free`, `ifree` and `prof_free` to `prof_info_get_and_reset_recent(tsd, ptr, ...)`; 155 of the 182 traces show that call. From there I printed the function summaries, which say how each function passes on taint:

| Function | What its result or out-parameter depends on | Correct? |
|---|---|---|
| `rtree_leaf_elm_lookup(tsdn, rtree, ctx, key, ...)` | `rtree`, `ctx` and `tsdn`. **Not `key`** | Yes: `key` is only used to compute an index |
| `rtree_leaf_elm_read(..., elm, ...)` | fields of `elm` | Yes |
| `emap_edata_lookup(tsdn, emap, ptr)` | `tsdn`, `emap->rtree` and **all of `ptr`** | **No** |
| `large_prof_info_get(tsd, edata, prof_info, ...)` | `prof_info->alloc_tctx` depends on `edata` | Yes, given its input |
| `arena_prof_info_get(tsd, ptr, ctx, prof_info, ...)` | `prof_info->alloc_tctx` depends on `ptr` | No, inherited from above |

The crossing is one instruction, `emap.h:229`:

```c
return rtree_read(tsdn, &emap->rtree, rtree_ctx, (uintptr_t)ptr).edata;
```

`rtree_read` is defined in `rtree.h` and calls the two correct functions at the top of the table. But it has no summary here, because the call is **unresolved**:

- `emap.h` says `#include "jemalloc/internal/rtree.h"`. The file is scanned, at `deps/jemalloc/include/jemalloc/internal/rtree.h`. Without a build file or `-I` the preprocessor does not find it, and says so (`MISSING_HEADER`, 1,946 times in this scan).
- `rtree_read` is written `static inline`. A `static` function is looked up only in its own file.
- The neighbouring functions are resolved by accident. They are declared with the macro `JEMALLOC_ALWAYS_INLINE`, which is not expanded because its header is missing too, so they do not look `static` [I].

### 2.2 The engine steps [M]

Two steps in `crates/octo-taint/src/interproc.rs` make the finding, and both are needed:

1. **An unresolved call.** The fallback of `transfer_instr` joins the shapes of all arguments and the receiver and writes the join to the result.
2. **Reading a field of a tainted value.** `SymShape::read_shape` finds no entry for the field, so the field inherits the value's own taint. That is what turns "this address" into "everything behind this address".

The other suspects:

| Suspect | Result |
|---|---|
| Reading a field through a tainted pointer | Step 2 above. Harmless without step 1 |
| Arithmetic on an address | `(key >> 4) & 63` keeps taint, but it ends in an index, which is ignored |
| Unresolved call returning the join of its arguments | **The cause** |
| Write through an out-parameter | Passes on what it is given; correct |
| "Anything below the parameter" widening | Not on this route |

### 2.3 Three independent experiments [M]

Each changes one thing, against 207fb36:

| Experiment | `prof_log.c:193` | `prof_log.c:155` |
|---|---|---|
| Unchanged | 182 | 33 |
| Call to `rtree_read` resolved | 0 | 0 |
| Conversion to an integer type ends contents taint | 0 | 0 |
| Result of an unresolved call taints itself but not its fields | 0 | 0 |

**Line 155 is the same route.** 22 of its 33 traces are complete enough to show it and pass through the same call; the other 11 are cut off (a known problem with traces in recursion). All 33 disappear in each experiment.

Passing `-I deps/jemalloc/include` also gives 0, but I do not count it as evidence: in that run the summary of `zfree` was empty, so the chain was already broken earlier.

### 2.4 Minimal programs [M]

In `include/inc/map.h`, scanned but not found by the include:

```c
static inline struct rec *rec_get(unsigned long key) { return table[(key >> 4) & 63].r; }
```

In `src/main.c`:

```c
#include "inc/map.h"
int main(void) { char *line = getenv("A"); char b[9];
                 struct rec *r = rec_get((unsigned long)line); strcpy(b, r->name); return 0; }
```

| Program | Today | Header found with `-I` | Step 1 prototype |
|---|---|---|---|
| Lookup above (false) | 1 | 0 | 0 |
| `static inline void put(char *d, char *s) { strcpy(d, s); }` in the header, `put(b, getenv("A"))` in the source file (**true**) | **0, missed** | 1 | 1 |

C++ has the same gap: the second program as `.cpp` is missed as well.

### 2.5 The other findings

With the pending fixes, Redis has 360 findings: 184 `c-copy`, 150 `c-memcpy`, 26 `c-path`. After step 1, 144 are left. I did not judge them one by one. `c-memcpy` treats the result of `atoi` as tainted and a `malloc` or `memcpy` size as dangerous, so for example `sds.c:141` (`malloc(len)` with `len` from `strtol`) is what the rule asks for. Most of the drop from 271 to 150 in that rule comes from the pending fixes, not from this design.

## 3. What must stay tainted

**The dividing line.** Taint of a pointer covers its contents when the attacker filled the memory it leads to. That holds for whatever a source returns, and for everything reached by copying, stepping through or following it. It does not hold when the pointer was only used to choose among things the program itself wrote.

Results for small programs, one finding wanted in each of the first group and none in the second [M]. "Role" is step 2, "int" is step 3, "result" is option D of section 4, "source" is option E. OpenGrep and Semgrep ran with their default options.

| Program | Now | Role | Int | Result | Source | OpenGrep | Semgrep |
|---|---|---|---|---|---|---|---|
| **Must be found** | | | | | | | |
| `argv[1]`, `p + 1`, `*p` | ok | ok | ok | ok | ok | ok | ok |
| `struct o *p = src(); p->name` | ok | ok | ok | ok | **miss** | ok | ok |
| Linked list of a tainted head | ok | ok | ok | ok | **miss** | ok | ok |
| Own `strdup`, body seen | ok | ok | ok | ok | ok | ok | ok |
| Unknown `xdup(t)`, `xdup(t)[0]` | ok | ok | ok | ok | ok | ok | ok |
| Unknown `parse(t)->name` | ok | ok | ok | **miss** | **miss** | ok | ok |
| `(T *)(((uintptr_t)p + 7) & ~7)` then a field | ok | ok | ok | ok | **miss** | ok | ok |
| The same, the integer kept in a variable | ok | ok | **miss** | ok | **miss** | ok | ok |
| `(T *)((char *)p - 8)` then a field | ok | ok | ok | ok | **miss** | ok | ok |
| Go field of a tainted struct | ok | ok | ok | ok | **miss** | ok | ok |
| Go slice, map, `append`, `[]byte(t)` | ok | ok | ok | ok | ok | ok | ok |
| Go `url.Parse(t)`, then `u.Host` | ok | ok | ok | **miss** | **miss** | ok | ok |
| Python `x.name` on a tainted object | ok | ok | ok | ok | **miss** | ok | ok |
| Python `x["a"]`, `json.loads(t)["a"]` | ok | ok | ok | ok | ok | ok | ok |
| Python `urlparse(t).netloc`, `Model(t).body` | ok | ok | ok | **miss** | **miss** | ok | ok |
| **Must not be found** | | | | | | | |
| Lookup, body indexes a table | ok | ok | ok | ok | ok | false | false |
| Lookup, body walks a list | ok | ok | ok | ok | ok | false | false |
| Unknown `lookup(t)->name` | false | false | false | ok | ok | false | false |
| Unknown `lookup((uintptr_t)t)->name` | false | false | ok | ok | ok | false | false |
| Length of `memcpy`, `snprintf` | false | ok | false | false | false | ok | ok |
| `malloc(t)`, Go `make([]byte, t)` | false | ok | false | false | false | false | false |
| `q[t]` in C, Go, Python | ok | ok | ok | ok | ok | false | false |
| `*(q + t)` in C | false | false | false | false | false | false | false |
| Python `d.get(t)`, `bytes(t)` | false | false | false | false | false | false | false |

- OpenGrep and Semgrep get the copy lengths "right" because they do not follow copies into a buffer at all ([diagnosis, section 5](taint-blowup-diagnosis.md#5-problem-b-false-positives)).
- `*(q + t)` and `q[t]` mean the same in C but are treated differently. `q + t` is a sum, and the IR does not say which operand is the pointer. Not addressed here.

## 4. Options

| Option | Fixes | Can miss | Summaries, memory, time | Fixpoint, watch | Rule compatibility | Size |
|---|---|---|---|---|---|---|
| **A. Use bodies in headers that were not found** (step 1) | The 215. Also missed flows through such functions | Only what the engine does not follow in a body | No new kind of fact. Not slower [M] | Fixpoint unchanged. Watch needs the list of missing includes in the file summary | None: more bodies, same rules | ~150 lines with C++ and watch [I]; the C batch prototype took about 80 |
| **B. Argument roles in the table** (step 2) | Lengths and sizes of known functions | Data that travels as a length | None | None | We already differ from both references on copies | ~60 lines [I] |
| **C. Value-only taint for integers** (step 3) | The 215 without a body, `lookup((uintptr_t)t)` | Pointer kept in an integer variable, then a field | One more taint set per value, one more path step | Still finite. Summaries compare as before | Fewer findings than both references | ~250 lines, three crates [I] |
| **D. Result of an unknown call is value-only** | The 215, `lookup(t)->name` | `parse(t)->name`, `url.Parse(t).Host`, `urlparse(t).netloc`, `Model(t).body` | As C | As C | Contradicts the spec, story 10 | As C, less the casts |
| **E. Contents tainted only on evidence** | Many lookups | Fields of every source result, unless each rule declares them | As C | As C | Breaks existing rules without a message | Small engine change, all rules touched |
| **F. Stop at functions that release memory**, inferred from the body | Only chains that start with a release | A real use before the release | A "releases its parameter" fact | A new fact in the recursion rounds | None | Medium [I] |
| **G. Tell users to pass `-I`** | The 215, when done right | - | Slower: 27 s instead of 9 s for one rule [M] | - | - | Documentation |

Why the others lose:

- **C** is the only sound way I found to separate address from contents *without a body*. A conversion to an integer is evidence in the code itself, and no name is involved. After A it has almost nothing left to do on Redis: 2 findings.
- **D** cannot tell a lookup from a parser. The vulnerable-target sets do **not** show the loss, because no true finding in them has this form [M]. The small programs do. That gap in the corpus is a reason for caution, not comfort.
- **E** removed fewer findings on Redis than A or C (184 -> 99 at line 193) and loses the most in section 3.
- **F** treats a symptom. Freeing the buffer is not what makes the finding false; `realloc` or a "how large is this allocation" query takes the same lookup. A release fact also has to come from somewhere, and at the bottom of an allocator there is no call that says "released". Not prototyped: after A it has nothing to remove on Redis.
- **G** depends on every user. It is still good advice.

## 5. Prototype results

One rule at a time, 6 jobs, all under a 2.5 GB limit. "New places" counts file and line pairs that were not reported before.

### 5.1 Redis 7.4.1 [M]

Against 207fb36:

| Variant | `c-copy` | `c-memcpy` | `c-path` | Sum | Places lost, new |
|---|---|---|---|---|---|
| Today | 182 | 271 | 22 | 475 | |
| A | 0 | 238 | 22 | **260** | the two lines in `prof_log.c`, 0 |

The three other rules (`c-cmdi`, `c-dlopen`, `c-fmt`) find nothing before or after.

With the pending fixes:

| Variant | `c-copy` | `c-memcpy` | `c-path` | Sum | Places lost, new |
|---|---|---|---|---|---|
| Pending fixes only | 184 | 150 | 26 | 360 | |
| **A** | 0 | 118 | 26 | **144** | the two lines in `prof_log.c`, 0 |
| B | 181 | 144 | 26 | 351 | 0, 0 |
| C | 0 | 116 | 26 | 142 | the two lines in `prof_log.c`, 0 |
| **A + B + C** | 0 | 110 | 26 | 136 | the same two, 0 |
| D | 0 | 144 | 26 | 170 | the two lines, 1 (see 5.4) |
| E | 99 | 140 | 26 | 265 | 0, 0 |

- The prototype of B went slightly further than step 2: it also treated the results of `strlen`, `len` and `cap` as plain numbers, which needs part of C. Step 2 alone was not measured separately.
- A gives a body to **2,691 call sites** in Redis; 3 of them have two candidates.
- Looking the header up by name alone and looking it up by path give the same findings. The recommended design uses the path.
- Loss of true findings on Redis cannot be ruled out by counting. The two lost places are the ones examined in section 2, and I judged them false from the route.

### 5.2 Prometheus and the corpora [M]

| Input | Result |
|---|---|
| Prometheus, 7 findings | A does not apply to Go. B alone: the same 7, leaving aside the prototype's error of 5.4. B with D: 4, and the 3 that go are the ones the [diagnosis](taint-blowup-diagnosis.md#52-the-7-prometheus-findings-read-against-the-source) calls false (`regexp.go:70`, `functions.go:1824`, `client.go:386`). D alone removes none |
| 13 vulnerable-target sets, 83 findings | Every variant keeps 83 sinks. With B, 2 findings change their reported source from a buffer size, `malloc(strlen(argv[1]) + ...)`, to the copy of the string itself, which is the real flow. The pending fixes alone already correct one of them |
| 600 generated programs in four languages, 158 true findings per language | A + B + C: none missed, 25 false reports per language, the same as 207fb36. These programs walk fields and contain no casts or missing headers, so they only show that nothing else broke |

The earlier report counts 75 findings on the vulnerable-target sets. My runs give 83 with the unmodified binary too, and I did not trace the difference.

### 5.3 Time and memory [M]

Another agent was building at the same time, so treat differences under about 15% as noise.

| Rule, with the pending fixes | Before | With A |
|---|---|---|
| `c-copy`, three runs | 8.8 to 9.3 s, 499 to 516 MB | 8.0 to 9.0 s, 461 to 481 MB |
| `c-memcpy`, one or two runs | 15.5 s, 825 MB | 15.7 and 17.1 s, 781 and 791 MB |

### 5.4 What the prototype taught about option C [M]

I stored value-only taint as a hidden extra field of the shape. That is the wrong place:

- A shape may have 32 nodes before it is flattened into one taint set. The hidden field used up that budget, large structs were flattened earlier, and **new false findings appeared**: `rax.c:84` (8) and more at `sds.c:141` and `:257` on Redis, 2 at `scrape.go:844` on Prometheus.
- Leaving it out of the count removed them, but then hidden fields nested inside each other: 62 s instead of 14 s for option D on `c-memcpy`, and a run with B + C stopped at the 150 s limit.

If C is ever built, the value-only set must sit beside the shape's own set, not among its fields, and must not nest.

## 6. Recommended design

### 6.1 Step 1: bodies in headers that were not found

**Idea.** In C, the text of a header belongs to every file that includes it, so its `static` functions are visible there. Today they are visible only if the include was found. The new rule says: if it was not found, but scanned files match the path that was asked for, calls may reach the `static` functions of those files.

**Data.**

- `CFileIndexSummary` gets `unresolved_includes: Vec<String>`: the targets of includes that were not found, as written, including those inside headers that *were* found.
- `CFileExportSummary` does not need the list. The engine builds the C and C++ call graph from the file summaries and never reads the export summary, so an edit that adds an include is noticed anyway.
- Nothing changes in `FunctionSummary` or in the public IR.

**Resolution**, in `build_c_program_model_from_summaries`:

1. For every file, map each unresolved include to the scanned files whose path ends in it, on a path boundary: `jemalloc/internal/rtree.h` matches `deps/jemalloc/include/jemalloc/internal/rtree.h`. Leading `./` and `../` are dropped first.
2. Follow the unresolved includes of those files the same way. The result is the set of headers visible to the file.
3. Resolve a called name as today: `static` in the same file, then project-wide external. **Only if both fail**, take the `static` functions of that name in the visible headers. One match is `Resolved`, several are `PolymorphicMayTaint`, under the existing limit of 32 targets.

Because it comes last, no call that resolves today changes its target.

**C++** needs the same rule in `cpp_index.rs`, through its overload resolution. The gap is confirmed on a small program, the fix is not prototyped.

**What it does not do.** It does not paste the header into the file. Macros and types from a missing header stay unknown, and `MISSING_HEADER` is still reported.

**Diagnostics.** No new code. `MISSING_HEADER` stays, because the file is still not fully expanded. The lost-taint report gets shorter: a resolved call is no longer a place where taint is lost.

#### 6.1.1 Step 1 as built

The rule of 6.1 is in `crates/octo-lang/src/header_lookup.rs` and is used by `c_index.rs` and `cpp_index.rs`. On Redis the full pack gives the 144 findings of the prototype.

**A guess is sure or not.** The header is found by a guess, so the design had to say what happens when the guess is wrong. A call always follows every body that fits. If it *surely* means one of them, nothing else is assumed. Otherwise it also behaves like the unknown call it was before: its arguments keep their taint and pass it to the result. A flow that was found before step 1 can therefore only be lost through a sure guess.

A call surely means one of the bodies when all of this holds:

- Every header that matches the include has a function that fits the call, in every configuration. A function or an include that depends on a condition nobody told us (`#ifndef HAVE_X`, stub, `#endif`) does not count.
- All matches belong to the file that writes the include. A match belongs to it when the file lies below the parent of the include directory: `lib/include/util/str.h` found through `util/str.h` belongs to everything in `lib`, and `test/stubs/util/str.h` belongs to `test`, not to `src`.
- Nothing the file may include gives the name to something else: a declaration without `static`, a `static` declaration without a body, a variable or function pointer, a `using` declaration, a C++ class, or a macro. Macros count from branches that are not taken too.
- In C++, an unqualified call inside a class cannot mean a member. It may if the class or one of its bases has a member of that name or is not in the scan.
- There are no more matches than the limit of 32 targets.

| Question | Decision | Why |
|---|---|---|
| Several headers with the path ending | All of them are targets. The nearest is not preferred | The nearest is wrong in real code: in Bitcoin Core, `<validation.h>` written in `src/consensus` means `src/validation.h`, not the file beside it. The cost is a possible false finding from a sink in a header that is not meant. The call is reported as `AMBIGUOUS_EXTERNAL_DEFINITION` |
| More candidates than the limit of 32 | The first 32 are followed, and the guess is not sure. The call is reported as `POLYMORPHIC_TARGET_BUDGET_EXCEEDED` | One that was cut off may be the right one |
| `../` | `..` is resolved where the path itself allows it, and dropped at the front | The directory it starts from is not known |
| `<...>` | Any match, as for `"..."` | HAProxy, nginx and Bitcoin Core include nearly all their own headers this way |
| `"x.h"` with an `x.h` beside the file | That file and no other | The preprocessor finds it there |
| `</usr/include/x.h>` | Matches nothing | An absolute path names one file, which is not in the scan |
| The language in which a header is analyzed | Follows from the same matches as its calls | A C++ file could otherwise call into a header that was analyzed only as C |
| `<string.h>` when the project has a `string.h` | The project's header is a candidate, but a library function that Octoscanner knows keeps its known behaviour | The include most likely means the C library. The same rule settles a body that conflicts with a library model |
| The file has a `static` declaration without a body | The body in the header is followed, but the guess is not sure | The body of a `static` function must be in the same text, so it comes from some include. A header that has it gives the file no reason to declare it again, so another include is as likely |
| A header reached only through another missing header | Followed, as designed. Whether it belongs is asked for the header that writes the include | Its author wrote the include for that header, and the answer is the same for every file that includes it |
| Number of arguments | C++ chooses an overload for each header on its own. C compares the number, except for `f()` and old-style definitions. A header with a function of the name that does not fit makes the guess not sure | One header must not hide another |
| Functions with external linkage in headers: plain, `inline`, templates, class members | Nothing to do | They were already resolved project-wide. In C++, `static` members defined in the class were not, and now are |
| An external function of the same name | It is kept, as designed | No call that resolved before changes its target. If the header's function is the right one, its effect is still missed |

What can still be lost:

- **The header that is meant is not in the scan, another one with the same path ending is, and it lies directly under the scan root.** `other/util/str.h` cannot be told from `include/util/str.h`, so it belongs to the whole project. The same happens when the right header was left out as too large or by an ignore file. If its function drops the taint, the flow is lost. No such case was seen in the projects measured.
- **The engine does not follow the body**, as with any other call. In Bitcoin Core this showed that `= delete` and `= default` were followed as empty bodies, which is fixed.

With `--report-lost-taint`, a tainted argument that goes into a sure guess and comes out nowhere is reported at the call, as it is for an unknown call. The default output does not change.

Not done: watch can keep a trace that leads through another header with the same content. It already does this for external functions, and the findings are the same.

`MISSING_HEADER` is still reported and its meaning has not changed: the header is not expanded, so its macros and types are unknown. A call through a macro of the header is therefore still missed. Passing `-I` remains the better answer where it is affordable.

### 6.2 Step 2: argument roles in the function table

The pending fixes give `LibraryCallModel` a flag `replaces_buffer` (does the write replace the old value or keep it) and add a Go catalog. That describes the *destination*. The new field describes the *inputs*, and the two do not overlap:

```rust
/// Arguments that only say how much or which one. Their taint reaches neither the buffer
/// nor the result.
pub measures: ArgSet,   // bit set over argument positions; `LibraryCallModel` stays `Copy`
```

| Function | `measures` |
|---|---|
| `memcpy`, `memmove`, `strncpy`, `stpncpy`, `strncat` | 2 |
| `snprintf`, `vsnprintf`, `strndup`, `realloc` | 1 |
| `malloc` | 0 |
| `calloc` | 0, 1 |
| Go `make` | 1, 2 |

**Transfer rule.** In the fallback for calls without a body, arguments in `measures` count as clean when the engine computes the written buffer and the result.

- **Sinks are not affected.** They are checked before the transfer, on the argument itself. A rule for a tainted `memcpy` size works as before.
- **A resolved body wins over the table**, as today. A project's own `malloc` is analysed.
- **`strlen` and `len` are not listed.** Their result depends on the data, and `malloc(strlen(t))` must still report a tainted size.
- **`d.get(t)` in Python is not listed.** The table matches a method by its last name, so `get` would also cover `requests.get(t)`.

The lost-taint pass has its own copy of the call rules (`lost.rs`) and must use the same field. An ignored length is not lost taint, so it reports nothing.

### 6.3 Step 3, if it is ever needed: value-only taint

Enough detail to judge the cost:

- **Shape.** `SymShape::Obj` gets `value: SymTaintSet` beside `own`. `own` means the value and everything below it; `value` means the value only.
- **Path step.** `LvalOffset` gets a last step `Value`, which like `Repeat` appears only in the solver. A summary can then say "the result depends on parameter 2, value only". Nothing may follow `Value`.
- **IR.** Lowering marks a conversion to an integer type. Casts are dropped today, so this needs a new `RvalKind`, which six files match on.

| Operation | Rule |
|---|---|
| Convert to an integer type | `own` moves to `value`; taint of fields is dropped |
| Convert back to a pointer **in the same expression** | The mark is removed, so alignment tricks keep their taint |
| Read the whole value, arithmetic, element, `*p` | `value` is kept, because the elements of a string are the value |
| Read a field | `value` is dropped |
| Join | `own` and `value` are joined separately |
| Sink | `own` and `value` both count |

- **Fixpoint.** Each path can appear with and without the last step, so the height at most doubles. Termination does not change.
- **Watch.** The step is part of `FunctionSummary`, so the existing comparison sees it.
- **Limits.** `value` must not count towards the 32 shape nodes (5.4).

## 7. What other tools do

All sources read on 2026-12-23.

| Tool | How it separates address and contents |
|---|---|
| **CodeQL for C/C++** | Has the distinction in its core: "Data flow for C and C++ distinguishes between the value of a pointer and the value of what the pointer points to" [C1]. Taint passes from an address to its dereference, but its taint step excludes `FieldAddressInstruction`, except for unions, with the comment that flow "into one field" could "come out an unrelated field" [C2]. That is close to step 3. Library models name the level: `Argument[*0]` is what argument 0 points to [C3]. In the `memcpy` model the size is no input to the data flow [C4]. A call without body or model passes on nothing by default; passing it on is a separate "speculative" mode [C2] [I] |
| **Semgrep** | Does not separate them. An unknown call passes on the taint of its arguments, and `a[t]` is tainted. Options to turn that off: `taint_assume_safe_functions`, `taint_assume_safe_indexes`, `taint_assume_safe_numbers`, all `false` by default [C5] |
| **OpenGrep 2.2.0** | The same options in source. Without a signature, a call returns "the taint of its arguments" [C6]. Octoscanner already behaves as if `taint_assume_safe_indexes` were on [M] |
| **Infer Pulse** | For an unknown call the *types* decide: a pointer or struct result is tainted; for an instance method returning an integer, the taint goes to the receiver instead [C7]. Quandary, its deprecated predecessor, passes taint of any argument to the result [C8] |
| **FlowDroid** | An access path "implicitly describes the set of all objects reachable through this path" [C9], as our `own` does. A flag `taintSubFields` on each path can switch that off [C10]. For native methods without a rule, the arguments and the result become tainted if one parameter was [C9] |
| **Joern** | A table per method with pairs "from argument to argument"; missing pairs count as no flow. A method without an entry passes taint from all arguments to all [C11]. Field access passes on the taint of the base, and a cast passes on the operand [C12] |

The question is old. Slowinska and Bos studied it for programs at run time [C13]. They show the same two cases we have: a value found through a translation table, where taint should follow, and a hash-table lookup followed by a walk of a list, where it should not. The instruction sequences are the same, and they conclude that telling them apart needs an "external oracle" such as annotated tables or a source code analyser. For us a table entry is the first and a function body is the second. That supports step 1 before anything else.

**Not verified:** Infer's user documentation for unknown calls (I read only the code); whether CodeQL's published query suites turn speculative flow on; how Semgrep's paid engine treats these cases.

Sources:

- [C1] [CodeQL, advanced data flow scenarios for C/C++](https://codeql.github.com/docs/codeql-language-guides/advanced-dataflow-scenarios-cpp)
- [C2] [CodeQL, `TaintTrackingUtil.qll`](https://github.com/github/codeql/blob/main/cpp/ql/lib/semmle/code/cpp/ir/dataflow/internal/TaintTrackingUtil.qll)
- [C3] [CodeQL, customizing library models for C++](https://codeql.github.com/docs/codeql-language-guides/customizing-library-models-for-cpp/)
- [C4] [CodeQL, `Memcpy.qll`](https://github.com/github/codeql/blob/main/cpp/ql/lib/semmle/code/cpp/models/implementations/Memcpy.qll)
- [C5] [Semgrep, advanced taint mode](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/advanced)
- [C6] [OpenGrep, `Dataflow_tainting.ml`](https://github.com/opengrep/opengrep/blob/main/src/tainting/Dataflow_tainting.ml)
- [C7] [Infer, `PulseTaintOperations.ml`](https://github.com/facebook/infer/blob/main/infer/src/pulse/PulseTaintOperations.ml)
- [C8] [Infer 1.1.0, `ClangTaintAnalysis.ml`](https://github.com/facebook/infer/blob/v1.1.0/infer/src/quandary/ClangTaintAnalysis.ml), [Quandary is deprecated](https://fbinfer.com/docs/checker-quandary)
- [C9] [Arzt et al., FlowDroid, PLDI 2014](https://www.bodden.de/pubs/far+14flowdroid.pdf)
- [C10] [FlowDroid, `AccessPath.java`](https://github.com/secure-software-engineering/FlowDroid/blob/develop/soot-infoflow/src/soot/jimple/infoflow/data/AccessPath.java)
- [C11] [Joern, custom data-flow semantics](https://docs.joern.io/dataflow-semantics)
- [C12] [Joern, `DefaultSemantics.scala`](https://github.com/joernio/joern/blob/master/dataflowengineoss/src/main/scala/io/joern/dataflowengineoss/DefaultSemantics.scala)
- [C13] [Slowinska and Bos, Pointless Tainting?, EuroSys 2009](https://www.cs.vu.nl/~herbertb/papers/pointless_eurosys09.pdf)

## 8. Plan

Each stage can be merged alone, and the work can stop after any of them.

| Stage | Change | Done when | Stop or go back if |
|---|---|---|---|
| 0 | Merge `fix/taint-precision` | Its own tests pass | - |
| 1a | C, batch: record unresolved includes, find headers by path, use their `static` functions | The two programs of 2.4 give 0 and 1. Redis: 144 findings, no new place | A vulnerable-target finding disappears, or a rule takes over 20% longer |
| 1b | C, watch: the second copy of the extraction in `engine.rs` | Watch equals batch after adding, removing and renaming the header, and after editing the include line | Any difference |
| 1c | C++ | The two programs as `.cpp` | Overload resolution picks wrong targets |
| 2 | `measures` in the table, used by the solver and the lost-taint pass | The length and size rows of section 3 change to "ok"; the size-sink rule still reports `memcpy(d, s, t)` | A vulnerable-target sink disappears |
| 3 | Not planned. Revisit if a real project shows at least one group of false findings that goes through an integer conversion and has no body in the scan | | |

## 9. Tests

- **Step 1, C and C++:** lookup and `put` from 2.4; two headers with the same function name where only one path matches; two that both match (both are used); a header reached only through another missing header; a `static` function in a header that nobody includes (must stay unresolved); a name that is also an external function (the external one is kept).
- **Watch:** the edits listed in stage 1b, against a cold scan.
- **Step 2:** one program per table row, each with a tainted length and with tainted data; a size sink that still reports; a project function named `malloc` whose body is used.
- **Must stay tainted:** the first group of section 3 as regression tests, whatever is decided. The corpora do not contain `parse(t)->field`, so nothing guards that flow today.
- **Redis** stays a manual check, since it is not in the repository.

## 10. Conflicts with ADRs and the spec

| Document | Conflict |
|---|---|
| ADR 0002, spec section 4 (C tier: missing headers are reported) | None. The gap is still reported and no compiler is called. The spec should say that `static` functions of a header found by path can be called |
| Comment on `build_c_program_model_from_summaries`: `static` functions "resolve strictly within their own translation unit" | Reworded with step 1. The intent holds: a header's text is part of the including file |
| ADR 0004 | None for steps 1 and 2. Step 3 adds a variant to the public IR |
| ADR 0005 | Step 1 extends the file summary, or watch and batch would differ |
| Spec story 10: an unknown call passes on taint "unless overridden by a rule Sanitizer or explicit Library model" | Steps 1 and 2 fit. Step 3 and option D need a change to the story |
| [Rule compatibility](rule-compatibility-contract.md): `options` are rejected | Unchanged. Steps 1 and 2 need no rule option |

## 11. Open questions and side findings

1. **Several files match an include**, as `config.h` often does. All matches are used, which can add false targets. Redis has 3 such calls out of 2,691. Other projects may have more. *Decided in [6.1.1](#611-step-1-as-built).*
2. **`f(x).field` in C drops the field.** With a body for `mk`, `mk(t).a` followed by `->name` is missed, while the same with a variable in between is found [M]. This is a separate defect, and `emap.h:229` has the same form. It does not explain the drop to 0: the summary of `rtree_read` does not depend on the address at all.
3. **Two lists of C library functions** exist: the model table and `is_known_c_stdlib_fn` in `c_index.rs`. Step 2 could merge them; I left that out.
4. **The 144 remaining Redis findings** have not been judged.
5. **Step 1 was not measured on a large C++ project**, nor on a C project other than Redis. *Done with the implementation, see [section 12](#12-measurements-of-step-1-as-built).*

## 12. Measurements of step 1 as built

All [M], against `develop` at 9c8d5ae, which contains the pending fixes. Scans without `-I` or build metadata, 6 jobs. "Pack" is the pack of six C taint rules used above, for C++ with the language changed. "Wide" is one C++ rule with common string and size calls as sources and copies, allocations and log calls as sinks; it asks for far too much and only serves to exercise calls. Findings on Squid include the change that lets C++ arrays reach pointer parameters.

| Project | Rules | Before | After | Places lost | Places gained |
|---|---|---|---|---|---|
| Redis 7.4.1, C | Pack | 360 | 144 | The two in `prof_log.c` | 0 |
| HAProxy 3.0.0, C | Pack | 27 | 45 | 0 | 14 |
| nginx 1.26.0, C | Pack | 0 | 0 | 0 | 0 |
| Bitcoin Core 28.0, C++ | Pack | 0 | 0 | 0 | 0 |
| Bitcoin Core 28.0, C++ | Wide | 592 | 736 | 0 | 21, of them 14 from step 1 |
| Squid 6.10, C++ | Pack | 38 | 40 | 0 | 1, not from step 1 |
| Squid 6.10, C++ | Wide | 869 | 887 | 0 | 7, not from step 1 |

- **Redis with the right `-I`** for jemalloc gives the same 144 findings at the same 39 places, with the code before and after step 1. Without `-I` step 1 needs half the time (15 s instead of 30 s).
- **The 14 places in HAProxy** are sinks inside header functions or behind them. Three are real flows: a file name read from a list reaches `open` twice, and a number reaches a copy length after a bounds check. Eleven are false. None comes from picking a wrong header; they come from known limits of the engine once it can follow the calls. In five, one field of a peer record taints the whole record. In four, a global scratch buffer carries a length into another function that resets it first. In two, a file descriptor taints the memory mapped from it.
- **With `-I`**, HAProxy, Bitcoin Core and Squid pass a memory limit of 2.5 GB, so there is no full comparison. On eight source files of HAProxy with all its headers, `-I` finds no place that step 1 misses. It leaves out ten that step 1 reports, and it does not finish one of the files.
- **The two places lost in Redis** are the false findings this document is about.
- **HAProxy with a wide C rule loses ten places**, and gains 29. The trace of each of the ten is false. Seven go through a function that does nothing further with the arguments it is given there, two print a string that is always a constant, and one follows a host name into the path of a Unix socket.
  - The last place, `tools.c:1441`, does have a real flow by another route: an environment variable in the address of a Unix socket. That route copies through a second pointer to the same variable, which the engine does not follow with or without step 1.
  - On the two source files that hold three of the ten places, the code before step 1 with the right `-I` reports the same places as step 1 without it.
- **Time:** Redis takes 15 to 16 s before and after, the other projects 0.5 to 5 s. Made-up projects are the worst case: 12,000 C files that each include one of 12,000 headers take 12.3 s instead of 8.6 s, and 9,000 directories with a `config.h` each take 1.8 s instead of 0.9 s in C and 2.1 s instead of 1.4 s in C++.
- **Memory:** Redis stays at 1.0 GB. Squid goes from 630 to 690 MB, since the file summaries list the members of every class and the names that are given to something else.
- **Generated programs:** 300 of each kind per language, with up to four headers of the same name, compared with the same program given the right `-I`. Compared with the code before step 1, no finding was lost.
  - Plain programs: nothing was missed (241 per language before). 458 findings per language are false (448 before).
  - Programs that also call through a macro of the header: every one of the 309 missed findings per language goes through such a macro (561 were missed before).
  - Programs with an external function that has the name of a header function: 122 findings per language were missed (301 in C and 343 in C++ before), because the external function is kept.
- **600 generated C programs with stubs, prototypes and macros in different branches and headers** have 1,786 true flows. None is missed, before or after. Following the bodies without asking whether the guess is sure missed 363 of them. The price is that the 614 false findings from before stay, where that version had 239.
