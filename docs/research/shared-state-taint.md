# State shared between functions: what to follow, in which order, and what to leave out

Code: 9707e81, 2026-12-24. A Function summary describes parameters and results only, so taint that moves through anything else is lost. This document says which of those other ways are worth following. It is a proposal; nothing in it is built.

How claims are marked: **[M]** measured for this document, **[R]** read in code or documentation, **[I]** inferred. The prototype, the case programs and the downloaded projects were temporary. Section 9 describes the method and its limits.

## 1. The answer on one page

"Shared state" is five different problems. Two are worth doing now, two later and in part, and one not at all.

| Order | What | Why here |
|---|---|---|
| 1 | **Say where taint is lost.** Second names for the same data, Go variables of another file or package, Python names imported from another module, class attributes and C++ static members are missed without a word, even with `--report-lost-taint` | Small, and it adds no findings |
| 2 | **Values set at start-up:** `KEY = os.environ[...]`, `var x = src()`, read in any function, file or module | The least risk: 3 of its 4 new findings on 11 projects are right, and there is no order to get wrong [M] |
| 3 | **Variables that functions write:** `static char *g`, `options.path`, `server.x`, followed per variable and first field | The most real flows: 36 of the 39 right findings. It needs two rules against false findings, given below |
| 4 | **Functions kept in fields, tables and parameters,** when at most 4 functions fit | 4 right of 8 new findings on three C projects, at little cost. Without the limit one project no longer finishes [M] |
| 5 | **A second name within one function** (`q = p`, `T &r = s`). Python, Go and C++ first, C only after a new measurement | Costs nothing measurable. In Python, Go and C++ it added no finding, right or wrong. In C it added 21, and 1 was right [M] |
| 6 | **Go channels** as containers | Added nothing on Prometheus and 3 findings on restic, all in test helpers [M] |

**Go `select` is a separate and larger gap.** Today everything inside a `select` is skipped, including code that has nothing to do with the channel. Rewriting only `select` to `switch` added 106 findings on Prometheus; following the channels as well added none [M]. That fix must come before ticket 6, and does not depend on this work.

**Leave out**

- **Fields written by one method and read by another, when no function calls both.** This needs one value for all objects of a class. It mixed two separate objects in the test case, its only new finding on Django is wrong, and it went over the 2.5 GB limit on Prometheus [M].
- **Objects stored in shared containers** (a list of all clients). They connect nearly everything with everything: the first prototype wrote 8.9 million facts on Redis, against 1.06 million for all sinks [M].
- **Which key, which index, which order, which thread.** Not planned. The result is "may be tainted at some time".
- **Aliasing through the heap, `sync.Map`, and Go context keys.** A context value already works when it is passed along.

**The risk of false findings is real.** Tickets 2 and 3 together gave 105 new findings on 11 projects; I read all of them: 39 right, 5 unclear, 61 wrong [M]. The wrong ones have few causes:

| Cause | Count | Remedy |
|---|---|---|
| Two programs in one folder share a variable (`optarg` of the C library), and taint crosses from one to the other | 16 | Ticket 3 must not join them. Expected to remove all 16 [I] |
| Another key of the same dictionary | 4 | Accept, or do not follow dictionaries |
| Eight findings on restic that show no shared variable in their trace | 8 | Cause not found. Must be explained before ticket 3 is merged |
| Weaknesses the engine has today: a whole object is tainted by one field, a size taints the data, the target of a copy counts as an argument | 33 | Not caused here, but shared variables carry them further |

What a rule looks for matters more than how the variable is written. For sinks that take a path, command or address, 19 of 20 new C findings were right. For `memcpy`-like sinks, 8 of 61 were. As a comparison, 15 of 24 `memcpy` findings the scanner reports *today* on the same projects are right [M]. The number of places that write the variable does not separate right from wrong (section 3.5), so "only variables with few writers" is not a useful middle way.

**What stays missed, and how it is reported.** Everything left out above, a variable followed only by its first field, and tables with too many functions. Each keeps or gets a Precision-tier gap. For shared variables and second names it is reported with Lost taint, once per variable and not once per write: there are already up to 2,766 such notes per project [M].

**Your decisions** are in section 7. The two that matter most: accept that order is ignored for shared variables, and accept the limit of 4 functions for tables.

## 2. What happens today

I wrote 144 small programs. The C, C++ and Python programs were run to get the right answer. Go is not installed here, so its answers come from reading.

| | Cases | Right today | With shared variables | With second names | With both |
|---|---|---|---|---|---|
| C | 44 | 14 | 21 | 23 | 30 |
| C++ | 16 | 3 | 4 | 6 | 7 |
| Python | 37 | 10 | 19 | 14 | 23 |
| Go | 47 | 13 | 24 | 19 | 30 |
| **All** | **144** | **40** | **68** | **62** | **90** |

[M]. With the captured-variables branch (#19) the totals are the same [M].

How each kind is reported today [M]. "On request" means `--report-lost-taint`. OG is OpenGrep 2.2.0, "intrafile" its `--taint-intrafile` mode.

| Kind | Octoscanner | Reported? | OpenGrep |
|---|---|---|---|
| C global or `static`, any form | missed | on request | missed in both modes |
| C++ static member, singleton | missed | **no** | missed |
| Python module variable, same file | missed | on request | set once: found. Set by a function: intrafile |
| Python name from another module, class attribute | missed | **no** | missed, also with `--enable-interfile` |
| Go package variable, same file | missed | on request | missed |
| Go package variable, other file or package | missed | **no** | missed, also with `--enable-interfile` |
| Second name for the same data, all languages | missed | **no** | missed |
| Function in a table, field or dictionary | missed | C and Python: yes. Go map, C++ member: on request | missed |
| Function passed to a project function | missed | C, Go: yes. Python: on request | intrafile |
| Go channel | missed | yes | same function: found. Passed on: missed in the cases here |
| Go `context` value | found | | intrafile |
| Two methods called from one function | found | | intrafile |
| One object passed to two functions that each call a method | C, C++ found; Python missed | Python: yes | intrafile |
| Two methods never called together | missed | Go, C++: **no**. Python: yes | missed |

## 3. Module, package, global and static variables

### 3.1 The gap

```c
static char *g;                         /* C */
void set(void) { g = getenv("X"); }
void use(void) { system(g); }           /* missed */
```
```python
# settings.py                           # Python
KEY = os.environ["KEY"]
# app.py
from settings import KEY
def run(): os.system(KEY)               # missed, and not reported
```
```go
var dir = os.Getenv("DIR")              // Go, a.go
func run() { exec.Command(dir) }        // b.go: missed, and not reported
```

The causes [R]:

- `analyze_function_summary` starts each function with its parameters only. A global has no value at the start and no place in the summary.
- `VarBase::Global` names a symbol of one file. There is no name that two files share.
- Go: a variable of another file or package becomes a constant (`lower_expr` in `go_cfg.rs`), so the lost-taint pass cannot see it either.
- Python: a function that contains `global` is refused as the target of a call. Assignments in a class body are not lowered as attributes of the class.
- C++: a static member used without its class name, and `n::g`, are not recognised as the same global.
- `compute_relevant_funcs` keeps functions connected by calls. Two functions connected only by a variable can both be dropped.

### 3.2 How common it is

Counts in the source text [M]:

| | Form |
|---|---|
| Redis `src` | `server.` on 1,024 lines of `server.c` alone; 112 plain `static` variables |
| curl, OpenSSH | 216 and 239 plain `static` variables |
| Healthchecks, Certbot | 35 and 7 module variables set from the environment |
| Prometheus, restic | about 2,300 and 900 package variables or constants, tests left out |

### 3.3 What others do

| Tool | Model | What it gives up |
|---|---|---|
| CodeQL C++, Go, Python | A `jumpStep`: from the value a function leaves in the variable to the value any function finds there, "in a way that loses the calling context" ([C++](https://github.com/github/codeql/blob/ccd3eda728b1/cpp/ql/lib/semmle/code/cpp/ir/dataflow/internal/DataFlowPrivate.qll#L93), [Go](https://github.com/github/codeql/blob/ccd3eda728b1/go/ql/lib/semmle/go/dataflow/internal/DataFlowPrivate.qll#L91)). Python separates import time from run time ([`runtimeJumpStep`](https://github.com/github/codeql/blob/ccd3eda728b1/python/ql/lib/semmle/python/dataflow/new/internal/DataFlowPrivate.qll#L546)) | Order and caller |
| OpenGrep, default | Seeds a file's functions with variables marked final ([`mk_file_env`](https://github.com/opengrep/opengrep/blob/8feda29d1cb4/src/tainting/Taint_input_env.ml#L96)) | Everything written later, other files |
| OpenGrep, intrafile | Globals (`BGlob`) are part of a function's signature and applied at the call ([Dataflow_tainting.ml](https://github.com/opengrep/opengrep/blob/8feda29d1cb4/src/tainting/Dataflow_tainting.ml)) | Functions without a common caller, other files |
| Infer Pulse | Globals are part of the state before and after a function ([`Var.is_global`](https://github.com/facebook/infer/blob/7ee03f1d0819/infer/src/pulse/PulseAbductiveDomain.ml#L302)); constant ones are filled from their initialiser ([Pulse.ml](https://github.com/facebook/infer/blob/7ee03f1d0819/infer/src/pulse/Pulse.ml#L1276)) | As above |
| FlowDroid | A choice: context- and flow-sensitive, "but also very costly (time and memory)", or neither, "but very efficient" ([InfoflowConfiguration.java](https://github.com/secure-software-engineering/FlowDroid/blob/477aead7d875/soot-infoflow/src/soot/jimple/infoflow/InfoflowConfiguration.java#L295)). The costly one is the default | Precision or time |
| Joern | Only when the source itself is the initial value: starts again at the first use in each method, which "isn't fool-proof" but "works quite well in practice" ([SourcesToStartingPoints.scala](https://github.com/joernio/joern/blob/3d82f3c74b12/dataflowengineoss/src/main/scala/io/joern/dataflowengineoss/queryengine/SourcesToStartingPoints.scala#L186)) | Values passed to a setter |
| Semgrep | The documentation does not say how globals are treated. It does say that pointers and shapes are not analysed ([overview](https://docs.semgrep.dev/writing-rules/data-flow/data-flow-overview)) | |

[R]. CodeQL, FlowDroid's fast mode and Joern agree on the simple idea: one value per variable, without order.

### 3.4 Options

| | Finds | New false findings | Cost and size |
|---|---|---|---|
| **A. Initial values only.** Top-level code of Python modules, initialisers of Go packages, and `init()` | Configuration constants, also through imports | Almost none. The value at the *end* of the top-level code counts, so a variable that is cleaned there is clean | No measurable time. Needs shared names, places as starting values, and place edges in `compute_relevant_funcs`: about half of B |
| **B. One value per variable and first field, without order** | A, plus every function that writes | Cleared elsewhere, read before it is written, a reused scratch buffer: 6 test cases become wrong [M] | Redis 30 to 80 s; little elsewhere (3.5). The prototype has about 600 lines |
| C. Variables with one or few writers | Part of B | Not fewer in proportion (3.5) | As B |
| D. Hidden parameters, as in OpenGrep and Pulse | Only when one function calls the writer, then the reader. Not a server that loads its settings in `main` and reads them in a callback | Fewest: order is respected | Every summary carries every global its callees touch. Not measured; expected to be the worst case for Redis [I] |

**Recommendation: A as the first ticket, then B on the same base.** B includes A, so nothing is thrown away.

How B works, as built in the prototype:

1. **A name every file agrees on.** Python: module and name, followed through imports. Go: package folder and name. C and C++: the linker's name, or file and name for `static`. Then the first field: `server.path` and `server.name` are two places, `server.path.x` belongs to the first.
2. **A cheap look first.** The lost-taint pass already computes "can this be tainted at all" on bit sets. On Redis it takes 0.5 s and leaves 196 of 28,999 places. If none is left, nothing else runs.
3. **The normal solve** also writes down which source or parameter reaches a live place.
4. **Extra rounds:** functions that read a reached place are solved again with the place as an extra origin, and so are callers whose view changed.
5. **Join:** source to place, and place to sink, become one finding with one trace. The trace needs a step that names the variable.

A write inside the reading function still wins: `g = "x"; sink(g)` stays clean.

### 3.5 Measured

All with broad rules, 4 jobs. Other work ran on the machine, so times are only good to about 30%.

| Project | Findings today | New | Right | Unclear | Wrong | Time, s | Memory, MB |
|---|---|---|---|---|---|---|---|
| Redis `src` 7.4.1 | 65 | 37 | 14 | 3 | 20 | 30.5 to 79.7 | 1,467 to 1,576 |
| OpenSSH 10.6p2 | 82 | 36 | 9 | 2 | 25 | 13.7 to 10.1 | 342 to 384 |
| curl 8.24.0 | 45 | 8 | 4 | 0 | 4 | 20.2 to 17.2 | 447 to 496 |
| Certbot 5.12.1 | 41 | 13 | 9 | 0 | 4 | 0.4 to 0.7 | 108 to 158 |
| restic 0.20.0 | 399 | 11 | 3 | 0 | 8 | 11.1 to 9.1 | 970 to 934 |
| Prometheus 3.8.0 | 1,636 | 0 | | | | 47.0 to 50.6 | 1,544 to 1,540 |
| Django 5.1.15 | 40 | 0 | | | | 0.4 to 0.7 | 169 to 183 |
| Healthchecks 5.1 | 135 | 0 | | | | 0.2 to 0.3 | 73 to 82 |
| File Browser 2.63.23 | 150 | 0 | | | | 0.2 to 0.2 | 60 to 60 |
| ZNC 1.10.3 | 4 | 0 | | | | 0.4 to 0.3 | 97 to 93 |
| aria2 1.37.0 | 0 | 0 | | | | 9.2 to 5.1 | 629 to 623 |

[M]. File Browser, ZNC and the others without new findings are listed because no change is a result too. "Right" means the source text shows that data from this source can reach this sink. It does not mean the program is vulnerable.

Examples of right findings: `clientloop.c:2873` in OpenSSH, `unlink(options.control_path)`, where the path contains environment variables expanded in `ssh.c`; `config.c:1100` in Redis, `fopen` of the configuration file named on the command line; `internal/test/helpers.go:168` in restic.

**Does the number of writers help?** [M]

| The variable is written by | New | Right |
|---|---|---|
| top-level code only | 4 | 3 |
| one place in a function | 18 | 9 |
| 2 to 4 places | 60 | 18 |
| 5 or more | 15 | 9 |
| no variable on the trace | 8 | 0 |

The worst class is "2 to 4", and variables with many writers do better. A limit on writers would lose real flows without a reason in the data.

**Healthchecks shows a limit of names.** Its 35 settings are read 306 times through an object that the web framework fills at run time, so nothing is connected. When I changed the import to the project's own settings module, 9 findings appeared, 6 of them right [M]. The scanner must not know the framework by name. This belongs to #18: a Library model that says "attributes of this object are the variables of that module". The format in #18 has no such entry today [R].

### 3.6 Rules ticket 3 needs

1. **Two programs are not joined.** In OpenSSH the client and the server both have an external variable `options`, of different types, and a library variable `optarg` is written by one `main` and read by another. Proposed: (a) places are the same only when name *and declared type* agree; (b) when the writer and the reader can each be reached from some program entry, they must share one. The spec already treats external *functions* with several definitions as ambiguous. Not prototyped [I].
2. **Only plain values, elements and first fields are recorded.** A tainted object put into a shared list as a whole is not followed.
3. **The number of rounds has a limit,** reported when it is hit. Redis needs 5, and rounds 2 to 4 take 16 to 18 s each, because 1,400 to 1,600 functions are solved again. That is the part to make cheaper first.

### 3.7 Watch mode

ADR 0005 demands that watch gives the same answer as a cold scan. One value per variable, joined over all writers, does not depend on the order in which files are looked at, so this is possible [I]. What is new: a reader now depends on every writer. When a changed file changes what reaches a place, the readers of that place must be solved again, as callers are today. The incremental solver (`solve_taint_flows_incremental`) has no such edge. Expect saving a file that writes a central struct to cost more than other saves.

## 4. A second name for the same data in one function

```c
void fill(void *ctx) { struct S *s = ctx; s->a = getenv("X"); }   /* caller sees nothing */
```
```go
p := &t;  p.v = src();  sink(t.v)
```
```python
q = p;  q.v = src();  sink(p.v)
```
```cpp
std::string &r = s;  r = src();  sink(s);
```

All missed and not reported, except that *reading* through `s = ctx` works [M].

**How common** [M]. Names that the prototype could replace safely:

| | Functions | With such a name | Writing through one |
|---|---|---|---|
| curl | 6,106 | 1,108 | 406 |
| Redis `src` | 8,877 | 764 | 133 |
| OpenSSH | 4,938 | 359 | 111 |
| Django | 9,968 | 1,363 | 28 |
| Healthchecks, Certbot | 8,278 | 1,070 | 84 |
| ZNC, aria2 | 83,045 | 356 | 4 |
| Prometheus, restic, File Browser | 8,912 | 26 | 7 |

curl has more than the 319 `void *ctx` functions the hunt counted, because this includes every pointer to a parameter, field or local.

**What others do.** OpenGrep: "We don't do alias analysis" ([Dataflow_tainting.ml](https://github.com/opengrep/opengrep/blob/8feda29d1cb4/src/tainting/Dataflow_tainting.ml#L47)). Semgrep documents the same limit ([overview](https://docs.semgrep.dev/writing-rules/data-flow/data-flow-overview)). FlowDroid has a separate alias search, on by default, with paths limited to 5 fields ([InfoflowConfiguration.java](https://github.com/secure-software-engineering/FlowDroid/blob/477aead7d875/soot-infoflow/src/soot/jimple/infoflow/InfoflowConfiguration.java#L1245)). Pulse models memory itself [R].

| Option | Finds | Cost and size |
|---|---|---|
| **A. Rename.** A local that is set once, to a parameter, a local or a field path of one, is replaced by that path before the solver runs | 22 more of the 144 cases, and one false finding disappears | No measurable time. 190 lines, next to `record_cfg_facts` in `chain.rs`. `c_cfg.rs` already does this for `*p` with `p = &x` |
| B. A, for locals set several times, loop variables and pointers stored in fields | List walks, `for (auto &x : v)`, Go ranges over pointers | Needs sets of targets and weak writes |
| C. Points-to analysis for the program | Heap | Excluded by the spec |

**Measured, option A** [M]:

- Python, Go and C++ (8 projects): no new finding, and none wrong.
- Redis `src`: no new finding.
- OpenSSH: 9 new, none right. curl: 12 new, 1 right. The 20 wrong ones come from two real writes into a very large struct (`struct ssh`, and curl's transfer handle). The write is now followed correctly, and later the *whole* struct counts as tainted. This is the engine's weakness with large objects, not a wrong alias.
- With shared variables and tables added, OpenSSH grows to 170 findings. 43 of them appear only in the combination, all from one source; at least 15 lie in the server program, while the source is in the client. Rule 1 of section 3.6 has to be in place first.
- **A trap:** the prototype lost two right findings, one in Django and one in Certbot. `protocol = request.scheme` was removed as a second name, and with it the place the rule matched as a source. An assignment that a rule matches must stay.

**Recommendation:** option A for Python, Go and C++. For C, build it in the same place but switch it on only when a new measurement, after ticket 3, shows acceptable results. Until then ticket 1 reports the write.

## 5. Functions kept in tables, fields and parameters

```c
static const struct Ops ops = { .run = go };
void drive(const struct Ops *o) { o->run(getenv("X")); }   /* missed, reported as dynamic dispatch */
```

**The boundary.**

- *This work:* the project stores a project function, and the project calls it. Both ends are in the scanned code.
- *#18:* a library calls the function (`signal`, `atexit`, `http.HandleFunc`). Only a model can say so.
- *#19:* an inner function and its captured variables. Named functions passed as values are not covered by it.
- *Which method is called:* the receiver's type decides (interfaces, virtual methods, unknown Python objects). That exists already, or is its own problem.

**What others do.** CodeQL C++ tracks function pointers as a kind of lambda, from where they are created to where they are called (`lambdaCreation`, [DataFlowPrivate.qll](https://github.com/github/codeql/blob/ccd3eda728b1/cpp/ql/lib/semmle/code/cpp/ir/dataflow/internal/DataFlowPrivate.qll#L1648)). Pulse resolves a pointer when it knows the value and otherwise assumes little: "this may cause false negatives as well as false positives" ([Pulse.md](https://github.com/facebook/infer/blob/7ee03f1d0819/infer/documentation/checkers/Pulse.md)) [R]. Tables keyed by struct type and field are an old idea in pointer analysis. Field-based analysis of about a million lines of C in under a second was reported in 2001 ([Heintze and Tardieu](https://prolangs.cs.vt.edu/refs/docs/heintze-pldi2001.pdf); abstract only).

**The option worth building:** a table from *(struct type, field)* to the functions stored there anywhere in the project. A call through that field may reach all of them. The call graph already has such a result, `PolymorphicMayTaint`, with a limit of 32 targets. The same table can hold other keys: a dictionary or map variable, and *(function, parameter)* for callbacks.

**Measured** with a table made by a script and keyed by field name and number of parameters only, so a little coarser than proposed [M]:

| | Fields with a stored function | 1 function | 2 to 4 | 5 to 32 |
|---|---|---|---|---|
| Redis `src` | 100 | 38 | 56 | 6 |
| curl | 91 | 28 | 27 | 36 |
| OpenSSH | 35 | 11 | 12 | 12 |

| Limit of functions per call | Redis: new, right | Redis: time, memory | curl: new, right | curl: time |
|---|---|---|---|---|
| none today | - | 30.5 s, 1,467 MB | - | 20.2 s |
| 1 | 2, 0 | 32.3 s, 1,423 MB | 0 | 14.6 s |
| **4** | **6, 4** | **38.2 s, 1,442 MB** | **2, 0** | **14.7 s** |
| 32 | 20, 4 | 99.4 s, 2,249 MB | **not finished in 170 s** | |

OpenSSH had no new finding even with 32. All right findings are already there with 4. The four are the setters in Redis's table of node fields (`cluster_legacy.c:447`), which copy text from `nodes.conf`. The larger limit joins protocol handlers into one big cycle of calls, and that is what costs the time [I].

The cost in watch mode: storing a function in one file changes calls in other files, so the table has to be part of what the call graph is built from [I].

**Recommendation:** C and C++ struct fields first, with a limit of 4. Above it, the call stays unresolved and reported. Then Go fields and maps, Python dictionaries, and callbacks to project functions, which OpenGrep's intrafile mode finds and we do not. For those three I have test cases but no measurement on projects.

## 6. Channels, and state on objects

### 6.1 Go channels

The spec excludes them, and a gap is reported. CodeQL treats a channel as a collection within a function ([ContainerFlow.qll](https://github.com/github/codeql/blob/ccd3eda728b1/go/ql/lib/semmle/go/dataflow/internal/ContainerFlow.qll)). Across functions, for channels in fields, it connects only a field that is used exactly once to send and once to receive (`getASparselyUsedChannelTypedField`, [DataFlowPrivate.qll](https://github.com/github/codeql/blob/ccd3eda728b1/go/ql/lib/semmle/go/dataflow/internal/DataFlowPrivate.qll#L81)) [R].

I rewrote real projects so that `ch <- v` is a write to a slice element, `<-ch` a read of it, and `select` a `switch`, and scanned them again [M]:

| | Findings | `select` rewritten | Channels too |
|---|---|---|---|
| Prometheus | 1,636 | +106 | +0 |
| restic | 399 | +1 | +3, all in test helpers |
| File Browser | 150 | not run alone | +0 |

Many channels only carry signals: `chan struct{}` is by far the most common type in Prometheus (180 times, tests included; the next is `chan error`, 18 times). This experiment misses channels in fields and package variables, where sender and receiver share no caller.

**Recommendation:** a channel is a container with one value, within a function and through parameters and captured variables. This is small once `select` is lowered. Channels in package variables come with ticket 3. No reasoning about goroutines or order. `sync.Map` stays with #18, because it is a library type with two methods.

### 6.2 Fields that outlive a call

Two methods called from one function already work, since the object is passed to both. When two Python functions each receive the object as a parameter, its class is unknown and the calls are not resolved. That is the problem of which method is called.

When no function calls both, only a table per class and field can connect them. CodeQL's Python type tracking has such a step and calls it "instance-insensitive" and "order-insensitive" ([TypeTrackingImpl.qll](https://github.com/github/codeql/blob/ccd3eda728b1/python/ql/lib/semmle/python/dataflow/new/internal/TypeTrackingImpl.qll#L392)). CodeQL for Java taints fields through assigned values "only if they're static" ([DataFlowPrivate.qll](https://github.com/github/codeql/blob/ccd3eda728b1/java/ql/lib/semmle/code/java/dataflow/internal/DataFlowPrivate.qll#L45)). OpenGrep's intrafile mode passes on only what the constructor stored (`constructor_instance_vars`) [R].

The prototype fixed the Go and Python cases and reported `s.a(); t.b()`, two separate objects, wrongly. On Django it added one finding, which is wrong. On Prometheus it was stopped at 2.5 GB [M].

**Recommendation: leave it out.** If a real need appears, start with fields that only the constructor sets. That smaller version was not measured.

## 7. Decisions

| # | Decision | Recommendation |
|---|---|---|
| 1 | Is it acceptable that shared variables ignore order? `g = src()` in one function and `g = "x"` in another still gives a finding | Yes. The alternative (3.4 D) misses servers that load settings at start-up. A write in the reading function is still respected |
| 2 | Start with initial values only (ticket 2), or go to all writes at once? | Start with initial values. It is useful alone and proves names, traces and watch mode at low risk |
| 3 | Accept ticket 3 when 37% of its new findings are right under very broad rules, or about 44% once two programs are kept apart? | Yes, but measure again before merging, with the rules users run. For path and command sinks it was 19 of 20 |
| 4 | Does Redis at 2.6 times the time pass? | No. Ask for at most 1.5 times on Redis `src` as an acceptance condition, by solving only the readers again |
| 5 | Limit for functions per table: 4 or the existing 32? | 4. Everything right was found with it |
| 6 | Second names in C: now, later, or never? | Later, by a new measurement. Python, Go and C++ now |
| 7 | Change the spec to follow Go channels? | Yes, for one function, parameters and captured variables. Low priority |
| 8 | Leave out fields between methods that are never called together? | Yes, and report it |
| 9 | Should the new notes appear by default or on request? | On request, as for other Lost taint, once per variable |

## 8. Proposed tickets

The acceptance programs below use `src()` and `sink()`. No ticket may recognise a function, library or project by name. Every ticket must also give the same result in `watch` as in a cold scan, and for any `--jobs`.

```
1 report ─┐
          ├─> 5 second names ──> 5b the same in C (decision after measuring)
2 start-up values ──> 3 all writes ──┘
4 function tables (C, C++) ──> 4b Go, Python, callbacks
Go select (separate) ──> 6 channels        #19 ──> 6
```

**1. Say where taint enters state that is not followed.** Blocked by nothing.
With `--report-lost-taint`, one note per variable or name for:
- a write through a second name: `struct S *s = ctx; s->a = src();`, `q = p; q.v = src()`, `p := &t`, `T &r = s`
- a Go package variable of another file or package; a Python name imported from another module; a class attribute; a C++ static member; an object stored in a global (`cur = c; c->q = src()`)
- no note when the value is clean, and no change to findings or to the default report.

**2. Follow values set at start-up.** Blocked by nothing.
- Found: `KEY = src()` read in a function; `from b import KEY`; `b.KEY`; `URL = "x" + KEY`; class body `k = src()` read as `C.k`; Go `var k = src()` in the same file, another file and another package; a value set in `init()`.
- Not found: `KEY = src()` followed by `KEY = "x"` at the top level; a local or parameter with the same name; the same name in another module or package; a value overwritten in the reading function.
- The trace names the variable. In `watch`, editing the settings file changes the finding in the other file.

**3. Follow variables that functions write.** Blocked by 2.
- Found: C `static` set in one function and read in another; `extern` across files; `server.path` but not `server.name`; `set(src())` with `g = p`; a getter; `load(&cfg)`; Python `global`; module dictionaries and lists; Go fields and maps of package variables; C++ static members, `inline` variables and `n::g`.
- Not found: two `static` variables with the same name in two files; two programs that each define `options` with a different type; a library variable written by one `main` and read by another.
- Stated in the documentation as accepted: cleared elsewhere, read before the write, another key of the dictionary.
- Redis `src` stays under 2.5 GB and under 1.5 times today's time. The eight restic findings of section 1 are explained.
- May be split by language after C. The names differ, the solver part does not.

**4. Follow functions stored in struct fields, C and C++.** Blocked by nothing.
- Found: `{ .run = go }`, `{ go }`, `tab[i].run(x)`, `o->run = go` in another function, a table in another file, a stored function that returns a source, `std::function` members.
- Not found: another field of the same struct; a field of the same name in another struct.
- More than 4 candidates: no edge, and the call stays reported. curl finishes in about today's time.

**4b. The same for Go fields and maps, Python dictionaries and attributes, and functions passed to project functions.** Blocked by 4.
- Found: `t["a"](src())`, `C{Run: g}`, `each(g)` with `h(src())` inside, `HANDLERS["a"](src())`.
- Measured on two projects per language before merging, because this document did not.

**5. Follow a second name in one function: Python, Go, C++.** Blocked by 1, and by 3 for the measurement.
- Found: `q = p`, `t = self.x`, `p := &t`, `e := &a[0]`, `i := &t.in`, `T &r = s`, `auto &a = o.a`, `S *p = &s`.
- Not found: struct copies; a name that is set again; Go `for _, e := range` over values; C++ `for (auto x : v)`.
- An assignment that a rule matches keeps its finding (`protocol = request.scheme`).
- Still missed and reported: loop variables, `s.ref() = src()`, `setdefault`, slices of slices.

**5b. The same in C.** Decide after ticket 3 with a new measurement on OpenSSH and curl.

**6. Follow Go channels as containers.** Blocked by the `select` fix and #19.
- Found: send and receive in one function, `for x := range ch`, `case x := <-ch`, `go w(ch); ch <- src()`.
- Not found: another channel in the same function.
- Channels in fields stay reported unless the object is shared by a caller.

### Text that has to change

| Where | Now | Change | Ticket |
|---|---|---|---|
| Spec, story 13 | Summaries for "parameter to return, parameter to sink, internal source to return, and direct receiver/out-parameter mutation" | Add: to and from module, package, global and static variables, without order | 2, 3 |
| Spec, language tiers | Nothing about globals | Add per language what is followed and that order, keys and whole stored objects are not | 2, 3 |
| Spec, "Out of Scope" | "Go channel/shared-memory inter-goroutine taint" | Keep shared memory and order. Channels as containers move into scope | 6 |
| Spec, story 20 and Go tier | "channels ... emit Precision-tier gaps" | Only for channels that are not followed | 6 |
| Spec, story 22 and C tier | "locally bound direct/struct-field function pointers resolved" | "bound anywhere in the project, up to 4 candidates" | 4 |
| Spec, "Out of Scope" | "Whole-program pointer/heap alias analysis" | No change. Say that second names within one function are followed | 5 |
| GLOSSARY, Function summary | "to its return value, directly mutated parameters, or internal Taint sinks" | Add shared variables. A new term is needed for "variable shared by functions" | 2 |
| ADR 0002 | The lost-taint pass is opt-in, "because of its cost" and the number of records | Add that its first step, which only computes what can be tainted, also runs in normal scans, for rules with a sink and shared variables. The records stay opt-in | 2 |
| ADR 0005 | Two barriers stop needless work: a file's exports, and a function's summary | Add a third thing that can change: what reaches a shared variable. Its readers depend on its writers | 2 |

## 9. Method, and what I could not check

- **Prototype:** a copy of the crates with switches for shared variables, second names, object fields and function tables, about 900 changed lines. It is not production code: `watch` is untouched, and it uses the lost-taint pass in every scan.
- **Projects:** pinned releases, never built or run. Rules were very broad: many sources, and sinks such as `memcpy`, logging and string formatting. This gives enough findings to judge, but the share of right ones will differ with real rules.
- **Judging:** I judged each finding from its trace and the source around it. Nobody checked the judgements a second time. The sample of 24 findings from today was random.
- **Not judged:** the 106 findings from `select`, beyond reading 8 traces, which looked plausible, and the 43 that appear only in the combination.
- **Not run:** OpenGrep's `--enable-interfile` on the C and C++ cases; the Go programs; tables for Go and Python on projects; the rule that keeps two programs apart.
- **Not understood:** the eight restic findings. The small program I wrote for them does not show the effect.
- **aria2 had no findings with any version**, so for C++ only ZNC with 4 findings is evidence.
- **Watch mode:** all statements are reasoning from ADR 0005 and the code.
