# Define project-wide taint precision and boundaries

Type: grilling
Status: resolved
Claimed by: none
Blocked by: 01, 02, 10

## Question

What does project-wide taint mean for the release across Python, Go, C, and C++, and what precision, supported call-resolution behavior, and visible limitations are acceptable?

## Decision scenarios

- A source in one file passed to an imported helper in a second file and a sink in a third: parameters, returns, and trace stitching.
- Recursive and mutually recursive calls: summaries, fixed points, and termination bounds.
- Python import aliases, methods, dynamic dispatch, closures, and reflection.
- Go packages, interfaces, methods, pointer mutation, and goroutines.
- C/C++ headers, compilation context, macros, function pointers, virtual calls, aliasing, and heap effects.
- Context/flow/field sensitivity; path infeasibility; unresolved external calls and security-specific library models.
- Entry-point and source selection; scan roots and dependencies; partial-analysis diagnostics and resource-limit behavior.

## Completion

A user-approved precision contract with concrete positive/negative cross-file examples and an explicit limitation policy. Cross-file traversal alone is not a claim of whole-language soundness. Let independent language research establish facts before asking the user for decisions that depend on them.

## Answer

Approved by the user across two grilling rounds, informed by [Language analysis prerequisites beyond tree-sitter parsing](../../../docs/research/language-analysis-prerequisites.md) and recorded in [ADR 0002](../../../docs/adr/0002-standalone-tiered-project-wide-taint.md).

### 1. Core interprocedural contract (shared across languages)

- **Standalone metadata-driven scanning:** Never invoke external compilers, build scripts, `go`, or Python interpreters at scan time. Read plain project metadata files (`go.mod`, `go.work`, optional `compile_commands.json` / `compile_flags.txt`) directly as data; report missing metadata as **Incomplete analysis**.
- **Per-language precision tiers:** Publish an explicit **Precision tier** per language over one shared interprocedural engine instead of claiming uniform whole-language soundness.
- **Solver sensitivity:** Context-sensitive **Function summary** propagation (parameter → return, parameter → sink, source-in-callee → return, and direct receiver/out-parameter mutation); flow-sensitive local bodies with path-insensitive branch joins (no SMT/branch-feasibility solver); bounded fixed-point iteration over recursive and mutually recursive call-graph cycles (retaining discovered findings and reporting **Incomplete analysis** on bound exhaustion).
- **Field, container, and aliasing granularity:** Track taint per named field/attribute on local objects and structs (`req.body` distinct from `req.safe`) and at container level for collections/dynamic keys (tainting an element taints reads from that collection). Model direct receiver/out-parameter mutation in resolved callees; omit whole-program pointer/heap alias analysis (report unmodeled aliasing as **Incomplete analysis**).
- **Scan boundary and external calls:** Scan project source files only by default—excluding third-party dependencies (`site-packages`, `vendor`, system headers) and Go `testdata` / test files unless explicitly opted in. Any function matching a rule's **Taint source** acts as a flow origin. External and unresolved calls follow the conservative unknown-call policy (propagate argument/receiver taint to return unless overridden by a rule **Sanitizer** or explicit **Library model**).
- **Cross-file traces and polymorphic findings:** Stitch one end-to-end **Taint trace** across files with file, span, and step kind (`source`, `call`, `parameter`, `propagation`, `return`, `sink`). Polymorphic/multi-target calls (Go interfaces, C++ virtuals, ambiguous `#ifdef`s) use may-taint semantics (safe siblings never suppress a tainted candidate); deduplicate findings per `(rule, source site, sink site)`.
- **Mandatory Incomplete analysis:** Unresolved cross-file calls, missing imports/headers/build metadata, unmodeled dynamic dispatch or aliasing, syntax errors, and recursion/worklist bounds are mandatory **Incomplete analysis** events—never silently treated as a clean scan—tracked by cause category and deduplicated per site. (Exact CLI formatting, suppression options, numeric bounds, and exit codes belong to [Set release acceptance and CLI contracts](08-release-acceptance.md).)

### 2. Per-language precision tiers

- **Python:** Explicit source-root configuration plus heuristic fallback (scan root, `src/`, non-`__init__.py` ancestors) with inferred roots reported. Resolve absolute/relative imports, aliases, `__init__.py` re-exports, `from m import *` honoring static `__all__`, direct calls, and methods on locally known receiver classes (static base-class MRO). Analyze decorated functions' underlying bodies conservatively while flagging decorator indirection as **Incomplete analysis**. Dynamic imports (`importlib`), `getattr`/reflection, module `__getattr__`, closures mutating nonlocal/global state, and unknown-class receivers are unknown calls with **Incomplete analysis** (no repo-wide name-only method spray).
- **Go:** Parse `go.mod`, `go.work`, filename suffixes (`_GOOS`, `_GOARCH`), and `//go:build` constraints for one deterministic target configuration by default (e.g., host `GOOS`/`GOARCH`, `cgo` off; CLI-overridable), reporting skipped platform files. Resolve same-package cross-file calls, module imports/aliases/dot-imports, struct/pointer methods including embedded-field promotion, and direct pointer-receiver mutation. Resolve project interface calls via bounded structural method-set matching (flagging external interfaces or bound overflow as **Incomplete analysis**). Follow `go f(x)` as fire-and-forget param-to-sink calls; report channel/shared-memory concurrency and `import "C"` (`C.*`) calls as **Incomplete analysis**.
- **C:** Bounded scanner-owned `#include`, `#ifdef`/`#if`, and simple object-/function-like `#define` resolution mapped back to original source spans for taint (structural rules continue matching original source), fed by optional `compile_commands.json` / `compile_flags.txt` (falling back to project roots + empty defines with **Incomplete analysis**). Unknown `#ifdef` conditions analyze both branches and flag ambiguity; complex macros (`##` token pasting, split-brace conditionals, missing headers) report **Incomplete analysis**. Respect `static` internal linkage vs external linkage across translation units (flagging duplicate external definitions across multi-binary repos as ambiguous). Resolve locally tracked direct function-pointer bindings (including direct struct-field registration like `o.exec = helper`), falling back to unknown call + **Incomplete analysis** for opaque indirect calls.
- **C++:** Share the C bounded macro/conditional/header policy (analyzing `.h` headers in each including translation unit's language). Resolve overloads by declared type and arity using lexical scope, namespaces, and `using` declarations (no implicit conversions or ADL; union remaining candidates with **Incomplete analysis**). Resolve virtual calls via bounded class-hierarchy analysis (CHA) over project classes. Compute one generic **Function summary** per template definition. Disambiguate constructor declarations (`Widget w(src);`) against known project class/type names in scope. C++20 modules (`export module` / `import`) are out of scope for this release and emit **Incomplete analysis** if encountered.

### 3. Concrete positive and negative cross-file acceptance scenarios

- **Positive cases** (anchored to the 16 scenarios in [Language analysis prerequisites beyond tree-sitter parsing](../../../docs/research/language-analysis-prerequisites.md#proposed-cross-file-benchmark-scenarios)):
  - *Python:* 3-file aliased import chain (`handlers.py` → `util.py` → `db.py`); `__init__.py` re-export + `__all__` wildcard import; inherited method via static MRO (`User(Base).save`).
  - *Go:* aliased cross-package call via `go.mod`; active build-constrained file (`exec_linux.go` under Linux config); structural interface dispatch (`Store.Put` → `sqlStore.Put` alongside safe `memStore.Put`); promoted embedded method across packages; pointer-receiver mutation and `go worker(tainted)`.
  - *C:* header declaration matched to external definition in another `.c` file; simple macro-wrapped sink (`#define RUN(x) system(x)`); active `#ifdef` branch; locally registered struct function-pointer call (`o.exec = helper`).
  - *C++:* declared-type overload selection (`send(const std::string&)`); virtual override via CHA (`Base*` → `Impl::run` alongside safe `Noop::run`); header template pass-through; constructor declaration `Widget w(tainted);` feeding a later method sink.
  - *Recursion:* direct and mutually recursive cross-file helpers propagating taint to return or sink within the fixed-point bound.
- **Negative / counterexample cases** (must produce zero findings, or explicit **Incomplete analysis** where noted):
  - *Context sensitivity:* `helper(tainted)` and `helper(safe)` in two callers where only the safe return flows to a sink → no finding.
  - *Cross-file sanitization:* helper in another file applies a rule-declared **Sanitizer** before returning (honoring [ADR 0001](../../../docs/adr/0001-rule-exactness-semantics.md)) → no finding.
  - *Field sensitivity:* taint assigned to `req.body` while `req.safe` flows across files to a sink → no finding.
  - *Go build constraints:* `exec_linux.go` vs `exec_windows.go` under Windows config where only Linux hits a sink → no finding (Linux file reported skipped).
  - *C linkage isolation:* `a.c` and `b.c` both define `static int handle(const char *)`, only `a.c` reaches a sink; caller in `b.c` invokes `handle(tainted)` → no finding.
  - *C++ overload isolation:* tainted value passed to safe `send(int)` overload while `send(const std::string&)` hits a sink → no finding.
  - *Explicit limitation visibility:* Python `getattr(mod, name)(tainted)`, Go `C.run(tainted)`, C opaque callback pointer, and C++ `export module` → no fabricated callee, explicit **Incomplete analysis** diagnostic.

### 4. Explicit limitation policy (out of scope for this release)

- Invoking external compilers, preprocessors, build systems, `go`, or Python interpreters.
- Whole-program pointer/heap alias analysis, SMT/path-sensitive branch feasibility, and index-level collection tracking.
- Cross-language cgo Go→C call graphs, Go channel/shared-memory inter-goroutine taint, Python runtime metaprogramming/reflection, C++ ADL/implicit-conversion overload resolution/per-instantiation template specialization, and C++20 modules.
- Scanning third-party dependencies (`site-packages`, `vendor`, system headers) by default.
