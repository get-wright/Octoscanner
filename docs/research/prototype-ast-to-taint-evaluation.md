# Prototype evaluation and CST-to-taint pipeline feasibility

## Status and conclusion

This note evaluates the throwaway experiment under [the Python prototype ticket](../../.scratch/sast-scanner/issues/05-python-prototype.md) (preserved on `origin/prototype/python-local-analysis` at `8af57eb`) and answers two architectural questions ahead of [project-wide taint](../../.scratch/sast-scanner/issues/06-project-wide-taint.md) and [module boundaries](../../.scratch/sast-scanner/issues/09-module-boundaries.md). It records evidence, architectural analysis, and proposals; it resolves no decision ticket and approves no production design.

**Verdict 1 — Prototype approach:** Using a throwaway Rust/tree-sitter CLI as an evidence gate was **the right process choice and succeeded** at its bounded question. It validated annotated token-aware pattern rewriting, formula composition, exact sanitizer/sink semantics, trace provenance, and fail-closed config rejection against independent manual oracles (24/24 reference, 7/7 OSS, 19/19 control walkthrough) while surfacing operational flaws early. **However, evolving the prototype's internal architecture directly into the production scanner would be the wrong path.** Its direct CST-walk taint interpreter (`taint.rs`), flat string-keyed variable environment with whole-environment mutation contamination, full-tree heap cloning with duplicated source slices (`syntax.rs`), unindexed brute-force matcher (`matcher.rs`), and unaggregated per-node diagnostic spam hit hard structural ceilings on multi-language support, cross-file analysis, precision, usability, and throughput.

**Verdict 2 — Tree-sitter CST to full taint pipeline:** **Yes, starting from raw tree-sitter CSTs and converting them into a full data-flow taint tracing pipeline is proven and architecturally sound — provided the engine introduces explicit lowering stages and a separate language-specific project model.** Production engines such as Semgrep and OpenGrep build full intraprocedural and interprocedural taint pipelines on top of tree-sitter front ends by lowering through *CST → normalized/generic AST → name resolution → three-address-code IL → CFG → dataflow + summary-based interprocedural tainting → trace reconstruction*. What **cannot** be derived from a raw tree-sitter syntax tree alone is the cross-file and semantic context (module/import resolution, build constraints, preprocessing, static types, and indirect/virtual dispatch) established in [the language-prerequisites note](language-analysis-prerequisites.md). Tree-sitter is a viable **syntax front end**, not a standalone semantic or data-flow substrate.

## How to read this note

Each claim carries one of three labels, either by section heading or inline:

- **Observed.** A primary source (pinned code, official documentation, or retained experiment artifact) states or produced it directly.
- **Inferred.** It follows from observed facts, though no cited primary source states it verbatim.
- **Proposed.** A recommended production architectural shift or open design option awaiting a ticket decision.

Items not verified directly against a primary source are listed in [Unverified claims](#unverified-claims) and are not asserted elsewhere.

## Pinned sources

External web/repository sources were retrieved on 2026-12-19.

### Repository primary sources

| Source | Branch / Commit |
| --- | --- |
| Planning baseline, `language-analysis-prerequisites.md`, `tree-sitter-foundations.md`, `matcher-engine-design.md` | `main` at `e0656decdb6cc35e370ed9e113fcc1172a09782a` |
| Throwaway prototype source (`tools/python-analysis-prototype/src/{syntax,rules,matcher,taint,main}.rs`, `README.md`) | `origin/prototype/python-local-analysis` at `8af57eb3209a29bc107e3208e3d3501658b79189` (code introduced at `1891a6df21bb91c6838261c5a0aaf02cb306cd0c`) |
| `docs/research/python-analysis-prototype.md` | `origin/prototype/python-local-analysis` at `8af57eb3209a29bc107e3208e3d3501658b79189` |
| `docs/research/starlette-repository-smoke-scan.md` | `origin/prototype/python-local-analysis` at `8af57eb3209a29bc107e3208e3d3501658b79189` (scan at `ffe9bff4ac1c5ead09b8f21868c24969fd4bb666`) |
| `docs/research/engine-comparison-eval.md` | `origin/prototype/python-local-analysis` at `8af57eb3209a29bc107e3208e3d3501658b79189` |

Files from `origin/prototype/python-local-analysis` were read strictly via read-only `git show`.

### External primary sources

| Source | Revision / Publication |
| --- | --- |
| `tree-sitter/tree-sitter` (`docs/src/index.md`, `docs/src/using-parsers/2-basic-parsing.md`) | `6070dbfefd326bd735e5683eb128cc1b57dad0c0` |
| `semgrep/semgrep` (`languages/python/tree-sitter/Parse_python_tree_sitter.ml`, `src/naming/Naming_AST.ml`, `src/il/IL.ml`, `src/analyzing/CFG_build.{ml,mli}`, `src/analyzing/Dataflow_core.mli`, `src/engine/Match_taint_spec.mli`, `src/tainting/OSS_dataflow_tainting.mli`, `src/tainting/Taint.mli`) | `2f122b2feb38cc06272b1dde5b482e85eaf3adad` |
| `opengrep/opengrep` (`src/tainting/Dataflow_tainting.mli`, `src/tainting/Shape_and_sig.ml`, `src/tainting/Sig_fixpoint.mli`, `src/tainting/Callee_resolution.mli`) | `efe383962ff9135c9e3b71a5d95eec94c81d1405` |
| `ShiftLeftSecurity/codepropertygraph` (`README.md`) | `be5161b37458bdffa42418947396815561bf56fa` |
| `joernio/joern` (`dataflowengineoss/.../ReachingDefPass.scala`, `.../queryengine/Engine.scala`) | `f6a27cb800470afc0d7714dbf956fbf65c80e926` |
| Reps, Horwitz, Sagiv, *"Precise Interprocedural Dataflow Analysis via Graph Reachability"* | POPL 1995 (secondary summary only; see [Unverified claims](#unverified-claims)) |

---

## Part 1: Evaluating the Python prototype approach

### What the prototype actually built and validated (Observed)

The prototype on `origin/prototype/python-local-analysis` is a 2,132-line standalone Rust crate (`tools/python-analysis-prototype/src/{syntax,rules,matcher,taint,main}.rs`) pinned to `tree-sitter` 0.27.0 and `tree-sitter-python` 0.25.0.

- **Syntax and pattern lowering (`syntax.rs`, 314 lines):** Parses Python files into an owned heap tree `Syn` (lines 22–30, 96–151) with a 1 MiB file limit, 256 depth limit, and 100,000-node budget (lines 97–99, 118, 150). Lowers pattern strings via a byte-level lexical scan that preserves strings/comments, rewrites `$NAME` and `...` into `__SAST_SLOT_N` markers recorded in a `BTreeMap<Span, Hole>`, parses the rewritten text with `tree-sitter-python`, checks every named node against a 22-kind Python allowlist (`ALLOWED`, lines 268–291), and remaps spans back to original pattern offsets (`pattern()`, lines 155–314).
- **Rule compilation (`rules.rs`, 482 lines):** Atomically validates YAML rules before any source file is read (`main.rs:89–90`). Enforces search vs taint mode separation, Python-only language restriction (`rules.rs:372–379`), explicit boolean `exact` semantics matching [ADR-0001](../adr/0001-rule-exactness-semantics.md), and rejects unsupported operators/shapes upfront.
- **Structural matcher (`matcher.rs`, 292 lines):** Evaluates `Formula` (`Pattern`, `And`, `Or`, `Inside`, `Not`, `Focus`) by walking every named node in `Syn` (`find()`, lines 171–218), matching metavariables against a 17-kind Python expression allowlist (`node()`, lines 45–72), handling ellipsis sequences via recursive backtracking (`seq()`, lines 115–138) and downward block flattening (`flattened()`, lines 139–170), and joining clauses via nested loops (`evaluate()`, lines 222–292) under a 200,000-state `Budget` (`taint.rs:712`).
- **Within-function taint interpreter (`taint.rs`, 798 lines):** Pre-evaluates structural patterns to collect raw byte-span lists for `sources`, `sanitizers`, and `sinks` (`analyze()`, lines 721–732), then runs a recursive AST-walking abstract interpreter over `root` and each `function_definition` independently (`lines 746–767`). Tracks `Env = BTreeMap<String, Taint>` where `Taint` maps origin spans to shortest `Vec<Step>` traces (`lines 18–40`), separates normal fall-through from `Return`/`Raise`/`Break`/`Continue` exits (`Flow`, lines 54–74), converges loops by comparing taint-origin span sets (`signatures()`, lines 48–52) up to `--loop-limit` (default 100), and emits explicit incomplete-analysis warnings via `syntax_gaps()` and `gap()` (`lines 129–268`).

Retained validation outcomes (`docs/research/python-analysis-prototype.md`, `starlette-repository-smoke-scan.md`, `engine-comparison-eval.md`):

| Benchmark / Suite | Scope | Prototype result | Key takeaway |
| --- | --- | --- | --- |
| Reference suite | 2 files / 158 lines / 16 rules | 24/24 exact spans (matches OpenGrep 1.30.0; matches ADR-0001 over Semgrep 1.178.0's 25) | Validated pattern lowering, formula composition, exact sanitizer semantics |
| Pinned OSS corpus | 9 files / 156 lines / 4 rules | 7/7 exact spans (matches Semgrep & OpenGrep) | Validated real PyGoat/Django local flows, reassignment kills, parameterized SQL |
| Control/lowering walkthrough | 1 file / 19 cases | 19/19 exact spans; 6+6 invalid configs rejected pre-read; forced loop budget hits exit 3 + `W_LOOP_BUDGET` | Validated local branch/loop/try/finally/return semantics and trace slice integrity |
| Full PyGoat (`19d17cc`) | 80 files / 4,032 lines / 4 rules | 5/5 local findings (matches Semgrep & OpenGrep); missed `mitre_lab_17_api` → `command_out` | Confirmed local parity on small pack; exposed cross-function gap concretely |
| Starlette (`63c5760`) | 84 files / 21,890 lines / 6 smoke rules | 0 findings, 0 parse/budget errors, **11,290 diagnostics**, exit 3, 0.39–0.48 s, 20.4 MiB RSS | Proved crash-free parsing on real repo; exposed severe diagnostic noise (~1 per 2 lines) |
| Django (fresh `-j 1` baseline) | 2,932 files / 526,995 lines / 4 rules | 0 findings, **140,169 diagnostics** (52.7 MB JSON), 2 `W_MATCH_BUDGET`, **15.539 s** vs Semgrep 2.538 s (6.12×) / OpenGrep 1.970 s | Exposed quadratic diagnostic dedup, repeated root walks, and massive allocation churn |

### What the prototype got right (Observed and Inferred)

1. **Disciplined evidence-gate scoping.** It answered [ticket 05](../../.scratch/sast-scanner/issues/05-python-prototype.md)'s bounded question quickly without prematurely inventing speculative production crates or compromising `main`.
2. **Annotated span-based pattern rewriting works for basic Python patterns.** Tracking placeholder spans in `BTreeMap<Span, Hole>` instead of identifier-prefix heuristics (`syntax.rs:142–146, 245–256`) cleanly handles marker collisions, comments, and quoted literals/ellipses without forking `tree-sitter-python`.
3. **Fail-closed configuration and honest completeness signaling.** Rejecting unsupported rule constructs before reading source files (`main.rs:89–90`) and separating loop convergence keys from trace explanations (`taint.rs:48–52`) are design properties worth keeping in production.
4. **Empirical diagnosis before optimizing.** The Django instrumentation (`engine-comparison-eval.md`) disproved the intuitive hypothesis that writing 52.7 MB of JSON caused the slowdown (serialization + stdout write took only 0.048 s total) and pinpointed the real costs.

### Where the prototype hits structural limits (Observed and Inferred)

The prototype's own code and measurements show seven structural limits that cannot be patched incrementally into a production cross-file, four-language scanner:

1. **Direct CST-walk taint interpretation (`taint.rs`) does not scale in language complexity or across languages.**
   - Observed: `Engine::eval` (`taint.rs:303–386`) and `Engine::statement` (`taint.rs:469–687`) dispatch directly on raw `tree-sitter-python` node-kind strings (`"if_statement"`, `"elif_clause"`, `"for_statement"`, `"try_statement"`, `"with_statement"`, `"named_expression"`, etc.).
   - Observed edge-case bugs already visible in Python:
     - `elif_clause` conditions evaluate into a throwaway `temp` clone (`taint.rs:514–517`), dropping walrus (`:=`) bindings or side effects inside `elif` conditions.
     - `with_statement` (`taint.rs:668–675`) evaluates non-block children via `eval()` without handling `as_pattern` / calling `assign()`, so `with open(tainted) as f:` does not bind taint to `f`.
     - `except_clause` (`taint.rs:623–627`) does not bind `except E as e:`; `try_statement` only snapshots at statement boundaries (`taint.rs:599–615`), missing intra-statement side effects before an exception.
     - In `for_statement`/`while_statement`, non-loop exits (`Return`/`Raise`) are pushed onto `exits` on *every* loop iteration (`taint.rs:556`), and an enclosing `finally_clause` re-analyzes the entire `finally` block once per entry in `a.exits` (`taint.rs:638–644`). Inferred: nested loops containing returns inside `try...finally` can multiply work exponentially across iterations.
   - Inferred: Extending direct CST walking to C, C++, and Go breaks down fundamentally because unstructured control flow (`goto`, labeled `break`/`continue`, C/C++ `switch` fallthrough, Go `defer`, C++ RAII scope-exit destructors) cannot be expressed cleanly by recursive descent over syntax subtrees — it requires an explicit CFG.

2. **Flat string-keyed environments and whole-environment mutation contamination.**
   - Observed: `Env` is `BTreeMap<String, Taint>` (`taint.rs:40`), keyed solely by identifier text with no scope/symbol identity, no field/index paths, and no heap/alias abstraction.
   - Observed: Whenever code writes to an attribute/subscript (`self.x = v`, `d[k] = v`, `taint.rs:428–441`) or calls any of 10 mutating methods (`append`, `extend`, `insert`, `update`, `pop`, `remove`, `clear`, `add`, `discard`, `__setitem__`, `taint.rs:345–372`), the engine **unions the taint into every local variable in `env`** (`for old in env.values_mut() { old.union(&effect); }`).
   - Inferred: On real object-oriented Python code (where `self.attr = ...` and dict/list mutations are ubiquitous), this rule creates massive false-positive cascades whenever any tainted value coexists with an attribute or container write in the same function.

3. **Raw CST-span coupling between structural matching and taint semantics.**
   - Observed: `taint::analyze` runs `matcher::evaluate` up front to collect raw `(Span, bool)` regions (`taint.rs:721–732`), and `eval()` checks span equality/containment against raw CST nodes (`taint.rs:387–409`).
   - Inferred: Because taint matching is bound directly to raw CST spans rather than lowered IR expressions/l-values, taint rules cannot leverage normalized representations (desugared augmented assignments, implicit `self`/receiver passing, resolved aliases, constant propagation, or propagators like `from` → `to` on mutating calls).

4. **Zero interprocedural machinery.**
   - Observed: `analyze()` walks module top-level code (`taint.rs:746`) and each `function_definition` independently with a fresh `Env::new()` (`taint.rs:749–767`). Nested definitions, class bodies, and decorators are no-ops (`taint.rs:664–667`), and calls never consult callee bodies or summaries. On PyGoat, `mitre_lab_17_api` → `command_out` was missed as a taint finding (`engine-comparison-eval.md`).

5. **Diagnostic volume makes real-repository output unusable.**
   - Observed: `syntax_gaps()` emits a separate diagnostic record for every single AST node of 14 common Python constructs (`W_CONTAINER`, `W_PARAMETER`, `W_SUSPENSION`, `W_IMPORT_RESOLUTION`, `W_CLASS`, `W_DECORATOR`, etc., `taint.rs:168–267`). On Starlette this produced **11,290 diagnostics across 21,890 lines**; on Django, **140,169 diagnostics** (63,323 `W_CONTAINER`) occupying **52.7 MB of JSON**, with `complete: false` and exit code `3` on every real repo.
   - Inferred: While surfacing gaps honestly is the right policy, emitting one record per literal list/tuple/subscript/typed-parameter turns completeness reporting into noise that hides actionable gaps (such as `W_SOURCE_PARSE` or `W_MATCH_BUDGET`).

6. **Severe algorithmic and allocation bottlenecks.**
   - Observed on Django (`engine-comparison-eval.md`, serial `-j 1`, 2,932 files):
     - `taint::gap` (`taint.rs:129–136`) performs a linear scan over the entire cross-file `report.diagnostics` vector on every warning attempt: **190,010 calls**, **12.23 billion comparisons**, consuming **9.823 s of 15.844 s** (62% of runtime). A single-variable file-local control cut this to 0.071 s and dropped total wall time from 15.539 s to 5.213 s.
     - `nodes_parent_function` (`taint.rs:269–274`) rescans the entire file CST from the root for every `function_definition` (**1.822 s**).
     - `syntax::parse` instantiates a fresh `Parser::new()` + `set_language` per file (`syntax.rs:100–103`) and copies the entire CST into heap-allocated `Syn` structs that allocate a fresh owned `String` slice (`text[span.start..span.end].into()`, `syntax.rs:138`) at *every* node (**12.08 million allocations / 1.37 GB cumulative churn** for owned syntax; 1.769 s total including ~1.00 s in tree-sitter).
     - `matcher.rs` performs unindexed brute-force traversal (`source.walk` per pattern, `matcher.rs:174`), clones `BTreeMap<String, Syn>` bindings at every step (`matcher.rs:26–35`), runs unmemoized backtracking for ellipses (`matcher.rs:115–138`), and computes Cartesian joins for formulas (`matcher.rs:234–281`). Taint-region matching alone triggered **53.90 million allocations / 2.77 GB churn** (out of 87.76M total / 5.82 GB) and exhausted the 200,000-state match budget (`W_MATCH_BUDGET`) on two Django files (`tests/admin_views/tests.py`, `tests/migrations/test_operations.py`).

7. **Four-language maintenance cliff.**
   - Observed: Python-specific grammar kinds, lexical rules, and allowlists are hardcoded across `syntax.rs`, `rules.rs`, `matcher.rs`, and `taint.rs`.
   - Inferred: Without a shared normalized AST/IR and CFG layer, supporting Python, Go, C, and C++ would require four parallel matchers and four parallel AST-walk taint interpreters, quadrupling semantic drift and bug surface.

---

## Part 2: Can we convert a raw tree-sitter CST into a full data-flow taint tracing pipeline?

**Short answer:** **Yes — for the intraprocedural and summary-based data-flow engine, provided raw CSTs are lowered through explicit intermediate representations; no — if attempting to derive cross-file call targets, types, or preprocessed C/C++ semantics from raw CSTs alone.**

### Primary-source architecture evidence (Observed)

#### 1. Tree-sitter's design boundary

In `tree-sitter/tree-sitter` (`6070dbfefd326bd735e5683eb128cc1b57dad0c0`):

- Tree-sitter builds and incrementally updates a **concrete syntax tree (CST)** containing a node for every token including punctuation (`docs/src/index.md:7–14`, `docs/src/using-parsers/2-basic-parsing.md:126–131`).
- It exposes byte offsets (`ts_node_start_byte` / `ts_node_end_byte`), zero-based `(row, byte_column)` points, a distinction between **named nodes** (grammar rules) and **anonymous nodes** (inline literal tokens), and **grammar field names/numeric field IDs** (`docs/src/using-parsers/2-basic-parsing.md:65–189`).
- As verified in [the tree-sitter foundations note](tree-sitter-foundations.md), tree-sitter is strictly syntactic and single-file: it recovers from errors (requiring explicit `has_error` / `is_missing` checks), has no notion of rule metavariables/ellipses, and performs no symbol resolution, type checking, macro expansion, or control-flow graph construction.

#### 2. Semgrep and OpenGrep: tree-sitter CST → Generic AST → Naming → IL → CFG → Taint + Summaries

Both Semgrep (`2f122b2feb38cc06272b1dde5b482e85eaf3adad`) and OpenGrep (`efe383962ff9135c9e3b71a5d95eec94c81d1405`) prove in production that tree-sitter CSTs can feed a full multi-language data-flow taint tracing pipeline — **and** show every intermediate layer required to make it work:

1. **CST → language AST → Generic AST:** For Python, `languages/python/tree-sitter/Parse_python_tree_sitter.ml:23–28` parses via tree-sitter into `AST_python`, which `Python_to_generic.ml` converts into the language-agnostic `AST_generic`.
2. **Intra-file name resolution (`Naming_AST`):** Before lowering to IL, `src/naming/Naming_AST.ml:56–75` resolves lexical scopes and tags identifiers with resolved-name annotations and globally unique symbol IDs (`G.sid`), separating locals, parameters, and globals so downstream analyses do not confuse shadowed variables.
3. **Generic AST → Three-Address-Code IL (`IL.ml` / `AST_to_IL.ml`):** `src/il/IL.ml:20–58, 107–115` documents four core design principles:
   - *3-address-code linearization* (inspired by CIL): complex expressions with side effects (e.g., `f(g())`) are broken into sequential instructions (`tmp1 = g(); tmp2 = f(tmp1)`), splitting side-effectful `instr` (assign, call, assert, lambdas) from side-effect-free `exp` and explicit `lval` (base + field/index offsets).
   - *Control-flow desugaring:* high-level language constructs lower to plain branches, loops, and jumps.
   - *Partial lowering via explicit `Fixme` nodes:* unsupported constructs become `FixmeExp`/`FixmeInstr`/`FixmeStmt` instead of crashing or silently vanishing (`IL.ml:32–34`).
   - *Source-span preservation:* IL records retain `eorig`/`iorig` links back to the Generic AST so semantic facts and findings map accurately to original source locations (`IL.ml:36–41`).
   - *Naming prerequisite:* `IL.name` carries `sid : G.sid` produced by `Naming_AST.ml`, eliminating shadowing/block-scoping concerns inside dataflow (`IL.ml:57, 107–115`).
4. **IL → Control Flow Graph (`CFG_build`):** `src/analyzing/CFG_build.mli:13–25` and `CFG_build.ml:26–75` construct a mutable node-and-edge graph per function (and for top-level statements) with explicit exit nodes (`exiti`), resolved `labels` and pending `gotos`, `throw_destination` exception edges, and separate `lambdas_cfgs` so closures are not conflated with the enclosing function's CFG.
5. **Pattern-to-taint bridge (`Match_taint_spec`):** `src/engine/Match_taint_spec.mli:13–68` runs structural pattern matching on the Generic AST (reusing a `per_file_formula_cache`) to produce `spec_matches` (`sources`, `propagation_points` with `from`/`to_` ranges, `sanitizers`, `sinks`), which tainting predicates match against IL expressions/instructions via their `orig` links.
6. **Generic CFG Fixpoint Solver (`Dataflow_core`):** `src/analyzing/Dataflow_core.mli:23–66` factors out a reusable forward/backward worklist fixpoint functor `Make(F : Flow)` over `nodei`-indexed `{ in_env; out_env }` arrays with a soft timeout returning `` `Ok | `Timeout ``.
7. **Intraprocedural Taint + Field-Sensitive Shapes (`Dataflow_tainting`, `Shape_and_sig`):**
   - `src/tainting/OSS_dataflow_tainting.mli:13–33` (Semgrep) and `src/tainting/Dataflow_tainting.mli:1–47` (OpenGrep) run the CFG fixpoint over `Taint_lval_env.t`, optionally using liveness analysis (`with_liveness`, OpenGrep `Dataflow_tainting.mli:42–47`) to prune dead temporaries from environments.
   - OpenGrep's `src/tainting/Shape_and_sig.ml:50–100` replaces flat l-value maps with recursive **taint shapes** (`Bot | Obj of obj | Arg of base * offset list list`) tracking field (`.a`), constant-index (`[0]`, `['foo']`), and wildcard-index (`[*]`) taint individually — solving the flat-environment/container-overtainting problem directly.
8. **Interprocedural Summaries & Call-Graph Fixpoint (OpenGrep `Sig_fixpoint`, `Callee_resolution`, Semgrep `Taint.mli`):**
   - `Taint.mli:48–183` represents function-parameter/receiver/global inputs as **polymorphic taint variables** (`Taint_var of lval` with `base = BVar | BThis | BArg` and `offset list`), so a function can be summarized independently of its callers (`orig = Src | Var`).
   - OpenGrep's `src/tainting/Sig_fixpoint.mli:1–48` computes strongly connected components of the call graph bottom-up (`sccs_callees_first`), summarizes acyclic callees once, iterates cyclic SCCs (mutual recursion and indirect interface↔implementation cycles) until signatures stabilize or `max_rounds` is hit (emitting a rule warning), and cuts recursive return shapes at `max_shape_depth` (folding deeper taints into the cut cell so fixpoint termination is guaranteed).
   - OpenGrep's `src/tainting/Callee_resolution.mli:40–58` resolves call sites via `Func_lookup.t`, `Type_state.t`, scope paths, and call arity — illustrating that interprocedural resolution requires an auxiliary symbol/type layer beyond the syntax tree.
9. **Trace Reconstruction (`Taint.mli`):** `src/tainting/Taint.mli:24–46, 184–187, 207–210` records intermediate variable locations in O(1) via reversed lists (`rev_tokens`) and chains cross-function hops with a recursive `call_trace = PM(match, spec) | Call(expr, tainted_tokens, call_trace)`. `Taint_set` deduplicates equivalent taints by keeping the shortest trace.

#### 3. Complementary standard architectures: Joern CPG and IFDS

- **Joern / Code Property Graph (Observed):** The CPG specification (`ShiftLeftSecurity/codepropertygraph` at `be5161b`, `README.md:12–24`) defines a language-agnostic property graph combining AST, CFG, and data-dependence layers. In `joernio/joern` (`f6a27cb`):
  - `ReachingDefPass.scala:12–55` builds a per-method bit-vector forward reaching-definitions problem over `CfgNode`s, solves it with `DataFlowSolver().calculateMopSolutionForwards` (bailing out above `maxNumberOfDefinitions = 4000`), and materializes explicit DDG (`REACHING_DEF`) edges.
  - `Engine.scala:18–65` then answers taint queries **demand-driven backwards from sinks to sources** across methods in parallel, memoizing intermediate paths in `mainResultTable` keyed by `TaskFingerprint`.
  - *Inferred trade-off vs Semgrep/OpenGrep:* CPG/DDG + backwards demand-driven search excels for interactive multi-query exploration over a single pre-built graph, whereas Semgrep/OpenGrep's IL + CFG + bottom-up summary model avoids materializing whole-program DDG edges and pairs more directly with rule-driven CLI scanning (both batch and incremental watch mode).
- **IFDS (Reps, Horwitz, Sagiv, POPL 1995):** Formulates flow-sensitive, context-sensitive interprocedural dataflow over finite distributive domains as graph reachability (CFL-reachability matching calls and returns) using summary edges in polynomial time. *Inferred:* Summary-based polymorphic taint (as in OpenGrep's `Sig_fixpoint` / `Taint_var`) captures the same core idea — summarizing each callee's parameter/receiver/global-to-return/sink/side-effect behavior once per SCC rather than inlining callees at every call site — while adding practical bounds (`max_shape_depth`, `max_rounds`, per-function timeouts) because real taint shapes and dynamic languages are not strictly finite or distributive.

---

### Step-by-step lowering pipeline from tree-sitter CST to taint traces (Proposed)

To move from raw tree-sitter CSTs to a multi-language, project-wide taint engine in Rust, six distinct lowering stages are required:

```text
Stage 1: Raw Tree-sitter CST (per file, borrowed/indexed — no full-text node cloning)
   │
   ├─► Structural Pattern Matcher (fast compiled plans + candidate dispatch over indexed syntax)
   │      └─► Structural Findings + Taint Spec Matches (sources / sanitizers / sinks / propagators)
   │
Stage 2: Language Front End → Normalized Language-Agnostic AST (retaining original UTF-8 ByteSpan)
   │
Stage 3: Scope/Name Resolution + Language Project Model (symbol IDs, imports, build config, types)
   │
Stage 4: Three-Address-Code IL Lowering (linearized side effects, explicit l-values, desugared CF, Unsupported/Fixme nodes)
   │
Stage 5: Per-Function / Top-Level CFG Construction (basic blocks/nodes, branches, loops, goto/defer/exceptions, lambda CFGs, liveness)
   │
Stage 6: Intraprocedural Dataflow + Bottom-Up Interprocedural Summary Fixpoint → Trace Reconstruction
          (SCC call graph, polymorphic taint vars, field/index shapes, bounded widening, call-chain trace stitching)
```

| Stage | Input | Output | Responsibilities |
| --- | --- | --- | --- |
| **1. Parse & Index** | Source bytes + pinned grammar | Borrowed `tree_sitter::Tree` (or compact arena of `(KindId, FieldId, Span, children)` — *zero per-node `String` copies*) | Reuse `Parser` per worker thread; detect `has_error`/`is_missing`; preserve canonical UTF-8 byte spans; optionally build structural candidate index for matcher. |
| **2. Normalize to Unified AST** | Raw CST + language adapter | Language-agnostic AST with `origin: Span` | Strip syntax sugar and grammar noise (parentheses, concrete punctuation, grammar quirks); map Python/Go/C/C++ constructs onto shared expression/statement/declaration forms while keeping language-specific escape hatches. |
| **3. Name Resolution & Project Model** | Unified ASTs + project files/config | Resolved `SymbolId`s, module/import graph, class/interface hierarchy, call-site candidates | Assign unique `SymbolId`s to locals/params/globals (handling lexical shadowing); resolve cross-file imports, Go build tags/packages, C/C++ preprocessing/linkage/overloads per the policy chosen in [ticket 06](../../.scratch/sast-scanner/issues/06-project-wide-taint.md). |
| **4. IL Lowering (3-Address Code)** | Named AST | `IL` (`Instr`, side-effect-free `Exp`, `Lval(base, offsets)`, `Stmt`, `Unsupported`) | Linearize nested calls, short-circuit expressions, walrus/augmented assignments, comprehensions, and `with ... as` / `except ... as` bindings into atomic instructions; attach `orig: Span` to every IL node; emit structured `Unsupported` markers once per construct category rather than failing silently. |
| **5. CFG Construction** | Function / top-level IL | `FunCfg` (indexed nodes + typed edges + separate closure CFGs + liveness) | Build explicit edges for `if`/`elif`/`else`, `match`/`switch` (including C fallthrough), loops (`break`/`continue`/Python `for...else`), `goto`, `try`/`except`/`finally`, Go `defer`, and C++ scope exits. Compute temporary liveness once per CFG. |
| **6. Dataflow, Summaries & Traces** | `FunCfg`s + call graph + matched taint specs | Intraprocedural taint findings, cross-file findings, stitched `TaintTrace`s, aggregated completeness summary | Attach structural `sources`/`sanitizers`/`sinks`/`propagators` onto IL nodes via `orig` spans. Run bottom-up SCC summary fixpoint over the call graph: seed parameters/`self`/globals with polymorphic taint vars, propagate field/index-sensitive shapes over each CFG with bounded worklist/depth/rounds, instantiate callee summaries at call sites, and reconstruct minimal traces (`Source → intraprocedural steps → Call hop → ... → Sink`) using original UTF-8 spans. |

---

### What CAN vs CANNOT be derived from a raw tree-sitter CST alone

Tying directly to [the tree-sitter foundations note](tree-sitter-foundations.md) and [the language-analysis prerequisites note](language-analysis-prerequisites.md) on `main`:

#### Can be derived directly from tree-sitter's raw CST (Observed)

- **Exact UTF-8 byte spans and `(row, byte_column)` coordinates** for every token and subtree (`2-basic-parsing.md:74–88`).
- **Syntactic structure and field roles** (named vs anonymous nodes, named child fields like `function`, `arguments`, `left`, `right`, `body`, `condition`).
- **Syntactic parse completeness signals** (`has_error`, `is_error`, `is_missing`) — *except* where macro expansion or C++ grammar ambiguity produces an error-free but semantically wrong tree.
- **Intraprocedural syntactic control-flow skeleton** for Python and Go, and for C/C++ files free of structure-altering preprocessor macros and conditional-compilation brace splits.
- **Syntactic structural pattern matches** (once pattern lowering, metavariable unification, ellipsis matching, and formula evaluation are implemented above the parser) and syntactic declarations of imports, includes, classes, structs, interfaces, and functions.
- **Within-function lexical name bindings** in Python (and local blocks in Go/C/C++ when no macros or hidden declarations interfere), sufficient to assign intra-function `SymbolId`s.

#### Cannot be derived from a raw tree-sitter CST alone (Observed in `language-analysis-prerequisites.md`)

| Language | Missing semantic / project-level facts not present in the raw CST | Consequence for full taint tracing |
| --- | --- | --- |
| **Python** | `sys.path` / source roots (dotted module name is not a property of the file); `__init__.py` re-exports & `__all__` wildcard expansion; PEP 420 multi-directory namespace packages; receiver class & C3 MRO for `obj.method()`; decorator callables replacing function bindings; dynamic dispatch (`getattr`, `importlib`, PEP 562 `__getattr__`); runtime aliasing/heap sharing. | Cross-file call edges, method targets, and alias-resolved pattern names require a Python project resolver + receiver type/class inference (or explicit fallback/incomplete diagnostics). |
| **Go** | `go.mod`, `go.work`, `replace`, `/v2` suffixes, and `vendor/modules.txt`; `//go:build` comments and filename-suffix (`_linux`, `_test`) constraints; multi-file package scope & imported package names; static types separating `T(x)` conversions from calls (`G[string]("x")` parses as `type_conversion_expression`); method sets, embedded-field promotion, structural interface satisfaction, method values; cgo C preambles and companion `.c` files. | Cannot even select the active file set for a package or distinguish `pkg.Func()` from `iface.Method()` or `MyType(x)` without a Go build/package model (scanner-owned or `go list` / `go/packages`). |
| **C** | Translation phase 4 preprocessing (header search paths, `-D` defines, `#ifdef` branch selection, macro expansion); **error-free wrong trees** (e.g., `DEFINE_HANDLER(login) { ... }` parses with no error as a function returning `DEFINE_HANDLER` named `login`, hiding the real function `login_handler(arg)`; `#define SINK system` looks like an unknown call `SINK`); external vs `static` internal linkage across translation units; typedef disambiguation (`T * x;`); function pointers and pointer aliasing. | Unpreprocessed CSTs miss macro-wrapped sinks, misname macro-defined functions, analyze mutually exclusive `#ifdef` branches simultaneously, and collide same-named `static` functions across files. Requires a compilation database / preprocessor strategy (open decision in ticket 06). |
| **C++** | Everything in C plus overload resolution (by argument types), argument-dependent lookup (ADL), template instantiation/specialization, virtual dispatch (final overrider in dynamic type), **error-free declaration ambiguity** (`Widget w(src);` parses as a function declaration, hiding a constructor call that consumes `src`), and C++20 modules (`export module` yields `ERROR`; `import std;` parses as a declaration). | Call-graph construction and even recognizing constructor calls as sinks/propagators depend on type/declaration semantics that `tree-sitter-cpp` cannot compute on its own. |

---

## Concrete architectural shift: prototype to production (Proposed)

Continuing with **tree-sitter as the parsing front end** is sound, but moving from the throwaway prototype to the production architecture (inputs for [ticket 09](../../.scratch/sast-scanner/issues/09-module-boundaries.md) and [ticket 06](../../.scratch/sast-scanner/issues/06-project-wide-taint.md)) requires replacing every internal mechanism of the prototype rather than extending it in place:

| Concern | Throwaway prototype (`origin/prototype/python-local-analysis`) | Production architectural shift (Proposed) |
| --- | --- | --- |
| **Syntax storage** | Full-tree heap clone `Syn` copying `String` text at every node (`syntax.rs:22–30, 138`); `Parser::new()` per file (`syntax.rs:100`). | Worker-local reusable `Parser`; borrowed `tree_sitter::Tree` or compact flat arena storing `(KindId, FieldId, Span, parent/child indices)` with zero per-node text duplication. |
| **Pattern lowering & matching** | Python-only byte rewrite (`syntax.rs:155–314`), unindexed full-tree walk per clause (`matcher.rs:171–218`), cloned `BTreeMap<String, Syn>` bindings, unmemoized ellipsis backtracking, Cartesian joins. | Language-adapter pattern lowering into compiled structural plans; candidate dispatch/deduplication, slot-indexed bindings with rollback, memoized sequence states, and sorted range/binding joins (per [matcher-engine-design.md](matcher-engine-design.md)). |
| **Taint substrate** | Direct recursive interpreter over Python CST node kinds (`taint.rs:292–701`). | Staged **CST → Normalized AST → Named AST (`SymbolId`) → 3-address-code IL → CFG** pipeline shared across Python, Go, C, and C++. |
| **Taint domain & mutation** | Flat `BTreeMap<String, Taint>` (`taint.rs:40`); attribute/container mutations taint *all* locals (`taint.rs:363–372, 428–441`). | Field- and index-sensitive taint shapes (e.g., `Bot \| Obj(fields/indices) \| Arg(param, offsets)` as in OpenGrep `Shape_and_sig.ml`), keyed by resolved `SymbolId` rather than raw identifier strings. |
| **Interprocedural analysis** | None; each function analyzed independently (`taint.rs:749–767`). | Language-specific Project Model / Call Resolver feeding a call graph + bottom-up SCC summary fixpoint (`Sig_fixpoint` / IFDS-style polymorphic summaries) with explicit `max_rounds`, `max_shape_depth`, and per-function work budgets. |
| **Trace reconstruction** | Clones `Vec<Step>` inside every `Env` copy during AST traversal (`taint.rs:18–45`). | Lightweight persistent/linked token history (`rev_tokens` / arena step IDs) + recursive `CallTrace` stitching across summary instantiations, mapped back to UTF-8 spans via IL `orig` references only when emitting findings. |
| **Completeness diagnostics** | O(N²) cross-file linear dedup (`taint.rs:129–136`); emits 140,169 per-node warnings on Django. | `HashSet`/indexed per-file dedup, single-pass ancestor tracking, and **aggregated coverage/gap summaries** (counts + sampled locations by category), keeping high-severity failures (`W_SOURCE_PARSE`, `W_MATCH_BUDGET`, `W_LOOP_BUDGET`) distinct from routine language-feature gaps. |

---

## Unverified claims

- **Full paper text of Reps, Horwitz, and Sagiv (POPL 1995):** Only bibliographic and summary descriptions via web search were inspected, not the original POPL 1995 PDF; no specific theorem number, page number, or asymptotic constant from that paper is cited.
- **Semgrep Pro (closed-source interfile) internals:** Only open-source Semgrep (`2f122b2`) and OpenGrep (`efe3839`) modules were inspected directly. Claims about summary-based interprocedural tainting cite OpenGrep's public `Sig_fixpoint.mli`, `Shape_and_sig.ml`, and `Callee_resolution.mli` and Semgrep's public `Taint.mli`, not Semgrep's proprietary Pro engine.
- **Runtime behavior of OpenGrep's interfile mode or Joern on this repo's fixtures:** Neither OpenGrep's `--taint-intrafile`/interfile solver nor Joern's CPG engine was executed on this repository's fixtures or on Django/Starlette.
- **Rust implementation cost of IL/CFG lowering:** While Semgrep and OpenGrep demonstrate the architectural viability of CST → AST → IL → CFG → Taint in OCaml, the memory footprint and wall-time cost of constructing an arena-backed AST/IL/CFG in Rust (and whether it meets future release throughput/latency budgets) has not been prototyped or measured.
- **Exact behavior of `tree-sitter-python` on `with ... as` CST structure in the prototype:** Inspected `taint.rs:668–675` directly and confirmed `with_statement` does not call `assign()` and `eval()` has no `as_pattern` handler; a live runtime test case of `with open(src) as f: sink(f)` against the prototype binary was not executed.
