# Set release acceptance and CLI contracts

Type: grilling
Status: resolved
Claimed by: none
Blocked by: 05, 06, 07

## Question

Which measurable correctness, performance, and usability requirements make the first project-wide scanner release acceptable?

## Confirmed input

The user selected **both** full-repository throughput and low-latency repeated scans, and approved a **persistent CLI watch mode** alongside batch scanning. [The matcher design note](../../../docs/research/matcher-engine-design.md#accepted-performance-objectives) records these requirements and proposed strategies.

From the resolved [prototype review](05-python-prototype.md), the user also confirmed two CLI presentation preferences:
- Default human traces keep `source → assignment/call/hop → sink` progression, collapse nested sub-expression steps (such as chained concatenations) to statement/binding steps, and omit raw byte offsets.
- Default human incomplete-analysis output shows a concise summary grouped by category and count—separating hard failures (parse/budget errors) from routine unmodeled features—with full site-deduplicated details in JSON or behind a verbose flag.

Numeric budgets, command spelling, exit codes, watch/cache implementation, and measured speedups remain unsettled; the ticket remains open.

## Decision scenarios

- Required vulnerability classes and benchmark cases per target language, including safe counterparts and cross-file traces.
- Supported-subset conformance expectations versus reference tools, with rule-specific false-positive/false-negative review.
- Representative project sizes, scan-time and memory budgets, recursion/worklist bounds, cancellation, and incomplete-analysis reporting.
- CLI arguments, path selection, ignore rules, exit codes separating findings from scan failure, deterministic JSON schema, and terminal traces.
- CI/offline behavior, dependency and fixture licensing, and whether SARIF or other integrations belong in this release or a later milestone.

## Completion

A user-approved acceptance matrix and CLI contract backed by prototype and language evidence, suitable for copying into the build spec without hidden defaults.

## Assets

[Fast rule matching: design proposal and benchmark contract](../../../docs/research/matcher-engine-design.md) distinguishes cold CLI time from warm matching, specifies equal-resource/equivalent-semantics comparisons, and identifies workload decisions still requiring user input.

[Prototype evaluation and CST-to-taint pipeline feasibility](../../../docs/research/prototype-ast-to-taint-evaluation.md) summarizes the Starlette smoke scan and Django single-worker profiling baseline preserved on `origin/prototype/python-local-analysis` (`8af57eb`).

## Answer

Approved by the user across two grilling rounds (plus CLI presentation feedback carried from [Validate Python matching and within-function taint with a prototype](05-python-prototype.md)) and recorded in [ADR 0003](../../../docs/adr/0003-exit-codes-and-incomplete-analysis-tiers.md).

### 1. CLI surface, path discovery, and exit codes

- **Binary & subcommands:** `octoscanner` with `scan` (batch), `watch` (persistent incremental watcher), and `validate-rules` (fail-closed YAML/subset validation without reading target source).
- **Target discovery:** Honors `.gitignore`, optional `.octoscannerignore`, and repeatable `--include` / `--exclude` globs layered over default non-project exclusions (`site-packages`, `vendor`, system headers, Go `testdata`/tests unless `--include-tests` or `--no-gitignore` is passed).
- **Core flags (`scan` / `watch`):** `--rules <path>` (repeatable file or directory), `--format text|json|sarif` (default `text`), `--output <path>` (default stdout; operational messages/errors strictly on stderr), `--jobs <N>` (default logical CPU count), `--include` / `--exclude`, `--no-gitignore`, `--include-tests`, `--verbose-incomplete`, `--strict-complete`.
- **Language-metadata flags (per [ADR 0002](../../../docs/adr/0002-standalone-tiered-project-wide-taint.md)):** `--python-root <dir>` (repeatable), `--goos <os>`, `--goarch <arch>`, `--compile-commands <path>`, `-I`/`--include-dir <dir>` (repeatable), `-D`/`--define <NAME[=VAL]>` (repeatable).
- **Exit code contract (per [ADR 0003](../../../docs/adr/0003-exit-codes-and-incomplete-analysis-tiers.md)):**
  - `0`: zero findings and no **Analysis degradation** (routine **Precision-tier gap** events are still summarized in CLI and marked `complete: false` in JSON/SARIF).
  - `1`: one or more findings reported (takes precedence over `3`; incomplete status still reported).
  - `2`: invalid CLI flags, invalid/unsupported rule config, or fatal I/O error (fail-closed before scanning).
  - `3`: hard **Analysis degradation** (parse error, matcher/CFG/SCC budget exhaustion, timeout, or missing explicitly configured metadata) with zero findings—or *any* **Incomplete analysis** when `--strict-complete` is passed.

### 2. Output formats and determinism (v1)

- **Human terminal (`--format text`):** Default taint traces keep `source → assignment/call/hop → sink` progression, collapse nested sub-expression steps (such as chained string concatenations) to statement/binding steps, and omit raw byte offsets. Default incomplete-analysis output prints a concise summary grouped by category and count—separating hard **Analysis degradation** from routine **Precision-tier gap** events—with full site-deduplicated details behind `--verbose-incomplete`.
- **Deterministic JSON (`--format json`):** Versioned envelope (`schema_version: "1.0"`, tool/grammar/rule-set versions), canonically sorted `findings[]` (by `(file, sink_start_byte, sink_end_byte, rule_id, source_start_byte)` with UTF-8 byte spans, 1-based line/column spans, and stitched `traces[]`), and a `completeness` object `{ complete, has_degradation, summary: { degradation: { code: count }, precision_gap: { code: count } }, diagnostics: [...] }` (site-deduplicated and sorted).
- **SARIF 2.1.0 (`--format sarif`, included in v1):** Valid against OASIS SARIF 2.1.0; maps executed rules to `runs[0].tool.driver.rules[]`, findings to `results[]`, stitched cross-file traces to `codeFlows[].threadFlows[].locations[]`, and completeness to `invocations[0]` (`executionSuccessful: false` on hard **Analysis degradation**, individual `toolExecutionNotifications` for hard degradations, and a grouped summary notification for routine **Precision-tier gap** counts unless `--verbose-incomplete` is set).
- **Worker-independent determinism:** JSON and SARIF outputs must be byte-for-byte identical across repeated runs regardless of `--jobs`.

### 3. Correctness acceptance gate

- **Reference conformance:** 100% pass on the pinned Semgrep/OpenGrep supported-subset conformance suite (honoring [ADR 0001](../../../docs/adr/0001-rule-exactness-semantics.md)) and 100% fail-closed rejection on unsupported rule-feature fixtures.
- **OSS & cross-file suites:** 100% pass on the pinned Python OSS regression corpus plus all 16+ positive and negative cross-file precision-tier scenarios across Python, Go, C, and C++ from [Define project-wide taint precision and boundaries](06-project-wide-taint.md).
- **v1 core vulnerability classes:** Paired vulnerable and safe/sanitized regression cases across **command injection**, **SQL injection**, **path traversal**, and **unsafe C/C++ format-string / memory-copy sinks** (plus the existing HTML-escape context-isolation case). Broader rule packs (SSRF, deserialization, crypto, etc.) are outside the v1 gate.

### 4. Performance budgets, solver bounds, and watch-mode contract

- **Cold batch throughput & memory (equal-resource / equivalent-semantics contract from [matcher-engine-design.md](../../../docs/research/matcher-engine-design.md)):** On Django-scale repositories (~500k LOC / ~3k files, 10–100 rules), achieve ≤ 1.0× pinned Semgrep median wall time at equal workers (measured single-worker first, then default multi-worker) with peak RSS ≤ 1 GiB.
- **Watch-mode repeated-scan latency:** At the same repository scale, p95 ≤ 250 ms for a single-file local edit (no signature/import change) and p95 ≤ 1.5 s for a cross-file signature or import edit.
- **Resident in-memory caching only in v1:** Watch mode keeps derived state in memory under a bounded eviction cap within the RSS budget; persistent on-disk derived caches across separate one-shot invocations are deferred to post-v1.
- **Default resource bounds (CLI-overridable; exceeding any bound retains discovered findings and emits a typed Analysis degradation diagnostic):**
  - File/syntax: max file size `2 MiB`, max syntax depth `256`, max syntax nodes per file `250,000`.
  - Matcher: max backtracking states per `(file, rule)` `200,000`.
  - Taint solver: max intraprocedural CFG worklist iterations per function `100`, max call-graph SCC summary fixpoint rounds `16`, max taint field/shape depth `8`, max polymorphic call targets per call site `32`, max call hops per stitched trace `32`.
  - Timeouts & cancellation: per-file soft timeout `30 s` (`--file-timeout`), optional whole-scan `--timeout`, and graceful `SIGINT`/`SIGTERM` cancellation (stop scheduling new work, abort in-flight workers cleanly, never emit truncated JSON/SARIF).
- **Watch-mode operational & equivalence contract (`octoscanner watch`):**
  - Watches target source files, loaded rule files, `.gitignore`/`.octoscannerignore`, and language metadata (`go.mod`, `go.work`, `compile_commands.json`, `compile_flags.txt`) with default `100 ms` debounce (`--debounce-ms`).
  - Resilient error recovery: invalid rule/metadata edits report errors on stderr without exiting the watcher and recover on the next valid save.
  - Output framing: delimited refresh blocks for `text`; one flushed compact JSON/SARIF object per line (NDJSON) on stdout, or atomic temp-file + rename overwrite when `--output <path>` is set.
  - Equivalence gate: automated tests verify that local edits, cross-file signature edits, file add/delete/rename, sanitizer changes, and metadata changes match a cold `octoscanner scan` identically.

### 5. Offline CI and licensing boundary

- **Strictly offline at runtime:** Zero network calls during scanning, rule validation, or watch mode (air-gapped CI compatible).
- **Permissive runtime dependency boundary:** All Rust crates and tree-sitter grammars compiled into `octoscanner` must use permissive OSI licenses (e.g., MIT / Apache-2.0 / BSD / ISC; no GPL/LGPL/AGPL linked into the binary). Semgrep and OpenGrep remain external LGPL-2.1 conformance tools never vendored or copied; copied OSS fixtures stay isolated under `tests/fixtures/` with retained upstream licenses and provenance manifests.
