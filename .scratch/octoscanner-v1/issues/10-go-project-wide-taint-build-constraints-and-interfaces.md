# 10: Go project-wide taint, build constraints, and structural interfaces

**What to build:** Standalone Go **Project-wide analysis** honoring Go's **Precision tier** (ADR 0002): parsing `go.mod`, `go.work`, filename suffixes, and `//go:build` constraints directly as data (never invoking `go`), resolving cross-file and cross-package calls, embedded struct promotion, pointer-receiver mutations, bounded structural interface dispatch, and fire-and-forget `go f(x)` calls while explicitly reporting unmodeled Go concurrency and cgo gaps.

**Blocked by:** 06: Shared interprocedural summary solver and Python cross-file taint; 09: Go structural matching and within-function taint

**Status:** ready-for-agent

- [ ] Go `LanguageIndexAdapter` parses `go.mod` and `go.work` (including `replace` and module paths) directly as data without executing `go`, reporting `MissingBuildMetadata` when absent, and filters active package files for one deterministic target configuration (`--goos`/`--goarch`, defaulting to host with `cgo` off) using filename suffixes (`_GOOS`, `_GOARCH`, `_test`) and `//go:build` expressions while emitting `SkippedScope` diagnostics for inactive platform files.
- [ ] Resolves same-package multi-file calls, cross-package module imports, import aliases, dot-imports, struct/pointer method sets including promoted embedded-field methods, and direct pointer-receiver mutations across files.
- [ ] Resolves project interface calls via bounded structural method-set matching (`PolymorphicMayTaint`, honoring `max_polymorphic_targets`), reporting external interfaces or bound overflow as **Incomplete analysis**.
- [ ] Models `go f(x)` as `FireAndForget` (propagating argument taint into callee sinks and direct side effects while ignoring return values) and emits **Precision-tier gap** diagnostics for channel/shared-memory concurrency and `import "C"` (`C.*`) calls.
- [ ] Passes all Go positive and negative cross-file acceptance scenarios (aliased cross-package call, active vs inactive `_linux`/`_windows` build constraints, structural interface may-taint with safe sibling, promoted embedded method across packages, pointer-receiver mutation, `go worker(tainted)`, `C.run(tainted)` gap, and cross-file sanitization/field sensitivity).
