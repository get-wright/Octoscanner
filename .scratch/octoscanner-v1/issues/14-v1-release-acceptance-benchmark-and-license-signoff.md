# 14: Full v1 release acceptance, benchmark, SARIF, and offline OSI-license sign-off

**What to build:** Final release-readiness verification suite proving that `octoscanner` satisfies every correctness, performance, watch-equivalence, determinism, SARIF 2.1.0, offline-CI, and OSI-licensing contract across all four languages (Python, Go, C, and C++).

**Blocked by:** 03: SARIF 2.1.0 reporting, resource limits, and graceful signal cancellation; 05: Compiled matcher optimization and cold-batch throughput gate; 08: `octoscanner watch` CLI and OSI-permissive OS file watcher; 10: Go project-wide taint, build constraints, and structural interfaces; 13: C++ structural matching and project-wide taint (headers, overloads, CHA, templates, constructors)

**Status:** ready-for-agent

- [ ] Full correctness acceptance matrix passes 100%: pinned Semgrep/OpenGrep supported-subset conformance suite (honoring ADR 0001), 6/6 fail-closed invalid-config rejections, pinned Python OSS regression corpus, all 16+ positive and negative cross-file precision-tier scenarios across Python, Go, C, and C++, and paired vulnerable/safe cases across all four v1 core vulnerability classes (command injection, SQL injection, path traversal, and unsafe C/C++ format-string/memory-copy sinks plus HTML-escape context isolation).
- [ ] Multi-language watch-vs-batch equivalence tests pass across Python, Go, C, and C++ (including Go `go.mod`/build-tag edits, C/C++ header `#define` and `compile_commands.json` edits, file additions shadowing imports/headers, atomic renames, and forced heavy-cache eviction).
- [ ] Equal-resource performance benchmarks pass all v1 budgets: Django-scale cold batch ≤ 1.0× pinned Semgrep median wall time (single-worker and multi-worker) with peak RSS ≤ 1 GiB, and watch-mode p95 latency ≤ 250 ms for local single-file edits and ≤ 1.5 s for cross-file signature/import edits.
- [ ] Determinism and CI output checks pass across all four languages: `--jobs 1` vs `--jobs N` byte-for-byte identical JSON `1.0` and OASIS SARIF 2.1.0 (validated against the SARIF 2.1.0 schema), verified ADR 0003 exit codes (`0`/`1`/`2`/`3` + `--strict-complete`), clean signal cancellation, and strictly air-gapped offline execution (zero network calls).
- [ ] Automated `cargo deny` (or full transitive dependency license audit) passes with zero copyleft (`GPL`/`LGPL`/`AGPL`) and zero `CC0-1.0` runtime dependencies, and all copied OSS fixture licenses and provenance manifests remain intact.
