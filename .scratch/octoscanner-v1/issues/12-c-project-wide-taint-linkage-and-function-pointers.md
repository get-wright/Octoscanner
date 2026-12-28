# 12: C project-wide taint, `compile_commands.json`, linkage, and local function pointers

**What to build:** Standalone C **Project-wide analysis** honoring C's **Precision tier** (ADR 0002): ingesting optional `compile_commands.json` / `compile_flags.txt` and `-I`/`-D` CLI overrides without invoking a compiler, isolating `static` internal linkage per translation unit, linking external definitions across translation units, analyzing unknown `#ifdef` branches conservatively, and resolving locally tracked direct and struct-field function-pointer calls across files.

**Blocked by:** 06: Shared interprocedural summary solver and Python cross-file taint; 11: C structural matching, bounded preprocessor with `OriginSpan`, and within-function taint

**Status:** ready-for-agent

- [ ] C `LanguageIndexAdapter` reads optional `compile_commands.json` (`--compile-commands`) and `compile_flags.txt` directly as data alongside repeatable `-I`/`--include-dir` and `-D`/`--define` flags, falling back to project roots + empty defines with a `MissingBuildMetadata` diagnostic when absent (never invoking a compiler or external preprocessor).
- [ ] Respects C linkage rules across translation units: `static` functions resolve strictly within their own translation unit, external definitions match header declarations across `.c` files, and duplicate external definitions across multi-binary repositories are flagged as ambiguous rather than silently picking one.
- [ ] Unknown `#ifdef`/`#if` conditions analyze both branches conservatively (`PolymorphicMayTaint`) while emitting a site-deduplicated branch-ambiguity **Precision-tier gap** diagnostic.
- [ ] Resolves locally tracked direct function-pointer and struct-field function-pointer registrations (`o.exec = helper; o.exec(tainted)`) to cross-file callees, while opaque indirect callbacks resolve to `Unresolved` with a **Precision-tier gap** diagnostic.
- [ ] Passes all C positive and negative cross-file acceptance scenarios (header declaration matched to external definition in another `.c` file, macro-wrapped sink across files, active `#ifdef` branch, struct function-pointer call, `static` linkage isolation between two `.c` files, opaque callback gap, and cross-file field/sanitizer negatives).
