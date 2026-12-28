# 13: C++ structural matching and project-wide taint (headers, overloads, CHA, templates, constructors)

**What to build:** End-to-end C++ structural matching and **Project-wide analysis** honoring C++'s **Precision tier** (ADR 0002): wrapping `tree-sitter-cpp` (0.23.4) with C's shared bounded preprocessor (analyzing `.h` headers in each including translation unit's language), lowering C++ RAII scope-exit destructors and `try`/`catch`, disambiguating constructor declarations against known project types, resolving declared-type/arity overloads and bounded project CHA virtual calls, summarizing templates generically, and reporting C++20 modules as explicit **Precision-tier gap**s.

**Blocked by:** 12: C project-wide taint, `compile_commands.json`, linkage, and local function pointers

**Status:** ready-for-agent

- [ ] C++ `LanguageAdapter` wraps pinned `tree-sitter-cpp` (0.23.4) privately inside `octo-lang` (handling any grammar-version differences from `tree-sitter-c` 0.24.2 internally), reuses C's bounded preprocessor + `SpanMap` + `compile_commands.json` / `-I` / `-D` pipeline, and analyzes `.h` headers in the language (C vs C++) of each including translation unit.
- [ ] Single-pass lowering builds `NormalizedAst` + `FileSymbols` + `FunctionCfg` modeling C++ namespaces, classes/methods, `try`/`catch`, RAII scope-exit destructors, templates (one generic callable summary per template definition), and `AmbiguousDeclOrCtor` nodes (`Widget w(src);`) resolved against known project class/type names in scope before IL/CFG lowering.
- [ ] C++ `LanguageIndexAdapter` resolves function/method overloads by declared parameter type and arity using lexical scope, namespaces, and `using` declarations (unioning remaining ties as `PolymorphicMayTaint` with **Precision-tier gap** diagnostics; no implicit conversions or ADL) and resolves virtual calls via bounded project class-hierarchy analysis (CHA, honoring `max_polymorphic_targets`).
- [ ] C++20 module syntax (`export module`, `import`) never crashes or silently passes—it emits an explicit **Precision-tier gap** diagnostic.
- [ ] Passes all C++ positive and negative cross-file acceptance scenarios (declared-type overload selection and isolation, virtual override via CHA alongside a safe sibling, header template pass-through, constructor declaration `Widget w(tainted);` feeding a later method sink, C++20 module gap, and paired vulnerable/safe C++ command-injection, SQL-injection, path-traversal, and unsafe format-string/memory-copy cases).
