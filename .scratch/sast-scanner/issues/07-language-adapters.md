# Investigate Go and C/C++ analysis prerequisites

Type: research
Status: resolved
Claimed by: none
Blocked by: none

## Question

Which project information and semantic normalization does each language need beyond tree-sitter parsing for useful cross-file analysis?

## Resolution evidence

- Investigate Python imports, Go package/module/build constraints, and C/C++ translation units, headers, compile commands, macro expansion, and conditional compilation.
- Identify what tree-sitter grammars preserve versus what requires project indexing, compilation metadata, or additional semantic adapters.
- Cite official language/build-system and grammar sources. Compare compiler-free and compiler-assisted alternatives where they change accuracy or setup requirements.
- Propose small language-specific cross-file benchmark scenarios with explainable expected flows and limitations.
- Surface required human decisions for the project-wide taint ticket; do not silently decide that tree-sitter alone resolves symbols or preprocessing.

## Answer

[Language analysis prerequisites beyond tree-sitter parsing](../../../docs/research/language-analysis-prerequisites.md) answers the question for Python, Go, C, and C++ from primary sources retrieved on 2026-10-04 and from parser probes at the pinned grammar versions.

No language resolves a cross-file callee from its per-file tree. Python needs the source roots on `sys.path` and bindings that statements can change at run time. Go needs the module graph, the build configuration, and static types. C and C++ need the preprocessed token stream and per-translation-unit build flags, and C++ also needs types for overloads, templates, and virtual dispatch.

The C and C++ grammars can return a tree with no error node that misdescribes the program. A function-defining macro parses as a function whose return type is the macro name, and `Widget w(src);` parses as a function declaration. A recovery-free parse is therefore not evidence of a faithful tree for those two languages.

The note proposes 16 benchmark scenarios and lists 18 open decisions for [the project-wide taint ticket](06-project-wide-taint.md). It picks no answers. Its "Unverified claims" section lists what no primary source confirmed, including Go toolchain network behavior and libclang practicality from Rust.
