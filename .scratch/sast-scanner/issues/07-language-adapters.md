# Investigate Go and C/C++ analysis prerequisites

Type: research
Status: open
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
