# Define project-wide taint precision and boundaries

Type: grilling
Status: open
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
