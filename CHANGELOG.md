# Changelog

## 0.1.0

The first release.

### What it does

- **Languages:** Python, Go, C and C++.
- **Rules** in the Semgrep format: `pattern`, `patterns`, `pattern-either`, `pattern-inside`,
  `pattern-not`, `pattern-not-inside`, `metavariable-regex`, `focus-metavariable`, and taint rules
  with sources, sinks and sanitizers.
- **Taint** is followed through functions and files of the whole project, and each finding has a
  trace.
- **`scan`** reads a project once, **`watch`** reports again after every change, and
  **`validate-rules`** checks rules.
- **Reports** as text, JSON or SARIF 2.1.0. They name what was not analysed, and exit code 3 keeps
  an incomplete scan without findings apart from a clean one.
- **Limits** on the time for a file and on the memory for a function. One difficult function ends
  early with a note in the report, and the rest of the scan goes on.
- **No network access.**

### What it does not do yet

- **Rules** with `pattern-regex`, `pattern-not-regex`, `metavariable-comparison`,
  `metavariable-pattern`, `options`, `<... ...>`, `$...ARGS`, typed metavariables, propagators or
  labels are refused with exit code 2.
- **Libraries:** how data passes through a library is known for a small built-in set only. Describing
  others in a file is planned (#18).
- **State that functions share,** such as globals and objects kept in fields, is followed only in
  part (#36, #47, #48).
- **C++ classes** are the weakest part, among them calls of virtual methods (#38) and inherited
  fields (#33).
- **`watch`** is slow on large Go, C and C++ projects: with taint rules and 12 cores, about 5 seconds
  after an edit in Prometheus and 12 in Redis (#135).

The known gaps are listed under #20. The exact forms that a pattern may have are in the
[contract for rules](docs/research/rule-compatibility-contract.md), and the
[guide for CI jobs](docs/ci-guide.md) has the memory to plan.
