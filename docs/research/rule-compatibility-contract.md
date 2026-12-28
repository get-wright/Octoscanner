# Rule compatibility: pinned evidence and proposed Python profile

## Status and conclusion

The compatibility investigation is complete; the proposed scanner profile still needs the analysis-policy decisions and prototype evidence. The Rust engine in `crates/` came later: [the pattern forms it supports](#pattern-forms-the-rust-engine-supports) are listed below. The other sections record the investigation and proposed profile, and are not by themselves a claim that the scanner supports these rules.

Two independently run reference tools agree on all 24 manually specified findings in the current suite, but **Semgrep reports one additional finding that OpenGrep does not**. The difference concerns the returned value of an `exact: true` sanitizer. Full simultaneous behavior parity is therefore not a useful target even for this small suite.

The user approved OpenGrep's observed sanitizer-result behavior at this specific boundary and explicit `exact` booleans. [The resolved exactness decision](../../.scratch/sast-scanner/issues/10-exactness-semantics.md) and [ADR-0001](../adr/0001-rule-exactness-semantics.md) record the policy. Other proposed profile restrictions still await the relevant analysis-policy and prototype decisions.

## Pinned references

The authoritative pins and engine-specific flags are in [`tests/conformance/reference/baselines.json`](../../tests/conformance/reference/baselines.json):

| Reference | Version | Source commit |
| --- | --- | --- |
| Semgrep CE | 1.178.0 | `2f122b2feb38cc06272b1dde5b482e85eaf3adad` |
| OpenGrep | 1.30.0 | `acf67b45c97c4b63626536605c77064ef536806d` |
| Semgrep documentation | revision, not an engine version | `d17d68715637f3a9a0ff371b6c93acceac9a2fd2` |

Primary release sources: [Semgrep v1.178.0](https://github.com/semgrep/semgrep/releases/tag/v1.178.0) and [OpenGrep v1.30.0](https://github.com/opengrep/opengrep/releases/tag/v1.30.0). These versions were selected from the published releases observed during this investigation, not from an assumption about the installed executable.

Semgrep 1.178.0 was installed into an isolated temporary virtual environment. The existing system Semgrep 1.149.0 was left unchanged. OpenGrep was downloaded from its official release into a temporary directory; its Darwin ARM64 asset SHA-256 matched the release API's published digest, which is retained in the baseline manifest. No binaries are vendored in the repository.

### Reference execution boundaries

- Semgrep uses `--oss-only`, not the proprietary engine.
- OpenGrep uses its ordinary scan mode, without `--taint-intrafile`; project-wide reference behavior is not being tested here.
- Both scan local YAML and independently authored Python source only. Neither fixture module is imported or executed.
- Version checking and Semgrep metrics are disabled; scanner settings and home directories are isolated. OpenGrep 1.30.0 does not accept Semgrep's `--metrics` CLI flag, so flags are tool-specific.
- A virtual-environment executable may dispatch to a `pysemgrep` on PATH. The checker prepends the selected executable's directory and verifies both `--version` and the JSON output version, preventing an unnoticed system-version fallback.
- No scanner license was selected and no reference engine source was copied into the planned Rust implementation.

## Rule schema: proposed prototype profile

This profile narrows the agreed rule vocabulary into something testable. Restrictions and proposed additions below are recommendations, not silently approved product choices.

### Envelope and rule fields

- A local YAML document contains a `rules` sequence of mappings.
- Each rule requires unique string `id`, string `message`, `languages`, and `severity`.
- Initially `languages: [python]` is executable; Go, C, and C++ remain release targets and receive explicit unsupported-language diagnostics until their adapters exist. Their eventual tags are `go`, `c`, and `cpp`.
- Preserve documented severity spellings: `INFO`, `WARNING`, `ERROR`, `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`. Severity affects reporting, not pattern semantics. Only the legacy spellings are exercised in the current executable suite.
- `mode` is omitted/`search` or `taint`. Search requires exactly one positive root formula. Taint uses `pattern-sources`, `pattern-sinks`, and optional `pattern-sanitizers`; require both sources and sinks in this proposed detection-focused profile. The current documentation also describes sinkless taint rules, which are outside this initial profile.
- Permit optional `metadata` as inert, preserved JSON-compatible data. Do not interpret unrecognized metadata as engine options.
- Unknown top-level fields, duplicate YAML keys/IDs, invalid types, and conflicting modes/formulas are configuration failures. Reject the entire configuration before scanning rather than silently dropping a rule.

Primary schema reference: [pinned rule syntax](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/rule-syntax.mdx#schema).

### Formula grammar

Supported vocabulary remains the user-approved subset:

- `pattern`: source-code pattern string.
- `patterns`: nonempty conjunction of positive formulas, inside constraints, exclusions, and focus declarations. At least one positive term is required.
- `pattern-either`: nonempty alternatives of positive formulas, including nested `patterns`/`pattern-either` where well formed.
- `pattern-inside`: code-pattern context constraint in a conjunction.
- `pattern-not`: string exclusion in a conjunction. Nested exclusion objects accepted by current Semgrep are a separately declared pattern form; recommend initially rejecting those objects until demonstrated rather than pretending the string implementation covers them.
- `focus-metavariable`: a single metavariable bound by positive terms. Recommend initially rejecting list-valued focus and multiple focus declarations until their intersection/union semantics have dedicated tests.

A positive standalone root is `pattern`, `patterns`, or `pattern-either`; focus and exclusion are not independent searches. Require focus bindings to be valid on every contributing alternative.

### Formula evaluation

The [pinned evaluation strategy](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/rule-syntax.mdx#patterns-operator-evaluation-strategy) requires:

1. Compute positive structural matches with source ranges and binding environments.
2. Combine positive matches with compatible metavariable bindings and the appropriate range/inside relationships.
3. Filter using negative matches.
4. Apply focus using an existing positive binding's range. [Ranges](#ranges) has the details.

YAML child order does not change this semantic ordering. It only matters among positive patterns whose ranges overlap, see [Ranges](#ranges). The suite intentionally declares a negative before its positive pattern, and focus before the pattern that binds it.

`pattern-not` is not a substitute for a containing exclusion: the suite verifies that a larger negative statement-sequence range does not remove a smaller positive call inside it. That is what `pattern-not-inside` is for.

`pattern-either` unions alternative matches; branch binding environments must remain associated with their matches, not merged into a fictitious global binding. Deduplicate exact duplicate rule/range results for reporting, while preserving distinct matches needed by taint analysis.

### Pattern forms and binding

First prove these Python forms: call/attribute patterns; identifier/expression metavariables; positional and keyword arguments; string/number/boolean/null literals; assignments; expression statements; function context patterns; statement sequences and scoped ellipses. Syntax beyond that list needs an explicit capability declaration and tests rather than accidental acceptance by a raw language parser.

The suite tests metavariables in call arguments, attribute receivers, assignments, and function names/parameters. Names use the documented uppercase/digit/underscore convention following `$`; lowercase metavariables are invalid. Repeated names enforce compatible code bindings within a structural formula. Equality is structural, not raw source-text equality: formatting and comments do not become part of a metavariable's identity.

Ordinary `...` is a pattern construct, not Python's runtime `Ellipsis` value. In argument sequences it matches zero or more arguments. Statement ellipses retain their starting block scope: the references permit entering a descendant block, but not escaping an inner starting block into an enclosing one. Both cases are in the suite. Treating ellipses as unrestricted wildcards would be incorrect.

Primary references: [pinned pattern syntax](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/pattern-syntax.mdx) and its [statement-block limitations](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/pattern-syntax.mdx#ellipses-and-statement-blocks).

## Taint rule semantics

Each source/sink/sanitizer list represents alternatives. Its entries use the same supported formula vocabulary, with separate binding environments for source and sink matching. Sharing `$NAME` between a source and a sink does **not** unify those bindings by default; `independent-taint-bindings` verifies this.

The source parsers in [Semgrep at the pinned commit](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/src/parsing/Parse_rule.ml) and [OpenGrep at the pinned commit](https://github.com/opengrep/opengrep/blob/acf67b45c97c4b63626536605c77064ef536806d/src/parsing/Parse_rule.ml) agree on these defaults:

| Entry | `exact` default | Side-effect default |
| --- | --- | --- |
| Source | `false` | no side effect |
| Sanitizer | `false` | no side effect |
| Sink | `true` | not a source/sanitizer mutation setting |

The approved profile accepts optional boolean `exact` on source/sink/sanitizer entries and freezes these defaults. This is a requirement, not a claim that a Rust engine already implements it. The suite exercises explicit exact sources and sanitizers; nonexact sinks require additional executable cases before claiming coverage.

A nonexact source or sanitizer can apply to subexpressions within its structural match. Consequently, a sanitizer pattern matching `sanitize(sink(data))` may suppress the nested sink by default even though sanitization happens after the call at runtime. This is reference rule semantics, not a statement that the application is actually secure. Authors needing evaluation-order-aware behavior should use explicit exactness where supported.

Focused sinks target a value, not every argument under a call. The focused SQL case reports a tainted query string while accepting a constant SQL template with tainted, separately bound parameters. Parameter binding is safe for that SQL use; it does not globally remove the value's taint.

A returned sanitized value does not mutate the original variable unless the rule declares and the engine supports side effects. The current suite verifies that a discarded ordinary sanitizer result leaves the original tainted. The proposed profile rejects `by-side-effect`, propagators, labels/requires, control-flow taint, and `options` until modeled explicitly.

The references propagate taint through assignments, branch joins, and unknown call arguments to results in the tested cases. The user approved the corresponding conservative call policy and flow-sensitive local control flow in [Select the Python prototype's analysis policy](../../.scratch/sast-scanner/issues/03-prototype-analysis-policy.md); Rust implementation evidence remains pending. Cross-file traversal is a separate release requirement; these local reference results do not validate it.

Primary semantic references: [pinned taint overview](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/data-flow/taint-mode/overview.mdx), [pinned advanced taint guidance](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/data-flow/taint-mode/advanced.mdx), and [pinned metavariable unification](https://github.com/semgrep/semgrep-docs/blob/d17d68715637f3a9a0ff371b6c93acceac9a2fd2/docs/writing-rules/pattern-syntax.mdx#metavariable-unification).

## Verified reference disagreement

Rule: `exact-sanitizer`. Fixture: `sanitizer_exact_result` in [`taint.py`](../../tests/conformance/reference/taint.py).

```python
exact_safe = exact_sanitizer_wrapper(raw_value())
exact_sanitizer_sink(exact_safe)
```

The rule declares `raw_value()` as a source, `exact_sanitizer_wrapper(...)` as an exact sanitizer, and focuses the sink on `exact_safe`.

- The manually authored oracle expects the sanitizer's returned value to be safe for this rule.
- OpenGrep 1.30.0 produces no finding here, agreeing with that oracle.
- Semgrep CE 1.178.0 reports `exact_safe` as tainted. The system Semgrep 1.149.0 also reported the extra finding in an earlier, smaller suite.
- Both current references report the separate nested-sink-before-sanitization example, as expected.

This is a reproduced behavior difference, not a diagnosis of its internal cause or a general claim that one tool has better sanitizer analysis. The oracle is not overwritten to conceal the difference. The Semgrep command deliberately exits 1 on it.

Observed artifacts:

- [OpenGrep current suite](evidence/opengrep-1.30.0-conformance.json): 16 rules, 24 expected and observed findings, no differences.
- [Semgrep current suite](evidence/semgrep-1.178.0-conformance.json): all 24 expected findings plus one additional exact-sanitizer finding.
- [Earlier installed-Semgrep observation](evidence/semgrep-1.149.0-conformance.json): historical 14-rule/20-expected-finding suite; its recorded hashes deliberately refer to that earlier fixture revision, not the current one.

## Diagnostics and unsupported features

[`tests/conformance/invalid/expected.json`](../../tests/conformance/invalid/expected.json) specifies six proposed scanner rejection cases: unsupported operator, unsupported option, unbound focus, malformed pattern, negative-only formula, and duplicate rule ID. These are **future Rust-scanner expectations**, not tests already passing or expectations that the references reject the same configurations.

Diagnostics should identify a rule when available, YAML location, offending key or pattern span, and an actionable explanation. Distinguish a valid but unsupported pattern form from malformed source-pattern syntax. A recovered tree containing errors is not permission to silently accept a malformed rule.

Initially reject regex/conditional metavariable operators, typed/anonymous/ellipsis metavariables, deep-expression patterns, autofix, path filters, version gates, dependency rules, arbitrary engine options, and unsupported taint entry fields. Supporting a neighboring syntax feature must not cause these features to be ignored.

### Semantic compatibility limits

A syntax subset is not full prediction parity. Reference engines also provide import/name normalization, constant propagation, type-related matching, language-specific equivalences, and richer data-flow models. Those behaviors need separately declared capabilities; this investigation does not make them Rust-scanner requirements by implication. Of these, the Rust engine provides import/name normalization, described in [Matching library names through imports](import-name-matching.md). Existing YAML within the declared profile should not need rewriting, while deviations in matching/analysis must remain documented and observable.

## Pattern forms the Rust engine supports

This section describes the engine as built; the text above records the earlier investigation. A form listed as supported has hand-listed expectations, checked against Semgrep 1.178.0 and including lines that must not match, in [`matcher_differential.rs`](../../crates/octo-cli/tests/matcher_differential.rs). Rejections are tested in [`validate_rules.rs`](../../crates/octo-cli/tests/validate_rules.rs) and [`compile_rules.rs`](../../crates/octo-match/tests/compile_rules.rs). A form not listed here is not a declared capability.

### Supported

All languages:

- `pattern`, `patterns`, `pattern-either`, `pattern-inside`, `pattern-not`, `pattern-not-inside`, `metavariable-regex`, and one `focus-metavariable`. `pattern-inside` may also stand under `pattern-either`, and alone in a `patterns`.
- `fix` and `fix-regex` are checked and otherwise ignored: no code is changed, and the report says for how many rules.
- Metavariables, including inside a string literal (`"$X"`) and, in Python, as a literal segment of an f-string (`f"$X{...}..."`), where `"$X"` also stands for each literal segment of an f-string; `...` in argument, parameter and statement sequences and in containers. A block that contains `...` leaves its end open, and a `$S` statement stands for any statement.
- `...` after an operator, as in `"..." + ...`, stands for all further operands: in `a + b + c`, `a + ...` matches the whole. A taint sink that matches a chain at several links is one sink, the longest match. In C and C++, a pattern that starts with `... +` matches nothing.
- Names are matched through imports: `subprocess.run(...)` matches `run(x)` after `from subprocess import run`, in every operator, for imports of Python, Go and C++ that rename a name, take it from a module, or take everything. A sanitizer, `pattern-not` or `pattern-not-inside` applies only where the name cannot be the project's own instead. A metavariable for the module, as in `$X.run(...)`, binds the module's name. What is still missed is listed in [Matching library names through imports](import-name-matching.md).
- A pattern that is one name, literal or metavariable (`argv`, `"a"`, `$X`) matches only where the code stands for a value. It matches where the code is read, and where an assignment or a declaration gives it one, as in `T x(argv);` in a C++ function and in `if (T *t = argv)`, also in an annotation, a base class, a default or a decorator of Python.
- Such a pattern does not match a member name (`c.argv`, `T{argv: 1}`, `: argv(1)` in C++), a parameter, a keyword name, the name of a function, class, type, namespace, macro or enum constant, a type in a declaration or cast, a Go embedded field, a declaration without a value, anything in an import or a label, the name in Python's `except E as argv`, a name alone in a C++ `requires` clause, or the name that a preprocessor line defines or tests. In Go the written type of a literal decides its keys: under a map, a slice or an array, nested ones too, a key is a value; under a named type it is a member, also where that type is a map or an array (`type M map[string]int`), unless the type is of another package and the key is lower case, as no field of it can be.
- Only what is common and certain is told apart, and everything else counts as a value: the names in Python's `case` patterns and type parameters, and in `type a = int`; asm symbols, concepts, `using` declarations, lambda captures, K&R parameter lists and linkage names in C and C++; and most names where the C or C++ parser cannot place the code.
- A name inside a longer pattern matches wherever it stands, as `argv` in `f(argv)` and `$X.argv`.
- Where Semgrep and OpenGrep agree that a place is matched we match it too, as with the name of a bit field, but for two places that both report and we do not: a Go embedded field, and a key under a named type that is not written at its braces (`[]T{{argv: 1}}`, `map[string]M{"a": {argv: 1}}`). Where only one of them reports a place (a loop, `with` or comprehension target, a Go range target, `case argv:` in Go and C) we report it.
- A bare expression in a statement sequence also matches inside simple statements, as far as Semgrep searches them; returned and declared values are searched throughout.

Python:

- Calls (keyword arguments in any order, nothing left over without a last `...`), attributes, `...` as callee or receiver, literals, f-strings, lists, tuples, sets, dicts, comprehensions (`[...]` and `{...}` also match them), classes, imports.
- Assignments including annotated ones; `def` and `lambda` with parameters matched by name, annotation, default and `*`/`**`; decorators of functions and classes (`@x` is `@x()`; those of the rule are among those of the code, in any order); `return`, `raise`.
- `if`/`elif`/`else`, `for`, `while`, `with`, `try`/`except`/`else`/`finally`, `match`/`case` (guards are ignored, as Semgrep does; OpenGrep honours them).

Go:

- Calls, composite literals and `K: V` elements, imports, function literals.
- Functions and methods (a receiver is not a parameter), grouped parameters, result lists, and each line of a grouped `var`, `const` or `type` declaration.
- `if` and `switch` with initializers, `for` in all its header forms, `case` and `select` clauses, `:=` as distinct from `=`, labelled jumps, `return`.

C and C++:

- Functions, parameters, declarations and prototypes, compared by declared type: pointers, references, arrays, and the qualifiers the rule writes. `$X = v` also matches an initializer, binding the declared name.
- Calls, assignments, `if`, loops, range `for`, `return`, and `switch` patterns whose cases, without `...`, are among the code's cases in any order. A product or reference expression may be written without `;`.
- C++: lambdas, `new`, `throw`, `catch (...)`, trailing return types, and template names such as `static_cast<$T>($X)` with one metavariable or concrete arguments per list.

### Ranges

Every match has one range of code. How the entries of a `patterns` combine, as Semgrep 1.178.0 and OpenGrep 2.2.0 do:

1. Two positive patterns match when one range lies inside the other, or both are the same. The smaller range is reported.
2. A metavariable in both has to stand for the same code. The result has the metavariables of both.
3. Three or more are combined from last to first: the last two, then their smaller range with the pattern before them, and so on. `pattern-inside` comes after all of them, wherever it is written. So the smallest range is reported, and two that lie side by side inside a third do not match. The order in the rule only matters where two ranges overlap and neither lies inside the other: for `start()`, `probe()`, `end()`, the patterns `start()` + `probe()`, `probe()` + `end()` and `probe()` match in this order, but not with `probe()` first. The [Semgrep documentation](https://semgrep.dev/docs/writing-rules/rule-syntax) says that the order never matters, but both versions were measured to behave as described here.
4. Each small match inside a large one is reported, and once however many large ones are around it.
5. Each alternative of a `pattern-either` counts on its own.
6. `pattern-inside` has to lie around the range that is left, or be the same. It is the range itself only where nothing else has to match: alone in a `patterns`, or as an alternative without a `pattern` beside it. Several of them combine like patterns do. A `patterns` or an alternative that has only `pattern-inside` lies around the others in the same way, unless a focus inside gives it a range of its own. Where an entry can have matches of both kinds, those of `pattern-inside` and those with a range of their own, its first match decides whether it is combined with the patterns or after them.
7. `pattern-not` removes a match only when it has the same range, so it does not see the larger patterns. `pattern-not-inside` removes it when it has the same range or lies around it. Both compare the metavariables that the match has, and look at the range before the focus of their own `patterns` is applied.
8. `focus-metavariable` leaves the smaller of the range and the code of the metavariable, and nothing where they lie apart. It is applied last. Of a `patterns` inside another one, the outer one sees only the range that is left.
9. The range of a source, sink or sanitizer is found in the same way.
10. A sink whose range is a value stands for that value, not for the call that reads it: `$Y` in `sink($X, $Y)` given by `pattern-inside` and `pattern: $Y` is the second argument, also where it is itself a call. Every use of that expression inside the sink is a sink of its own. A call pattern such as `sink(...)` stands for the call, and its arguments are checked.
11. An element is not tainted by its index: in `y = t[i]`, `y` is clean where only `i` is tainted, and so is a later `sink(1, y)`. A sink that is a value, or that a rule focuses on, also checks every index written inside it, also in the arguments of a call inside it, unless a sanitizer of the same rule cleans the index. An index in a condition inside the sink, as in `1 if t[i] else 2`, is not checked. So `sink(1, t[i])` and `sink(1, f(2, t[i]))` are reported for the `$Y` of item 10. A call pattern such as `sink(...)` does not look at indexes, and neither do the bounds of a slice count as one.

The first match of point 6 only matters where ranges overlap. It is the first one that is left: exclusions, the combination itself and a focus inside the entry can remove others before it. The matches are in this order:

- Those of one pattern from the end of the file to its start, and the longer first of those that start together.
- Those of a `pattern-either` alternative by alternative.
- Those of a combination first where the match of the later entry lies in that of the earlier one, then the other way round. Each part follows the matches of the later entry, then those of the earlier one.

The first item was measured in both versions. The others are written like this in the [source of OpenGrep](https://github.com/opengrep/opengrep/blob/main/src/engine/Match_search_mode.ml), and were measured in both versions too.

Examples are in [`ranges.txt`](../../tests/coverage/python/ranges.txt), with known gaps: a decorator is not part of the range of its function or class, `...` in a class body reaches into methods, a metavariable alone (`pattern: $X`) also matches whole statements, and a metavariable alone is combined where it is written, while both tools combine it after all other entries.

### Conditions on the text of a metavariable

`metavariable-regex` keeps a match if the text of the metavariable matches the expression, measured with Semgrep 1.178.0 and OpenGrep 2.2.0:

1. The expression has to match from the start of the text, with all its alternatives, but not up to the end.
2. The text is the code as it is written: a string has its prefix and quotes, and a name is not replaced by its value. A metavariable inside quotes (`"$X"`) has the content of the string, for Python with `\n`, `\t`, `\r`, `\\` and escaped quotes resolved. A literal segment of an f-string is as it is written, also under `"$X"`.
3. A name that stands for an imported module matches as it is written and as the module: `o` in `import os as o` as `o` and as `os`. For `$M.run(...)` and an imported `run`, `$M` has the name of the module.
4. Conditions are applied after the exclusions and before the focus. A metavariable that no positive pattern binds never matches, which is no error.
5. Expressions are those of PCRE2, although the [documentation](https://semgrep.dev/docs/writing-rules/rule-syntax) also names Python's `re`. Letters outside ASCII are one character each, but `\w`, `\d`, `\s` and `\b` only know ASCII. `$` also matches before a line break at the end.

They run in the `regex` crate, which needs no exponential time, with [limits](../../crates/octo-core/src/limits.rs) on length, size and memory. What it reads differently is translated or refused. A `(?!...)` is possible once, at the start.

### Rejected when rules are compiled

`E_UNSUPPORTED_OPERATOR`:

- `pattern-not` and `pattern-not-inside` with formulas in them instead of a pattern, `metavariable-comparison`, `pattern-regex`, `pattern-not-regex`, a list-valued focus, and regex strings (`"=~/.../"`).
- One metavariable used both as string content and as code where the two bind together.
- In `metavariable-regex`; the error names the part, its place and, where the part is possible elsewhere, the reason:
  - look-around other than one `(?!...)` at the start, for which `(?i)^(?!a)b` is too late, and `|` after it outside a group;
  - back references, named groups, possessive and atomic groups, and flags other than `i` and `s`, which can be written as `(?i)`, `(?is)` or `(?s:...)` but not switched off;
  - inside `[...]`: `[`, set operators, a set such as `\d` as the end of a range, and `\w` or `\W` together with `(?i)`;
  - `{` that is not a quantifier, a quantifier after another, and `$` before anything else;
  - escapes other than `\d \w \s` with their opposites, `\b \n \r \t \f \x41 \x{e4}` and punctuation;
  - an expression over the limits: `.{200}` is accepted, `.{500}` is not.
- `...` alone, a braced block alone, and an empty statement.
- A C++ template argument list with `...`, or with a metavariable among several arguments, or with a metavariable that the pattern also uses elsewhere.

`E_PATTERN_PARSE`:

- Text the language parser rejects, including these forms, some of which Semgrep accepts: `<... ...>`; Go type declarations, `switch $X { ... }`, `select { ... }` and function literals with an unparenthesized result; `...` inside a `case` of a C or C++ `switch`, `{...}` initializers, compound literals and `enum` bodies.
- `...` as lambda parameters, a case pattern, the members of an aggregate type, or a Go function name.
- `$_`, `$_NAME` and `$...NAME` in code. As a string, `$_` and `$_NAME` anywhere, and `$...NAME` as a whole f-string or a literal segment of one; in other strings `$...NAME` is plain text, as for both tools.

`E_FOCUS_UNBOUND` covers a focus on a metavariable that a positive term does not bind, C++ template arguments included. A formula instead of a pattern in `pattern-inside` is `E_RULE_SHAPE`. So is `constant-propagation` in a `metavariable-regex`. `E_RULE_SHAPE`, `E_DUPLICATE_RULE_ID` and `E_UNSUPPORTED_OPTION` are as described above.

### Known limits

- A plain `def` rule also matches `async def`.
- Names are not followed through variables (`h = subprocess.run; h(x)`), C++ `typedef` and `using T = ...`, or C++ template arguments. A name from an `import *` of an unknown module matches only a rule that writes it out.
- `from a import c` does not match `from a.b import c`, and `a.x = $V` does not match `x = v` after `from a import x`; Semgrep reports both.
- Constants are not propagated.
- A `with` rule with two items does not match two nested `with` statements.
- `metavariable-regex`, the text of a metavariable:
  - For an imported name, `$M` in `$M.run(...)` only has the name of the module (`a.b`). Both tools also compare the word at the use (`run`), and for a dotted module only that.
  - Python: a name that another file of the project imports under a new name (`import math as module` there, `from names import module` here) is followed where the pattern writes a name, as in `use(math)` or `$M.sqrt(...)`. A condition on a metavariable alone, `use($X)` with `^math$`, does not ask for that and misses `use(module)`. Neither tool follows names into other files.
  - C and C++: `$T` in `$T $V = $X` or in a parameter has the type without `*`, `&` and `const` (`char` for `const char *p`), so a condition such as `char \*` never matches there. A focus on `$T` reports the same part.
  - Python: a generator as the only argument has its parentheses (`(x for x in y)` in `any(x for x in y)`). `\a`, `\b`, `\f`, `\v` and escapes by number (`\x41`) in a string are not resolved; Semgrep does not resolve `\x41` either.
  - C++: `"$X"` also has the content of `R"(raw)"`, which neither tool matches.
- `metavariable-regex`: a rule can load whose expression both tools refuse, such as `[\w-.]` or `\b{2}`. `\x` without digits is the null character (`NUL`, U+0000), as in Semgrep; OpenGrep finds nothing with it. A match against one long text is not interrupted by `--file-timeout`: `[ab]*a[ab]{2400}z` takes 37 seconds on a string of 1.9 MB.
- C, C++ and Go: a value inside a cast is not looked at without the cast, so `free($X)` with a condition on the name of `$X` misses `free((void *)password)`, and `f($X)` misses `f([]byte(password))`.
- Go: `f($X)` misses a call with type arguments, `f[int](1)`; both tools report it.
- C and C++: a sink with `metavariable-regex` or `pattern-not-inside`, or with `pattern-inside` under `pattern-either`, is not found where the function is called through a pointer, and nothing is reported about that call.
- Go: `return $X` does not match a return of several values.
- Go: the pairs of a line with several names and several values, `var a, b = f(), g()`, are not matched one by one, as both tools do: a match is the whole line, so a source or a sanitizer of one pair would act on the other. A rule that names two variables matches the line, and so does a `var` rule whose value is a metavariable or `...`, as `var $X = $V`. A `var` rule also matches a `const`, as in the tools.
- Go: two statements of one `var ( )` group are not matched as a sequence, and a match that starts in a group is reported on the line of the group.
- Go: a sequence that starts with an assignment, `$X = load()` and `...`, does not start in a package-level `var a = load()`; both tools report it there. With `var` in the rule it does.
- Go: names are compared as text. After `var a = load()`, a `pattern-not-inside` also excludes an inner block that declares its own `a`.
- Python: an expression after `...` is not found inside `[*sink(x)]` or `*sink(x),`.
- A focus on `"$X"` reports the whole literal; Semgrep reports its content.
- The engine matches where Semgrep reports nothing for named casts to a primitive type (`static_cast<int>($X)`; Semgrep does match a template call such as `foo<int>($X)`), reference-to-pointer rules (`$T *&$F`) and `switch ($X) { ... }`.
- Python: a subscript inside an annotation is not searched, so `List[$T]` does not match `def f(a: List[int])`.
- Python: `$X[:$N]` also matches `a[n:]`, and `yield $X` also matches `yield from a`.
- Python: a tuple written without parentheses as the whole pattern (`1, 2`, `$A, $B`) matches nothing, `print $X` does not match `print(x)`, and `print($X)` does not match the statement `print x`.
- Go: a rule's struct fields are found among those of the struct in any order. A field with several names, `a, b string`, matches a line with as many names in that order, and two fields of a rule need two lines: `$F int` and `$G int` do not both match `x, y int`. Both tools match the names one by one. A struct or an import block has one finding; the tools report each field or entry.
- Go: the entries of an `import ( )` rule stand next to each other in one declaration. `...` between them is read over, as in the tools. `type $T struct { ... }` written on one line needs a newline after it.
- Python: the literal segments of an f-string are not always the ones that both tools see. Strings written one after another are one string, and `$A` in `f"$A{...}..."` stands for any of the literal segments in a row, so the pattern matches all of `("SELECT " f"FROM {x}")`, at its first line; both tools match the f-string in it on its own, at its own line. `{{` stays part of its segment, a string in a placeholder (`{'a'}`) is not a segment, and `{x:>4}` and `{x=}` add none. So `f"$A{...}"` matches `"SELECT " f"{x}"` and `f"{{}} {x}"`, where Semgrep reports neither, and a `pattern-not` or sanitizer of that form removes them.
- C and C++: a call written with `;` also matches where it is part of an expression, as in `if (f(x))`.
- C++: `$T $P` misses a parameter with a default value, which therefore cannot be a taint source either.
- C++: the first metavariable of a qualified name stands for one or more parts, so `$A::$B::$C(...)` also matches `a::b::c::d(x)`. For `$O::$F(...)` that is what both tools do.
- C++: `throw $X;` does not match a bare `throw;`, which Semgrep reports; write `throw;` as well.
- C and C++: taint does not pass through `sizeof`, `alignof` or `offsetof`, and a source or sink inside the operand is ignored, because the operand is not evaluated. The same holds in C for the controlling expression of `_Generic`, and in C++ for `noexcept` and for `typeid` of a pointer or built-in type. `sizeof(int[n])` depends on `n`. The size of a variable declared as `int a[n]` also does, and its operand is evaluated, but the engine follows neither.
- Go: taint does not pass through `unsafe.Sizeof`, `unsafe.Alignof` or `unsafe.Offsetof`, under any name the package is imported by, except with a dot import.
- C and C++: a library function that writes a complete string (`strcpy`, `sprintf`, `fgets`) removes the old taint of a buffer only when its argument is an array, or a local pointer or parameter that nothing before the call can have moved. Through a field, a global, a cast, an offset or a pointer that may have moved, it adds the new taint and keeps the old. This reports a buffer that was in fact overwritten, but does not lose the part before the pointer.
- C and C++: a statement sequence does not reach a statement nested without braces (the body of an unbraced `if`, `else` or loop), in a bare block, or in a `switch` case written without braces, and a sequence inside such a case does not match.
- C and C++: `int $V;` misses struct and class members.
- C and C++: a focus on a function-pointer parameter spans the whole declarator; Semgrep reports the name.

## Licensing and reuse

Pinned [Semgrep license](https://github.com/semgrep/semgrep/blob/2f122b2feb38cc06272b1dde5b482e85eaf3adad/LICENSE) and [OpenGrep license](https://github.com/opengrep/opengrep/blob/acf67b45c97c4b63626536605c77064ef536806d/LICENSE) identify LGPL-2.1. The CLI license paths inspected refer to the repository license. This is repository-level evidence, not a complete audit of every bundled dependency or legal advice.

Use these engines as externally installed reference tools. Their code, upstream engine tests, proprietary engine, and registry rule packs are not vendored or translated into the scanner. Current YAML and Python conformance fixtures were independently authored for this investigation, not copied from upstream tests. The project has not selected a license for its own code.

Real OSS excerpts remain separate, with upstream license retention and provenance specified in [Python OSS corpus research](python-oss-test-corpus.md). Reusing a rules repository requires checking its own license rather than assuming the engine's license applies.

## Reproduction and remaining work

The [suite README](../../tests/conformance/reference/README.md) documents exact check commands and exit codes. The checker uses only the Python standard library, rejects incorrect reference versions and scan errors, verifies that every fixture was scanned, compares complete finding sets and byte spans, and never rewrites its oracle.

Remaining decisions/evidence are explicitly assigned:

- Exactness and local analysis policies are approved; other proposed profile restrictions still need explicit prototype-scope/spec approval.
- Demonstrate pattern lowering and supported forms on tree-sitter: parser-foundation research and runnable prototype.
- [The offline OSS corpus](../../tests/fixtures/python/oss/README.md) now retains a real HTML encoder and explicitly derived reassignment case; both references match its seven findings. Rust traces and completeness reporting remain prototype work.
- Validate nonexact sinks, additional normalization, list focus, nested exclusions, and advanced taint options before claiming them supported.
- Establish project-wide semantics and later language conformance independently; the present evidence is Python and within-function only.
