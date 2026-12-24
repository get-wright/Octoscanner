# Readable Rust, and which functions carry too much cognitive load

Code: 360764a (`develop`, 24 December 2026). Paths are below `crates/`. Line numbers are for that commit.
**[M]** = measured or reproduced. **[I]** = inferred from reading the code, not reproduced.
The scripts and the SonarQube server used here were temporary and are not in the repository.

## 1. Short answer

- **Clean Rust, from the sources that own the advice:** keep one place for each decision, give each function one task, keep the main path flat with `let ... else` and early returns, match exhaustively on your own enums, and replace `bool` arguments with named types. The code already does most of this. It breaks the first two rules in its largest functions.
- **Cognitive load [M]:** SonarQube's rule S3776 allows 15 per function. 199 of 1,346 production functions (15 %) are above it. The median is 2. The load is concentrated: 21 functions are above 100, and one, `WorkspaceEngine::run_revision_once`, has 691 in 1,606 lines.
- **Do not work through the 199.** About half of the 20 highest are flat or well-staged code that reads acceptably. The ones worth changing are those where **the same decision is written two or three times**. One such pair already gives a wrong result today (section 7, pair 1).
- **Order:** first the two C++20 text scanners in `c_lower.rs`, which no open branch changes. After `fix/import-names`: one shared function for the C and C++ taint view, then the stages of `run_revision_once` and `run_scan_with_cfg_threshold`. After `fix/captured-variables`: `transfer_instr` and the C++ call resolver.
- **Lint:** run plain Clippy with `-D warnings`; it passes today [M]. Then add `excessive_nesting` with threshold 8, which needs 11 `#[expect]` attributes. Do not use Clippy's `cognitive_complexity`: its own documentation says that it does not measure what its name says.

## 2. What the sources recommend, and what this code does

Only advice that decides something in this code base is listed. Where a source only gives an opinion, the list after the table says so.

| Advice | Source | This code |
| --- | --- | --- |
| Avoid duplicated logic and duplicated sources of truth: "trying to keep data in sync between two different places is a code smell" | [rustc dev guide, conventions][rustc] | **Follows:** `octo-match/src/semantics.rs` holds the matching rules for both matchers, "so both decide them the same way". **Does not:** the nine pairs of section 7 |
| One task per function. More responsibilities make it "more difficult to reason about, harder to test, and harder to change" | [The Book, 12.3][book12] | **Follows:** `octo-match/src/semantics.rs`, 119 functions, highest value 22. **Does not:** `run_revision_once` parses, matches, caches, indexes and solves for four languages |
| Group variables that belong together in a struct, because many variables in scope are hard to track | [The Book, 12.3][book12]; Clippy [`too_many_arguments`][conf] (on by default, limit 7); [rust-analyzer, "Context Parameters"][ra] | **Follows:** `GoResolver` (`go_index.rs:2467`), `InterprocRunCtx` (`scan.rs:2518`). **Does not:** 16 functions take more than 7 arguments, up to 12; `solve_c_family_taint` takes 10 |
| Stay on the "happy path" with `let ... else`; use early returns to "reduce cognitive stack usage" | [The Book, 6.3][book6]; [rust-analyzer, "Early Returns"][ra]; Clippy `manual_let_else` (pedantic) | **Follows** almost everywhere, for example `check_instr_sinks` (`interproc.rs:3831`). **Does not:** the `Some(mut frame)` arms of `process_source` (`c_preproc.rs:526`), where the error case is the `else` about 70 lines below |
| Prefer an exhaustive `match`, unless a new variant would very likely want the `_` arm | [rustc dev guide][rustc] | **Follows:** matches over `LanguageId` and `IlInstrKind`. **Does not:** `align` (`semantics.rs:325`) ends in `_ => Shape::Exact`, so a new node kind is compared exactly without anyone deciding it |
| A match arm with a guard that fails falls through to the next arm, so order matters | [Reference, match guards][refmatch] | Relevant to `align`: 43 arms, 28 guards. The lowering tables (`classify_kind` and its siblings) have at most two guards and are safe to scan |
| Arguments should say what they mean, not `bool` or `Option` | [API Guidelines, C-CUSTOM-TYPE][apitypes]; [rust-analyzer, "Prefer Separate Functions Over Parameters"][ra] | **Follows:** `LostTaint::FoundBySolve` (`scan.rs:2752`). **Does not:** `load_py_files(..., true)` and `(..., false)` (`engine.rs:2934`, `3518`) |
| Return `Result` for expected failures; keep error handling in one place | [The Book, 9.3][book9] and [12.3][book12] | **Follows:** unreadable or unmodelled code becomes an `IncompleteCode`, not a panic. **Does not:** `run_scan_with_cfg_threshold` prints and returns exit codes from many places; the same "cancelled" message is written 7 times in `scan.rs` and 8 times in `watch.rs` |
| Error types should implement `std::error::Error` | [API Guidelines, C-GOOD-ERR][apierr] | `WorkspaceSource::read_file` returns `Result<_, String>`. The guideline is for the public API of a library. These crates are not published, so there is no need to act |
| Comments say why, not what. Write them as sentences | [rustc dev guide][rustc]; [rust-analyzer, "Documentation"][ra] | **Follows** well, for example the note on parameter spans in `bind.rs`. Some comments only name the next block (`// Line comment.`) |
| Prefer iterators when they remove mutable state; the reader sees the goal and not the bookkeeping | [The Book, 13.3][book13] | Mixed, and rightly so. See the disagreement below |
| Keep word order and names consistent | [API Guidelines, C-WORD-ORDER][apinames] | **Follows** in general (`build_*_program_model_from_summaries`). **Does not:** `is_fn_ptr_declarator` and `is_fn_ptr_declarator_node` are near copies in two files |
| Move large modules into their own file | [The Book, 7.5][book7], without a number. rustc's own check fails above 3,000 lines that are not comments, with a per-file exception ([tidy, `style.rs`][tidy]) | Three files are above that line: `interproc.rs` (4,310 such lines), `engine.rs` (4,094), `scan.rs` (3,006) |
| Avoid rightward drift; readability comes before all other goals | [Style Guide, principles][style] | rustfmt does the layout. It cannot remove nesting: `transfer_instr` goes 9 levels deep |

### Where the sources disagree

- **Splitting functions.** Clippy's `too_many_lines` and the Book say to split. rust-analyzer says "avoid creating single-use helper functions" and prefers a block, because single-use functions gain and lose parameters all the time. It makes an exception for code that needs `return` or `?`. Both sides agree when the helper has **more than one caller**, or is a stage with a clear input and output. This note recommends only those two kinds.
- **Iterators or loops.** The Book says that most Rust programmers prefer iterators. rust-analyzer warns against bending code into combinators and says that its rule "boils down mostly to taste". For solver loops that must stop early or count a budget, a loop is the natural form.
- **`if let ... else`.** rust-analyzer prefers `match`. Clippy's `single_match_else` (pedantic) asks for the opposite in some cases. This is opinion; do not make a rule of it.
- **Complexity as a number.** SonarSource presents Cognitive Complexity as a fair relative measure of understandability. Clippy's maintainers write that true cognitive complexity "is not something we can calculate using modern technology" ([lint source][cc]).

## 3. How it was measured

**Edition.** SonarQube Community Build contained the Rust analyzer from 25.5 (May 2025) to 26.10 (October 2026): the build file of [25.5][sq255] bundles `sonar-rust-plugin`, those of 25.4 and 26.11 do not. SonarSource's [Rust page][sqrust] says that from 26.11 Community Build needs a community-maintained plugin. The last version with the official analyzer was used:

| Part | Version |
| --- | --- |
| Server | `sonarqube:26.10.0.133078-community`, bound to 127.0.0.1, 3 GB, telemetry and update checks off |
| Rust analyzer in it | `sonar-rust-plugin` 1.8.1.3395 |
| Scanner | `sonarsource/sonar-scanner-cli:12.5.0.4351_8.5.0`, source mounted read-only |
| Clippy | 0.1.100 (Rust 1.100.1) |

**Rule.** S3776, "Cognitive Complexity of functions should not be too high", key `rust:S3776`, parameter `threshold`, default 15, part of the default "Sonar way" profile. A profile with only this rule and threshold 0 reported the value of every function above 0. The analyzer's own Clippy run was off, since it does not affect this rule. The scan covered the 92 Rust files below `crates/`, tests included.

**Definition.** SonarSource's [paper][paper] (version 1.7, 29 August 2023):

- +1 for each `if`, loop and `match`, plus 1 for every level it is nested in. A whole `match` counts once, whatever the number of arms.
- +1 for each `else` and `else if`, without the nesting part.
- +1 for each run of equal `&&` or `||`, for a jump to a label, and for recursion.
- A closure or nested function adds nothing itself, but raises the nesting level.
- Early `return` and shorthand operators are free. The analyzer also counts nothing for `?` and `let ... else`.

**Checks.**

- *Independent counter.* A second counter, written with `syn` from the paper, gives the same value as SonarQube for **all 1,990 functions** [M]. This needed one quirk of the analyzer to be copied: in `if a && b && let ...` the leading `a && b` counts, the rest of the chain does not.
- *The paper's examples.* `sumOfPrimes` gives 7 and `getWords` gives 1 on the server, as printed in the paper.
- *By hand.* `bind_tu_taint_specs` (`scan.rs:569`): three outer loops 1 + 1 + 1, inner loop 2, `if` 3, three loops at depth 3 with 4 each = **20**. `SymTaintSet::union_from` (`interproc.rs:323`): 2 + 1 + 2 + 3 + 1 + 2 + 2 + 3 = **16**. `HeaderLookup::text_of` (`header_lookup.rs:243`): 13 for the first walk, 10 for the second = **23**. All three agree with the server.

**Where SonarQube's Rust analyzer departs from the paper [M].** It does not count recursion (a `TODO` in [its source][sonarcc]), nor the `&&` of `let` chains. It also ignores match guards and everything inside macro calls such as `matches!`. Counting guards, `let` chains and direct recursion as well moves 10 more functions above 15 (209 instead of 199). The ranking hardly changes.

**Clippy's lint of the same name counts something else.** `cognitive_complexity` starts at 1, adds 1 for each `if`, loop, `match` with several arms and guard, and subtracts for `return`. It ignores nesting and `else`, and counts closures on their own. Default 25, in the `restriction` group, so off. Its documentation opens with "We used to think it measured how hard a method is to understand", and names `excessive_nesting` and `too_many_lines` as the lints to use instead ([source][cc], [issue 3793][i3793]).

| | SonarQube S3776 | Clippy `cognitive_complexity` |
| --- | --- | --- |
| `run_revision_once` | 691 | 137 |
| `transfer_instr` | 308 | 67 |
| `run_scan_with_cfg_threshold` | 265 | 44 |
| `align` (43 arms, 28 guards) | 14 | 33 |
| Reported at the default threshold | 199 | 30 |

The two rank the functions similarly (Spearman 0.92 over 890 functions that both report).

## 4. Results

A function here is an outermost `fn` with a body. Seven nested functions count as part of the function around them, as SonarQube does.

| Value | Production | Tests |
| --- | ---: | ---: |
| 0 | 372 | 423 |
| 1 to 5 | 538 | 193 |
| 6 to 10 | 159 | 21 |
| 11 to 15 | 78 | 3 |
| **16 to 25** | 84 | 4 |
| **26 to 50** | 70 | 0 |
| **51 to 100** | 24 | 0 |
| **above 100** | 21 | 0 |
| Functions | 1,346 | 644 |
| Above 15 | **199** | 4 |
| Sum | 13,346 | 599 |
| Median / 90 % / 95 % / 99 % / highest | 2 / 23 / 41 / 113 / 691 | 0 / 3 / 5 / 11 / 22 |

- The 199 functions are 15 % of the functions, but 74 % of all complexity and 56 % of the lines inside functions. The 20 highest alone hold 30 %.
- 91 production functions are longer than 100 lines, 19 longer than 300.
- The test code is simple. Its four functions above 15 are helpers and need nothing.

**Where it gathers.** Six files hold about 40 % of the complexity:

| File | Sum | Functions above 15 | Highest | Fix commits so far |
| --- | ---: | ---: | ---: | ---: |
| `octo-cli/src/engine.rs` | 1,215 | 8 | 691 | 19 |
| `octo-taint/src/interproc.rs` | 1,204 | 18 | 308 | 29 |
| `octo-lang/src/go_index.rs` | 931 | 21 | 110 | 5 |
| `octo-lang/src/c_preproc.rs` | 726 | 10 | 214 | 5 |
| `octo-lang/src/python_index.rs` | 723 | 12 | 131 | 7 |
| `octo-lang/src/cpp_index.rs` | 656 | 3 | 500 | 7 |

In `engine.rs` and `cpp_index.rs` one function carries most of the file (57 % and 76 %). In `go_index.rs` it is spread over many medium functions. The files with the most fixes are not simply the most complex ones: `semantics.rs` has 26 fixes and no function above 22 [M]. It decides the most questions, which the metric cannot see [I].

## 5. The 20 highest functions, read

"Value / lines / arguments". Verdicts: **change**, **later** (only together with other work there), **leave**.

| # | Function | Size | What makes it hard, or not | Verdict |
| ---: | --- | --- | --- | --- |
| 1 | `run_revision_once`, `engine.rs:1745` | 691 / 1606 / 6 | Truly hard. Five stages for four languages in one scope, with 81 `let mut`. `parse_one` is a 400-line closure with three language paths and four 24-field struct literals. The dirty-flag `match` appears three times, building `ParseLimits` five times, the cache insert eleven times | **change** |
| 2 | `build_cpp_program_model_from_summaries`, `cpp_index.rs:428` | 500 / 911 / 2 | Truly hard. Six closures capture shared tables, then a 460-line loop with four call kinds. The end of each kind (cut to the limit, record, insert) is written four times with small differences | **change** |
| 3 | `transfer_instr`, `interproc.rs:3922` | 308 / 618 / 3 | Truly hard. Applying a callee's summary sits 9 levels deep inside the `Call` arm. "Read, join, write back" is spelled out each time; `self.depth_exceeded` is passed on 45 lines | **change** |
| 4 | `run_scan_with_cfg_threshold`, `scan.rs:933` | 265 / 1067 / 4 | Long more than tangled. The worker closure (400 lines) is the hard part. The Python and Go blocks at the end are the same text with other names, and so are the C and C++ blocks | **change** |
| 5 | `bind_taint_specs_inner`, `bind.rs:307` | 233 / 350 / 5 | A 3 by 2 table (source, sanitizer, sink by exact or not) in nested form. Regular, but the loop over terminators is written twice (541, 563) | **later** |
| 6 | `process_source`, `c_preproc.rs:411` | 214 / 312 / 5 | The `#elif` arm is hard: six flags of a frame change at depth 9. The other arms are short. `#ifdef` and `#if` repeat each other's first and last lines | **later** |
| 7 | `lower_current`, `go_lower.rs:252` | 189 / 470 / 5 | Flat: about 20 blocks of "if this kind, build, return", each with a comment. Only the generic-call block is nested | **leave** |
| 8 | `solve_taint_flows_incremental`, `interproc.rs:2376` | 176 / 447 / 2 | Long, but in phases with a comment each and few jumps between them. The cut-off decision in the middle is the only dense part | **leave** |
| 9 | `eval_formula`, `matcher_opt.rs:416` | 173 / 240 / 2 | Four numbered steps. Two contain a real algorithm (range join, sweep line) written in place | **later** |
| 10 | `build_c_program_model_from_summaries`, `c_index.rs:1052` | 141 / 407 / 2 | Same shape as number 2 at a third of the size. Readable thanks to its cases and doc comment | **later**, with 2 |
| 11 | `build_program_model_with_state_inner`, `python_index.rs:1470` | 131 / 373 / 5 | Six numbered steps that fill tables. Easy to follow | **leave** |
| 12 | `collect_known_types_walk`, `cpp_cfg.rs:240` | 129 / 155 / 4 | Deep, and half of it is a copy of number 14 | **change** |
| 13 | `rewrite_go_pattern`, `go_pattern.rs:327` | 122 / 430 / 2 | A character scanner with four state variables that every branch resets. Tedious, but each branch stands alone | **leave** |
| 14 | `collect_class_summaries`, `cpp_index.rs:273` | 113 / 130 / 4 | See 12: same walk, same name rules, same base classes | **change**, with 12 |
| 15 | `lower_current`, `c_lower.rs:578` | 110 / 435 / 5 | Flat, like 7 | **leave** |
| 16 | `build_go_program_model_from_summaries`, `go_index.rs:1906` | 110 / 365 / 3 | Three passes with comments. The hard part is already in `GoResolver` | **leave** |
| 17 | `lower_current`, `python_lower.rs:232` | 105 / 311 / 5 | Flat, like 7 | **leave** |
| 18 | `eval_formula`, `matcher_naive.rs:128` | 103 / 159 / 2 | The plain reference that the tests compare number 9 with. Its simplicity is its purpose | **leave** |
| 19 | `apply_events`, `engine.rs:918` | 102 / 275 / 3 | A list of steps. The two metadata checks are repeated for added, modified and deleted paths | **leave** |
| 20 | `Function::instr`, `lost.rs:684` | 102 / 185 / 3 | Compact and dense. It follows the same decisions as number 3 on a simpler domain (pair 6) | **later**, with 3 |

Smallest useful change, risk and test cover for those marked **change**:

| Function | Smallest change | Risk | Covered by |
| --- | --- | --- | --- |
| `run_revision_once` | In separate steps: `mark_dirty(language)`; one helper that estimates and caches an artifact; `parse_one` as one function per language, with a constructor for the empty `ParsedFileUpdate`; then the Python and Go solving stages as methods, as `solve_c_family_taint` already is | Medium. The order of cache inserts and dirty flags matters | `workspace_engine.rs`: 34 tests, many through `assert_matches_cold`, which compares with a cold scan |
| `run_scan_with_cfg_threshold` | Make the worker closure a function; one block for Python and Go and one for C and C++; call `build_go_target` instead of repeating it | Low to medium | `two_pass_cfg_parity.rs` (byte for byte), `scan.rs`, the cross-file tests |
| `transfer_instr` | Move the loop over targets into `apply_summaries(...)`, which returns the joined result; add two helpers, "join at a path" and "write to a variable" | Medium: precision and speed. Strong and weak updates must stay as they are | `taint_flows.rs` (68), `octo-taint/tests/interproc.rs`, and the differential scripts |
| `build_cpp_program_model_from_summaries` | Turn the closures into methods of a `CppResolver`, as Go and Python already have; one function for the repeated end | Medium. The four ends differ on purpose or by accident, and that must be decided first (pair 5) | `cpp_cross_file.rs` (13), `cpp_lang.rs` (7): thinner than for the others |
| The two class walkers | One function that visits every class with its namespace, name and bases. Both walkers call it | Low | The same C++ tests |

## 6. What the metric gets wrong here

**High value, but readable**

- **Flat lowering functions.** The three `lower_current` have 105 to 189. Most of it is many small `if kind == ... { ...; return; }` blocks. A reader needs one block at a time. The same code written as one `match` would score lower and read the same.
- **`compute_relevant_funcs`** (`interproc.rs:1317`, value 44): three plain graph walks, one after another.
- **Table builders** such as number 11, where each step adds `for` and `if` but nothing depends on earlier branches.

**Low value, but hard to follow**

- **`align`** (`semantics.rs:325`, value 14, just under the limit): 28 guards decide which arm applies. The arms for `Loop` stand in three places. The analyzer ignores guards; if they counted, with the operators inside them, the value would be 42.
- **`widen_recursive_paths`** (`interproc.rs:2972`, value 8): a generic inner function with a trait-bounded closure that returns an iterator, called three times with callbacks that change another table. The load is in the types and in who changes what.
- **`match_seq_with_ellipsis`** (`matcher_opt.rs:1308`, value 13, 10 arguments): recursive backtracking that continues through a closure. The analyzer does not count recursion.
- **A constructor with 12 arguments** (`c_cfg.rs:483`) has value 0.

**Not visible at all:** two functions that must agree. Splitting a function in two always lowers the value, even when it hides that both halves decide the same thing.

## 7. Places that decide the same thing twice

SonarQube's duplicate finder and reading gave these pairs. For a project whose bugs often came from such pairs, this list matters more than the ranking.

1. **C++20 text scanners, `c_lower.rs:203` and `:348`. A bug today [M].** Both walk the source text and skip comments and strings. Only the first knows raw strings. This valid file is reported as a syntax error, and `scan` exits with 3 instead of 0:

   ```cpp
   export module m;
   const char* q = R"(")";
   export int add(int a) { return a; }
   ```

   With `"x"` in place of the raw string the exit code is 0.
2. **The taint view of a C or C++ file: three copies** in `scan.rs:1294`, `engine.rs:2096` and `engine.rs:3657`. Each preprocesses, lowers, matches, extracts the summary, binds the specs and drops the symbols, in a C and a C++ variant.
3. **Timeouts in Python and Go files [I].** The batch scan stops when lowering timed out (`scan.rs:1438`). The watch engine goes on to match (`engine.rs:1975`, `2250`), so it may record the timeout a second time, for a rule.
4. **Classes, `cpp_cfg.rs:240` and `cpp_index.rs:273`.** Same namespace walk, same handling of base classes. They already differ: only the first looks for classes nested in a class without a name [I].
5. **Too many possible targets [I].** When the list is cut to the limit, the C index notes that the call may also go elsewhere (`c_index.rs:1311`). The C++ index keeps `certain` as it was (`cpp_index.rs:1118`), although a virtual call can join the guesses of several classes. Also, a tie between overloads is reported for constructors and free functions, but not for destructors and virtual calls. Whether that is intended is not written down.
6. **What a call does to taint, `transfer_instr` and `lost.rs:684`.** They share `Binding` and the buffer helpers, but each has its own order of sanitizer, source, targets and library model. The second must stay in step with the first.
7. **The parts of a Go function header, `go_cfg.rs:149` and `go_index.rs:1429`.** 33 lines, copied.
8. **Function-pointer declarators, `c_cfg.rs:267` and `c_index.rs:936`.** The second also accepts an assignment.
9. **The Go build target, `engine.rs:567` and `scan.rs:1083`.** The same eight lines.

The two matchers (`matcher_opt.rs`, `matcher_naive.rs`) are **not** such a case. The second is a reference behind the feature `naive-reference`, and `matcher_differential.rs` compares them in 63 tests. It is a pair with a check.

## 8. Recommendation

### Change, in this order

| | Change | When |
| ---: | --- | --- |
| 1 | Pair 1: one helper that skips comments, strings and raw strings, used by both scanners. Fixes the bug and removes about 30 lines | **Now.** No open branch changes these functions |
| 2 | Pair 2: one function for the taint view of a C or C++ file, and pairs 3 and 9 with it | After `fix/import-names`, which changes `engine.rs` by 461 lines and `scan.rs` by 163, and after `fix/report-unanalysed-matches` |
| 3 | `run_revision_once` in the four steps of section 5, one pull request each. Step 2 has then removed its largest block | After 2 |
| 4 | `run_scan_with_cfg_threshold`: worker function, then the two double blocks | After 2 |
| 5 | Pairs 4, 7 and 8: three small shared functions | After `fix/captured-variables` |
| 6 | `transfer_instr`: move out the application of summaries | After `fix/captured-variables`, which raises it from 308 to 369 and changes 865 lines of the file |
| 7 | `CppResolver`, after deciding pair 5 and adding a test for it | After `fix/captured-variables` |

Steps 1 to 4 are worth doing for their own sake. Steps 5 to 7 are best done when the next feature needs to touch that code, which matches the rule in `AGENTS.md` against refactoring for its own sake.

Two small ones can go into the branches already open there or follow them: the double terminator loop in `bind.rs` (`fix/report-unanalysed-matches` already lowers that function from 233 to 202), and an `elif` method next to `open_cond_frame` in `c_preproc.rs` (`fix/ifdef-around-else-if`).

### Leave

The three `lower_current`, `align`, the pattern rewriters, `solve_taint_flows_incremental`, `apply_events`, the Python and Go model builders, the naive matcher, and the 150 or so functions between 16 and 50. Splitting them would move lines around without removing a decision.

### Lints

The repository has no CI workflow; the closest thing is `scripts/run_release_acceptance.py`, which runs the tests but not Clippy.

1. **`cargo clippy --workspace --all-targets -- -D warnings`.** Passes today [M], so it costs nothing. Clippy's guide [recommends exactly this][ci] for CI.
2. **`excessive_nesting` with `excessive-nesting-threshold = 8`** in a new `clippy.toml`. The threshold is 0 by default, which turns the lint off. It points at the right functions: 8 of the 11 it reports are among the 20 above, including numbers 1, 2 and 3.
3. **Mark those 11 with `#[expect(clippy::excessive_nesting)]`, not `#[allow]`.** An `expect` that is [no longer needed gives a warning][refexpect], and with `-D warnings` an error. So the list can only shrink. Checked on a small example [M].

| Threshold | 7 | **8** | 9 | 10 |
| --- | ---: | ---: | ---: | ---: |
| Functions reported by `excessive_nesting` | 24 | **11** | 6 | 3 |

| Threshold | 100 (default) | 150 | 200 | 250 | 300 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Functions reported by `too_many_lines` | 71 | 39 | 27 | 21 | 16 |

`too_many_lines` is a weaker second choice: it mostly reports the flat functions that should stay. Add the lint after the open branches are merged, or each of them has to add its own attributes. SonarQube in CI is not worth it: Community Build no longer includes Rust, and the rule would need 199 exceptions at its default.

### Lines for `AGENTS.md`

Three conventions are worth a line. The rest is covered by rustfmt, Clippy, or what the code already does.

> - Decide each question in one place. Before writing a second scanner, table or branch for something the code already decides, make the first one callable from both. If two versions must exist, add a test that compares them.
> - Extract a function when it has a second caller or is a stage with a clear input and result, not to make a number smaller.
> - Name a flag argument with an enum when the call site would only show `true` or `false`.

## 9. What is uncertain

- The verdicts in section 5 are one reader's judgement. The 20 highest functions and the examples in section 6 were read; the other functions above the limit were not, apart from single cases.
- Pairs 3, 4 and 5 come from reading. Nobody has yet shown an input for which the results differ.
- "Fix commits" counts commit titles that start with `fix` and touch the file. It says how often a file was involved, not that its complexity caused the bug.
- The numbers move. Measured in the same way on their current heads, `fix/captured-variables` has 205 functions above 15 and `fix/import-names` has 207.
- The third-party documents without a version were read on 24 December 2026.

## 10. Sources

- SonarSource: [Cognitive Complexity, version 1.7][paper]; [Rust in Community Build][sqrust]; [analyzer source 1.8.1.3395][sonarcc], with the text of S3776 in the same repository; [build file of 25.5][sq255].
- Clippy, as shipped with Rust 1.100.1: [`cognitive_complexity`][cc]; [`too_many_lines` and `too_many_arguments`][functions]; [`excessive_nesting`][nesting]; [configuration][conf]; [continuous integration][ci]; [issue 3793][i3793]. `type_complexity` (on by default, limit 250) reports nothing here.
- Rust project: [Style Guide][style]; [API Guidelines][apitypes]; The Book, chapters [6.3][book6], [7.5][book7], [9.3][book9], [12.3][book12], [13.3][book13]; Reference, [match guards][refmatch] and [`expect`][refexpect].
- Contributor guides, which bind only their own projects: [rustc dev guide][rustc] (file last changed 29 July 2026); [rust-analyzer style][ra] (16 August 2025); [rustc's tidy check][tidy]. Its header says that the line limit is for files other than Rust, but the code applies it to `.rs` files too, and `rustc_parse` carries an exception for it.

[paper]: https://www.sonarsource.com/docs/CognitiveComplexity.pdf
[sqrust]: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/rust
[sonarcc]: https://github.com/SonarSource/sonar-rust/blob/1.8.1.3395/analyzer/src/visitors/cognitive_complexity.rs
[sq255]: https://github.com/SonarSource/sonarqube/blob/25.5.0.107428/sonar-application/build.gradle
[cc]: https://github.com/rust-lang/rust/blob/1.100.1/src/tools/clippy/clippy_lints/src/cognitive_complexity.rs
[functions]: https://github.com/rust-lang/rust/blob/1.100.1/src/tools/clippy/clippy_lints/src/functions/mod.rs
[nesting]: https://github.com/rust-lang/rust/blob/1.100.1/src/tools/clippy/clippy_lints/src/excessive_nesting.rs
[conf]: https://doc.rust-lang.org/clippy/lint_configuration.html
[ci]: https://doc.rust-lang.org/clippy/continuous_integration/index.html
[i3793]: https://github.com/rust-lang/rust-clippy/issues/3793
[style]: https://doc.rust-lang.org/style-guide/principles.html
[apitypes]: https://rust-lang.github.io/api-guidelines/type-safety.html
[apierr]: https://rust-lang.github.io/api-guidelines/interoperability.html
[apinames]: https://rust-lang.github.io/api-guidelines/naming.html
[book6]: https://doc.rust-lang.org/book/ch06-03-if-let.html
[book7]: https://doc.rust-lang.org/book/ch07-05-separating-modules-into-different-files.html
[book9]: https://doc.rust-lang.org/book/ch09-03-to-panic-or-not-to-panic.html
[book12]: https://doc.rust-lang.org/book/ch12-03-improving-error-handling-and-modularity.html
[book13]: https://doc.rust-lang.org/book/ch13-03-improving-our-io-project.html
[refmatch]: https://doc.rust-lang.org/reference/expressions/match-expr.html
[refexpect]: https://doc.rust-lang.org/reference/attributes/diagnostics.html
[rustc]: https://rustc-dev-guide.rust-lang.org/conventions.html
[ra]: https://rust-analyzer.github.io/book/contributing/style.html
[tidy]: https://github.com/rust-lang/rust/blob/1.100.1/src/tools/tidy/src/style.rs

## Appendix: all production functions above 15

Each entry is the name, the line, and value / lines / arguments (`self` included).

**octo-cli/src/engine.rs** (8): `run_revision_once` 1745: 691/1606/6; `apply_events` 918: 102/275/3; `solve_c_family_taint` 3567: 85/349/10; `materialize_report` 3940: 64/289/3; `remap_and_refresh_cached_rules` 1414: 58/116/3; `apply_rule_update` 1201: 50/210/3; `load_py_files` 3355: 45/125/9; `should_skip_or_ignore` 4270: 16/31/2.

**octo-taint/src/interproc.rs** (18): `transfer_instr` 3922: 308/618/3; `solve_taint_flows_incremental` 2376: 176/447/2; `analyze_function_summary` 3090: 65/267/4; `check_instr_sinks` 3831: 61/90/3; `compute_relevant_funcs` 1317: 44/81/3; `solve` 1587: 34/115/8; `compute_tarjan_sccs_subset` 1208: 30/90/2; `sync_file_spec_presence` 1974: 28/73/7; `read_shape` 630: 27/87/4; `trace_data_matches_under_remaps` 2240: 26/63/4; `fold_to_depth` 816: 24/63/3; `diff_callable_spans` 1783: 23/60/4; `record_param_mutations` 3551: 23/56/2; `solve_component` 1496: 21/89/6; `join` 1038: 19/87/4; `apply_remaps_to_trace_data` 2318: 18/52/2; `from_file_cfgs` 1747: 17/30/1; `union_from` 323: 16/39/3.

**octo-lang/src/go_index.rs** (21): `build_go_program_model_from_summaries` 1906: 110/365/3; `resolve_call` 2888: 69/173/7; `extract_go_func_summary` 1423: 53/144/4; `infer_local_var_types` 2536: 51/112/4; `extract_go_file_summary` 974: 50/127/5; `parse_go_directive_lines` 578: 40/51/2; `tokenize_go_mod_line` 709: 35/53/1; `collect_binding_facts_from_stmt` 1587: 33/59/3; `extract_build_comment_lines` 304: 32/46/1; `resolve_expr_type` 3062: 28/53/3; `extract_struct_summary` 1207: 23/36/2; `emit_rhs_binding_fact` 1647: 23/79/4; `extract_named_type_ref` 1270: 21/60/2; `resolve_embedded_type` 2714: 20/51/3; `eval_go_file_build_constraint` 231: 18/72/3; `resolve_import_to_dir` 2338: 18/91/6; `required_interface_methods` 2783: 18/33/2; `matches_go_filename_constraints` 191: 17/37/2; `bfs_embedded_levels` 2651: 17/25/3; `eval_plus_build_line` 504: 16/25/2; `extract_top_var_decl` 1374: 16/25/3.

**octo-lang/src/cpp_index.rs** (3): `build_cpp_program_model_from_summaries` 428: 500/911/2; `collect_class_summaries` 273: 113/130/4; `class_members` 239: 19/33/2.

**octo-lang/src/python_index.rs** (12): `build_program_model_with_state_inner` 1470: 131/373/5; `extract_cfg_facts` 800: 85/152/3; `resolve_call_site` 1989: 68/257/3; `resolve_python_roots` 2763: 48/106/5; `resolve_file_calls_with_resolver` 1253: 41/106/11; `locate_module_file` 2462: 40/75/2; `resolve_dotted_in_file` 2538: 30/74/5; `resolve_attr_in_file` 2657: 29/102/4; `parse_import_statement` 981: 28/72/1; `walk_block` 423: 17/81/6; `extract_param_type_hints` 708: 16/32/2; `patch_file_in_model` 1364: 16/66/4.

**octo-lang/src/c_preproc.rs** (10): `process_source` 411: 214/312/5; `substitute_function_macro` 1268: 87/135/7; `tokenize` 1810: 76/178/2; `check_split_braces_in_group` 1627: 34/51/4; `expand_tokens` 1037: 32/76/4; `expand_single_macro` 1120: 24/90/6; `emit_token` 332: 20/78/2; `handle_define` 762: 18/64/2; `eval_if_expr` 1211: 17/55/3; `parse_include_target` 1447: 16/33/2.

**octo-match/src/matcher_opt.rs** (8): `eval_formula` 416: 173/240/2; `match_file_opt_with_mode` 1715: 88/201/7; `build` 159: 80/162/4; `match_compiled_pattern` 803: 51/123/2; `match_plain` 951: 48/148/5; `match_call_candidates` 718: 39/84/7; `match_stmt_sequence` 1374: 35/157/11; `match_arguments` 1197: 16/51/6.

**octo-lang/src/cpp_cfg.rs** (13): `collect_known_types_walk` 240: 129/155/4; `lower_cpp_function` 561: 53/212/7; `lower_expr` 1983: 42/146/2; `lower_try_catch` 1371: 33/91/2; `lower_stmt` 1172: 32/198/2; `extract_ctor_var_and_args` 2413: 29/53/2; `lower_lval` 1912: 26/70/2; `lower_loop` 1500: 24/137/2; `lower_scope_items` 462: 23/90/7; `lower_switch` 1638: 23/60/2; `lower_call` 2130: 19/169/2; `lower_declaration` 1823: 16/53/2; `infer_expr_type` 2300: 16/52/2.

**octo-cli/src/scan.rs** (7): `run_scan_with_cfg_threshold` 933: 265/1067/4; `discover_targets` 2122: 60/194/3; `relower_relevant_cfgs` 164: 35/150/8; `validate_go_directives` 2849: 31/52/2; `discover_go_metadata` 2993: 21/81/2; `bind_tu_taint_specs` 569: 20/38/5; `solve_and_materialize_prebound` 641: 17/71/10.

**octo-lang/src/c_index.rs** (7): `build_c_program_model_from_summaries` 1052: 141/407/2; `extract_c_file_index_summary` 698: 43/140/5; `split_shell_command` 258: 40/65/1; `parse_c_compiler_flags` 326: 30/86/2; `load_c_build_metadata` 456: 25/96/5; `names_given_to_others` 867: 23/60/2; `inherited_header_flags` 133: 16/62/2.

**octo-lang/src/python_cfg.rs** (8): `compute_temp_liveness` 1845: 68/102/3; `lower_stmt` 696: 49/165/2; `lower_try` 991: 49/129/2; `collect_decls_recursive` 382: 44/89/3; `lower_expr` 1317: 40/264/3; `lower_call` 1707: 22/118/3; `resolve_name` 306: 21/49/3; `lower_nested_function_defs` 74: 17/64/4.

**octo-lang/src/go_lower.rs** (5): `lower_current` 252: 189/470/5; `lower_var_or_const_spec` 806: 28/88/6; `lower_type_switch_with_alias` 895: 28/81/6; `lower_op_node` 723: 24/82/7; `lower_for_clause` 977: 21/62/6.

**octo-lang/src/go_cfg.rs** (7): `lower_expr` 1763: 48/220/3; `lower_switch` 1315: 43/124/3; `lower_for` 1441: 43/162/3; `lower_stmt` 826: 41/111/3; `lower_assign` 938: 36/157/2; `collect_go_params` 285: 25/36/6; `lower_if` 1223: 24/86/2.

**octo-taint/src/bind.rs** (2): `bind_taint_specs_inner` 307: 233/350/5; `bind_chain_bases` 663: 26/67/8.

**octo-match/src/matcher_naive.rs** (5): `eval_formula` 128: 103/159/2; `match_pattern` 288: 48/91/2; `match_file_naive_with_control` 937: 44/107/6; `match_plain` 401: 39/155/5; `match_stmt_sequence` 745: 24/108/7.

**octo-match/src/compiler.rs** (10): `compile_single_rule` 582: 63/392/6; `compile_conjunction` 1276: 31/150/2; `compile_rules` 442: 23/139/2; `collect_raw_indirect_sink_hints` 187: 22/72/3; `compile_taint_clauses` 1097: 20/111/6; `unmatchable_form` 1428: 20/84/2; `compile_pattern_scalar` 1583: 20/86/2; `extract_direct_call_hint` 260: 18/103/2; `compile_positive_formula` 1209: 17/66/3; `unbind_template_arguments` 1515: 17/54/1.

**octo-lang/src/c_lower.rs** (4): `lower_current` 578: 110/435/5; `find_cpp20_module_directives` 203: 52/81/1; `find_cpp20_export_prefixes` 348: 45/62/1; `match_module_directive_prefix` 285: 20/59/1.

**octo-taint/src/lost.rs** (5): `instr` 684: 102/185/3; `callee_first_file_batches` 426: 43/82/3; `visit` 259: 40/83/3; `run` 521: 25/68/1; `gaps` 384: 16/37/1.

**octo-cli/src/watch.rs** (5): `run_watch` 1088: 85/325/1; `absorb` 894: 48/111/5; `validate_metadata_files` 690: 33/83/4; `build` 164: 30/75/2; `match_single` 266: 16/29/3.

**octo-lang/src/c_cfg.rs** (6): `lower_expr` 1306: 41/185/2; `lower_stmt` 703: 34/139/2; `track_assignment_side_effects` 914: 31/66/3; `lower_switch` 1159: 29/91/2; `extract_declarator_ident` 196: 18/50/3; `lower_if` 981: 16/56/2.

**octo-match/src/compiled_plan.rs** (6): `build_single_dispatch` 726: 44/118/3; `build` 1078: 28/66/2; `collect_mandatory` 637: 27/88/5; `intern_call_trie_node` 420: 24/77/3; `intern_pattern` 513: 19/104/2; `canonicalize_node` 982: 17/94/7.

**octo-lang/src/go_pattern.rs** (2): `rewrite_go_pattern` 327: 122/430/2; `has_non_comment_child` 238: 16/21/2.

**octo-lang/src/python_lower.rs** (2): `lower_current` 232: 105/311/5; `lower_string_children` 544: 21/42/6.

**octo-lang/src/python_pattern.rs** (3): `rewrite_python_pattern` 236: 77/348/1; `consume_fstring_segment` 664: 26/77/6; `scan_string_end` 637: 19/26/2.

**octo-core/src/report.rs** (3): `build_scan_report` 209: 56/256/6; `render_human` 488: 42/100/3; `build_sarif_log` 828: 21/172/2.

**octo-lang/src/c_pattern.rs** (1): `rewrite_c_family_pattern` 408: 101/421/2.

**octo-cli/src/watcher.rs** (3): `process_event` 539: 53/139/4; `drain_nonblocking` 485: 20/53/2; `walk_snapshot_dir` 245: 16/35/2.

**octo-core/src/ast.rs** (2): `string_literal_parts` 321: 37/57/2; `literal_matches` 438: 24/46/3.

**octo-core/src/ir.rs** (2): `remap_origin_files` 288: 36/48/2; `estimated_heap_bytes` 372: 18/109/1.

**octo-match/src/yaml_util.rs** (2): `map_double_quoted_scalar` 177: 29/82/1; `map_block_scalar` 264: 17/70/3.

**octo-cli/src/headers.rs** (2): `c_family_languages` 136: 23/63/2; `line_tokens` 65: 22/39/2.

**octo-lang/src/chain.rs** (2): `whole_args` 71: 26/98/3; `for_each_read` 257: 18/41/2.

**octo-match/src/semantics.rs** (2): `match_type` 1944: 22/71/5; `statement_alternatives` 2682: 20/54/4.

**octo-lang/src/header_lookup.rs** (2): `text_of` 243: 23/38/2; `guess` 294: 16/56/5.

**octo-core/src/span.rs** (1): `resolve_span` 81: 20/105/3.
