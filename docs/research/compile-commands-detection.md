# Compile options for C and C++: does `--compile-commands` follow common practice?

Code: 360764a, 2026-12-24. All line numbers are in `crates/octo-lang/src/c_index.rs` unless another file is named. This is a comparison and a proposal; nothing in it is built.

How claims are marked: **[M]** measured with the release build for this document, **[R]** read in our code, **[I]** inferred. A claim about another tool has a link to that tool's own documentation or source. The test projects were temporary; the examples below are complete enough to repeat them. Section 6 describes the method and its limits.

## 1. The answer on one page

**The basics follow common practice, the details do not yet.** The file is found where clangd finds it, `arguments` wins over `command`, `-D` and `-U` apply in order, relative paths use `directory`, headers borrow options from the files next to them, and nothing is ever run. A missing or broken file is reported more strictly than in Clang's tools.

There are seven gaps worth closing. In four of them (3 to 6) the scan loses a finding and still says `complete: true`, which [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md) rules out ("rather than silent fallbacks").

| Order | Gap | Effect | Likely how often [I] | Size of a fix [I] |
|---|---|---|---|---|
| 1 | **Headers make a scan with a database very slow.** 400 entries and 100 headers: 10.5 s instead of 0.03 s [M] | Time. It grows with headers x entries, so large projects may never finish [I] | Every project with a database and headers | 15 to 30 lines |
| 2 | **The database is read without a check** of what it is or how big it is | A repository can use up the memory, or block the scan for good | Rare, but only an attacker does it | About 10 lines |
| 3 | **A database that matches no file is not mentioned**, even when it was named | Silent miss | Common: file made in a container, or another checkout | 20 to 30 lines |
| 4 | **`-include` and `-imacros` are ignored** | Silent miss, or false finding | Common: Linux, systemd, CMake precompiled headers | About 50 lines |
| 5 | **Only the first of several entries for a file is used** | Silent miss | Sometimes: one source file in two targets | About 25 lines |
| 6 | **Include folders are searched in the order written**, not by kind; `-idirafter` is ignored | Wrong header, silent miss | Rare | About 30 lines |
| 7 | **A source file without an entry gets no options**, although headers do | False finding, or a reported miss | Common in small numbers: new and generated files | 1 condition, after gap 1 |

**Leave out:** a search through parent folders, response files, MSVC options, system folders, the compiler's own macros, `-std` and `-x`, function-like `-D`. Section 5 says why.

## 2. What we do today

[R] for the whole section.

- **Where it looks** (`load_c_build_metadata`, line 456): only in the scanned folder, for `compile_commands.json`, then `build/compile_commands.json`, then `compile_flags.txt`. The first one that can be read is used. For a single file it is the folder of that file, and for several paths their common folder. `--compile-commands` names a file, relative to the current folder, and switches the search off.
- **Which options count** (`parse_c_compiler_flags`, line 326): `-I`, `-isystem`, `-iquote`, `--include-directory`, `-D`, `-U`. All others are skipped without a word.
- **Which entry counts** (`lookup_entry`, line 196): the first one whose real path is the scanned file.
- **Headers without an entry** (`inherited_header_flags`, line 133): the include folders of all entries in the same folder, or of all entries if there are none there. A macro is kept unless two entries give it different values or one has `-U` for it.
- **By hand:** `-I` folders come first, `-D` is applied last. The scanned folder is always the last include folder.
- **What is not known stays open** (`c_preproc.rs`): a macro that nobody defined or undefined makes both branches of an `#ifdef` count, with the gap `AMBIGUOUS_PREPROCESSOR_BRANCH`. A header that is not found gives the gap `MISSING_HEADER`.

## 3. Practice by practice

"Same" and "differs" were checked with the release build [M] unless marked.

### Finding the file

| Practice | Source | What we do | Verdict |
|---|---|---|---|
| In one folder: `compile_commands.json`, then `build/compile_commands.json`, then `compile_flags.txt` | [clangd 21.1.8][clangd-gcdb], lines 148 and 288 | The same three, in the same order | **Follows** |
| Search the folder of each source file and then every parent | [clangd][clangd-design], [Clang tools][clang-cdb] (lines 74 to 104), [CodeChecker 6.29.3][cc-db] | Only the scanned folder. Scanning `src/` misses `../compile_commands.json`; the report has `MISSING_BUILD_METADATA` | **Differs**, reported. Section 5 |
| Only a file that is named | [Cppcheck][cppcheck-manual], [SonarQube][sonar-run] | We also search | **Differs on purpose** |
| A named path is a folder | clangd `--compile-commands-dir` ([source][clangd-main], line 120), Clang `-p` ([source][clang-cop]) | A file. A folder gives "Is a directory" and exit code 3 | **Differs.** Cppcheck, SonarQube and CodeChecker take a file too |
| Several databases: the closest to the source file wins | clangd, CodeChecker (as above) | The first of the three wins. In a repository with one database per subfolder none is found | **Differs**, reported |

### Reading an entry

| Practice | Source | What we do | Verdict |
|---|---|---|---|
| `arguments` is preferred over `command` | [Specification][spec] | Same | **Follows** |
| `file` and paths in the command are relative to `directory` | [Specification][spec] | Same. If `directory` itself is relative, it counts from the current folder | **Follows** |
| `command` is unescaped by the platform's rules: Windows rules on Windows | [Clang][clang-json], line 130 | POSIX rules everywhere [R] | **Follows** on Linux and macOS. Not tested on Windows |
| A file may have several entries, one per configuration | [Specification][spec] | Only the first counts. Clang tools and Cppcheck analyse each one [M], CodeChecker does by default ([source][cc-analyze], line 320), [Infer 1.3.0][infer-db] keeps the last (line 128), clangd takes the first (line 379) | **Gap 5** |
| `output` can tell the entries of one file apart | [Specification][spec] | Ignored, as by most tools | **Follows** |
| One entry without a required field makes the file invalid | [Clang][clang-json], `parse` | Same, reported, exit code 3 | **Follows** |

### Options

| Practice | Source | What we do | Verdict |
|---|---|---|---|
| `-D` and `-U` in the order given, the last one wins | [GCC][gcc-pp] | Same | **Follows** |
| `-include` and `-imacros` come after all `-D` and `-U`, and are searched from the working folder first | [GCC][gcc-pp] | Ignored | **Gap 4** |
| Search order: folder of the file, `-iquote`, `-I`, `-isystem`, system folders, `-idirafter` | [GCC][gcc-dir] | The order in which they are written | **Gap 6** |
| `-iquote` only counts for `#include "..."` | [GCC][gcc-dir] | Also for `<...>` | **Gap 6** |
| Wrappers such as `ccache` and `distcc` are removed | [Clang][clang-json], line 262 | Not needed: the program name is never used | **Follows** |
| `@file` is replaced by the options in the file | [GCC][gcc-all], [Clang][clang-rsp], [CodeChecker][cc-log] | Ignored. The missing headers are reported | **Differs.** Section 5 |
| `--sysroot`, `-isysroot`, `-nostdinc` | [GCC][gcc-dir] | Ignored: we never search system folders | **Differs on purpose** |
| `-std`, `-x` decide the language and its macros | [clangd][clangd-design] | Ignored. The file ending decides; `__STDC_VERSION__` stays open | **Differs.** Section 5 |
| `/I`, `/D` | Clang, in its `cl` mode ([source][clang-int]) | Ignored | **Differs.** Section 5 |

Cppcheck 2.19.0 is a fair comparison, because it also has its own preprocessor. From a database it reads `-D`, `-U`, `-I`, `-std`, `-isystem` and a few `-f` and `-m` options, and nothing else ([source][cppcheck-import], `fsParseCommand`). So gap 4 is not ours alone.

### Files without an entry

| Practice | Source | What we do | Verdict |
|---|---|---|---|
| Headers get the options of a file that includes them, or of the file with the most similar name | [clangd][clangd-design], [Clang][clang-int] | Headers get the merged options of the files next to them. In addition, a header is analysed as part of each file that includes it, with that file's options | **Follows**, by another route. Too slow: **gap 1** |
| The same is done for source files, "newly created files" | [Clang][clang-int], header comment | No options | **Gap 7** |
| Such files are left out | [SonarQube][sonar-pre] ("will not be analyzed"), Cppcheck | They are analysed | **Differs on purpose** |

### What the compiler knows by itself

Others run the compiler, or carry their own headers.

- CodeChecker runs the compiler and parses the output. It can also load that information from a file made earlier: `--compiler-info-file` ([guide][cc-guide]).
- clangd can run it too, but only programs on a list from the user, `--query-driver`, "due to this arbitrary binary execution" ([source][clangd-sys]).
- Cppcheck does neither. It tells users not to pass the headers of the standard library and has `.cfg` files that describe the functions instead. Without a database it tries several combinations of macros ([manual][cppcheck-manual]).
- CodeQL without a build infers options "by inspecting the codebase", and says that this is less accurate for code that "depends heavily on custom macros/defines" ([documentation][codeql]).

We are close to Cppcheck: function tables instead of system headers, and both branches for an unknown macro. **Differs on purpose**: a tool that must not run a compiler has no better general way.

### Errors

| Case | Others | Ours [M] |
|---|---|---|
| Named file is missing | Cppcheck: error, exit 1 [M]. Clang tools: message, "Running without flags", exit 0 ([source][clang-cop], line 137) [M]. clangd: message, path ignored | Warning, scan goes on, exit 3 without findings |
| File is broken | Cppcheck: error, exit 1 [M]. Clang tools: as above | The same, also for a file found automatically. The next of the three places is tried |
| Empty list `[]` | Cppcheck: "no C or C++ source files found", exit 1 [M] | **Nothing is said** |
| Entries name files that do not exist | Cppcheck: `missingFile` for each, exit 0 [M] | **Nothing is said** |
| Scanned file has no entry and none can be borrowed | Clang tools: "Compile command not found", exit 2 ([source][clang-tooling], lines 568 and 636) | **Nothing is said** |

The first two rows **differ on purpose** ([ADR 0003](../adr/0003-exit-codes-and-incomplete-analysis-tiers.md)): stricter than Clang, softer than Cppcheck. The other rows are **gap 3**.

### Options by hand

Clang tools add `--extra-arg` at the end, so a `-D` by hand wins and an `-I` by hand is searched last ([source][clang-cop]). With `--project`, Cppcheck did not use an `-I` given by hand [M]. Ours: by hand always wins, for `-D` and for `-I` [M]. **Differs on purpose**, and it is what a user expects.

## 4. The gaps

In all examples the rule is "`getenv(...)` must not reach `system(...)`", and gcc 15.2.0 and clang 21.1.8 agree on what the file expands to.

### Gap 1: headers make the scan slow

`inherited_header_flags` goes through all entries again for each header. For each include folder of each entry, `push_unique_path` (line 606) asks the file system for the real path of every folder already in the list. The cost is headers x entries x folders x folders.

| Entries | Include folders per entry | Headers without an entry | No database [M] | With database [M] |
|---|---|---|---|---|
| 200 | 10, the same for all | 0 | 0.01 s | 0.12 s |
| 200 | 10, the same for all | 50 | 0.02 s | 3.1 s |
| 400 | 10, the same for all | 50 | 0.03 s | 6.3 s |
| 400 | 10, the same for all | 100 | 0.03 s | 10.5 s |
| 400 | 20, the same for all | 50 | 0.03 s | 28 s |
| 500 | 20 out of 200 | 10 | 0.02 s | 40 s |

- The files are empty functions, so nearly all of this is the lookup. 100 entries, 10 folders and 10 headers cause 704,364 `readlink` calls [M].
- `--file-timeout` does not stop it. `--timeout` does, and then part of the files is not analysed: exit 3 [M].
- Loading alone is acceptable: 8,000 entries with 10 folders each take 4.5 s, against 0.5 s without a database [M]. The same repeated lookup causes that too.
- **Fix:** keep the real path of each folder once it is known, and keep the merged options per header folder. The result does not change.

### Gap 2: the file is read without a check

`load_c_build_metadata` uses `fs::read_to_string` on whatever is there. Git can store symbolic links, so a repository can contain one of these:

| In the scanned folder | Result [M] |
|---|---|
| `compile_commands.json` -> `/dev/zero` | Reads until the memory limit (3 GB in the test), then a warning and exit 3. Without a limit it goes on until the machine has no memory left [I] |
| The same for `compile_flags.txt` | The same |
| A named pipe with one of these names | Never ends, also with `--timeout 2`. Git cannot store a pipe, an archive can |
| `compile_commands.json` -> `/etc/passwd` | "malformed", none of the content is shown |

A source file `b.c` -> `/dev/zero` is skipped. clangd checks `isRegularFile()` first ([source][clangd-gcdb], line 212). **Fix:** the same check and a generous size limit, reported through the existing `BUILD_METADATA_ERROR`. Links to regular files must keep working: clangd's own guide [tells users to make one][clangd-install].

**What is not a problem.** An include folder outside the project lets the scan read headers there, and a finding can quote a line of them. `#include "/absolute/path"` does the same without a database [M], so the database adds no new power. A database can also hide findings: `-Dsystem=puts` removes all of them, silently [M]. A `#define` in the source does that too, so this is no reason to distrust the file, but it is a reason to say that one was used (gap 3).

### Gap 3: a database that matches nothing

```
a.c                    int main(void){ return RUN(getenv("X")); }
compile_commands.json  [{"directory": "/ci/build/proj", "file": "a.c",
                         "arguments": ["cc", "-DRUN=system", "-c", "a.c"]}]
```

The project was built in `/ci/build/proj` and is scanned elsewhere. Result: no finding, no warning, `complete: true`, exit 0, **also with `--compile-commands` and `--strict-complete`** [M]. `-D RUN=system` by hand finds it. An empty list `[]` behaves the same. It even removes the `MISSING_BUILD_METADATA` that a scan without a database would report, because `has_metadata_or_overrides` is set as soon as the file parses.

**Fix:** count the scanned C and C++ source files that have an entry.

- None, and the file was named: warn, and report `BUILD_METADATA_ERROR`. I read ADR 0003's "missing explicitly configured build metadata" as covering this [I].
- None, and the file was found: report `MISSING_BUILD_METADATA`, as without a file.
- Some: one line on stderr, for example `compile_commands.json: options for 80 of 95 C/C++ source files`. This also shows an outdated file.

### Gap 4: `-include` and `-imacros`

```
a.c       int main(void){ return RUN(getenv("X")); }
config.h  #define RUN(x) system(x)
options   -include config.h
```

No finding, `complete: true` [M]. If `config.h` instead defines the macro that selects the safe branch, we report a false finding together with `AMBIGUOUS_PREPROCESSOR_BRANCH` [M].

This is how projects pass their configuration: the Linux kernel includes `kconfig.h` this way ([Makefile, 6.12][linux], line 534), systemd its `config.h` ([meson.build, 257][systemd], line 2060), and CMake every precompiled header ([documentation][cmake-pch]).

**Fix:** keep the list of files, and handle each like an `#include "..."` before the first line, searched from `directory` first. A file that is not found should give `MISSING_HEADER`. The existing limits on depth and size apply.

### Gap 5: several entries for one file

This one came from a real database: a small CMake project with two libraries from the same `core.c`, one with `-DSAFE`.

```cmake
add_library(core        STATIC src/core.c)   # with SAFE
add_library(core_unsafe STATIC src/core.c)   # without
```

The second library contains the bug. No finding, and no `AMBIGUOUS_PREPROCESSOR_BRANCH`. With only the second entry in the file, the finding is there [M]. The order of the entries decides.

**Fix, small version:** when the entries differ, keep a macro only if all of them agree on it, and leave the rest open. Then both branches count, and the gap is reported. This does not help when a macro has a different *value* in each entry and the code calls it. Analysing the file once per entry would, but it costs a full analysis each time, and I do not recommend it. The common differences, `-fPIC` and `-o`, change nothing here and must not count as different.

### Gap 6: search order

`bad/api.h` and `good/api.h` define `RUN` differently.

| Options | gcc and clang take | We take [M] |
|---|---|---|
| `-isystem bad -I good` | `good` | `bad`, silent miss |
| `-I bad -iquote good`, `#include "api.h"` | `good` | `bad`, silent miss |
| `-iquote bad -I good`, `#include <api.h>` | `good` | `bad`, silent miss |
| `-idirafter good` | `good` | None, `MISSING_HEADER` |

It matters only when two folders have a header of the same name and the options are not already in the usual order. CMake 4.2.3 wrote `-I` before `-isystem` in the test [M]. **Fix:** order the folders by kind while reading the options, `-idirafter` last, and keep the `-iquote` folders in a list of their own. Sorting alone is not enough: `-iquote` folders would come first for `<...>` too, which breaks cases that work today.

### Gap 7: source files without an entry

`a.c` has an entry with `-DSAFE`. `b.c` is new and has none. We report a finding in the unsafe branch of `b.c` [M]; clang-check borrows the options of the nearest file [M]. The other form is a missed finding with `MISSING_HEADER`.

**Fix:** let `preproc_config_for` use the header rule for every file. Only after gap 1, since more files would take the slow path, and with the rule of gap 5: today a macro that one neighbour defines and another does not counts as defined, which hides the other branch [M].

## 5. Recommendation

**Do now, in this order**

1. **Gap 1.** A correct database can turn a scan of a fraction of a second into one of minutes. As long as that is so, the other fixes help few users.
2. **Gap 2.** Ten lines, and we find the file without being asked.
3. **Gap 3.** It turns every remaining mismatch into something a user can see.
4. **Gap 4.** The one missing option that real projects depend on.

**Do next, when the code is touched:** gaps 5 and 7 together, since they share one rule, then gap 6.

**Optional:** accept a folder for `--compile-commands`, as Clang tools do. Three lines, but today's message is already clear.

**Not worth doing**

| What | Why not |
|---|---|
| Search parent folders | The miss is reported, and `--compile-commands ../compile_commands.json` solves it. Reading files above the scanned folder also surprises people, and `watch` would have to follow them |
| Response files | CMake on Linux does not write them unless told to, and then it puts only the include folders in them, so the loss is reported and never silent [M]. CMake uses them by default for GCC on Windows ([source][cmake-gnu], line 107). It would also mean reading more files that the repository names |
| `/I`, `/D`, Windows quoting | Only useful with a Windows build and users who scan there |
| System folders, `--sysroot` | We have function tables for the standard library. More headers also cost much time and memory, see [the measurements with `-I`](address-versus-contents-taint.md#12-measurements-of-step-1-as-built) |
| The compiler's own macros | The answer depends on the compiler and the target. Both branches are the safe answer |
| `-std`, `-x` | Changes little: the version macros stay open. A `.c` file built as C++ is read as C, a silent but rare error [M] |
| `-D'F(x)=...'`, `-Wp,-D...` | Dropped silently [M], but rare. If gap 3 adds a message, it could count these |
| clangd's scoring of similar names | Our merge is simpler and does not depend on one lucky match |

## 6. Method and limits

- **Builds:** a release build with the same behaviour as 360764a, `--jobs 2`, on a 12-thread machine that other work was also using. Times are single runs; read them as orders of magnitude.
- **Compared with:** gcc 15.2.0, clang and clang-check 21.1.8, CMake 4.2.3, Cppcheck 2.19.0, all run on small projects written for this document. No other project was built or scanned.
- **Only read, not run:** clangd, CodeChecker, Infer, SonarQube, CodeQL.

**Not verified**

- How often each gap occurs in real projects. The column in section 1 is a judgement from the cited examples.
- Gap 1 on a real large project. The table uses made-up ones, and I did not extrapolate it.
- Windows in any form, and databases written by Bear, Meson or Bazel.
- `watch`. It uses the same loading function [R], but I did not test it.
- What SonarQube does with a broken file or with several entries for a file. Its documentation does not say; the analyser is closed.
- The size of each fix. No prototype was written.
- Noticed in passing [R]: a header that is included is read without `--max-file-bytes` (`c_preproc.rs`, `handle_include`). This has nothing to do with the database.

[spec]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/docs/JSONCompilationDatabase.rst
[clang-json]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/JSONCompilationDatabase.cpp
[clang-cdb]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/CompilationDatabase.cpp
[clang-int]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/InterpolatingCompilationDatabase.cpp
[clang-rsp]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/ExpandResponseFilesCompilationDatabase.cpp
[clang-cop]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/CommonOptionsParser.cpp
[clang-tooling]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang/lib/Tooling/Tooling.cpp
[clangd-gcdb]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang-tools-extra/clangd/GlobalCompilationDatabase.cpp
[clangd-main]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang-tools-extra/clangd/tool/ClangdMain.cpp
[clangd-sys]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/clang-tools-extra/clangd/SystemIncludeExtractor.cpp
[clangd-design]: https://clangd.llvm.org/design/compile-commands.html
[clangd-install]: https://clangd.llvm.org/installation.html#compile_commandsjson
[gcc-dir]: https://gcc.gnu.org/onlinedocs/gcc-15.2.0/gcc/Directory-Options.html
[gcc-pp]: https://gcc.gnu.org/onlinedocs/gcc-15.2.0/gcc/Preprocessor-Options.html
[gcc-all]: https://gcc.gnu.org/onlinedocs/gcc-15.2.0/gcc/Overall-Options.html
[cc-db]: https://github.com/Ericsson/codechecker/blob/v6.29.3/analyzer/codechecker_analyzer/compilation_database.py
[cc-log]: https://github.com/Ericsson/codechecker/blob/v6.29.3/analyzer/codechecker_analyzer/buildlog/log_parser.py
[cc-analyze]: https://github.com/Ericsson/codechecker/blob/v6.29.3/analyzer/codechecker_analyzer/cli/analyze.py
[cc-guide]: https://github.com/Ericsson/codechecker/blob/v6.29.3/docs/analyzer/user_guide.md
[cppcheck-manual]: https://cppcheck.sourceforge.io/manual.html
[cppcheck-import]: https://github.com/danmar/cppcheck/blob/2.19.0/lib/importproject.cpp
[infer-db]: https://github.com/meta/infer/blob/v1.3.0/infer/src/integration/CompilationDatabase.ml
[sonar-run]: https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/languages/c-family/running-the-analysis
[sonar-pre]: https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/languages/c-family/prerequisites
[codeql]: https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-build-options-and-steps-for-compiled-languages
[cmake-pch]: https://cmake.org/cmake/help/latest/command/target_precompile_headers.html
[cmake-gnu]: https://github.com/Kitware/CMake/blob/v4.2.3/Modules/Platform/Windows-GNU.cmake
[linux]: https://github.com/torvalds/linux/blob/v6.12/Makefile
[systemd]: https://github.com/systemd/systemd/blob/v257/meson.build
