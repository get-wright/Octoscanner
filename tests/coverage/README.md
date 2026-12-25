# Coverage programs

Small programs with a known right answer, for what the scanner finds today and for what it misses.
`crates/octo-cli/tests/coverage_programs.rs` scans each one with the `octoscanner` binary, in a scan
of its own, and compares the reported lines with the answers.

There is a folder for each language and a file for each theme. `rules.txt`, `ranges.txt`,
`regexes.txt` and `audit.txt` are about what a rule matches; the other files are about following taint. In `web.txt`,
`cli.txt` and `data-files.txt`, longer programs have rules with the real names of libraries.

## Format

```text
=== walrus-in-comprehension
def main():
    r = [y for x in [src()] if (y := x)]
    sink(r[0]) #~ report
    sink(y) #~ report, gap no-issue: a name bound inside a comprehension
    sink("ok")
```

- `=== name` starts a program. The name is unique in its language.
- `--- path` starts another file of the program. Without it, the code is in `a.py`, `a.go`, `a.c` or
  `a.cc`.
- `--- rule` holds the body of the program's own rule, without `id`, `message`, `severity` and
  `languages`; it comes first, and the code then follows after `--- a.py` or the like. Without it, the
  rule follows taint from `src(...)` and `nsrc(...)` (a number) to `sink(...)`.
- `#~` (Python) or `//~` (the others) gives the answer for its line. It is removed before the scan.

| Marker | Meaning |
|---|---|
| none | The line must not be reported. |
| `report` | The line must be reported. |
| `report, gap <why>` | It must be reported, and is missed today. |
| `clean, gap <why>` | It must not be reported, and is today. |

`<why>` is one of these:

- `#24`, or `#23 #19` if it needs both: the issues that cover the gap.
- `not-planned: <what>`: we decided not to work on it. The decisions are in issue #20 and under "Out of
  Scope" in `.scratch/sast-scanner/spec.md`.
- `no-issue: <what>`: a gap that nobody has decided about yet.

The answer is what the language does, never what the scanner does. Go programs, and programs with a
rule of their own, may use names that they do not declare; those stand for code outside the scan. A Go
function that nothing calls counts as called by such code, with clean arguments, in any order, and on
the same object as other functions.

## Run

```sh
cargo test -p octo-cli --test coverage_programs
OCTOSCANNER_COVERAGE=24 cargo test -p octo-cli --test coverage_programs     # gaps of issue 24
OCTOSCANNER_COVERAGE=try- cargo test -p octo-cli --test coverage_programs   # `try-` in language/name
OCTOSCANNER_COVERAGE_BIN=/path/to/octoscanner cargo test -p octo-cli --test coverage_programs
```

The test fails when an answer without a gap stops being right, and also when a gap starts to work. The
message then says what to remove from the marker.

## Add a program

Put it in the file of its theme, with one sink on a line. Add a line or a second program that looks
similar and must not be reported. Then check the answer:

```sh
python3 scripts/check_coverage_answers.py try-                      # needs gcc and g++ with C++20
python3 scripts/check_coverage_answers.py --go /path/to/bin/go go/   # needs Go, tried with 1.27
```

This runs the programs and sees where the value of `src()` arrives. Every sink has to be reached.

- A Python program starts with its top level and then `main()`, if there is one.
- C and C++ programs need a `main`.
- A Go program needs none: `scripts/coverage_go` calls what nothing in the program calls, and declares
  the missing names. It does so 16 times with different arguments, and a line counts as reached by the
  value if that happens once. In Go, `src(...)` is a string and `nsrc(...)` an int. A generic function
  needs a caller in the program.
- Go files that a build constraint leaves out on this system are listed, not run.

Programs with a rule of their own are not run: their answers follow from what the rule says. The
Python ones have to parse, and the Go ones to compile once the missing names are declared. The C and
C++ ones need not compile, because they leave out headers and types.

Some C++ programs call `src(0)`, because the scanner reads `A a(src());` as a declaration of a function.
That gap has its own program, `string-constructed-from-call`.
