# Octoscanner in a CI job

Octoscanner looks for security flaws in the source code of a project in Python, Go, C or C++.
You give it *rules*, which say what to look for, such as data from a web request that reaches a
shell command. Each match is a *finding*. A *CI job* is the automatic run that checks a change.

## Run it

```sh
set -e    # stop if the checksum is wrong
sha256sum -c SHA256SUMS
tar xzf octoscanner-0.1.0-x86_64-unknown-linux-gnu.tar.gz
scanner=$PWD/octoscanner-0.1.0-x86_64-unknown-linux-gnu/octoscanner

status=0
"$scanner" scan --rules rules/ --jobs 2 --format json --output /var/tmp/report.json . || status=$?
case $status in
0) echo "no findings" ;;
1) echo "findings"; exit 1 ;;
3) echo "no findings, but not everything was analysed" ;; # see "Exit code 3"
*) echo "the scan failed with status $status"; exit 1 ;;
esac
```

- The binary needs Linux on x86_64 with glibc (the system's C library) 2.34 or newer, as in
  Debian 12 and Ubuntu 22.04. It **does not start on Alpine or Debian 11**; build it there.
- Octoscanner comes without rules. Write your own, or use a set whose license you have checked.
  If one rule does not load, nothing is scanned: try them with `validate-rules --rules rules/`.
- `--jobs` is how many *workers* analyse at the same time, by default one per CPU. Fewer need
  less memory.
- `--format` is `text` (the default), `json` or `sarif`, a report format for code scanners.
- Write `--output` to a **disk**: `/tmp` is often in memory, which counts against the job. Do not
  send a large report to standard output, where all of it is held in memory: a SARIF report of
  1.4 GiB took 2.7 GiB of memory that way, and 0.7 GiB to a file.

### Your libraries

The scanner does not see into a library, and takes the result of a function there to carry what
the arguments carry. `--vocab` says otherwise. This says that nothing of what `customlib.count`
gets is in what it returns:

```sh
mkdir -p vocab/python
cat > vocab/python/customlib.yaml <<'EOF'
version: 1
models:
  - {package: customlib, function: count, flows: []}
EOF
"$scanner" scan --rules rules/ --vocab vocab .
```

This entry is about the result: what the function writes into its arguments is still guessed. An
entry can also say what is written, with a flow into an argument or into the object a method is
called on, or with `only_reads: true`. It is then taken to say all that the function writes, and the
call has no note where what it writes is followed, so an entry that leaves something out hides
findings.

Source in the scan takes precedence unless an entry has `override: true`. Check the warnings
and use `--list-unused-vocab` to see which entries did not apply. Unused entries do not change
the exit code. Duplicate user entries for the same function in one language cause exit 2.

[The README](../README.md#library-functions) has the format. A change that can edit the folder can
hide its own finding with it, so review changes to it as you review changes to the rules.

## Exit codes

| Code | Meaning | The job should |
|---|---|---|
| 0 | No finding, and nothing hit a limit or an error | pass |
| 1 | Findings. The analysis may also be incomplete | fail, or as your policy says |
| 2 | The command, a rule, a vocab file or the configuration is wrong, or the report was not written | fail |
| 3 | No finding, but something was not analysed | not call it clean |
| 137 | The scanner was killed, mostly for lack of memory (`OOMKilled`) | fail, and give it more |

A killed scan writes no report; an older one at the same path stays.

### Exit code 3

Something was not analysed in full: a file has a syntax error, cannot be read or is over 2 MiB,
time ran out, or the scanner reached one of its own limits. The report names each case (a
*degradation*) and counts it. A JSON report always says where; text and SARIF do with
`--verbose-incomplete`. The counts:

```sh
python3 -c 'import json; print(json.load(open("/var/tmp/report.json"))["completeness"]["summary"]["degradation"])'
```

**If your job must not miss a flaw, fail it on 3**; if the scan only advises, let it pass and
print the counts. Expect 3 on large projects and on C or C++ code: all four projects below have
degradations. Redis has 1,522 syntax errors, 1,428 of them in its copy of jemalloc, a library
whose header files are written only when it is built. Exit code 1 can be incomplete too
(`completeness.has_degradation` in the report).

Most limits can be raised (`scan --help`). `--exclude` leaves a file out, and unchecked. Note:

- `POLYMORPHIC_TARGET_BUDGET_EXCEEDED`: 32 or more subclasses override a method that is called on
  `self`, and not all are followed. Raise `--max-polymorphic-targets`.
- `FUNCTION_MEMORY_BUDGET_EXCEEDED`: one function needed more than about 320 MiB for one rule, so
  its analysis ended early. What was found stays. No option raises this limit: split the
  function or leave the file out.

`--strict-complete` also gives 3 for routine gaps, such as a call whose target is only known
while the program runs. Real projects nearly always have some. It also turns on
`--report-lost-taint` (where data goes into code that is not analysed), which makes a scan slower.

## How much memory

**Plan for the scan to use at most 80 percent of the memory the job really has.** The need
depends on the rules and the code more than on the size of the project. Each worker may use
about 320 MiB (a rough count) for one long function: with 12 rules and a file made to reach that
limit, a scan needed 1.5 GiB with `--jobs 4` and 4.0 GiB with 12. If a job runs out of memory,
lower `--jobs` first.

The table is for [ci-guide-rules.yaml](ci-guide-rules.yaml), which treats many common inputs as
dangerous. `jobs` is the number of workers (`default`: 12 here), `group peak` the most memory the
job held in MiB, and `degradations` how often something was not analysed in full. Measured with
the code of develop at 7179758 on 12 CPUs (django 5.1.15, prometheus v0.308.0, redis 7.4.1,
ccache v4.11.3): the worst peak and median time of 3 runs, with other small work on the machine,
so the times are rough. The files of the project were read once before, so the memory for
reading them is not in the numbers; the system can take that memory back when it runs short.

| sources | files | binary | jobs | format | result | group peak | anon (sampled) | file (sampled) | process peak | report | time s | findings | degradations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| /var/tmp/ci-guide/django | 2791 | target/release/octoscanner | 1 | json | exit 1 | 273 | 270 | 0 | 282 | 18.8 | 4.1 | 21 | 107 |
| /var/tmp/ci-guide/django | 2791 | target/release/octoscanner | default | json | exit 1 | 357 | 354 | 0 | 365 | 18.8 | 1.3 | 21 | 107 |
| /var/tmp/ci-guide/prometheus | 607 | target/release/octoscanner | 1 | json | exit 1 | 189 | 187 | 0 | 199 | 4.3 | 5.9 | 332 | 655 |
| /var/tmp/ci-guide/prometheus | 607 | target/release/octoscanner | default | json | exit 1 | 231 | 229 | 0 | 239 | 4.3 | 4.7 | 332 | 655 |
| /var/tmp/ci-guide/redis | 719 | target/release/octoscanner | 1 | json | exit 1 | 1042 | 1039 | 0 | 1052 | 13.6 | 49.3 | 1534 | 3885 |
| /var/tmp/ci-guide/redis | 719 | target/release/octoscanner | default | json | exit 1 | 1202 | 1198 | 0 | 1210 | 13.6 | 34.4 | 1534 | 3885 |
| /var/tmp/ci-guide/ccache | 214 | target/release/octoscanner | 1 | json | exit 1 | 66 | 63 | 0 | 77 | 1.4 | 1.5 | 8 | 758 |
| /var/tmp/ci-guide/ccache | 214 | target/release/octoscanner | default | json | exit 1 | 175 | 172 | 0 | 184 | 1.4 | 0.5 | 8 | 758 |

One command fills the table again, from the root of this repository:

```sh
for p in django/django:5.1.15 prometheus/prometheus:v0.308.0 redis/redis:7.4.1 ccache/ccache:v4.11.3; do
  git -c advice.detachedHead=false clone -q --depth 1 --branch "${p#*:}" "https://github.com/${p%:*}.git" "/var/tmp/ci-guide/$(basename "${p%:*}")"
done
python3 scripts/run_ci_trial.py /var/tmp/ci-guide/django /var/tmp/ci-guide/prometheus /var/tmp/ci-guide/redis \
  /var/tmp/ci-guide/ccache --rules docs/ci-guide-rules.yaml --binary target/release/octoscanner --jobs 1,default
```

**Measure your own project** with your rules before you set the memory limit of its job:

```sh
python3 scripts/run_ci_trial.py /path/to/project --rules /path/to/rules \
  --binary /path/to/octoscanner --jobs 1,default
```

Add `--memory-max 1G` to see whether a scan fits into a limit, and then try the whole job once on
a fresh runner: it does more than the scan. The numbers for the whole job need
Linux 5.19 and systemd 253 with a user session, which many CI runners lack.

## Build it from source

You need Rust 1.90 or newer, a C compiler and `make`. In a checkout of the source:

```sh
cargo build --release --locked -p octo-cli    # the binary is target/release/octoscanner
```

On Alpine, first `apk add build-base cargo`. On Debian 11, build in the official image
`rust:1-bullseye`, which has all of this; the system's own mirrors no longer give a compiler.

The build needs more memory than most scans. Peak of the whole build from an empty `target/`,
with the crates already downloaded, one build each on 12 CPUs:

| `CARGO_BUILD_JOBS` | 1 | 2 | not set (12) |
|---|---|---|---|
| peak, MiB | 1,218 | 1,305 | 1,673 |
