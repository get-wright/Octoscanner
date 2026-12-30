# Benchmark: Octoscanner, Opengrep and Semgrep

All three tools scan the source code of Django 5.1.15 with the same 174 security rules.

| Tool | Time | Findings | Octoscanner is |
|---|---|---|---|
| Octoscanner 0.1.0 | **0.49 s** | 492 | |
| Opengrep 2.2.0 | 10.3 s | 482 | about 21 times faster |
| Semgrep 1.178.0 | 13.0 s | 482 | about 27 times faster |

Median of three runs each. Octoscanner reports every place that the other two report. Its 10 extra
findings are in Django's `test/` folder, which the other two skip by default.

![Time and peak memory of the three tools](benchmark-bars.svg)

## Videos

The same scans, recorded in a terminal:

- [Octoscanner](octoscanner.mp4)
- [Opengrep](opengrep.mp4)
- [Semgrep](semgrep.mp4)

## Why Octoscanner is faster

It does not use the processor better, it has much less to do. Processor time is the time of all
threads added up:

| | Octoscanner | Opengrep | Semgrep |
|---|---|---|---|
| Processor time, 174 rules | 3.0 s | 72 s | 90 s |
| Processor time, 1 rule | 1.2 s | 1.1 s | 3.1 s |
| Peak memory, 174 rules | 131 MB | 574 MB | 575 MB |

With a single rule, Octoscanner and Opengrep need the same processor time. The gap comes with the
number of rules.

![Flame graph of both tools on the same scale](flamegraph-both.svg)

The wider a block, the more processor time it takes. Both tools ran with one thread here, so that
only the work itself counts: 2.7 s for Octoscanner, 25.7 s for Opengrep.

### 1. One look at the file instead of one search per rule

Before a tool checks a rule, it asks whether the rule can match in this file at all.

- **Opengrep** answers that with regular expressions that search the text of the file, again for
  each rule. Regular expressions, most of them for this check, take 15.1 s: 59 % of its processor
  time and more than five times the whole scan of Octoscanner.
- **Octoscanner** goes through each file once and notes which names and which kinds of code occur in
  it. After that, the question is a comparison of a few bits per pattern.

### 2. Patterns only look where they can match

The same pass sorts the code by kind: calls, assignments, imports and so on. A pattern for a call
only looks at calls with the right name. Patterns that several rules share are matched once per
file. Matching takes Octoscanner 0.8 s and Opengrep 3.4 s.

### 3. Threads that do not wait for each other

| | Octoscanner | Opengrep |
|---|---|---|
| Processor time, 1 thread | 2.9 s | 28 s |
| Processor time, 12 threads | 3.0 s | 72 s |
| Switches between threads, 12 threads | 4,500 | 2,200,000 |

With more threads, Octoscanner does the same work in less time. Opengrep's threads often wait for
each other, and its processor time more than doubles.

### 4. No start-up cost

A folder with a single one-line file and all 174 rules takes Octoscanner 0.06 s, Opengrep 0.2 s and
Semgrep 4.4 s. That is a third of the time Semgrep needs for all of Django.

### Each tool on its own

GitHub shows the graphs as pictures. To zoom in and to search, download
[flamegraphs.html](flamegraphs.html) and open it in a browser. It holds both tools and needs no
other file.

**Octoscanner**: a third of the time goes into parsing Python, which every scanner has to do.

![Flame graph of Octoscanner](flamegraph-octoscanner.svg)

**Opengrep**: regular expressions take more than everything else together.

![Flame graph of Opengrep](flamegraph-opengrep.svg)

## What this benchmark does not show

- **The rules are a selection.** Octoscanner 0.1.0 can read 171 of the 273 rule files we started
  with (174 rules). It rejects the other 102, often because they use `metavariable-pattern`. All
  three tools ran only the 171 files.
- **It is one project and one language.** Other code and other rules give other factors. With few
  rules the gap is small.
- **A finding is not a vulnerability.** Many of these rules mark places that a person should review.
- **Octoscanner reached a limit in 4 places** of this scan and says so in its report. No finding of
  the other two tools is missing because of it.
- **Semgrep was timed, not profiled.** The reasons above are measured for Opengrep, which started as
  a fork of Semgrep.

## Run it yourself

```sh
git clone --depth 1 --branch 5.1.15 https://github.com/django/django.git
cd django

time octoscanner scan --rules security-rules django > octoscanner.txt
time opengrep scan --config security-rules django > opengrep.txt
time semgrep scan --config security-rules django > semgrep.txt
```

These commands write text, as in the videos. The table at the top was measured with JSON output: add
`--format json` for Octoscanner and `--json` for the other two.

`security-rules` is a folder with the rules. They belong to other projects and are not part of this
repository. To build the same folder:

1. Take the Python security rules of `semgrep/semgrep-rules` (commit `bcee624`) and the Python rules
   of `trailofbits/semgrep-rules` (commit `31390b3`).
2. Keep the files that `octoscanner scan --rules FILE` accepts.
3. Six rule names occur more than once. Give those a prefix, because Octoscanner wants unique names.

## How we measured

- **Computer:** Intel Core i5-13420H (12 threads), 16 GB memory, Ubuntu 26.04 in a container.
- **Tools:** the published binary of Octoscanner 0.1.0, Opengrep 2.2.0 and Semgrep 1.178.0, all with
  their default settings, and Semgrep's usage statistics and update check switched off.
- **Table at the top:** JSON output. A second series of five runs with text output gave 0.49 s,
  9.6 s and 13.0 s. Processor time and memory are from that series; memory is the highest sum over
  all processes of a tool.
- **Flame graphs:** recorded with Linux `perf` and drawn with
  [FlameGraph](https://github.com/brendangregg/FlameGraph). Octoscanner was built from the tag
  `v0.1.0` with function names. For Opengrep's published binary we read the function names from the
  tables that OCaml keeps in it. Layers that only start threads or pass calls on are left out.
  Opengrep's C code, which includes the regular expressions, shows no callers, because `perf` cannot
  follow the calls from there. We looked those up with a debugger: during the scan, most of the
  searches come from the check whether a rule can match.
