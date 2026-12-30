# Diagrams

What Octoscanner does and how it is built. Each image has a `.drawio` file of the same name, which can be edited with [draw.io](https://app.diagrams.net). The diagrams describe version 0.1.0; what is newer is dashed or says so.

- [What it is used for](#what-it-is-used-for): use cases, activity
- [How it is built](#how-it-is-built): pipeline, deployment, crates, types
- [How it decides](#how-it-decides): worked example, exit code, watch mode, report
- [Who calls whom](#who-calls-whom): seven sequence diagrams
- [Terminal output](#terminal-output)

## What it is used for

### 8. Use cases of Octoscanner

A developer works with it directly, a CI/CD job runs it for every change.

![Use cases of Octoscanner](8-use-cases.png)

### 9. Use case: scan a project

Three steps belong to every scan. The rest are options.

![Use case: scan a project](9-use-case-scan.png)

| Use case | Scan a project |
|---|---|
| **Actors** | Developer, CI/CD job |
| **Goal** | Find out whether code matches the rules, and whether data from a source reaches a sink |
| **Before** | The program, at least one rule file, and source code in Python, Go, C or C++ |
| **Steps** | 1. The actor starts `octoscanner scan --rules rules/ .`<br>2. The scanner checks the options and all rules.<br>3. It finds the files, parses them and matches the patterns.<br>4. For taint rules it follows data through the whole project.<br>5. It writes the report and ends with an exit code.<br>6. The actor reads the report. |
| **Options** | Leave out files, choose JSON or SARIF, write to a file, limit time and threads, fail if incomplete |
| **Exceptions** | 2a. An option or a rule is wrong: every mistake in the rules is shown, nothing is scanned, exit code 2.<br>3a. A file cannot be parsed or a limit is reached: the scan goes on, and the report names the place.<br>5a. The report cannot be written: exit code 2.<br>Any time: Ctrl+C ends the scan without a new report, exit code 130. |
| **After** | Exit code 0: nothing found. 1: findings. 3: nothing found, but not everything was analysed. |

### 10. From the command to a clean project

What the user does, and what the scanner does.

![From the command to a clean project](10-activity.png)

## How it is built

### 11. The way from code to report

Files are independent of each other, so many are read at the same time. Following data needs all of them.

![The way from code to report](11-pipeline.png)

### 12. Where Octoscanner runs

One program without a server or a database. It is the same on a computer and in a CI/CD job.

![Where Octoscanner runs](12-deployment.png)

### 13. The five crates and what they use

The middle crates only share the types of `octo-core`.

![The five crates and what they use](13-crates.png)

### 14. The main types

Rust has no classes. These are structs and one trait.

![The main types](14-main-types.png)

## How it decides

### 18. How a finding is made, step by step

Each function is summarised once. A caller only needs the summary, not the function itself.

![How a finding is made, step by step](18-worked-example.png)

### 16. How the exit code is chosen

The first question that applies decides.

![How the exit code is chosen](16-exit-code.png)

### 15. States of watch mode

A mistake in a rule stops the start, but not a running watch.

![States of watch mode](15-watch-states.png)

### 17. What a JSON report contains

There is no database. The report is the only thing a scan leaves behind.

![What a JSON report contains](17-report-data.png)

## Who calls whom

### 1. A full scan

From the command to the report: rules are compiled, files are parsed and matched, and then data is followed through the whole project.

![A full scan](1-full-scan.png)

### 2. Compiling and matching rules

One mistake in a rule stops the scan before any source file is read.

![Compiling and matching rules](2-rules.png)

### 3. Taint tracking across functions and files

Each function gets a summary of what it passes on. Called functions come first, so their callers can use the summary.

![Taint tracking across functions and files](3-taint-tracking.png)

### 4. Octoscanner in a CI/CD job

The exit code decides what the job does. The [CI guide](../../docs/ci-guide.md) has the details.

![Octoscanner in a CI/CD job](4-ci-job.png)

### 5. Watch mode

After a change, only what it affects is analysed again.

![Watch mode](5-watch-mode.png)

### 6. Library descriptions with `--vocab`

**Newer than 0.1.0.** Own entries say what the functions of a library do with data.

![Library descriptions with --vocab](6-library-descriptions.png)

### 7. Cancelling and safe report writing

The report is written to a temporary file first, so there is never half a report.

![Cancelling and safe report writing](7-cancel-and-report.png)

## Terminal output

The text is what version 0.1.0 printed. The window around it is drawn.

![A finding with its trace](../screenshots/terminal-finding.png)

![Mistakes in a rule](../screenshots/terminal-rule-error.png)

![Watch mode, before and after a change](../screenshots/terminal-watch.png)
