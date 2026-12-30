# Sequence diagrams

How the parts of Octoscanner work together. Each image has a `.drawio` file of the same name, which can be edited with [draw.io](https://app.diagrams.net).

## 1. A full scan

From the command to the report: rules are compiled, files are parsed and matched, and then data is followed through the whole project.

![A full scan](1-full-scan.png)

## 2. Compiling and matching rules

One mistake in a rule stops the scan before any source file is read.

![Compiling and matching rules](2-rules.png)

## 3. Taint tracking across functions and files

Each function gets a summary of what it passes on. Called functions come first, so their callers can use the summary.

![Taint tracking across functions and files](3-taint-tracking.png)

## 4. Octoscanner in a CI/CD job

The exit code decides what the job does. The [CI guide](../../docs/ci-guide.md) has the details.

![Octoscanner in a CI/CD job](4-ci-job.png)

## 5. Watch mode

After a change, only what it affects is analysed again.

![Watch mode](5-watch-mode.png)

## 6. Library descriptions with `--vocab`

**Newer than 0.1.0.** Own entries say what the functions of a library do with data.

![Library descriptions with --vocab](6-library-descriptions.png)

## 7. Cancelling and safe report writing

The report is written to a temporary file first, so there is never half a report.

![Cancelling and safe report writing](7-cancel-and-report.png)
