# Octoscanner

Octoscanner looks for security flaws in the source code of a project. It reads rules written in
the Semgrep format, matches code patterns, and follows data from a source to a sink across the
functions and files of the project. It reads **Python, Go, C and C++**. `scan` reads a project
once; `watch` stays and reports again when a file changes.

[The benchmark](data/BENCHMARK.md) compares its speed with Opengrep and Semgrep. [Diagrams](data/diagrams/README.md) show how it works.

## Run it

```sh
sha256sum -c SHA256SUMS && tar xzf octoscanner-0.1.0-x86_64-unknown-linux-gnu.tar.gz
cd octoscanner-0.1.0-x86_64-unknown-linux-gnu
./octoscanner scan --rules /path/to/rules /path/to/project
```

`--format json` or `--format sarif` with `--output FILE` writes the report to a file.
`./octoscanner validate-rules --rules /path/to/rules` checks the rules without a scan, and
`./octoscanner scan --help` lists the other options.

## Rules

Octoscanner comes without rules. Write your own, or use a rule set whose license you have checked
for your use. A small rule file looks like this:

```yaml
rules:
  - id: request-reaches-a-shell
    languages: [python]
    severity: ERROR
    message: request data reaches a shell command
    mode: taint
    pattern-sources:
      - pattern: request.args
    pattern-sinks:
      - pattern: os.system(...)
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding, and nothing hit a limit or an error. |
| 1 | Findings. The report says whether the analysis was complete. |
| 2 | The command, a rule or the configuration is wrong, or the report could not be written. |
| 3 | No finding, but something was not analysed. Do not read this as clean. |

[The guide for CI jobs](https://github.com/get-wright/Octoscanner/blob/main/docs/ci-guide.md)
says what a job should do with them, and how much memory to give it.

## Where it starts

The release is for Linux on x86_64 with **glibc 2.34 or newer**, for example Debian 12 and
Ubuntu 22.04. It **does not start on Alpine** (which has no glibc) **or on Debian 11** (glibc
2.31). Build it from source there; the guide for CI jobs has the commands.

To build from source you need Rust 1.90 or newer, a C compiler and `make`:

```sh
cargo build --release --locked -p octo-cli
```

## Known limits

- A rule that uses something Octoscanner does not support stops the scan with exit 2.
- By default a file over 2 MiB is skipped, a file gets 30 seconds, and `testdata` folders and Go
  test files are left out. The report notes what was skipped or cut short.
- Where data goes into code the scanner cannot follow, such as a call into a library it does not
  know, the report says so only with `--report-lost-taint`. A scan without findings does not
  prove that there are no flaws.

## License

Octoscanner is under the Apache License 2.0; see `LICENSE` and `NOTICE`. The release archive holds
the license texts of the code of others that is built into the program.
