# 03: SARIF 2.1.0 reporting, resource limits, and graceful signal cancellation

**What to build:** Production-ready CI reporting and operational safety for `octoscanner scan`: OASIS SARIF 2.1.0 output (`--format sarif`), file output (`--output <path>`), overridable parser/matcher/timeout resource budgets that emit typed **Analysis degradation** diagnostics instead of hanging or silently truncating, and graceful `SIGINT`/`SIGTERM` cancellation that never produces partial or corrupted stdout/output files.

**Blocked by:** 02: Python structural batch scanning with deterministic text and JSON output

**Status:** ready-for-agent

- [ ] `octoscanner scan --format sarif` emits worker-count-independent, byte-for-byte deterministic OASIS SARIF 2.1.0 output validated against the SARIF 2.1.0 schema.
- [ ] SARIF output maps executed rules to `runs[0].tool.driver.rules`, findings to `results` with accurate primary locations (and `codeFlows` support ready for taint traces), and completeness to `invocations[0]` (`executionSuccessful: false` on **Analysis degradation**, individual `toolExecutionNotifications` for hard degradations, and a grouped summary notification for routine **Precision-tier gap** counts unless `--verbose-incomplete` is set).
- [ ] `--output <path>` writes report output to the requested file while keeping operational diagnostics and errors strictly on stderr.
- [ ] Default resource limits are enforced and overridable via CLI flags: max file size `2 MiB`, max syntax depth `256`, max syntax nodes `250,000`, max matcher backtracking states `200,000` per `(file, rule)`, per-file soft timeout `30 s` (`--file-timeout`), and optional overall `--timeout`.
- [ ] Exceeding any resource limit or timeout retains already-discovered findings and emits a categorized **Analysis degradation** event (yielding exit `3` when zero findings exist) rather than crashing or reporting a clean scan.
- [ ] Receiving `SIGINT` or `SIGTERM` stops scheduling new files, aborts in-flight workers cleanly, exits non-zero, and never leaves truncated JSON or SARIF on stdout or at `--output`.
