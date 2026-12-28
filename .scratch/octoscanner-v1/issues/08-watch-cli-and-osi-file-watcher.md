# 08: `octoscanner watch` CLI and OSI-permissive OS file watcher

**What to build:** A runnable persistent `octoscanner watch` subcommand that wires `WorkspaceEngine` to a thin, strictly OSI-approved OS `FileWatchAdapter` (zero `notify` / `CC0-1.0` dependency), coalescing burst filesystem events with a configurable debounce window and emitting clean terminal refreshes, flushed NDJSON `json`/`sarif` streams on stdout, or atomic `--output` file overwrites.

**Blocked by:** 07: Incremental watch engine (`WorkspaceEngine`) and batch-equivalence gate

**Status:** ready-for-agent

- [ ] `octoscanner watch` accepts the shared scan/rule/language-metadata flags plus `--debounce-ms` (default `100 ms`), watching target source files, loaded rule files, `.gitignore`/`.octoscannerignore`, and language metadata files (`go.mod`, `go.work`, `compile_commands.json`, `compile_flags.txt`).
- [ ] Production `FileWatchAdapter` uses strictly OSI-approved permissive dependencies (thin MIT/Apache-2.0 native OS bindings such as `inotify`/`kqueue`/Windows directory watch plus an automatic portable mtime+hash polling fallback and watcher queue overflow rescan handling)—explicitly excluding `notify` (`CC0-1.0`).
- [ ] Output framing works cleanly per watch cycle: `--format text` prints a clearly delimited refresh block (changed-file summary, findings, completeness summary, elapsed ms); `--format json` and `--format sarif` emit one flushed compact JSON/SARIF object per line (NDJSON) on stdout, or atomically overwrite `--output <path>` via temp-file write + rename when `--output` is set.
- [ ] Mid-watch invalid rule or metadata edits log errors strictly on stderr without exiting the watcher and recover automatically on the next valid save.
- [ ] Graceful `SIGINT`/`SIGTERM` handling stops the watcher cleanly without emitting truncated stdout lines or corrupted output files.
- [ ] End-to-end CLI watch tests verify real filesystem edits, renames, rule reloads, recovery after broken rule edits, and NDJSON/atomic-file framing.
