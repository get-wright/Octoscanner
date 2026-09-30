# Random repository smoke scan: Starlette

## Selection and boundaries

The user asked to try the native prototype on another random repository.
`SystemRandom` selected `Kludex/starlette` from the stated pool
`bottlepy/bottle`, `tornadoweb/tornado`, `psf/requests`, `encode/httpx`, and
`Kludex/starlette` **before inspecting its source or scan findings**. This is a
random choice within that pool, not representative random sampling of GitHub.
[Selection evidence](../../tools/python-analysis-prototype/evidence/starlette-smoke/selection.json)
retains the draw, default branch, immutable commit, archive URL, and checksum.

Pinned repository: [Starlette at `63c5760d8a672cee96e1e523d84bfa1c77d9ee4c`](https://github.com/Kludex/starlette/tree/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c).
The source was extracted to a temporary directory, not vendored or installed.
Every `.py` file was selected: 36 package files, 35 test files, and 13 benchmark
files. No application, benchmark, upstream test, module import, or repo setup
script was executed. Upstream instruction files were treated as data, not as
instructions for this project.

[The inspected BSD-3-Clause notice](../../tools/python-analysis-prototype/evidence/starlette-smoke/upstream-LICENSE.md)
is retained with the observations. Primary upstream
[license](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/LICENSE.md)
and archive/input hashes establish provenance.

## Scan configuration

The engine was **unchanged** from commit `1891a6d`, built with
`cargo build --release --locked`; dependency installation/build time was excluded
from the scan timer. No tuning of budgets, code, inputs, or rules followed the
zero-match result.

[Six independent smoke rules](../../tools/python-analysis-prototype/evidence/starlette-smoke/rules.yaml)
were defined before examining findings:

- Structural review of shell-enabled subprocess/`os.system` calls.
- Structural review of direct `eval`/`exec` calls.
- Structural review of `pickle.load`/`loads` calls.
- Structural review of `yaml.load` calls, without assuming every Loader is unsafe.
- Local request-to-shell taint.
- Local request-to-`HTMLResponse` content taint, with positional/keyword content
  forms and an exact `html.escape` result model.

These are disclosed **experimental probes**, not a production rule pack or an
expansion of agreed release vulnerability scope. They use syntactic spellings,
not resolved identities/types: request query/path/header properties and `body()`
under the literal name `request`. Import aliases, variable renaming, media-type
overrides, deployment reachability, exception origins, library call bodies,
and arbitrary sanitizers are not established.

Context7 lookup used `/kludex/starlette`. Its response API facts were checked
against the pinned primary implementation:
[request properties](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/starlette/requests.py#L123-L145),
[response rendering](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/starlette/responses.py#L49-L54),
and [HTMLResponse](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/starlette/responses.py#L176-L177).
These sources justify the selected rule boundaries, not blanket exploit claims.

## Observed result

[Retained summary](../../tools/python-analysis-prototype/evidence/starlette-smoke/summary.json),
[complete native JSON report, losslessly gzip-compressed](../../tools/python-analysis-prototype/evidence/starlette-smoke/scan.json.gz),
and [process resource output](../../tools/python-analysis-prototype/evidence/starlette-smoke/process-stderr.txt):

| Metric | Observation |
| --- | --- |
| Python inputs | 84 files; 781,249 bytes; 21,890 lines |
| Finding matches | **0** across the six rules |
| Analysis status | **Incomplete**, native exit 3 |
| Diagnostics | **11,290** |
| Source parse failures | 0 |
| Matcher/evaluation/loop budget failures | 0 |
| First wall time | 0.394 seconds including the process measurement wrapper |
| Release native process peak RSS | 21,397,504 bytes, about 20.4 MiB, macOS `time -l` |
| Reproduction wall time | 0.480 seconds, without the measurement wrapper |
| Environment | macOS ARM64, Rust 1.92.0, one native process |

The compressed report retains every finding/diagnostic record; use `gzip -dc tools/python-analysis-prototype/evidence/starlette-smoke/scan.json.gz` to inspect it. Compressed and uncompressed hashes are retained.

All 84 inputs appear in the report and have retained byte hashes. The second
local reproduction produced identical JSON findings/diagnostics. Timing is one
smoke observation with local filesystem state, a tiny rule set, and no reference
comparison—not a throughput benchmark, latency guarantee, or demonstrated
speedup over Semgrep/OpenGrep.

The largest diagnostic categories were containers (3,453), parameters (2,602),
suspension (1,679), imports (779), and mutations (759). The warning volume is a
clear **usability issue**: almost one diagnostic per two source lines. Async,
class, descriptor, callback, heap, and cross-function semantics remain
incomplete; the prototype did not suppress these gaps to claim a clean scan.

## Interpreting the zero count

An independent, source-only Python AST sanity check found no directly spelled
calls to the shell/eval/pickle/YAML primitives in the structural probes.
It found 24 syntactically named request-source property references and one
`HTMLResponse` construction. [AST counts and call site](../../tools/python-analysis-prototype/evidence/starlette-smoke/ast-sanity.json)
are retained; parsing ASTs does not execute the input and does not resolve
aliases or prove security.

The HTML construction is in
[`ServerErrorMiddleware.debug_response`, lines 249–256](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/starlette/middleware/errors.py#L249-L256).
The request's `Accept` header selects a response type; HTML content is produced
by `self.generate_html(exc)`, not directly from a query/body value in that local
function. The separate
[generator](https://github.com/Kludex/starlette/blob/63c5760d8a672cee96e1e523d84bfa1c77d9ee4c/starlette/middleware/errors.py#L223-L243)
uses HTML escaping for error text. This explains the sampled local-rule result;
it does not audit all exception origins or all generated content.

**Zero matches are not zero vulnerabilities.** There is no manually reviewed
repository-wide vulnerability oracle, broad source/sink inventory, call graph,
resolved imports/types, or complete async analysis. This test establishes that
the current bounded scanner can process an unrelated real source tree without
parser/budget failures, and exposes warning noise. It does not establish recall,
precision, exploitability, or release readiness.

## Reproduction

Build the unchanged release prototype, then run the pinned-source wrapper:

```bash
cargo build --release --locked --manifest-path tools/python-analysis-prototype/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 tools/python-analysis-prototype/scan_starlette.py \
  --binary tools/python-analysis-prototype/target/release/sast-python-prototype \
  --output /tmp/starlette-smoke-new-observation
```

If `CARGO_TARGET_DIR` is set, use its release executable path instead. The wrapper
fetches/checks the immutable archive and all input hashes, invokes only the
native scanner, and writes a new observation directory. `--checkout` permits an
existing pinned checkout for offline reproduction; its complete input/notice
hashes must match. Retained observations cannot be overwritten. The wrapper's
success means a source scan ran, not a clean security result: native exit 3 and
`complete: false` are preserved in its observation.

Next design work should separate or aggregate unsupported-code categories and
provide coverage summaries, rather than dumping thousands of repeated warnings.
This is an observed improvement opportunity, not an approved reporting contract.
