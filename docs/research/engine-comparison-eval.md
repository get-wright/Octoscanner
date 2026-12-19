# Python engine comparison and Django performance diagnosis

## Status and scope

Original evaluation recovered and preserved on 2026-10-04; Django remeasured and
profiled on the same Apple M4 (10 cores). This is evidence from the **throwaway
within-function prototype**, not production capability or approved performance
budgets. CodeQL comparisons, queries, and outputs are excluded at the user's
request. No scanned application, test, or Python module was executed/imported.

The [evidence bundle](evidence/engine-comparison-2026-10-04/README.md) retains
original summaries, the original harness, complete available reports, pinned
source archives and licenses, file hashes, rule/source snapshots, fresh timing
trials, a native sampling profile, and reproducible instrumentation. Original
artifacts are distinct from fresh observations; missing original artifacts were
not reconstructed and called originals.

## Original comparison: observed results

Tools: release prototype at scanner commit
`ffe9bff4ac1c5ead09b8f21868c24969fd4bb666`, Semgrep CE **1.178.0**, OpenGrep
**1.30.0**. Full toolchain/hardware records are in
[provenance.json](evidence/engine-comparison-2026-10-04/provenance.json).

Each input used the same YAML unchanged across the three engines, but **different
inputs used different rule packs**. File paths were enumerated explicitly.

| Input | Files / lines | Rules | Manual oracle | Prototype | Semgrep | OpenGrep |
| --- | --- | --- | --- | --- | --- | --- |
| Reference suite | 2 / 158 | 16 | 24 | 24 | 25 | 24 |
| OSS fixtures | 9 / 156 | 4 | 7 | 7 | 7 | 7 |
| Full PyGoat | 80 / 4,032 | 4 | No whole-project oracle | 5 | 5 | 5 |
| Starlette | 84 / 21,890 | 6 smoke rules | None | 0 | 0 | 0 |
| Django | 2,932 / 526,995 | 4 | None | 0 | 0 | 0 |

Retained finding tuples compare rule, file, and byte spans—not just counts. The
reference-suite Semgrep-only finding remains the known exact-sanitizer
[disagreement](rule-compatibility-contract.md), governed by
[ADR-0001](../adr/0001-rule-exactness-semantics.md). Matching the selected oracle
or OpenGrep output does not establish arbitrary rule parity or complete analysis.

### PyGoat review

At pinned revision `19d17cc8874861142b330636d068bbde54e86b85`, four previously
source-reviewed request-to-command/SQL flows were rechecked as text in this
session. This is a bounded review, not an exhaustive security audit.

| Flow | Source / propagation / sink | Prototype taint finding |
| --- | --- | --- |
| `sql_lab` | `views.py:150,152` POST inputs → concatenated query at 158 → `raw` at 162 | Yes |
| `cmd_lab` | `views.py:418` POST input → prefix removal and formatting → `Popen` at 430 | Yes |
| `injection_sql_lab` | `views.py:858,859` POST inputs → concatenated query at 864 → `raw` at 878 | Yes |
| `mitre_lab_17_api` → `command_out` | `mitre.py:240` POST input → command at 241 → helper call at 242 → helper's `Popen` at 233 | No; structural shell finding only |

The missed flow requires cross-function analysis. It remains outside this
prototype's promise and is a concrete future regression case. No copied
cross-function fixture or new oracle was created here.

### Original wall times

Medians: five runs per input except Django (three). Reference worker settings
were defaults, not a controlled equal-worker comparison. These are fresh CLI
processes with unspecified filesystem-cache state, not measured cold-disk scans.

| Input | Prototype | Semgrep | OpenGrep |
| --- | --- | --- | --- |
| Reference | 0.005 s | 0.904 s | 1.038 s |
| OSS fixtures | 0.004 s | 0.865 s | 1.075 s |
| PyGoat | 0.038 s | 0.926 s | 1.046 s |
| Starlette | 0.381 s | 0.922 s | 1.104 s |
| Django | 24.186 s | 3.201 s | 3.143 s |

The original harness retained median/min/max, **not individual trial times**.
Only its last finding tuples were retained for most inputs, not every raw
stdout/stderr. Available full Django prototype output and reference/OSS checker
reports are preserved. A separate original single-thread timing attempt was
interrupted by sleep; it is not used as a CPU baseline here. Startup was not
measured independently. Comparing per-line costs between PyGoat and Starlette
also confounds different rule packs and syntax distributions.

The separate Semgrep registry-pack PyGoat report (103 results) is retained as
supplemental evidence only; it is not an equal-rules comparison or a coverage
oracle, and those moving registry packs were not replayed.

## Fresh Django baseline

Three trials each, fresh processes, warm filesystem, local-file JSON output,
`/usr/bin/time -l`, single reference worker (`-j 1`). The prototype is serial.
Sleep was inhibited only while the harness ran. Rules and every source hash were
verified against the preserved input before scanning.

| Engine | Wall trials (s) | Median wall | CPU trials: user + system (s) |
| --- | --- | --- | --- |
| Prototype | 15.149, 15.539, 16.114 | **15.539 s** | 15.12, 15.42, 15.73 |
| Semgrep | 3.287, 2.538, 2.514 | **2.538 s** | 2.69, 2.66, 2.64 |
| OpenGrep | 16.155, 1.970, 1.881 | **1.970 s** | 2.40, 1.97, 1.88 |

OpenGrep's first-run wall outlier is retained, not discarded; its cause was not
investigated. Prototype peak RSS was approximately 158–160 MiB. This baseline
reproduces a **6.12×** prototype/Semgrep wall gap, not the original 7.56× ratio.
The runs are not interchangeable: original capture/output behavior, worker
settings, and machine conditions differ.

The prototype's report exactly equals the original JSON report, including:

- Zero findings; `complete: false`; exit 3.
- **140,169 diagnostics**, including **63,323 `W_CONTAINER`**.
- Two `W_MATCH_BUDGET` warnings (`tests/admin_views/tests.py` and
  `tests/migrations/test_operations.py`).
- One `W_SOURCE_PARSE` warning in the deliberately invalid upstream fixture
  `tests/test_runner_apps/tagged/tests_syntax_error.py`.
- **52,726,997 bytes** of JSON output.

Reference metadata lists all 2,932 files scanned and zero errors. That does not
prove their internal analysis is complete or disclose their prefilter behavior.

### Runnable red-capable loop

After extracting the retained Django archive and supplying the pinned tools:

```bash
python3 tools/python-analysis-prototype/profile_django.py \
  --source "$DJANGO" --binary "$PROTOTYPE" --semgrep "$SEMGREP" \
  --opengrep "$OPENGREP" --runs 3 --check-slow --output "$NEW_OUTPUT"
```

Observed verdict: `RED: prototype/Semgrep = 6.12 (> 2 diagnostic threshold)`;
exit 1. The threshold is a **diagnostic**, not a user-approved release budget.
Output directories must be new. Tool output versions are checked; the Semgrep
venv bin directory is prepended to PATH to prevent dispatch to another installed
version. No result-count or completeness assertion is relaxed to get faster runs.

## Profile: where the time goes

An unmodified-binary native sample independently identified `taint::gap` and
`nodes_parent_function` as hot paths. It sampled the first ten seconds rather
than the whole scan; it is not used to estimate total serialization cost.

Retained timer instrumentation was applied **only to a disposable copy** of the
preserved crate. Its report equals the original/baseline report. The first timer
run took 16.239 s wall, close to the uninstrumented trials; profiling overhead
and run variance are not subtracted.

| Timer | Time | Interpretation |
| --- | --- | --- |
| Total inside scanner | 15.844 s | Includes nested phases |
| Diagnostic duplicate lookup | **9.823 s** | Nested within syntax warnings and local flow |
| Parent-function search | **1.822 s** | Nested within syntax warnings |
| Source parsing + owned syntax | 1.769 s | Includes about 1.00 s tree-sitter parsing |
| Taint-region matching | 0.973 s | Sources, sinks, sanitizers |
| Structural matching | 0.134 s | Structural search rule |
| JSON serialization | **0.036 s** | Full report, warnings included |
| Stdout write | **0.012 s** | Local-file destination |
| Final result deduplication/sort | 0.096 s | Distinct from per-warning lookup |

Timers are **inclusive**: do not add nested rows. For example, local flow's
3.043 s includes calls into the expensive diagnostic lookup, not just taint
propagation. Top-level phase totals and per-file timings are retained in the
JSON profile.

### Dominant cause, confirmed with a single-variable control

`taint::gap` searches the entire accumulated `report.diagnostics` vector for every
warning attempt. It is shared by syntax-gap reporting and all taint rules.
The profile counted **190,010 calls** and **12,233,204,468 diagnostic entries
examined**. Thus warnings in later files repeatedly compare against warnings in
earlier files. This produces repository-size-dependent, effectively quadratic
bookkeeping even when there are zero findings.

A diagnostic-only control restricted that same linear duplicate search to the
current file's segment. This is valid for the experiment's serial, sorted,
deduplicated file traversal; it is **not** an approved general-purpose fix,
parallel design, or reporting policy.

- Three control wall times: **4.980, 5.313, 5.213 s**; median **5.213 s**.
- Entries examined: **38,943,165**, versus 12.23 billion.
- First control lookup timer: **0.071 s**, versus 9.823 s.
- **Every full report was unchanged**, including warnings, ordering, spans,
  completeness, and exit code.
- Independent reference/OSS/control conformance: **24/24, 7/7, 19/19** findings
  and spans; invalid configurations and forced loop exhaustion still pass.

This isolates the dominant cause without suppressing diagnostics, skipping files,
or removing taint analysis. It is a roughly threefold experimental improvement,
**not a shipped optimization or a new speed claim against other engines**.

A secondary cost is `nodes_parent_function`: syntax-gap reporting recursively
searches the root again for each function to determine nesting. A single syntax
walk carrying ancestor state is a candidate for subsequent measured work.

### Allocation evidence

A separate allocator-counting run retained the same report. Rust
allocation/reallocation requests totaled **87,759,726 calls** and approximately
**5.82 GB cumulative requested bytes**. Taint-region matching accounted for about
53.90 million requests / 2.77 GB; structural matching for 6.66 million / 0.31 GB;
owned syntax for about 12.08 million / 1.37 GB.

These counts are allocation **churn**, not simultaneous/live memory or peak RSS.
Nested timer allocations overlap; C allocations inside tree-sitter are not
counted by the Rust allocator. Counting adds overhead and is not a headline
performance measurement. Inspectable cloned syntax/bindings and repeated
matcher traversal remain meaningful follow-up work after diagnostic bookkeeping.

## Conclusions and next work

1. The original hypothesis that writing 52 MB dominates is **rejected for this
   local-file run**: serialization and writing took about 0.05 s. Terminal/piped
   output elsewhere can have different costs.
2. Diagnostic duplicate lookup is the dominant measured bottleneck. Preserve
   exact diagnostic content while selecting an efficient membership index;
   retain the original ordering and incomplete status.
3. Eliminate repeated root scans for function ancestry next; then measure matcher
   candidate reduction and allocation-light syntax/bindings.
4. No Semgrep/OpenGrep internal profile was collected. Their prefilters may help,
   but that explanation was not needed to establish this prototype's main cost.
5. Do not skip helper files without sources/sinks as a shortcut for future
   project-wide analysis. Cross-function coverage remains a separate decision.

No scanner runtime source or behavior was changed. Instrumentation/control code
is retained as a clearly labeled profiling probe, built outside the working tree.
Current probe build passes formatting and Clippy with warnings denied; a
constant-TLS initialization cleanup is separate from the archived exact measured
probe. The measured probe and source hashes remain available for exact replay.

The evidence feeds [prototype feedback](../../.scratch/sast-scanner/issues/05-python-prototype.md)
and [release acceptance](../../.scratch/sast-scanner/issues/08-release-acceptance.md).
It does not resolve either decision ticket or approve production module seams.
