# Retained engine comparison / Django profile evidence

Read [the investigation](../../engine-comparison-eval.md) for interpretation and
limits. Prototype-branch evidence only, not a production benchmark or security
verdict. CodeQL was excluded at user request. Scanned code was never executed.

## Contents

- `original/bench.py`: unchanged original comparison harness (historical absolute
  paths; not a portable launcher).
- `original/out/bench.json.gz`: original four-input summaries, min/max/median and
  finding tuples. `bench-django.json.gz`: original Django summary.
- `original/out/proto-django.json.gz`: complete original 52.7 MB prototype report,
  losslessly gzip-compressed. Reference/OSS checker outputs are retained too.
- `original/out/semgrep-registry-pygoat.*.gz`: supplemental different-rule-pack
  run, not part of the equal-rules benchmark.
- `inputs/*.tar.gz`: original upstream source archives, with immutable URL pins
  in `provenance.json`; no executables/dependencies/CodeQL databases vendored.
- `inputs/*-manifest.json`: relative Python file names, SHA-256, bytes and lines.
- `licenses/`: notices from the source archives. Copied/derived fixture notices
  and provenance also remain under `repo-snapshot/tests/fixtures/python/oss/`.
- `repo-snapshot/`: original scanner source/lockfile and rule/fixture/oracle
  snapshots. Files larger than 100 KB are losslessly compressed with `.gz`.
- `preservation.json`: original/stored hashes for the recovered artifacts and
  hashes of the original scanner/OpenGrep binaries (binaries not vendored).
- `provenance.json`: tool versions, scanner commit, source URLs, hardware/OS and
  explicit limitations.
- `django-baseline/`: three fresh trials per engine, single reference worker;
  exact commands, per-run wall/CPU/RSS, stdout hashes and stderr/time output.
- `django-sample/`: native sample of the **unmodified** release executable;
  sampled timing is not a headline benchmark trial.
- `django-instrumented/`, `django-instrumented-timers.json`: inclusive phase
  timers and per-file observations with allocation counting disabled.
- `django-allocation/`, `django-allocation-timers.json`: separate Rust allocator
  counting run, not a throughput baseline.
- `django-diagnostic-control/`: three single-variable current-file diagnostic
  lookup trials and per-trial profile JSON. Full output is unchanged.
- `reports/`: generated raw JSON outputs stored once by uncompressed SHA-256.
  Each trial's `report_path` points to its lossless compressed report. Original
  recovered output remains separately retained.
- `instrumentation-*-sources.json`: source fingerprints for the measured timer
  and control variants; `measured-profile.rs` preserves the exact original
  instrumentation module. `instrumentation-reproduction-build.json` records a
  rebuild with matching measured control-source fingerprints.
- `control-conformance.json`, `current-control-conformance.json`: independent
  conformance outcomes for the measured/current probes; expectations unchanged.
- `django-tooling-validation/`, `current-probe-build.json`: final helper/probe
  replay and build fingerprints, not additional throughput-baseline trials.
- `integrity.json`: stored SHA-256/size for every retained file other than itself.

Missing from the original session: individual benchmark trial times, and most
per-trial raw JSON/stderr. These omissions are documented rather than fabricated.
New profiles are never substituted for original measurements.

## Reproduce Django without fetching or executing project code

From the repository root, extract only the retained input archive into a new
scratch directory:

```bash
BUNDLE="$PWD/docs/research/evidence/engine-comparison-2026-10-04"
WORK=$(mktemp -d)
tar -xzf "$BUNDLE/inputs/django.tar.gz" -C "$WORK"
DJANGO="$WORK/django-5a4511adb247a44a1cada11fe4763abba0a42663"
```

Build the unchanged prototype with the retained Cargo lockfile (initial builds
need cached dependencies or registry access):

```bash
CARGO_TARGET_DIR="$WORK/baseline-target" cargo build --release --locked \
  --manifest-path tools/python-analysis-prototype/Cargo.toml
PROTOTYPE="$WORK/baseline-target/release/sast-python-prototype"
```

Supply installed **Semgrep CE 1.178.0** and **OpenGrep 1.30.0** executables as
`SEMGREP` and `OPENGREP`. The harness sets the Semgrep PATH prefix, disables
metrics/version checks, validates inputs/rules/output tool versions, and requests
one reference worker. On macOS:

```bash
python3 tools/python-analysis-prototype/profile_django.py \
  --source "$DJANGO" --binary "$PROTOTYPE" \
  --semgrep "$SEMGREP" --opengrep "$OPENGREP" \
  --runs 3 --check-slow --output "$WORK/results/baseline"
```

Exit **1** means the measured prototype median exceeds twice Semgrep's median;
this is the diagnostic red signal, not a release requirement. Every output
directory must be new. Results preserve raw times and outliers. Without the
references, omit their arguments and `--check-slow`. Add `--sample --runs 1` for
native sampling (the unchanged scan must last long enough for the ten-second
sample). File hashing and report compression occur **outside** the scan timer.

## Reproduce the profile and isolated control

The builder copies the preserved source into a new directory and applies
retained patches. It never edits scanner runtime source in the repository:

```bash
python3 tools/python-analysis-prototype/profiling/build.py \
  --directory "$WORK/probe" --with-control --measured-probe
PROBE="$WORK/probe/target/release/sast-python-prototype"

python3 tools/python-analysis-prototype/profile_django.py \
  --source "$DJANGO" --binary "$PROBE" --runs 1 --profile \
  --output "$WORK/results/timers"

python3 tools/python-analysis-prototype/profile_django.py \
  --source "$DJANGO" --binary "$PROBE" --runs 1 --profile \
  --count-allocations --output "$WORK/results/allocations"

python3 tools/python-analysis-prototype/profile_django.py \
  --source "$DJANGO" --binary "$PROBE" --runs 3 --profile \
  --file-local-diagnostics --output "$WORK/results/control"
```

The builder defaults to offline Cargo; `--allow-network` permits downloading
missing dependencies. Omit `--measured-probe` to use the current equivalent
instrumentation module with constant TLS initializers. That cleanup does not
change scanner analysis. The file-local control assumes serial one-pass file
traversal; it is a diagnostic experiment, not a production optimization.

Instrumentation files under `tools/python-analysis-prototype/profiling/` contain
inclusive timers, Rust allocation/reallocation-request counters, and the
explicit opt-in control. Nested times/allocations must not be added together.
Native C allocations are not counted. Raw findings, warning ordering,
completeness and exit codes must remain identical to the baseline.

Verify artifact integrity and report equality offline:

```bash
python3 tools/python-analysis-prototype/profiling/verify_evidence.py
```
