# Three-Way Differential Harness

Offline, reproducible three-way functional test suite comparing `octoscanner`, Semgrep CE `1.178.0`, and OpenGrep `1.30.0` using identical unmodified YAML rule tracks across all nine pinned intentionally vulnerable repositories (Python, Go, C, and C++) plus four hand-crafted Go cross-file precision-tier fixtures.

> **Static inputs only:** Never build or execute any snapshot under `targets/`.

## Layout

- `manifest.json` — pinned repository commits, verified licenses, retained license file paths, and SHA-256 digests for every checked-in target snapshot file and Track 1 community rule file.
- `expectations.json` — manually curated ground-truth expectations partitioned into:
  - **Bucket A:** within-function 3-way parity (plus safe-counterpart checks).
  - **Bucket B:** project-wide/macro `octoscanner` advantage, parameterized-DAO/safe-counterpart zero-FP checks, and default `vendor/` exclusion.
  - **Bucket C:** mandatory `Incomplete analysis` honesty probes (`vulnpy`, `pygoat`, `go-test-bench`, and Juliet unconfigured `#ifdef`s).
  - **Unlisted results fail:** an Octoscanner finding outside those buckets must be judged against the target source and listed with a reason, as `documented_octo_extra` (true positive) or `known_false_positives`. An Analysis degradation must be listed under `expected_degradation` by code and file. Each of those three entries needs a `reason`, and one that no longer occurs fails too.
- `rules/track1_community/` — unmodified Python, Go, and C security rules from `semgrep/semgrep-rules` @ `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3` (`Semgrep Rules License v1.0`). **External test inputs only — never bundled into `octoscanner` release artifacts.**
- `rules/track1_out_of_subset/` — real out-of-subset rules from the same commit exercising fail-closed exit `2` / `E_UNSUPPORTED_OPERATOR` rejection (`metavariable-comparison`, `pattern-not-inside`, `metavariable-regex`).
- `rules/track2_shared/` — independently authored YAML packs covering Python, Go, C, and C++ strictly within the supported v1 subset.
- `targets/` — lean static snapshots with full retained upstream licenses:
  - Python: `pygoat` (`19d17cc88748`, MIT), `dvpwa` (`4a8f4a43fafc`, MIT), `vulnpy` (`b81885e58283`, MIT).
  - Go: `go-test-bench` (`924457008232`, MIT, generated swagger excluded), `damn-vulnerable-golang` (`fad5655a6987`, Apache-2.0), `crapi-community` (`4f7d4cb8cb65`, Apache-2.0, including representative `vendor/` file + license for exclusion testing), `go_cross_file_fixtures` (4 repository-authored fixtures).
  - C / C++: `castle-c250` (`0f1105172d7b`, MIT, all 50 v1-CWE files including the 26 multi-function files), `juliet-posix` (`f88433e34436`, Public Domain / CC0-1.0, curated POSIX `char` subset across flow variants `01`, `51`, `67`, `82`, `83`), `exploit_me` (`3221bc691c11`, MIT).

## Usage

Offline CI mode (`octoscanner` only, also invoked by `cargo test -p octo-cli --test differential_offline`):

```bash
python3 scripts/run_three_way_differential.py \
  --octoscanner-only \
  --octoscanner target/debug/octoscanner
```

Full 3-way run with pinned reference tools:

```bash
python3 scripts/run_three_way_differential.py \
  --octoscanner target/debug/octoscanner \
  --semgrep /path/to/semgrep-1.178.0 \
  --opengrep /path/to/opengrep-1.30.0 \
  --output /tmp/differential-report.json
```
