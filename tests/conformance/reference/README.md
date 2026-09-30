# Rule reference conformance suite

Independently authored Python/YAML fixtures for structural-rule and within-function taint semantics. They are static-analysis inputs: never import or execute `structural.py` or `taint.py`.

## What exists

- `rules.yaml`: 16 search and taint rules.
- `expected.json`: 24 manually authored expected findings, expressed as unique source anchors and optional focused spans. All other findings are unexpected; negative cases are retained in the source.
- `baselines.json`: pinned reference versions, source revisions, engine-specific flags, and the verified OpenGrep Darwin ARM64 asset digest.
- `../../../scripts/check_rule_conformance.py`: standard-library-only runner comparing rule IDs, files, and exact UTF-8 byte spans.

The fixtures check repeated bindings, zero/multiple argument ellipses, nested alternatives, inside bindings, exclusion-range distinctions, order-independent conjunction/focus evaluation, statement-block boundaries, local propagation, branch joins, reassignment, sanitizers, focused SQL parameters, source/sink binding separation, and exactness.

They do not establish the behavior of a Rust scanner, cross-file analysis, or complete reference parity.

## Run

Use externally installed, pinned reference tools. The checker never installs or downloads them and refuses another version.

For an isolated Semgrep installation:

```bash
python3 -m venv /tmp/sast-semgrep-reference
/tmp/sast-semgrep-reference/bin/python -m pip install 'semgrep==1.178.0'
python3 scripts/check_rule_conformance.py \
  --tool semgrep \
  --executable /tmp/sast-semgrep-reference/bin/semgrep
```

Obtain OpenGrep 1.30.0 from its official release, verify the asset digest for your platform, and supply its executable:

```bash
python3 scripts/check_rule_conformance.py \
  --tool opengrep \
  --executable /absolute/path/to/opengrep
```

The same runner accepts `--suite tests/fixtures/python/oss` for the separate [attributed OSS corpus](../../fixtures/python/oss/README.md), using this suite's canonical reference version pins. Its manually reviewed oracle is independent of this suite's known disagreement.

To retain an observation, add `--output /path/outside/the/fixture/suite/report.json`. This writes observed results with source hashes, not expected snapshots. The fixture suite is protected against observation-output overwrites.

The selected executable's directory is prepended to PATH so virtual-environment dispatch does not fall back to a globally installed `pysemgrep`. Isolated settings, local-only rule paths, disabled version checks, and tool-specific flags keep runs reproducible. Semgrep metrics are off; OpenGrep does not accept that CLI flag.

## Exit codes and known disagreement

- `0`: complete findings equal the manual oracle.
- `1`: findings differ; inspect `missing` and `unexpected` in the report.
- `2`: invalid manifest, wrong/missing executable version, scanner errors, incomplete fixture selection, malformed output, or another run failure.

Observed on the current fixtures:

- OpenGrep 1.30.0: exit 0, 24 findings.
- Semgrep CE 1.178.0: exit 1, those 24 findings plus a finding on the returned exact-sanitizer value in `sanitizer_exact_result`.

The user approved the oracle's sanitizer-result behavior at this boundary; the future Rust scanner must match it. Semgrep's nonzero result remains visible reference evidence, not a blanket allowed scanner failure. The oracle is unchanged. See [compatibility research](../../../docs/research/rule-compatibility-contract.md), [the resolved exactness decision](../../../.scratch/sast-scanner/issues/10-exactness-semantics.md), and [ADR-0001](../../../docs/adr/0001-rule-exactness-semantics.md).

The older Semgrep 1.149.0 observation in `docs/research/evidence/` used an earlier fixture revision; hashes distinguish it from the current suite.

## Check the checker

```bash
python3 -m unittest discover -s tests/tooling -v
```

These unit tests exercise manifest validation, focus byte offsets, duplicate findings, invalid result spans, and fail-fast version pinning without requiring either reference tool.

`../invalid/` contains proposed Rust-scanner diagnostic expectations. The [bounded native prototype](../../../tools/python-analysis-prototype/README.md) now executes these six rejection cases; that evidence is not release conformance or complete scanner support.

## Provenance

These fixtures were authored in this project. No reference-engine tests or registry rules were copied. The project has not selected its own code license. Borrowed OSS fixtures belong in a separate attributed corpus with upstream licenses retained.
