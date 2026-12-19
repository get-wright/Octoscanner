# Offline Python OSS corpus

**Static-analysis inputs only. Never import or execute these files.** Undefined
imports/globals and decorators are deliberately retained in source excerpts; this
is not a runnable Django/PyGoat installation.

## Contents and oracle

Nine cases, four fixture-specific rules, seven manually reviewed findings:

| Case | Provenance | Structural findings | Taint findings |
| --- | --- | ---: | ---: |
| `pygoat_command.py` | Unchanged function/decorator excerpt | 1 | 1 shell |
| `pygoat_sql.py` | Unchanged function excerpt | 0 | 1 SQL |
| `django_escape.py` | Unchanged function/decorator excerpt | 0 | 0 HTML trust-marker |
| `django_parameterized.py` | Dedented upstream method; body unchanged | 0 | 0 SQL |
| `pygoat_command_reassigned.py` | Minimized derivative with constant overwrite | 1 | 0 shell |
| `django_escape_removed.py` | Derivative removing HTML encoding | 0 | 1 HTML trust-marker |
| `django_parameterized_request.py` | Derivative adding request-sourced parameter | 0 | 0 SQL |
| `html_escape_is_not_shell_sanitization.py` | Derived wrong-context sanitizer | 1 | 1 shell |
| `django_escape_request.py` | Derivative adding request input before HTML encoding | 0 | 0 HTML trust-marker |

- [`manifest.json`](manifest.json) records pinned repositories/commits, original
  file/line spans, source/excerpt/fixture hashes, licenses, and modification notes.
- [`expected.json`](expected.json) is the **sole finding oracle**. Unique anchors
  and focused subranges select exact UTF-8 byte locations. Missing or extra
  findings fail comparison, including findings in negative cases.
- [`rules.yaml`](rules.yaml) separates structural detection from taint detection.
  The HTML rule treats `str(...)` conversions as declared fixture sources, so the
  unchanged encoding implementation has a local source to analyze. This is not
  a production source model or an expansion of release vulnerability coverage.
- [`licenses/PyGoat-MIT.txt`](licenses/PyGoat-MIT.txt) and
  [`licenses/Django-BSD.txt`](licenses/Django-BSD.txt) retain complete notices.

The real Django `escape` implementation encodes text **before** constructing a
`SafeString`. The trust marker alone is not encoding. HTML encoding is declared
only in the HTML rule, not in the shell or SQL rules. Safe SQL parameter binding
is represented by focusing the sink on the query string, not by sanitizing the
parameter value.

No unmodified request-to-constant-overwrite-to-shell example was selected: the
pure reassignment-kill case is explicitly derived. Do not present it as an
upstream safe endpoint. Source excerpts omit surrounding module/class context;
they do not establish full framework behavior.

## Reference checks

Use the [pinned reference versions](../../../conformance/reference/baselines.json)
and externally installed tools. From the repository root:

```bash
python3 scripts/check_rule_conformance.py \
  --suite tests/fixtures/python/oss \
  --tool opengrep --executable /absolute/path/to/opengrep

python3 scripts/check_rule_conformance.py \
  --suite tests/fixtures/python/oss \
  --tool semgrep --executable /absolute/path/to/semgrep
```

Optional `--output` writes an observation outside the fixture suites; it never
updates this oracle. These commands scan every listed file offline, verify tool
versions, and compare complete findings and byte spans. They do not import the
inputs, validate runtime behavior, or compare traces.

Retained observations: [OpenGrep 1.30.0](../../../../docs/research/evidence/opengrep-1.30.0-oss-corpus.json)
and [Semgrep CE 1.178.0](../../../../docs/research/evidence/semgrep-1.178.0-oss-corpus.json).
Both report seven findings and match this oracle. The separate
[reference conformance suite](../../../conformance/reference/README.md) still
preserves its known exact-sanitizer disagreement.

## Rust prototype boundary

The [throwaway native experiment](../../../../tools/python-analysis-prototype/README.md),
retained on branch `prototype/python-local-analysis`, now reproduces all seven
finding spans and checks the trace source anchors in `expected.json`, including
both SQL input origins. Human feedback is pending; this is not a production
scanner capability or a whole-file clean verdict. The provenance/oracle files
remain the original pre-experiment snapshots. The reference checker still
compares only finding locations, not traces.

The original functions expose decorators, exceptions, container use, and
framework calls. Findings must survive unsupported constructs, but a scanner
must visibly report incomplete analysis where those constructs are unmodeled.
Zero expected taint findings for a named rule is **not** a whole-file clean
security verdict. Isolated loop/return/exception and unsupported-code cases now
live with the experiment under the [runnable prototype scope](../../../../.scratch/sast-scanner/issues/05-python-prototype.md).

See [corpus research](../../../../docs/research/python-oss-test-corpus.md) for the
primary-source review and remaining release-evidence gaps.
