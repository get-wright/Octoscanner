# Complete the pinned Python OSS regression corpus

Type: research
Status: resolved
Claimed by: none
Blocked by: none

## Question

Which licensed, pinned real OSS examples and clearly marked derivatives provide trustworthy prototype oracles for vulnerable flows, safe handling, sanitization, and reassignment?

## Resolution evidence

- Build on `docs/research/python-oss-test-corpus.md` rather than repeating its evidence here.
- Verify a real context-appropriate sanitizer example and a real reassignment-kill example, or explicitly record a gap and a proposed derived fixture.
- Retain repository, commit, original path/span, license, and modification notes for every selected excerpt.
- Separate structural-rule expectations from taint-rule expectations; safe parameter binding is not a generic sanitizer.
- Propose offline fixture layout and rule-specific expected sink spans and trace endpoints.
- Manually review source-based expected outcomes. Another scanner may be a differential reference, not the sole oracle.

## Initial observations

At the start of this investigation, the note contained verified PyGoat command/SQL flows and Django parameterized-query tests; no Rust scanner existed.

## Answer

[Corpus research](../../../docs/research/python-oss-test-corpus.md) and [the offline fixture README](../../../tests/fixtures/python/oss/README.md) now define nine pinned, licensed cases with four fixture-specific rules and seven manually reviewed expected findings.

- Three unchanged function/decorator excerpts cover PyGoat command/SQL flows and Django's real HTML encoding implementation. The Django parameterized-query method is separately labeled as dedented with class context removed.
- Five derivatives isolate constant reassignment, removed HTML encoding, explicit request input before HTML encoding, safe request-sourced SQL parameters, and HTML encoding incorrectly used in a shell context.
- The pure reassignment-kill case remains an explicit upstream-evidence gap: it is a derivative, not an unchanged safe PyGoat endpoint.
- [Provenance](../../../tests/fixtures/python/oss/manifest.json) retains commits, source paths/line spans, whole-file/excerpt/fixture hashes, full upstream licenses, and modification notes. Extraction bytes, hashes, and Python syntax were verified without importing or executing any application.
- [Expected findings](../../../tests/fixtures/python/oss/expected.json) distinguish structural calls from rule-specific focused taint sinks and include future trace origins. This is the sole finding oracle; reference output never rewrites it.
- [OpenGrep 1.30.0](../../../docs/research/evidence/opengrep-1.30.0-oss-corpus.json) and [Semgrep CE 1.178.0](../../../docs/research/evidence/semgrep-1.178.0-oss-corpus.json) each scanned all nine inputs and matched seven findings/byte spans, exit 0. These results do not validate traces, completeness diagnostics, or Rust scanner behavior. The separate reference suite's exact-sanitizer divergence remains visible.

The existing checker gained a local `--suite` option while retaining canonical version pins and oracle-output protection; all eleven checker tests pass. No vulnerable program or Django test was executed. Prototype correctness, cross-file behavior, and performance remain separate evidence gates.
