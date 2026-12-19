# Project guidance

## Agent skills

### Issue tracker

Issues and specs are tracked in GitHub Issues on `get-wright/Octoscanner` via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Incoming reports use the default five-role triage vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context repo (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

## Planning entry point

For scanner design, ticket selection, or implementation readiness, start at `.scratch/sast-scanner/map.md`. The map links decisions and open questions; implementation begins after the relevant decisions become a spec and implementation tickets.

For test-corpus selection or copied OSS fixtures, read `docs/research/python-oss-test-corpus.md` for pinned upstream examples, licensing, and the distinction between original and derived fixtures.

For rule compilation or compatibility testing, read `docs/research/rule-compatibility-contract.md` and `tests/conformance/reference/README.md`. They distinguish proposed scanner capabilities from reference evidence and preserve a known exact-sanitizer disagreement.
