# Project guidance

## Agent skills

### Issue tracker

Planning and implementation tickets live in local Markdown under `.scratch/`. Before creating, claiming, or resolving tickets, read `docs/agents/issue-tracker.md`.

### Triage labels

Incoming reports use the default triage vocabulary. Before triaging a report, read `docs/agents/triage-labels.md`.

### Domain docs

This is a single-context project. Before exploring or changing domain behavior, read `docs/agents/domain.md` and the documents it points to.

## Planning entry point

For scanner design, ticket selection, or implementation readiness, start at `.scratch/sast-scanner/map.md`. The map links decisions and open questions; implementation begins after the relevant decisions become a spec and implementation tickets.

For test-corpus selection or copied OSS fixtures, read `docs/research/python-oss-test-corpus.md` for pinned upstream examples, licensing, and the distinction between original and derived fixtures.

For rule compilation or compatibility testing, read `docs/research/rule-compatibility-contract.md` and `tests/conformance/reference/README.md`. They distinguish proposed scanner capabilities from reference evidence and preserve a known exact-sanitizer disagreement.
