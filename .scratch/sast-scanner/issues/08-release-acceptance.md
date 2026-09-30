# Set release acceptance and CLI contracts

Type: grilling
Status: open
Claimed by: none
Blocked by: 05, 06, 07

## Question

Which measurable correctness, performance, and usability requirements make the first project-wide scanner release acceptable?

## Confirmed input

The user selected **both** full-repository throughput and low-latency repeated scans, and approved a **persistent CLI watch mode** alongside batch scanning. [The matcher design note](../../../docs/research/matcher-engine-design.md#accepted-performance-objectives) records these requirements and proposed strategies. Numeric budgets, command spelling, watch/cache implementation, and measured speedups remain unsettled; the ticket remains open.

## Decision scenarios

- Required vulnerability classes and benchmark cases per target language, including safe counterparts and cross-file traces.
- Supported-subset conformance expectations versus reference tools, with rule-specific false-positive/false-negative review.
- Representative project sizes, scan-time and memory budgets, recursion/worklist bounds, cancellation, and incomplete-analysis reporting.
- CLI arguments, path selection, ignore rules, exit codes separating findings from scan failure, deterministic JSON schema, and terminal traces.
- CI/offline behavior, dependency and fixture licensing, and whether SARIF or other integrations belong in this release or a later milestone.

## Completion

A user-approved acceptance matrix and CLI contract backed by prototype and language evidence, suitable for copying into the build spec without hidden defaults.

## Assets

[Fast rule matching: design proposal and benchmark contract](../../../docs/research/matcher-engine-design.md) distinguishes cold CLI time from warm matching, specifies equal-resource/equivalent-semantics comparisons, and identifies workload decisions still requiring user input.
