# Validate Python matching and within-function taint with a prototype

Type: prototype
Status: claimed
Claimed by: python-analysis-prototype-session
Blocked by: 01, 02, 03, 04

## Question

Does the proposed pattern representation and local taint model correctly handle the agreed rule subset and real Python OSS flows, with understandable findings and explicit unsupported-feature diagnostics?

## Evidence gate

- First agree one precise runnable question and prototype scope with the user.
- Follow the prototype skill's branch/directory and handoff procedure; link retained primary-source artifacts here.
- Demonstrate YAML loading, pattern fragments, metavariable equality, ellipses, composition/exclusion/inside semantics, and focused sinks on selected cases.
- Demonstrate source-to-sink traces, branch joins, sanitization, reassignment kills, and unknown-call behavior on pinned and isolated fixtures.
- Compare selected conformance cases with the pinned reference from the compatibility investigation.
- Obtain human feedback on CLI output and trace usefulness; record what worked, failed, and changed the design.
- Keep findings about the experiment separate from production capability claims. Cross-file taint is outside this prototype's promise.

## Completion

A linked runnable experiment plus a user-reviewed answer about the model and its limitations. Throwaway code is evidence, not an implicit production implementation.

## Comments

The blockers are resolved. The user approved proceeding with the bounded native CLI experiment after the following question was proposed:

> Can a throwaway Rust/tree-sitter CLI reproduce the manually specified structural and local-taint findings in the reference and offline OSS suites, while producing useful source-to-sink traces and visible incomplete-analysis diagnostics?

Proposed scope: the existing 16-rule/24-finding [reference suite](../../../tests/conformance/reference/README.md), four-rule/seven-finding [OSS corpus](../../../tests/fixtures/python/oss/README.md), the proposed invalid-rule cases, and a few isolated loop/return/exception/unsupported-mutation cases for the approved policy. Preserve the known reference disagreement; do not regenerate any oracle from prototype output. Demonstrate local analysis only; cross-file traversal, watch mode, production packaging, and speedup claims are excluded from this experiment.

The native CLI shape follows the user's Rust/tree-sitter and CLI-first requirements: a JavaScript/HTML simulation would not answer the actual parser/matcher question. Retain the prototype skill's throwaway labeling, explicit question, visible state, simple run command, branch preservation, and human feedback principles. Delegated setup defaults: keep the standalone experiment in `tools/python-analysis-prototype/`, initialize the existing planning/research baseline on `main`, and preserve experiment code on `prototype/python-local-analysis`. No production workspace is introduced. Detailed prototype-only schema limits and trace presentation remain explicit experiment choices, not approved release architecture.

## Execution evidence — human feedback pending

The [standalone native experiment](../../../tools/python-analysis-prototype/README.md) is runnable and retained on `prototype/python-local-analysis`; `main` remains the planning/research baseline `5cdafce`. [Research observations](../../../docs/research/python-analysis-prototype.md) explain what was learned without approving production architecture.

[The retained summary](../../../tools/python-analysis-prototype/evidence/summary.json) records 24/24 reference findings, 7/7 pinned OSS findings, and 19/19 isolated control/lowering findings, all with matching byte spans and no missing/unexpected findings. Both SQL input origins and trace source/sink byte slices are checked. Six existing proposed diagnostic cases and six extra configuration probes reject before source reads. Forced loop exhaustion produces an incomplete result while retaining findings.

All normal scans deliberately report incomplete analysis for opaque effects and additional unmodeled constructs. The [terminal walkthrough](../../../tools/python-analysis-prototype/evidence/terminal.txt) exposes source, propagation, and sink locations; `--state` exposes normal and terminating local states. Prototype-only profile restrictions, experimental limits/exit codes, and absent performance/cross-file capabilities are explicit in the README. No vulnerable program was executed and no baseline finding oracle was regenerated.

Await user feedback on trace readability and usefulness of the incomplete-analysis warnings before resolving this ticket. The runnable artifact is evidence, not a production implementation or a validated module-seam design.

## Repository smoke extension

At the user's request, randomly selected Starlette from a stated five-repository pool, pinned commit `63c5760d8a672cee96e1e523d84bfa1c77d9ee4c`, and scanned all 84 Python files (21,890 lines) without executing the repository. [The research note](../../../docs/research/starlette-repository-smoke-scan.md) links the six disclosed smoke rules, input hashes, complete report, BSD notice, syntax sanity counts, timings, and pinned reproduction wrapper.

The unchanged release engine returned zero rule matches with no source-parser or budget failures, but exit 3 / incomplete analysis and 11,290 warnings. First scan wall time was 0.394 seconds; this is not a comparative benchmark or a clean security verdict. A second local reproduction retained identical JSON results. The warning volume exposes a reporting/usability gap; it must not be hidden to make the scan appear complete. Human review remains pending.

## Comparative benchmark preserved and Django profiled

At the user's request, [the comparison and diagnosis](../../../docs/research/engine-comparison-eval.md) now retain the original prototype/Semgrep/OpenGrep benchmark harness, available outputs, pinned source archives/licenses, input/rule/source hashes, and fresh Django measurements. CodeQL comparisons and artifacts are excluded at the user's subsequent request.

Three fresh single-worker Django trials reproduce a prototype median of 15.54 s versus Semgrep's 2.54 s (6.12×). Full prototype output exactly matches the recovered original: zero findings, 140,169 warnings, incomplete status, and exit 3. Two structural budget warnings and one deliberately invalid upstream syntax fixture remain explicit.

Native sampling and isolated instrumentation identify repository-wide linear diagnostic deduplication as the dominant cost: 12.23 billion entries examined, about 9.82 s. A current-file lookup control examines 38.94 million entries and has a 5.21 s median, preserving every output field and existing independent conformance oracle. JSON serialization/writing takes only about 0.05 s on this local-file destination. Function-ancestry root rescans and matching allocation churn are secondary candidates.

The instrumentation and single-variable control are retained profiling probes applied to disposable source copies. Scanner runtime source is unchanged. These results inform release acceptance and future measured optimization; they do not approve production architecture, resolve the prototype feedback gate, or satisfy cross-function analysis.
