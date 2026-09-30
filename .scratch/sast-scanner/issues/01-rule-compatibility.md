# Establish the rule compatibility contract

Type: research
Status: resolved
Claimed by: none
Blocked by: none

## Question

What exact syntax and semantics must the agreed subset preserve, and which pinned Semgrep/OpenGrep reference can provide reproducible conformance evidence?

## Resolution evidence

- Pin reference versions or commits and cite primary documentation/source.
- Enumerate supported YAML fields, combinator nesting, pattern forms, metavariable binding/equality, ellipsis positions, inside/exclusion range semantics, focus behavior, and taint source/sink/sanitizer defaults.
- Separate matched structural compatibility from semantic extensions such as name/type resolution or constant propagation. Existing rule syntax alone is not a promise of full reference findings.
- Define explicit rejection of unsupported fields/forms and malformed pattern diagnostics.
- Include positive and negative conformance cases, particularly focused SQL sinks with tainted bound parameters and repeated metavariables.
- Identify reference-tool and borrowed-test licensing constraints. Use independently authored fixtures unless reuse is explicitly licensed and attributed.

## Initial observations

Current Semgrep documentation verifies that `focus-metavariable` can identify one argument as the actual taint sink. The reference executable's availability is not a pinned semantic baseline. See [Initial parser and rule evidence](../../../docs/research/parser-and-rule-foundations.md) for primary-source links and remaining gaps.

## Answer

Completed the primary-source investigation in [Rule compatibility: pinned evidence and proposed Python profile](../../../docs/research/rule-compatibility-contract.md).

- Pinned and independently ran Semgrep CE 1.178.0 and OpenGrep 1.30.0; pinned their source commits and the documentation revision.
- Authored a [reference suite](../../../tests/conformance/reference/README.md) covering 16 rules and 24 expected findings with exact byte-span checks. OpenGrep matches the complete oracle. Semgrep reports the same 24 findings plus one returned exact-sanitizer finding; the discrepancy remains visible and makes its conformance command exit 1.
- Recorded schema/formula/pattern restrictions, evaluation order, binding semantics, exactness defaults, semantic extensions, unsupported-feature diagnostics, and licensing/reuse boundaries.
- Added six proposed rejection fixtures for the future Rust scanner, explicitly not reported as implemented or passing.
- The proposed profile is not a capability claim: the Rust engine and pattern lowering still need implementation evidence.
- The research exposed a real unresolved product choice, captured separately in [Select exactness semantics at the reference divergence](10-exactness-semantics.md). Prototype and project-wide policy decisions now depend on it.

No reference-engine code, borrowed upstream engine tests, or registry rule pack was copied into the project. No vulnerable application was executed.
