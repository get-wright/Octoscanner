# Select exactness semantics at the reference divergence

Type: grilling
Status: resolved
Claimed by: none
Blocked by: 01

## Question

When the pinned references disagree about an exact sanitizer's returned value, which behavior should the scanner adopt? Should the profile accept explicit boolean `exact` on source/sink/sanitizer entries and freeze the documented defaults?

## Evidence

[Rule compatibility research](../../../docs/research/rule-compatibility-contract.md) and its linked conformance reports reproduce the disagreement:

- OpenGrep 1.30.0 agrees with the manual expectation that the declared sanitizer's returned value is safe for that rule.
- Semgrep CE 1.178.0 reports the returned value as tainted in the tested case.
- Both report a sink nested inside the sanitizer's argument evaluation when the sanitizer is exact.

This is synthetic, rule-defined behavior, not an independently verified vulnerability in an application or a diagnosis of a reference-engine bug.

## Recommendation

Adopt OpenGrep's observed behavior at this boundary: an exact sanitizer removes the relevant taint from its result, not from a nested sink evaluated before it and not by mutating the original argument. Preserve the agreed shared semantics elsewhere.

Accept optional boolean `exact` for source, sink, and sanitizer entries; freeze omitted defaults as source=false, sanitizer=false, sink=true. Preserve the reference nonexact behavior for existing rules and encourage authors to make exactness explicit. Continue rejecting unsupported side-effect and advanced taint fields.

List-valued focus, multiple-focus semantics, nested negative objects, and semantic extensions remain capability-gated pending their own tests; they are not silently mapped onto simpler constructs.

## Completion

A live user decision on the divergence and exactness fields, recorded here and linked to the prototype-policy ticket. Do not choose a behavior merely to make both reference commands appear green. If the user chooses a different oracle, record why before deliberately revising expected fixtures.

## Answer

The user answered **Yes** to adopting the recommended exact-sanitizer-result policy and explicit `exact` booleans.

- An exact sanitizer removes the relevant taint from its result, but does not suppress a sink evaluated inside its arguments or mutate its original argument.
- Accept optional boolean `exact` on source, sink, and sanitizer entries. Freeze omitted defaults as source=false, sanitizer=false, sink=true.
- Preserve nonexact semantics for rules that omit `exact`; advanced side-effect options remain outside the initial supported profile.
- Keep the manual oracle unchanged. Semgrep's extra finding stays visible as a known reference disagreement, not an allowed silent discrepancy in the future Rust scanner.
- This decision approves exactness policy, not every proposed schema restriction or a blanket preference for OpenGrep on future disagreements.

Recorded in [ADR-0001](../../../docs/adr/0001-rule-exactness-semantics.md). The remaining prototype policy is decided in [Select the Python prototype's analysis policy](03-prototype-analysis-policy.md).
