# Select the Python prototype's analysis policy

Type: grilling
Status: resolved
Claimed by: none
Blocked by: 01, 02, 10

## Question

Which explicit data-flow policy makes the within-function Python prototype useful without disguising unsupported semantics?

## Decision scenarios

- Assignments, reassignment kills, conditionals, loops with a fixed point, early returns, and exception flow.
- Unknown call results, mutation through calls, string formatting, and the PyGoat prefix-removal flow.
- Sanitizer expressions versus side effects; security-context-specific behavior and argument-focused sinks.
- Aliases, attributes, containers, closures, and unsupported constructs: model, conservative approximation, or explicit incomplete-analysis diagnostic?
- Trace granularity and stable source locations.

## Recommended starting position

Use explicit local control flow, a monotone taint worklist, and models for the verified OSS flows. Preserve taint through known non-sanitizing transformations. Document an unknown-call policy and visible analysis gaps. Restrict the first prototype's semantic surface where needed rather than claiming Python-wide soundness.

These were recommendations pending live confirmation; the accepted prototype policy is recorded below.

## Answer

The user approved all three recommended defaults:

1. **Control flow:** flow-sensitive within-function analysis of assignments, reassignment kills, branches, loops, returns, and conservative exception paths. Use bounded fixed-point iteration for loops; exhaustion produces an incomplete result rather than a clean scan.
2. **Unknown calls:** propagate taint from arguments and receivers to an unknown call's returned value unless an explicit model or declared sanitizer overrides that behavior. This covers non-sanitizing formatting and prefix removal without inventing arbitrary side effects.
3. **Unsupported code:** retain findings but explicitly mark analysis incomplete when mutation, aliasing, or dynamic behavior is not modeled. Unsupported rule features remain pre-scan configuration failures.

Use the already approved [exactness policy](10-exactness-semantics.md) for sanitizers and argument-focused sinks. Taint traces retain source/flow/sink byte locations. The first prototype can focus on local bindings and immutable-value flows while surfacing unsupported semantics; it must not claim full Python soundness.

These are prototype policies, not an approval of every proposed schema restriction, final architecture, or project-wide solver. Production cross-file taint remains required. The [Python experiment](05-python-prototype.md) must establish runnable evidence before implementation planning.
