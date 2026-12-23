# SAST Scanner

Vocabulary for rules, findings, and security analysis of source code without executing the scanned program.

## Language

**Rule**:
A declaration of a code condition to detect and the finding to report when that condition is satisfied.

**Structural pattern**:
A description of code structure that may contain placeholders for expressions or sequences of code.

**Metavariable**:
A named placeholder in a structural pattern that binds to matching code.

**Taint source**:
A rule-defined origin of data considered untrusted for the security property being checked.

**Taint sink**:
A rule-defined use of data that is unsafe when the relevant value remains tainted.

**Sanitizer**:
A rule-defined transformation or check that removes the relevant taint for a particular security context, not a universal assertion that a value is safe.

**Finding**:
A reported instance of a rule condition, associated with a location in the scanned code.

**Taint trace**:
An explanation of the flow of tainted data from a source to a sink.

**Within-function analysis**:
Analysis of data flow inside one function, without following execution into other function bodies.

**Project-wide analysis**:
Analysis that follows data flow across function and file boundaries within a scanned project.

**Function summary**:
A context-sensitive record of how a function transfers taint from parameters, receivers, or internal **Taint source**s to its return value, directly mutated parameters, or internal **Taint sink**s.

**Library model**:
A declared **Function summary**, supplied with the scanner or by a user, for a function whose source body is outside the scan boundary or is deliberately overridden. It states how data moves and holds for every **Rule**; what is dangerous or safe for one security context belongs to that rule's **Taint source**s, **Taint sink**s and **Sanitizer**s.
_Avoid_: Plugin, resolver

**Vocab**:
A collection of **Library model**s grouped by language, either supplied with the scanner or by a user.

**Incomplete analysis**:
An explicit scan state and categorized diagnostic recording that unmodeled language behavior, missing project metadata, unresolved calls, syntax errors, or solver bounds prevented full coverage. Subdivided into **Analysis degradation** and **Precision-tier gap**.
_Avoid_: Partial analysis, silent fallback

**Analysis degradation**:
A hard **Incomplete analysis** event caused by abnormal scan failure—such as source syntax errors, matcher or solver resource-budget exhaustion, timeouts, or missing explicitly configured build metadata—that compromises even the promised **Precision tier**.

**Precision-tier gap**:
A routine **Incomplete analysis** event caused by code constructs or dynamic semantics explicitly documented as outside a language's promised **Precision tier** (such as opaque external call effects, dynamic reflection, or unmodeled aliasing).

**Precision tier**:
A documented per-language contract stating which cross-file resolution and data-flow semantics are promised versus reported as **Incomplete analysis**.

**Lost taint**:
Tainted data reaching a call or construct past which the analysis does not follow it. Reported on request as a **Precision-tier gap**.
