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
