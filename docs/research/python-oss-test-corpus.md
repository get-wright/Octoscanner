# Pinned Python OSS regression corpus

## Purpose and status

Source inspection and offline fixtures for a Python-first SAST prototype, covering structural matching and within-function taint analysis. [The retained corpus](../../tests/fixtures/python/oss/README.md) has nine cases, four fixture-specific rules, and seven manually reviewed findings. Both pinned reference scanners match that finding oracle. [A throwaway native Rust experiment](python-analysis-prototype.md) now matches the selected findings/traces while reporting incomplete analysis; no production scanner exists and no application was executed. Project-wide, cross-file analysis remains a release requirement and is not established by this corpus.

Use pinned source revisions, retain upstream licenses when copying excerpts, and distinguish unchanged upstream code from our derived fixtures. CI should scan local fixtures offline, not fetch moving branch heads or start vulnerable services.

## 1. PyGoat: positive cases

Repository: [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat).
Pinned revision: `19d17cc8874861142b330636d068bbde54e86b85`.
License inspected: [MIT, copyright 2020 pygoat](https://github.com/adeyosemanputra/pygoat/blob/19d17cc8874861142b330636d068bbde54e86b85/LICENSE.md). Preserve its full notice with copied or adapted excerpts.

### Command injection through branches and formatting

Primary source: [`introduction/views.py`, lines 415–434](https://github.com/adeyosemanputra/pygoat/blob/19d17cc8874861142b330636d068bbde54e86b85/introduction/views.py#L415-L434), function `cmd_lab`.

Observed flow:

- `request.POST.get('domain')` supplies user input.
- `re.sub(...)` removes optional protocol and `www` prefixes.
- A branch builds either `"nslookup {}".format(domain)` or `"dig {}".format(domain)`.
- `subprocess.Popen(command, shell=True, ...)` interprets the result as a shell command.

Expected result for a request-input-to-shell-command rule: a finding at the `Popen` sink, with a trace back to the request input.

The prefix removal is not shell sanitization: shell metacharacters later in the string remain. This is a useful negative test for incorrectly declaring arbitrary transformations to be sanitizers.

Analysis prerequisites exposed by this real example: keyword arguments, propagation through string formatting and `re.sub`, branch joins, decorators, and exception blocks. These require explicit propagation models or a documented conservative call policy; tree parsing alone does not establish the flow.

### SQL injection through string concatenation

Primary source: [`introduction/views.py`, lines 146–162](https://github.com/adeyosemanputra/pygoat/blob/19d17cc8874861142b330636d068bbde54e86b85/introduction/views.py#L146-L162), function `sql_lab`.

Observed flow:

- Request parameters provide `name` and `password`.
- They are concatenated into the SQL query string.
- `login.objects.raw(sql_query)` receives that string.

Expected result for a request-input-to-SQL-query rule: a finding at the `raw` call. A structural rule for raw SQL calls may also match, but that alone does not prove SQL injection.

## 2. Django: safe SQL counterexamples

Repository: [django/django](https://github.com/django/django).
Pinned revision: `5a4511adb247a44a1cada11fe4763abba0a42663`.
License inspected: [BSD-3-Clause](https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/LICENSE). Preserve the upstream notice and terms with copied or adapted excerpts.

Primary source: [`tests/raw_query/tests.py`, lines 221–259](https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/tests/raw_query/tests.py#L221-L259).

`test_params` and `test_pyformat_params` use constant SQL templates and pass values separately through `params`. They provide real upstream counterexamples to a rule that indiscriminately flags all `raw` calls.

Upstream guidance: [parameterized raw queries and the interpolation warning](https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/docs/topics/db/sql.txt#L213-L262).

Expected result for a SQL-query-string taint rule: no finding for these constant query strings. Structural rules targeting all raw queries may legitimately report them; expectations must be tied to a specific rule, not to an absolute assertion that the whole file is safe.

The original tests do not take request input. Add a clearly marked derived fixture using a request-sourced value passed only as a SQL parameter, preserving the constant template. This checks that tainted parameter values are not confused with a tainted SQL query string. Do not describe that derived fixture as unchanged upstream code.

Parameterized execution is not a generic sanitizer of every value or every SQL expression. The sink must target the query argument rather than indiscriminately treating all call arguments as injectable SQL.

## Compatibility issue revealed by the corpus

The user approved adding `focus-metavariable` to the rule subset, so taint sink patterns can focus on the command or SQL-query argument.

Primary semantic references: [Semgrep taint-mode overview](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/overview), [advanced taint documentation](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/advanced), and [pattern syntax](https://semgrep.dev/docs/writing-rules/pattern-syntax). The advanced documentation confirms focusing one sink argument; [Initial parser and rule evidence](parser-and-rule-foundations.md) records that verification. [Compatibility research](rule-compatibility-contract.md) now pins both reference engines and retains their observations, including a separate exact-sanitizer disagreement.

## Retained corpus organization

The [offline corpus](../../tests/fixtures/python/oss/README.md) contains two kinds of inputs:

1. Pinned upstream excerpts for real syntax and real flows, with repository, commit, path, original line span, full license, and extraction notes.
2. Small derived and hand-written fixtures to isolate one behavior: reassignment, true sanitization, ellipses, repeated metavariable equality, branch merging, and unsupported rule diagnostics.

Store expected findings as rule-specific sink locations and required trace endpoints. Avoid exact whole-project finding counts without a manually reviewed oracle. Do not use another scanner's output as the only ground truth.

## 3. Django: context-appropriate HTML encoding

Primary source: [`django/utils/html.py`, lines 52–62](https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/django/utils/html.py#L52-L62), the decorated `escape` function, at the same pinned Django revision and BSD-3-Clause license.

Its return expression is `SafeString(html.escape(str(text)))`. The accompanying upstream docstring specifies encoding ampersands, quotes, and angle brackets for HTML. This is a real encoding implementation, not an invented sanitizer call. The original conversion `str(text)` is declared a source in the fixture-specific HTML rule; `html.escape(...)` is an exact sanitizer, and the argument of `SafeString(...)` is the HTML trust boundary. Expected result: no finding for that rule. A derivative removes `html.escape`, leaving `SafeString(str(text))`; expected result: one finding. Another derivative adds explicit request input before the original encoding sequence.

This validates a rule-specific HTML encoding boundary, not a complete request-to-browser exploit analysis. The synthetic `str(...)` source model is only for the fixture suite. It does not change the initial release vulnerability scope.

Context7 was also consulted through `/pallets/markupsafe` for the related distinction between encoding and marking data safe. Its returned `docs/escaping.md` link was not present in the upstream repository, so primary-source verification used [the actual documentation entry point](https://github.com/pallets/markupsafe/blob/b2e4d9c7687be25695fffbe93a37622302b24fb1/docs/escaping.rst) and [the implementation/docstrings](https://github.com/pallets/markupsafe/blob/b2e4d9c7687be25695fffbe93a37622302b24fb1/src/markupsafe/__init__.py#L24-L135) at revision `b2e4d9c7687be25695fffbe93a37622302b24fb1`. They confirm the encoding/trust-marker distinction and the `__html__` trust protocol. This is contextual verification, not the pinned Django oracle. Django's verified `escape` body always converts to `str` before HTML encoding; do not generalize a sanitizer model to `conditional_escape` or arbitrary objects with `__html__` methods.

HTML encoding is not shell/SQL sanitization. The combined derivative using HTML encoding before PyGoat-style shell formatting still has a shell-taint finding; its rule deliberately has no HTML sanitizer. No claim is made about safety in JavaScript, CSS, URL, or arbitrary HTML contexts.

## Reassignment evidence and explicit gap

No unmodified request-input-to-unconditional-constant-overwrite-to-shell example was selected from the reviewed sources. The retained reassignment fixture is a clearly marked derivative of `cmd_lab`: after obtaining `domain` from the request, it assigns the constant `example.org` before formatting the command. Expected result: the shell-enabled structural rule still matches, but the request-to-shell taint rule does not. This is a regression oracle for a local reassignment kill, not evidence that upstream PyGoat contains that safe endpoint.

## Provenance and observed reference results

[The manifest](../../tests/fixtures/python/oss/manifest.json) records immutable repository revisions, original line spans, original whole-file/excerpt hashes, fixture hashes, full retained licenses, and modification notes. Three function excerpts preserve their selected source/decorator bytes after provenance comments; the original Django parameter test is explicitly labeled as dedented, with its class context removed. Five additional derivatives isolate individual behaviors.

[The sole expected-finding oracle](../../tests/fixtures/python/oss/expected.json) selects rule-specific sink byte spans through unique anchors and focus subranges, and records future trace origins. It was reviewed from source flows before invoking either reference tool. Parameter values remain tainted in the request-derived SQL case; only the constant query argument is excluded from the sink finding.

Reference observations on all nine files:

- [OpenGrep 1.30.0](evidence/opengrep-1.30.0-oss-corpus.json): seven expected/observed findings, no differences, exit 0.
- [Semgrep CE 1.178.0](evidence/semgrep-1.178.0-oss-corpus.json): seven expected/observed findings, no differences, exit 0.

These observations compare finding sets and exact UTF-8 byte spans, not traces or analysis-completeness diagnostics. The separate 16-rule reference suite's known Semgrep exact-sanitizer disagreement remains unchanged. Copied inputs are parsed/scanned as text only; neither vulnerable application nor Django tests are executed.

[The approved prototype policy](../../.scratch/sast-scanner/issues/03-prototype-analysis-policy.md) propagates unknown-call arguments/receivers to return values unless overridden, so formatting and prefix removal preserve taint. [The bounded native experiment](python-analysis-prototype.md) now supplies implementation evidence for these selected flows; human feedback and production design remain pending.

## Remaining gaps

- The pure reassignment-kill oracle is derived rather than an unchanged upstream endpoint.
- The native prototype now demonstrates selected matching/trace/control cases, but remains incomplete and awaits human feedback. Full rule/language coverage and precise exception/heap semantics remain unestablished.
- Cross-file fixtures and representative performance workloads remain release work.
- Additional context-specific library models need independent review; this corpus does not establish full framework semantics or general sanitizer safety.
