# Validate Python matching and within-function taint with a prototype

Type: prototype
Status: resolved
Claimed by: none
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

## Answer

Resolved with human feedback after reviewing the retained throwaway experiment on `origin/prototype/python-local-analysis` (`8af57eb3209a29bc107e3208e3d3501658b79189`, kept out of `main`) and its architectural evaluation in [Prototype evaluation and CST-to-taint pipeline feasibility](../../../docs/research/prototype-ast-to-taint-evaluation.md).

### Evidence gate verdict

**Passed as throwaway evidence; discard prototype internals for production.**

- **What worked (validated):**
  - Annotated span-based pattern rewriting handles Python metavariables, ellipses, comments, quoted literals, and marker-name collisions without forking `tree-sitter-python`.
  - Pattern composition (`and`, `or`, `inside`, `not`, `focus`), exactness semantics matching [ADR 0001](../../../docs/adr/0001-rule-exactness-semantics.md), fail-closed pre-read YAML validation (12/12 invalid-config rejections), and local taint semantics matched every independent oracle: **24/24** reference findings, **7/7** pinned OSS findings, and **19/19** isolated control-flow/lowering findings with exact byte spans, plus explicit `W_LOOP_BUDGET` exit on forced loop exhaustion.
- **What hit structural ceilings (observed on Starlette and Django):**
  - Direct CST-walk taint interpretation (`taint.rs`), flat string-keyed environments with whole-environment mutation contamination, per-node `String` heap cloning (`syntax.rs`), and unindexed brute-force matching (`matcher.rs`, hitting 2 `W_MATCH_BUDGET` warnings on Django) do not scale across four languages or cross-file taint.
  - Per-node incomplete-analysis output produced **11,290** warnings on Starlette (84 files) and **140,169** warnings (52.7 MB JSON) on Django (2,932 files). Cross-file linear warning deduplication dominated the Django single-worker runtime (9.82 s of 15.54 s median vs Semgrep's 2.54 s; a file-local lookup control dropped median to 5.21 s with identical output).

### User feedback and design decisions carried forward

- **Default CLI taint traces:** Keep the `source → assignment/call/hop → sink` progression, collapse nested sub-expression steps (such as chained string concatenations in `pygoat_sql.py`) to statement/binding steps, and omit raw byte offsets from default human CLI output.
- **Default CLI incomplete-analysis reporting:** Show a concise summary grouped by category and count in default human CLI output—separating hard failures (such as parse or budget exhaustion errors) from routine unmodeled language features—while exposing full site-deduplicated details in JSON output or behind a verbose flag. (Exact CLI flags, schema, and exit codes belong to [Set release acceptance and CLI contracts](08-release-acceptance.md).)
- **Production architecture shift:** Do not evolve the throwaway prototype crate into the production scanner. Design the production engine around a staged *CST → normalized AST → named AST → IL → CFG → summary-based taint* pipeline in [Choose module seams and the buildable architecture](09-module-boundaries.md).

### Primary-source pointers

- Throwaway prototype, Starlette smoke scan, and preserved Django comparison/profiling artifacts: git branch `origin/prototype/python-local-analysis` at commit `8af57eb3209a29bc107e3208e3d3501658b79189` (`tools/python-analysis-prototype/`, `docs/research/python-analysis-prototype.md`, `docs/research/starlette-repository-smoke-scan.md`, `docs/research/engine-comparison-eval.md`).
- Main-branch evaluation synthesizing those artifacts: [Prototype evaluation and CST-to-taint pipeline feasibility](../../../docs/research/prototype-ast-to-taint-evaluation.md).
