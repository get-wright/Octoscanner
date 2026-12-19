#!/usr/bin/env python3
"""Offline dependency license and ADR 0004 workspace-DAG checker (stdlib only).

Runs two checks against `cargo metadata --format-version 1 --locked`:
1. Workspace DAG & quarantine check (ADR 0004): verifies the 5-crate acyclic graph
   and ensures `tree-sitter*` is linked only by `octo-lang`.
2. License & crate-ban check: verifies every reachable non-workspace normal/build
   dependency satisfies the strict OSI-approved permissive SPDX allowlist via full
   boolean expression evaluation (consistently rejecting non-OSI `CC0-1.0` and
   copyleft terms unless an OSI-permissive `OR` branch applies) and bans `notify`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import deque

ALLOWED_LICENSES = {
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "BSL-1.0",
}

EXPECTED_WORKSPACE_DEPS = {
    "octo-core": set(),
    "octo-lang": {"octo-core"},
    "octo-match": {"octo-core"},
    "octo-taint": {"octo-core"},
    "octo-cli": {"octo-core", "octo-lang", "octo-match", "octo-taint"},
}


def tokenize_spdx(expr: str) -> list[str]:
    # Normalize legacy slash separator used by some crates (e.g. "MIT/Apache-2.0").
    normalized = re.sub(r"\s*/\s*", " OR ", expr)
    tokens: list[str] = []
    i = 0
    while i < len(normalized):
        ch = normalized[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        else:
            j = i
            while j < len(normalized) and not normalized[j].isspace() and normalized[j] not in "()":
                j += 1
            tokens.append(normalized[i:j])
            i = j
    # Merge "X WITH Y" into a single license token.
    merged: list[str] = []
    k = 0
    while k < len(tokens):
        if k + 2 < len(tokens) and tokens[k + 1] == "WITH":
            merged.append(f"{tokens[k]} WITH {tokens[k + 2]}")
            k += 3
        else:
            merged.append(tokens[k])
            k += 1
    return merged


def spdx_satisfied(expr: str) -> bool:
    """Return True if the SPDX expression can be satisfied using only ALLOWED_LICENSES."""
    tokens = tokenize_spdx(expr)
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"unexpected end of SPDX expression: {expr!r}")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError(f"unmatched '(' in SPDX expression: {expr!r}")
            pos += 1
            return val
        pos += 1
        return tok in ALLOWED_LICENSES

    ok = parse_or()
    if pos != len(tokens):
        raise ValueError(f"unexpected token {tokens[pos]!r} in SPDX expression: {expr!r}")
    return ok


def runtime_dep_ids(node: dict) -> list[str]:
    ids: list[str] = []
    for dep in node.get("deps", []):
        kinds = dep.get("dep_kinds", [])
        # Include normal (kind is None) and build dependencies; skip dev-only.
        if not kinds or any(k.get("kind") in (None, "build") for k in kinds):
            ids.append(dep["pkg"])
    return ids


def transitive_closure(start_id: str, resolve_nodes: dict[str, dict]) -> set[str]:
    visited: set[str] = set()
    queue = deque(runtime_dep_ids(resolve_nodes[start_id]))
    while queue:
        pid = queue.popleft()
        if pid in visited:
            continue
        visited.add(pid)
        queue.extend(runtime_dep_ids(resolve_nodes[pid]))
    return visited


def check_workspace_dag(
    packages: dict[str, dict], ws_members: set[str], resolve_nodes: dict[str, dict]
) -> list[str]:
    errors: list[str] = []
    ws_by_name = {packages[pid]["name"]: pid for pid in ws_members}
    if set(ws_by_name) != set(EXPECTED_WORKSPACE_DEPS):
        errors.append(
            f"workspace members mismatch: expected {sorted(EXPECTED_WORKSPACE_DEPS)}, "
            f"found {sorted(ws_by_name)}"
        )

    for crate_name, expected_ws_deps in EXPECTED_WORKSPACE_DEPS.items():
        pid = ws_by_name.get(crate_name)
        if pid is None:
            continue
        pkg = packages[pid]
        node = resolve_nodes[pid]
        direct_deps = {packages[d]["name"] for d in runtime_dep_ids(node)}
        actual_ws_deps = direct_deps & set(EXPECTED_WORKSPACE_DEPS)
        if actual_ws_deps != expected_ws_deps:
            errors.append(
                f"ADR 0004 DAG violation in `{crate_name}`: expected workspace deps "
                f"{sorted(expected_ws_deps)}, found {sorted(actual_ws_deps)}"
            )

        direct_ts = sorted(d for d in direct_deps if d.startswith("tree-sitter"))
        if crate_name != "octo-lang" and direct_ts:
            errors.append(
                f"ADR 0004 quarantine violation: `{crate_name}` directly depends on {direct_ts}"
            )

        if crate_name == "octo-core" and "clap" in direct_deps:
            errors.append("ADR 0004 violation: `octo-core` must not depend on `clap`")

        if crate_name in ("octo-core", "octo-match", "octo-taint"):
            closure_names = {packages[d]["name"] for d in transitive_closure(pid, resolve_nodes)}
            ts_transitive = sorted(n for n in closure_names if n.startswith("tree-sitter"))
            if ts_transitive:
                errors.append(
                    f"ADR 0004 violation: `{crate_name}` transitively depends on {ts_transitive}"
                )

        for dep in pkg.get("dependencies", []):
            if dep["name"] == "notify":
                errors.append(f"banned crate `notify` declared in `{crate_name}`")

    return errors


def check_licenses(
    packages: dict[str, dict], ws_members: set[str], resolve_nodes: dict[str, dict]
) -> tuple[int, list[str]]:
    errors: list[str] = []
    reachable: set[str] = set()
    for pid in ws_members:
        reachable |= transitive_closure(pid, resolve_nodes)
    third_party = sorted(
        (packages[pid] for pid in reachable if pid not in ws_members),
        key=lambda p: (p["name"], p["version"]),
    )

    for pkg in third_party:
        name = pkg["name"]
        version = pkg["version"]
        lic = pkg.get("license")
        if name == "notify":
            errors.append(f"banned crate `notify` {version} present in resolved runtime graph")
        if not lic:
            errors.append(f"missing SPDX license metadata for `{name}` {version}")
            continue
        try:
            satisfied = spdx_satisfied(lic)
        except ValueError as exc:
            errors.append(f"invalid SPDX expression for `{name}` {version}: {exc}")
            continue
        if not satisfied:
            errors.append(
                f"license `{lic}` on `{name}` {version} is not satisfied by the OSI-permissive allowlist"
            )

    return len(third_party), errors


def main() -> int:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"error: cargo metadata failed:\n{proc.stderr}\n")
        return 1

    meta = json.loads(proc.stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    ws_members = set(meta["workspace_members"])
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    errors = check_workspace_dag(packages, ws_members, resolve_nodes)
    dep_count, license_errors = check_licenses(packages, ws_members, resolve_nodes)
    errors.extend(license_errors)

    if errors:
        for err in errors:
            sys.stderr.write(f"error: {err}\n")
        return 1

    print(
        f"OK: verified {dep_count} third-party runtime/build dependency(ies) "
        f"and ADR 0004 5-crate workspace DAG."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
