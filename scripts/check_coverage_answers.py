#!/usr/bin/env python3
"""Check the answers in tests/coverage by running the programs.

Runs the Python, C and C++ programs with a source() that returns a marked value and a sink() that
looks for it, and compares the lines where the marked value arrived with the stored answers. Every
sink has to be reached, so that an answer of "not reported" is also seen to be right. Go programs
and programs with a rule of their own are left out; tests/coverage/README.md says why.

Needs a gcc and g++ that know C++20 (tried with version 15). Not part of the test suite. Known gaps make no difference here.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAIN_FILE = {"python": "a.py", "c": "a.c", "cpp": "a.cc"}
COMPILER = {"c": ["gcc", "-std=gnu11"], "cpp": ["g++", "-std=c++20", "-fpermissive"]}

# Included before every C and C++ file. Prints `@@file:line:1` when marked data arrives.
C_RUNTIME = r"""
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SEEN(f, l, hit) fprintf(stderr, "@@%s:%d:%d\n", f, l, hit)
#ifdef __cplusplus
#include <string>
static inline void sink_(const char *f, int l, const char *p) { SEEN(f, l, p && strstr(p, "TAINT")); }
static inline void sink_(const char *f, int l, const std::string &p) { sink_(f, l, p.c_str()); }
static inline void sink_(const char *f, int l, long n) { SEEN(f, l, n == 4242); }
static inline void sink_(const char *f, int l, int n) { sink_(f, l, (long)n); }
#define sink(x) sink_(__FILE__, __LINE__, (x))
static inline char *src(int = 0) {
#else
static inline void sinks_(const char *f, int l, const char *p) { SEEN(f, l, p && strstr(p, "TAINT")); }
static inline void sinkn_(const char *f, int l, long n) { SEEN(f, l, n == 4242); }
#define sink(x) _Generic((x), char *: sinks_, const char *: sinks_, void *: sinks_, default: sinkn_) \
    (__FILE__, __LINE__, (x))
static inline char *src(void) {
#endif
    char *p = (char *)malloc(64);
    strcpy(p, "TAINT");
    return p;
}
static inline int nsrc(void) { return 4242; }
"""

PYTHON_RUNTIME = r"""
import asyncio, builtins, os, sys
root = os.path.realpath(sys.argv[1])

def marked(x):
    if isinstance(x, str):
        return "taint" in x.lower()
    if isinstance(x, (bytes, bytearray)):
        return b"TAINT" in x
    if isinstance(x, dict):
        return any(marked(k) or marked(v) for k, v in x.items())
    if isinstance(x, (list, tuple, set, frozenset)):
        return any(map(marked, x))
    return False

def sink(x):
    caller = sys._getframe(1)
    path = os.path.relpath(os.path.realpath(caller.f_code.co_filename), root)
    print(f"@@{path}:{caller.f_lineno}:{int(marked(x))}", file=sys.stderr, flush=True)

builtins.src = lambda: "TAINT"
builtins.sink = sink
sys.path.insert(0, root)
import a
result = a.main() if hasattr(a, "main") else None
if asyncio.iscoroutine(result):
    asyncio.run(result)
"""


def programs(language):
    """Yield (name, files, lines that must be reported). The Rust test checks the format itself."""
    marker = "#~" if language == "python" else "//~"
    for path in sorted((ROOT / "tests/coverage" / language).glob("*.txt")):
        for text in re.split(r"^=== ", path.read_text(encoding="utf-8"), flags=re.M)[1:]:
            name, _, body = text.partition("\n")
            parts = re.split(r"^--- (.*)\n", body, flags=re.M)
            files = dict(zip(parts[1::2], parts[2::2]))
            if parts[0].strip():
                files[MAIN_FILE[language]] = parts[0]
            if "rule" in files:
                continue
            expected = set()
            for file, content in files.items():
                lines = content.split("\n")
                for number, line in enumerate(lines, 1):
                    code, found, answer = line.partition(marker)
                    lines[number - 1] = code.rstrip()
                    if found and answer.strip().startswith("report"):
                        expected.add((file, number))
                files[file] = "\n".join(lines)
            yield f"{language}/{name}", files, expected


def execute(command, **options):
    return subprocess.run(
        command, capture_output=True, text=True, errors="replace", timeout=60, **options
    )


def check(language, files, expected, folder):
    """Run one program in `folder` and return what is wrong with its answers."""
    source = folder / "source"
    for file, content in files.items():
        path = source / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    if language == "python":
        (folder / "run.py").write_text(PYTHON_RUNTIME, encoding="utf-8")
        command = [sys.executable, "-B", str(folder / "run.py"), str(source)]
    else:
        (folder / "runtime.h").write_text(C_RUNTIME, encoding="utf-8")
        command = [str(folder / "program")]
        units = [file for file in files if file.endswith((".c", ".cc"))]
        options = ["-w", "-include", str(folder / "runtime.h"), "-o", command[0]]
        build = execute([*COMPILER[language], *options, *units], cwd=source)
        if build.returncode:
            return [f"does not compile: {build.stderr[:600]}"]
    run = execute(command, cwd=source, stdin=subprocess.DEVNULL)
    problems = []
    if run.returncode < 0 or "Traceback" in run.stderr:
        problems.append(f"does not run: {run.stderr[-600:]}")
    seen = {}
    for file, line, hit in re.findall(r"@@(\S+?):(\d+):(\d)", run.stderr):
        place = (file, int(line))
        seen[place] = seen.get(place, False) or hit == "1"
    tainted = {place for place, hit in seen.items() if hit}
    sinks = {
        (file, number)
        for file, content in files.items()
        for number, line in enumerate(content.split("\n"), 1)
        if re.search(r"\bsink\(", line) and not line.startswith("#define")
    }
    for title, places in [
        ("tainted when run, but not marked `report`", tainted - expected),
        ("marked `report`, but not tainted when run", expected - tainted),
        ("never reached", sinks - set(seen)),
    ]:
        problems += [f"{file} line {line} {title}" for file, line in sorted(places)]
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("name", nargs="?", default="", help="only programs with this in their name")
    parser.add_argument("--jobs", type=int, default=4)
    arguments = parser.parse_args()
    selected = [
        (language, *program)
        for language in MAIN_FILE
        for program in programs(language)
        if arguments.name in program[0]
    ]
    if not selected:
        parser.error(f"no program has {arguments.name!r} in its name")

    with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(arguments.jobs) as pool:

        def one(indexed):
            index, (language, _, files, expected) = indexed
            folder = Path(temporary, str(index))
            folder.mkdir()
            return check(language, files, expected, folder)

        failed = 0
        for (_, name, *_), problems in zip(selected, pool.map(one, enumerate(selected))):
            failed += bool(problems)
            for problem in problems:
                print(f"{name}: {problem}")
    print(f"{len(selected)} programs run, {failed} with a wrong or unchecked answer")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
