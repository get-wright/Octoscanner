#!/usr/bin/env python3
"""Check the answers in tests/coverage by running the programs.

Runs them with a src() that returns a marked value and a sink() that looks for it, and compares the
lines where the marked value arrived with the stored answers. Every sink has to be reached, so that an
answer of "not reported" is also seen to be right. Programs with a rule of their own are not run. The
Python ones have to parse, and the Go ones to compile apart from names that they do not declare. A
Python program with `except ImportError` also runs once without each of its modules.

Needs a gcc and g++ that know C++20 (tried with version 15), and --go PATH for the Go programs (tried
with 1.27). Not part of the test suite. Known gaps make no difference here. Nothing is downloaded.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAIN_FILE = {"python": "a.py", "go": "a.go", "c": "a.c", "cpp": "a.cc"}
GO_HELPER = ROOT / "scripts/coverage_go"
# What outside code passes to a Go program, and in which order it calls, differs from run to run.
GO_WORLDS = 16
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
    """Yield (name, files, lines that must be reported, has a rule of its own). The Rust test checks the format itself."""
    marker = "#~" if language == "python" else "//~"
    for path in sorted((ROOT / "tests/coverage" / language).glob("*.txt")):
        for text in re.split(r"^=== ", path.read_text(encoding="utf-8"), flags=re.M)[1:]:
            name, _, body = text.partition("\n")
            parts = re.split(r"^--- (.*)\n", body, flags=re.M)
            files = dict(zip(parts[1::2], parts[2::2]))
            if parts[0].strip():
                files[MAIN_FILE[language]] = parts[0]
            has_rule = files.pop("rule", None) is not None
            expected = set()
            for file, content in files.items():
                lines = content.split("\n")
                for number, line in enumerate(lines, 1):
                    code, found, answer = line.partition(marker)
                    lines[number - 1] = code.rstrip()
                    if found and answer.strip().startswith("report"):
                        expected.add((file, number))
                files[file] = "\n".join(lines)
            yield f"{language}/{name}", files, expected, has_rule


def execute(command, **options):
    return subprocess.run(
        command, capture_output=True, text=True, errors="replace", timeout=60, **options
    )


def write(files, source):
    for file, content in files.items():
        path = source / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def compare(files, expected, output):
    """Compare what the sinks printed with the answers."""
    seen = {}
    for file, line, hit in re.findall(r"@@(\S+?):(\d+):(\d)", output):
        place = (file, int(line))
        seen[place] = seen.get(place, False) or hit == "1"
    tainted = {place for place, hit in seen.items() if hit}
    sinks = {
        (file, number)
        for file, content in files.items()
        for number, line in enumerate(content.split("\n"), 1)
        if re.search(r"\bsink\(", line) and not line.startswith("#define")
    }
    problems = []
    for title, places in [
        ("tainted when run, but not marked `report`", tainted - expected),
        ("marked `report`, but not tainted when run", expected - tainted),
        ("never reached", sinks - set(seen)),
    ]:
        problems += [f"{file} line {line} {title}" for file, line in sorted(places)]
    return problems


def check(language, files, expected, folder):
    """Run one Python, C or C++ program in `folder` and return what is wrong with its answers."""
    source = folder / "source"
    write(files, source)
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
    output = run.stderr
    if "except ImportError" in "\n".join(files.values()):
        for file in files:
            if file != MAIN_FILE[language]:
                (source / file).unlink()
                output += execute(command, cwd=source, stdin=subprocess.DEVNULL).stderr
                write({file: files[file]}, source)
    return problems + compare(files, expected, output)


def check_go(go, selected, pool, jobs, root):
    """Return the problems of each Go program, and the files that this system leaves out.

    Programs of a single package become parts of one binary, because linking is what takes time.
    """
    environment = os.environ | {
        "GOFLAGS": "-mod=mod",
        "GOPROXY": "off",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
        "GOMAXPROCS": str(jobs),
    }

    def call(*arguments, cwd, **extra):
        command = [str(argument) for argument in arguments]
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=600,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            env=environment | extra,
        )

    problems = {name: [] for name, *_ in selected}
    left_out = {name: [] for name, *_ in selected}
    folders, parts, ruled, arguments = {}, {}, set(), []
    for index, (name, files, _, has_rule) in enumerate(selected):
        folder = folders[name] = root / f"p{index}"
        write(files, folder)
        module = re.search(r"^module (\S+)", "\n".join(files.values()), re.M)
        if has_rule:
            ruled.add(folder)
            arguments += ["rule", folder, "-"]
        elif module:
            arguments += ["run", folder, module[1]]
        else:
            parts[name] = folder
            arguments += ["part", folder, f"coverage/{folder.name}"]
    names = {str(folder): name for name, folder in folders.items()}

    prepared = call(go, "run", "prepare.go", ".", *arguments, cwd=GO_HELPER)
    if prepared.returncode:
        raise SystemExit(f"cannot prepare the Go programs: {prepared.stderr}")
    for line in prepared.stdout.splitlines():
        folder, _, message = line.partition("\t")
        # A program with a rule of its own is not run, so its packages need not be found.
        if "could not import" in message and Path(folder) in ruled:
            continue
        (left_out if message.startswith("!") else problems)[names[folder]].append(message.lstrip("!"))

    (root / "go.mod").write_text("module coverage\n\ngo 1.22\n", encoding="utf-8")
    while parts:  # An import that is not found hides the errors of other programs.
        listed = [f"./{folder.name}" for folder in parts.values()]
        build = call(go, "build", "-gcflags=-e", *listed, cwd=root)
        for name, folder in parts.items():
            lines = [line for line in build.stderr.splitlines() if line.startswith(f"{folder.name}/")]
            problems[name] += [f"does not compile: {line.partition('/')[2]}" for line in lines]
        count = len(parts)
        parts = {name: folder for name, folder in parts.items() if not problems[name]}
        if len(parts) == count:
            break
    if parts:
        imports = "".join(f'\t{folder.name} "coverage/{folder.name}"\n' for folder in parts.values())
        cases = "".join(f'\t"{f.name}": {f.name}.ZzStart,\n' for f in parts.values())
        text = f'package main\n\nimport (\n\t"os"\n{imports})\n\nvar programs = map[string]func(){{\n{cases}}}\n'
        write({"all/main.go": text + "\nfunc main() { programs[os.Args[1]]() }\n"}, root)
        build = call(go, "build", "-o", root / "all.bin", "./all", cwd=root)
        if build.returncode:
            raise SystemExit(f"cannot build the Go programs: {build.stderr}")

    def run(program):
        name, files, expected, has_rule = program
        folder = folders[name]
        if has_rule or problems[name]:
            return
        extra = {"COVERAGE_ROOT": str(folder), "GOMAXPROCS": "1"}
        if name in parts:
            commands = [[root / "all.bin", folder.name]]
        else:
            if "go.work" in files:
                extra |= {"GOWORK": "", "GOFLAGS": ""}
            if any(file.endswith("_test.go") for file in files):
                commands = [[go, "test", "-count=1", "-v", "./..."]]
            else:
                (folder / "bin").mkdir()
                work = folder / Path(next(f for f in files if f.endswith("go.mod"))).parent
                build = call(go, "build", "-o", folder / "bin/", "./...", cwd=work, **extra)
                if build.returncode:
                    problems[name].append(f"does not compile: {build.stderr[:600]}")
                    return
                commands = [[binary] for binary in sorted((folder / "bin").iterdir())]
        output = ""
        for command in commands:
            for world in range(GO_WORLDS if command[0] != go else 1):
                result = call(*command, cwd=folder, COVERAGE_WORLD=str(world), **extra)
                output += result.stderr + result.stdout
                if command[0] == go and result.returncode:
                    problems[name].append(f"its test fails: {output[:600]}")
        # Package variables of the other programs in the same binary are set as well.
        output = re.sub(r"@@\.\./.*", "", output)
        built = {file: text for file, text in files.items() if file not in left_out[name]}
        problems[name] += compare(built, expected, output)
        if problems[name] and "panic" in output:
            problems[name].append("it panics: " + output[output.index("panic") :].split("\n")[0])

    list(pool.map(run, selected))
    return problems, left_out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("name", nargs="?", default="", help="only programs with this in their name")
    parser.add_argument("--go", metavar="PATH", help="the go program; without it Go is left out")
    parser.add_argument("--jobs", type=int, default=3)
    arguments = parser.parse_args()
    if arguments.go and not shutil.which(arguments.go):
        parser.error(f"{arguments.go} is not a program")
    selected = {
        language: [p for p in programs(language) if arguments.name in p[0]]
        for language in MAIN_FILE
        if language != "go" or arguments.go
    }
    if not any(selected.values()):
        parser.error(f"no program has {arguments.name!r} in its name")

    with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(arguments.jobs) as pool:
        root = Path(temporary).resolve()

        def one(numbered):
            index, (language, _, files, expected, _) = numbered
            folder = root / str(index)
            folder.mkdir()
            return check(language, files, expected, folder)

        others = [
            (language, *program)
            for language in ("python", "c", "cpp")
            for program in selected[language]
            if not program[-1]
        ]
        results = {
            name: problems
            for (_, name, *_), problems in zip(others, pool.map(one, enumerate(others)))
        }
        ran = len(others)
        for name, files, *_ in selected["python"]:
            for file, text in files.items():
                try:
                    compile(text, file, "exec")
                except SyntaxError as error:
                    results.setdefault(name, []).append(f"does not parse: {error}")
        if selected.get("go"):
            (root / "go").mkdir()
            go = os.path.abspath(shutil.which(arguments.go))
            problems, left_out = check_go(go, selected["go"], pool, arguments.jobs, root / "go")
            results |= problems
            ran += sum(not has_rule for *_, has_rule in selected["go"])
            for name, files in left_out.items():
                for file in files:
                    print(f"{name}: {file} is not part of the build on this system, so not run")

    for name, problems in results.items():
        for problem in problems:
            print(f"{name}: {problem}")
    failed = sum(bool(problems) for problems in results.values())
    print(f"{ran} programs run, {failed} with a wrong or unchecked answer")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
