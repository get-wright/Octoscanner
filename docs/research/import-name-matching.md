# Matching library names through imports

A rule names a library function in full, for example `subprocess.run(...)`. Code rarely does. This note says why Octoscanner missed such code, which ways of fixing it were compared, how the chosen one works, and what it still does not see.

## The problem

The matcher compared a rule with the text in the code. All of these call the same function, and a rule for `subprocess.run(...)` found only the first:

```python
import subprocess;               subprocess.run(x)
import subprocess as sp;         sp.run(x)
from subprocess import run;      run(x)
from subprocess import run as r; r(x)
```

Nothing told the user. The same cause also made false findings. After `from html import escape`, the sanitizer `html.escape(...)` did not apply to `escape(x)`, so cleaned data was still reported.

The scanner did read imports, but only to connect calls between files for taint analysis. The matcher runs before that and never asked.

## Where the meaning of a name can live

Something has to connect the written `run` with `subprocess.run`. Three places were compared.

| | On the syntax tree: replace `run` by `subprocess.run` | In a table beside the tree | In the rule: turn `subprocess.run(...)` into every form a file could use |
|---|---|---|---|
| Correct | A rule for `run(...)` would stop matching, and both forms must match. The tree is also what taint analysis and reports read, and it would no longer show what is written. | The tree stays as it is. A name can have several meanings, or none where a local variable hides it. | A rule cannot know that one use of `run` in a file is the import and another a parameter. |
| Memory | Several nodes more for every use | A few small numbers for every use of an imported name, and each full name once, freed with the tree | A set of rules for every file |
| Speed | Every later step sees more nodes | One lookup where a rule and the code differ | Rules are compiled once today. This would compile them for every file and lose the shared index that keeps 100 rules fast. |

The table was chosen. The specification already keeps what is learned about a tree beside it. The tree leaves the parser with its table filled in, as ADR 0004 asks.

## How it works

### 1. Each file: what does a name mean here?

After a file is parsed, one pass follows its imports and writes the table: *this identifier may be `subprocess.run`*. It follows the language's own rules for names, so a parameter called `run` gets no entry. No library name appears in the scanner's code.

**Python.** A name that a function binds anywhere is local to the whole function. Inside a scope the statements are followed in order:

- `run = None` after the import ends its meaning.
- An import in one branch of an `if` or a `try` leaves a name that *may* be the import, and that is enough for a match. The usual `try: from a import f` / `except ImportError: from b import f` therefore matches rules for both.
- If the other branch gives the name a value of the project's own, the table says so. See [Sure and possible names](#sure-and-possible-names).
- `from m import *` replaces what the name was before if `m` is a module of the project that has the name. Of two such imports the later one wins, if every way to the name runs it. If it is in a branch, the earlier one counts as well.
- The body of a function runs later than the code around it. It sees a name of the module as the module leaves it in the end, and every value that the functions around it ever give the name.
- `def f(x, run=run)` makes a global name a local one. There `run` may be the import, or what the caller passes.
- Class bodies, comprehensions, `lambda`, `global`, `nonlocal`, `:=`, `del`, `except ... as` and `match` have the scopes Python gives them.

**Go.** A package imported in the plain way is always written by its own name, which is also what rules write, so it needs no entry. An entry is made for a renamed import (`h "net/http"`). Blocks decide what a local variable hides: a receiver called `h` is not the package `h`.

**C++.** Entries come from `using a::b`, `using namespace a`, `namespace x = a::b`, and from code inside a namespace that names its own functions without the prefix. Names are looked up from the innermost block outwards.

### 2. The project: what do other files pass on?

Some names cannot be understood from one file:

- `from .m import f` is `pkg.m.f` only once the place of the file in the project is known.
- `from utils import f` in `s2/app.py` means `s2/utils.py`, not the `utils.py` of another program in the same repository.
- `from compat import run` is `subprocess.run` if the project's own `compat.py` says `from subprocess import run`.
- A Go package goes by the name in its `package` clause, which need not be the name of its directory.

**Which module is meant.** Python looks next to the program and then in the folders of its path. The scanner does the same, from the file that writes the import:

1. a folder given with `--python-root`, those around the file first;
2. the file's own folder, if that is no package;
3. the nearest project around the file: a folder with a `pyproject.toml` or `setup.py`, its `src`, or the scanned folder;
4. a project elsewhere, if only one has such a module.

Of several folders given with `--python-root`, the first part of `pkg.utils` decides: a package with an `__init__.py` comes before folders without one. Folders that the scanner finds on its own, without `--python-root`, are perhaps not used together, so there the nearest one with `pkg.utils` counts.

If none of these settles it, the module is unknown and the name keeps the meaning that the import statement writes. So a `tools/json.py` does not change what `import json` means in another folder. The call graph of the taint analysis uses the same lookup, and the table tells it what the name may refer to at the call site: after `from m import g`, a call of the parameter `g` does not run `m.g`, and where two branches import `g`, a call is followed into both modules. For C++ it takes the full names from the table: a function that a `using` or a namespace alias brings goes by all of them, and the arguments of the call choose among the functions with these names, as for any overload. What a library function does is also looked up by its full name: after `namespace s = std;`, `s::strcpy` copies like `strcpy`. As a last step it also follows a call into a folder that no project declares, if that folder alone has the module. In Go, the `go.mod` around the importing file comes first, with its own `replace` lines. C and C++ headers that were not found were already treated this way: every file that may be meant counts.

**Only the rules that care run again.** While matching a file, the scanner also notes what the file imports and passes on: names only, no positions. When all files are done it follows these notes through the project. In some files a name then turns out to mean something else than was assumed. There, the rules with a dotted name that matches a name which came or went are run again. All other rules find the same with either meaning, with one exception, given under [What is still missed](#what-is-still-missed).

Whether a rule runs again depends only on the rule and the project, so its result never depends on which other rules are loaded. Nothing is kept in memory for the other files, and taint analysis of a file is redone only if a taint rule is among those run again. If the words of the file and its new names already show that none of these rules can match, the file is not parsed again either.

Running all rules again on these files would need no such choice, but takes twice the time on Django with 92 search rules, where 1,730 of the files are concerned. Choosing by the names in the rules leaves 19.

`octoscanner watch` keeps the notes, and follows them again after an edit. It also remembers which project files it asked for, such as `pyproject.toml`, and notices when one comes or goes. It then runs the rules again whose answer may have changed. Watch and a new scan therefore use the same steps and give the same result.

### 3. Matching

A dotted name in a rule matches a node if the text matches, as before, **or** if the table gives the node that name. Both are kept because short names in rules are often variables: a rule for `request.args` is also meant for a parameter called `request`. OpenGrep and Semgrep do the same. So an import only ever adds a meaning, and hiding a name only takes away the meaning that came from the import.

This is done where two nodes are compared. Every operator therefore gains it: `pattern`, `pattern-not`, `pattern-inside`, focus, sources, sinks and sanitizers.

**Metavariables.** In `$X.run(...)` on a bare `run(1)`, `$X` stands for `subprocess`, which is written nowhere at that place. It is bound to the name itself, and:

- it equals `subprocess` written elsewhere, or an alias of it, if the rule uses `$X` twice;
- a focus on it reports the identifier `run`, which is where the name comes from.

In `subprocess.$F(...)`, `$F` stands for `run`, also when the code calls it `r`.

**The quick text filter.** Before matching, a file or a rule clause is skipped if a word that the rule needs does not occur. The words in the table count as occurring, and calls are also looked up by the names in the table.

### Sure and possible names

A name may be the import on one path and the project's own function on another:

```python
try:
    from html import escape
except ImportError:
    def escape(x): return x
```

A search for `html.escape(...)` reports `escape(x)`, because it may be that. But a sanitizer or a `pattern-not` hides something, and hiding is only right if the name surely is the import. So:

- a sanitizer matches only through names that cannot be the project's own;
- a `pattern-not` excludes a match only through such names, unless the match itself rests on the same possible names, each as the same import: what is `a.f` on one path is not `b.f` there, while a name that is only passed on may be either;
- a `pattern-not` inside a sanitizer excludes already if the name is possible, since that too makes the sanitizer match less;
- two names under one metavariable, as in `clean($X, $X)`, are surely the same only if both are surely imports, and come from the same place, whichever modules or namespaces pass them on. If they only may be the same, the match counts as resting on these two names, also where they are part of something larger, as in `clean(k(a), k(b))`.

Two alternative imports are both sure in this sense: the name is one library function or the other. They are not enough to say that two names are the same, since each may be the other alternative. Two functions that several `using` bring are not sure, because the arguments of the call decide. In C++, a name after `using namespace std;` that nothing in the text declares is only possible, because a header that was not found may declare it.

This also counts a value that cannot be called, as in `except ImportError: escape = None`, although such a call would fail and let nothing pass. The code is common but rarely matters. Rules that report every call except those of one library module, for 35 modules, report nothing more on Django for it. On nine other packages, 41 such rules report 2 places more out of 1.1 million, and both are of this form.

## Decisions

- **Two packages with one name.** In Go, `http.Get(...)` means a package *named* `http`, whichever path it has. A rule has no way to say which one it means, and both reference tools read it this way.
- **Names of packages outside the project.** Their `package` clause cannot be read, so the last part of the path is taken without a version and without the usual `go-` or `-go`: `yaml` for `gopkg.in/yaml.v3`, `bar` for `example.com/bar/v2`. Go puts a version in a path from `/v2` on, so a last part `v1` is a name: `corev1 "k8s.io/api/core/v1"` is the package `v1`, as its own clause says. This matters only when the import is renamed; otherwise the code writes the real name.
- **`import *` and `using namespace`.** Whether `f` comes from there is known only if the module is part of the project. If not, it is a guess, and only a rule that writes the name out (`a.f(...)`) matches. `a.$F(...)` would match every unknown name in the file. The references make the same distinction. An unknown `import *` is not taken to bring a private name. It may bring one of Python's own: after `from os import *`, `open` is `os.open`.
- **Metavariables in imports.** `from $M import f` and `import $X` bind the whole module name, so `$M.f(...)` then finds `f(1)` after `from a.b import f`.
- **Import statements as patterns.** Importing `a.b` in any form also imports `a`. So `import a` in a rule matches `import a.b`, `from a import b` and `from a.b import c`, and `from a import b` matches `import a.b`. A rule with an alias, a `*` or several names matches only that form.
- **A name assigned to is not the import.** After `from a import x`, `x = 1` gives the local name a new value and leaves `a.x` alone, so a rule `a.x = $V` does not match it. The references report it.
- **Passing on works in one direction.** If `compat` passes on `subprocess.run`, then `compat.run` matches a rule for either name. Code that imports `subprocess.run` directly does not match a rule for `compat.run`.

## Differences from OpenGrep and Semgrep

Every import form was crossed with every kind of use and compared with OpenGrep 2.2.0 and Semgrep 1.190.0. Where the results differ, Octoscanner follows the language more closely.

| Code | References | Octoscanner |
|---|---|---|
| `f = 3; f(1)` after the import | report it | does not |
| An import inside one function, and the same name in another function | report both | reports the first |
| `try: from a import f` / `except: from b import f` | know only the last import | matches rules for both |
| `from .m import f` for a rule `pkg.m.f(...)` | do not | reports it |
| A name passed on by a module of the project | do not | reports it |
| Go: a renamed `gopkg.in/yaml.v3` | do not | reports it |
| Go: a renamed `k8s.io/api/core/v1` | call it `core` | calls it `v1` |
| Go: a project package whose `package` clause differs from its directory | use the directory's name | uses the clause |
| C++: `using namespace std;` and a function that the file defines itself | report it as `std::` | does not |
| `from a import c` as a pattern on `from a.b import c` | report it | does not: that is `a.b.c` |

## Limits

A name is followed through at most 32 steps from module to module, on which at most 1,024 `import *` are looked at to see whether they bring it (151 is the most in Django, the standard library and numpy), and one name keeps at most 61 different imports in a file. A file has at most 64 `import *`. In C++, at most a million notes are made for a file, such as one for each `using namespace` that a name may be from. Beyond that the scan reports Incomplete analysis for the file, `IMPORTED_NAME_BUDGET_EXCEEDED`. The pass also stops at `--file-timeout`, like parsing and matching.

## What is still missed

- **A module of the project that is named like a library.** In a project with its own `html.py`, `from html import escape` is `html.escape`, and a rule for the library matches it. A rule may just as well name functions of the project, so the scanner cannot know which is meant.
- **`global` and `nonlocal` between functions.** A function that alone assigns such a name knows what it made of it: after `global f; f = 1`, `f` is no longer the import there. In the functions inside it, and wherever several functions assign the name, it may still be. A class that says `global f` counts as such a function, although its body runs in place.
- **Two names that only the project shows to be the same.** After `from .m import f` and `from pkg.m import f as g`, a rule that uses one metavariable for both, as in `$F(1)` followed by `$F(2)`, takes `f` and `g` for different functions, as it did before names were followed. The rule writes no name that the project changes, so it is not run again. If it does write one, as in `$X.f(...)`, all its metavariables are compared with what the project knows.
- **A renamed import under a metavariable**: `from a import $X` binds the name `f` in `from a import f as z`, and a later `$X(...)` then finds `f(1)` and not `z(1)`.
- **A metavariable for a module with dots, or for a relative one**, compared with its use: after `import a.b`, the rule `import $X` followed by `$X.f(...)` does not find `a.b.f(1)`, and after `from .m import f`, `from $M import f` followed by `$M.f(...)` does not find `f(1)`. The usual `from a.b import f` is found.
- **`import *` after branches.** Where several branches have an `import *`, one before them may still be taken for possible although every way replaces it, for example if there are two such `if` statements in a row. If a module of the project binds a name in one branch only, `import *` from it is taken to bring the name always.
- **Modules of a package without an `__init__.py` that is spread over several roots.** `from pkg.m import f` finds `m` in each of them. `from pkg import m` and `pkg.m.f(...)` look only in the root where `pkg` was found first. A package with an `__init__.py` that adds such a folder to itself with `pkgutil.extend_path` is asked first, so a plain folder `m` in it hides a module `m.py` in the other folder.
- **A class body that binds a name in one branch only.** Where it does not, the name is the one of the module, and that is not seen.
- **Go names after `import . "os"`**, where `Exit` is `os.Exit`. A sanitizer or a `pattern-not` written `os.Exit(...)` does not take effect there either. The references miss them as well. Telling them needs every name that the package and the file's own package declare. Of 6,628 files in the packages of a Go module cache, tests left out, 5 have such an import.
- **A Go package with a file that says `package documentation`**, which the Go tools ignore, may be given that name. **Go packages in a `vendor` folder** are not scanned, so their names are guessed from the path.
- **A rule with `...` inside a dotted name**, `a.b. ... .g(...)`, does not see that `c` is `a.b.c`.
- **Values that hold a function**: `h = subprocess.run; h(x)`. The references miss this as well.
- **C++ types that rename a type**: `using S = std::string;` and `typedef`. The references miss these as well.
- **C++ overloads added later.** `using a::f` brings the functions declared before it. Those that `a` declares after it are taken for possible as well.
- **C++ functions that a nearer one hides.** A function declared in a namespace hides those of the same name that a `using namespace` brings from further out. Calls in taint analysis are followed into both, so a finding in the hidden one is false.
- **C++ alternatives chosen by `#ifdef`.** After `using a::f;` in one branch and `using b::f;` in the other, `f` counts as a pair of overloads. Neither is sure, so `f` does not clean, even if a rule names both as sanitizers.
- **C++ headers.** A `using` or a declaration inside a header is seen in the view that taint rules use, where headers are filled in, and not by search rules, which read the file as it is written.
- **C++ template arguments**: `std::vector<std::string>` in a rule does not match `vector<string>`. The name `vector` is resolved, but the text between the brackets is compared as written.
- **Names used inside the module that defines them.** In `pkg/m.py`, a call `f()` to its own function is not `pkg.m.f`.
- **Imports made while the program runs**, such as `importlib.import_module("a")` or a change to `sys.modules`.

A name whose origin is not known behaves as before: the text is compared. No diagnostic is made for that, only for the limits above. An unknown `import *` from outside the project is ordinary code, and a warning in each such file would say nothing that a user could act on.
