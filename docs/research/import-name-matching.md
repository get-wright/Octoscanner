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
| Memory | Several nodes more for every use | Two small numbers for every use of an imported name, freed with the tree | A set of rules for every file |
| Speed | Every later step sees more nodes | One lookup where a rule and the code differ | Rules are compiled once today. This would compile them for every file and lose the shared index that keeps 100 rules fast. |

The table was chosen. ADR 0004 already asks for extra knowledge about a tree to be kept beside it.

## How it works

### 1. Each file: what does a name mean here?

After a file is parsed, one pass follows its imports and writes the table: *this identifier may be `subprocess.run`*. It follows the language's own rules for names, so a parameter called `run` gets no entry. No library name appears in the scanner's code.

**Python.** A name that a function binds anywhere is local to the whole function. Inside a scope the statements are followed in order:

- `run = None` after the import ends its meaning.
- An import in one branch of an `if` or a `try` leaves a name that *may* be the import, and that is enough for a match. The usual `try: from a import f` / `except ImportError: from b import f` therefore matches rules for both.
- The body of a function runs later than the code around it. It sees a name of the module as the module leaves it in the end, and every value that the functions around it ever give the name.
- Class bodies, comprehensions, `lambda`, `global`, `nonlocal`, `:=`, `del`, `except ... as` and `match` have the scopes Python gives them.

**Go.** A package imported in the plain way is always written by its own name, which is also what rules write, so it needs no entry. An entry is made for a renamed import (`h "net/http"`) and for a capitalized name after a dot import. Blocks decide what a local variable hides: a receiver called `h` is not the package `h`.

**C++.** Entries come from `using a::b`, `using namespace a`, `namespace x = a::b`, and from code inside a namespace that names its own functions without the prefix. Names are looked up from the innermost block outwards.

### 2. The project: what do other files pass on?

Some names cannot be understood from one file:

- `from .m import f` is `pkg.m.f` only once the place of the file in the project is known.
- `from compat import run` is `subprocess.run` if the project's own `compat.py` says `from subprocess import run`.
- A Go package goes by the name in its `package` clause, which need not be the name of its directory.

While matching a file, the scanner also notes what the file imports and passes on: names only, no positions. When all files are done it follows these notes through the project. Where a name turns out to mean something else than was assumed, **and a rule could tell the difference**, the file is matched once more. Usually that is a small share of the files, and nothing is kept in memory for the others. The share grows when the scanned project is itself the library that the rules name: Django passes `Value` on from `django.db.models.expressions` to `django.db.models`, and a public rule names both.

`octoscanner watch` keeps the notes. After an edit it follows them again only if some file's notes, the set of files, the rules or the project settings changed. It then matches again the files whose answer changed. Watch and a new scan therefore use the same steps and give the same result.

### 3. Matching

A dotted name in a rule matches a node if the text matches, as before, **or** if the table gives the node that name. Both are kept because short names in rules are often variables: a rule for `request.args` is also meant for a parameter called `request`. OpenGrep and Semgrep do the same. So an import only ever adds a meaning, and hiding a name only takes away the meaning that came from the import.

This is done where two nodes are compared. Every operator therefore gains it: `pattern`, `pattern-not`, `pattern-inside`, focus, sources, sinks and sanitizers.

**Metavariables.** In `$X.run(...)` on a bare `run(1)`, `$X` stands for `subprocess`, which is written nowhere at that place. It is bound to the name itself, and:

- it equals `subprocess` written elsewhere, or an alias of it, if the rule uses `$X` twice;
- a focus on it reports the identifier `run`, which is where the name comes from.

In `subprocess.$F(...)`, `$F` stands for `run`, also when the code calls it `r`.

**The quick text filter.** Before matching, a file or a rule clause is skipped if a word that the rule needs does not occur. The words in the table count as occurring, and calls are also looked up by the names in the table.

## Decisions

- **Two packages with one name.** In Go, `http.Get(...)` means a package *named* `http`, whichever path it has. A rule has no way to say which one it means, and both reference tools read it this way.
- **Names of packages outside the project.** Their `package` clause cannot be read, so the last part of the path is taken without a version and without the usual `go-` or `-go`: `yaml` for `gopkg.in/yaml.v3`, `bar` for `example.com/bar/v2`. Go puts a version in a path from `/v2` on, so a last part `v1` is a name: `corev1 "k8s.io/api/core/v1"` is the package `v1`, as its own clause says. This matters only when the import is renamed; otherwise the code writes the real name.
- **`import *`, `import .` and `using namespace`.** Whether `f` comes from there is known only if the module is part of the project. If not, it is a guess, and only a rule that writes the name out (`a.f(...)`) matches. `a.$F(...)` would match every unknown name in the file. The references make the same distinction.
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
| Go: `import . "os"`, or a renamed `gopkg.in/yaml.v3` | do not | reports it |
| Go: a renamed `k8s.io/api/core/v1` | call it `core` | calls it `v1` |
| Go: a project package whose `package` clause differs from its directory | use the directory's name | uses the clause |
| C++: `using namespace std;` and a function that the file defines itself | report it as `std::` | does not |
| `from a import c` as a pattern on `from a.b import c` | report it | does not: that is `a.b.c` |

## What is still missed

- **Values that hold a function**: `h = subprocess.run; h(x)`. The references miss this as well.
- **C++ types that rename a type**: `using S = std::string;` and `typedef`. The references miss these as well.
- **C++ headers.** A `using` or a declaration inside a header is seen in the view that taint rules use, where headers are filled in, and not by search rules, which read the file as it is written.
- **C++ template arguments**: `std::vector<std::string>` in a rule does not match `vector<string>`. The name `vector` is resolved, but the text between the brackets is compared as written.
- **Names used inside the module that defines them.** In `pkg/m.py`, a call `f()` to its own function is not `pkg.m.f`.
- **Imports made while the program runs**, such as `importlib.import_module("a")` or a change to `sys.modules`.

A name whose origin is not known behaves as before: the text is compared. No diagnostic is made for that. An unknown `import *` from outside the project is ordinary code, and a warning in each such file would say nothing that a user could act on.
