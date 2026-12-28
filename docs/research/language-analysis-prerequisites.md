# Language analysis prerequisites beyond tree-sitter parsing

## Status and conclusion

This note answers [the language-prerequisites ticket](../../.scratch/sast-scanner/issues/07-language-adapters.md) and supplies facts for [the project-wide taint decision](../../.scratch/sast-scanner/issues/06-project-wide-taint.md). It records evidence and proposals. It selects no precision level, no adapter design, and no dependency.

Tree-sitter gives each of the four languages a per-file syntax tree. In every language, the callee of a cross-file call is decided by information that is not in that tree.

- Python decides it at run time from `sys.path`, package layout, and name bindings that any statement can change.
- Go decides it from the module graph, the build configuration, and static types.
- C decides it after preprocessing, per translation unit, with flags that live in the build system.
- C++ adds overload resolution, argument-dependent lookup, template instantiation, and virtual dispatch, all of which depend on types.

Parser probes at the pinned grammar versions also show that the C and C++ grammars can return a tree with no error node that misdescribes the program. A macro that defines a function parses as a function with the macro's name as its return type. A C++ constructor call written `Widget w(src);` parses as a function declaration.

Each language therefore needs a project model in addition to the parser. How precise that model is, and whether the scanner may call a compiler or build tool to obtain it, are open decisions listed in [the last section](#decisions-this-evidence-raises).

## How to read this note

Each claim carries one of three labels, either by section heading or inline.

- Observed. A primary source states it at a pinned version, or a local probe produced it.
- Inferred. It follows from observed facts but no source states it directly. The text says "inferred".
- Proposed. A recommendation or scenario awaiting a decision.

Claims that could not be checked against a primary source are collected in [Unverified claims](#unverified-claims) and are not asserted elsewhere.

## Pinned sources

All web sources were retrieved on 2026-10-04.

| Source | Version or revision |
| --- | --- |
| Python language reference and library docs | 3.14.8 |
| PEP 420, PEP 562 | Final, as published on peps.python.org |
| Go language specification | "Language version go1.27 (May 26, 2026)" |
| `cmd/go`, `cmd/cgo` documentation | go1.27.1, also read locally through `go help` on go1.27.1 darwin/arm64 |
| Go modules reference | Unversioned page, retrieval date only |
| `golang.org/x/tools/go/packages` | v0.51.0 |
| C standard | N3220, the working draft labeled ISO/IEC 9899:2024 |
| C++ standard | Working draft HTML at eel.is, generated 2026-08-23 |
| Clang JSON Compilation Database specification, libclang docs | Clang trunk documentation, retrieval date only |
| CMake documentation | 4.4.4 |
| GNU C preprocessor manual | GCC trunk documentation, retrieval date only |
| tree-sitter grammars | Commits in [the pin manifest](evidence/tree-sitter-pins.json) |

The published ISO C and C++ standards are paywalled. This note cites the freely available working drafts instead. N3220 is the draft closest to C23. The eel.is rendering tracks the current C++ working draft, which is newer than any published C++ standard, so section numbers may differ from C++20 or C++23. cppreference was not used.

Grammar links point at the commits in the pin manifest:

- [tree-sitter-python `grammar.js`](https://github.com/tree-sitter/tree-sitter-python/blob/293fdc02038ee2bf0e2e206711b69c90ac0d413f/grammar.js)
- [tree-sitter-go `grammar.js`](https://github.com/tree-sitter/tree-sitter-go/blob/1547678a9da59885853f5f5cc8a99cc203fa2e2c/grammar.js)
- [tree-sitter-c `grammar.js`](https://github.com/tree-sitter/tree-sitter-c/blob/b780e47fc780ddc8da13afa35a3f4ed5c157823d/grammar.js)
- [tree-sitter-cpp `grammar.js`](https://github.com/tree-sitter/tree-sitter-cpp/blob/f41e1a044c8a84ea9fa8577fdd2eab92ec96de02/grammar.js) and its [`package.json`](https://github.com/tree-sitter/tree-sitter-cpp/blob/f41e1a044c8a84ea9fa8577fdd2eab92ec96de02/package.json)

### Probe method

The grammar observations below come from a throwaway Rust binary that depends on the same exact crate versions as [the parser probe](../../tools/parser-probe/README.md) (`tree-sitter` 0.27.0, `tree-sitter-python` 0.25.0, `tree-sitter-go` 0.25.0, `tree-sitter-c` 0.24.2, `tree-sitter-cpp` 0.23.4). It parsed independently written snippets and printed named nodes with their field names. The binary lived in a session scratch directory and is not retained. The snippets are quoted inline as excerpts so that a retained probe can reproduce them. Some excerpts omit surrounding declarations or join lines that were probed in separate files. No scanned program was executed, and no fixture file was created.

## Python

### What resolving a name across files requires

Observed in the [import system reference](https://docs.python.org/3.14/reference/import.html) and [the import statement](https://docs.python.org/3.14/reference/simple_stmts.html#the-import-statement):

- An import is an executable statement. It finds a module, then binds a name "just as an assignment statement would". An import inside a function, a branch, or a `try` block binds only when that code runs.
- `import a.b.c` binds the top-level name `a`. `import a.b.c as m` binds `m` to the submodule. A resolver has to treat the two forms differently.
- `from pkg import name` first looks for an attribute `name` on the module. If the attribute is missing, the import system tries to import a submodule `pkg.name`. The same source text can therefore refer to a function, a re-exported object, or a module, depending on the contents of `pkg/__init__.py`.
- A regular package is a directory with an `__init__.py`, which runs on import. Names it binds, including names it imports from submodules, become attributes of the package. This is how re-exports work.
- Loading a submodule places a binding for it in the parent package's namespace.
- `from module import *` binds all public names. If the module defines `__all__`, that sequence of strings is the public set. Otherwise the public set is every name that does not begin with an underscore. The wildcard form is only allowed at module level.
- A relative import uses leading dots. One dot is the current package, and each further dot goes up one level.
- For a dotted name `foo.bar.baz`, Python imports `foo`, then `foo.bar`, then `foo.bar.baz`.

Search roots, observed in [sys.path initialization](https://docs.python.org/3.14/library/sys_path_init.html) and [the site module](https://docs.python.org/3.14/library/site.html):

- The first `sys.path` entry is the directory of the input script, or the current directory for `-c`, `-m`, and the interactive shell.
- `PYTHONPATH` entries come next, then the standard library directories, then `site-packages` directories added by `site`.
- A `pyvenv.cfg` file next to the executable or in its parent directory changes `sys.prefix`, and so changes which `site-packages` applies.
- A `.pth` file in a site directory adds one `sys.path` entry per line, and lines that start with `import` are executed.

Inferred: the dotted module name of a source file is not a property of the file. It depends on which ancestor directory is on `sys.path`. A scanner that reads `src/app/util.py` cannot know whether the module is `app.util` or `src.app.util` without a declared or guessed source root.

Namespace packages, observed in [PEP 420](https://peps.python.org/pep-0420/) and section 5.2.2 of the import reference:

- A directory without `__init__.py` can still be a package. The import system scans every parent path entry. A directory with `__init__.py` or a matching module file wins immediately. Otherwise each matching directory is recorded as a portion, and a namespace package is created at the end of the scan.
- Portions "may reside in different locations on the file system". One package name can therefore map to several directories.

Methods and decorators:

- Class attribute lookup searches base classes in C3 method resolution order ([data model, custom classes](https://docs.python.org/3.14/reference/datamodel.html)). Resolving `obj.method()` needs the class of `obj` and its full base list, and bases are arbitrary expressions evaluated at class definition time ([class definitions](https://docs.python.org/3.14/reference/compound_stmts.html#class-definitions)).
- `x.f(1)` on an instance is equivalent to `C.f(x, 1)`. A summary of a method has to account for the receiver as the first parameter.
- A decorator is called with the function object, and "the returned value is bound to the function name instead of the function object" ([function definitions](https://docs.python.org/3.14/reference/compound_stmts.html#function-definitions)). After decoration, the name may refer to a different callable than the body under it.

Features that defeat static resolution, each observed in the cited source:

- `importlib.import_module()` exists "to support applications that determine dynamically the modules to be loaded" (import statement reference).
- Finders on `sys.meta_path` and hooks on `sys.path_hooks` can change how any module name is located (import reference, section 5.3.3).
- A module-level `__getattr__` function is consulted when normal attribute lookup on the module fails ([PEP 562](https://peps.python.org/pep-0562/)). Inferred: `from module import name` can then succeed for a name that appears nowhere as an assignment in the module.
- The probe snippet `getattr(helpers, req.name)(req.arg)` parses as a call whose `function` is another call. The callee name is run-time data.

### What tree-sitter-python preserves

Observed by probe on this snippet:

```python
import os.path as p
from . import helpers
from ..pkg.mod import run as r, other
from lib import *
__all__ = ["run", "x"]
@app.route("/x")
def view(req):
    return getattr(helpers, req.name)(req.arg)
```

- `import_statement` and `import_from_statement` carry `dotted_name`, `aliased_import` with `name` and `alias` fields, `relative_import` with an `import_prefix` holding the dots, and `wildcard_import`. These rules are at lines 152 to 202 of the pinned `grammar.js`.
- `__all__ = [...]` is an ordinary `assignment` with a `list` of `string` nodes. The grammar gives it no special kind.
- A decorator is a `decorator` node inside `decorated_definition`, holding an ordinary expression.
- A method call is a `call` whose `function` is an `attribute` with `object` and `attribute` fields.

Not in the tree: which file a module name refers to, whether a directory is a package, what `*` expands to, the class of a receiver, or the callable a decorated name refers to.

### Compiler-free versus environment-assisted options

| Option | Requires from the user | What it gets wrong or misses |
| --- | --- | --- |
| Static resolution inside the scan root, with declared or guessed source roots | Nothing installed. Possibly a source-root setting | Wrong module names when the root guess is wrong. Third-party packages are unresolved calls. `.pth` entries, import hooks, and dynamic imports are invisible. Namespace packages spanning directories outside the scan root are partial |
| Static resolution that also reads an installed environment's `site-packages` as source | A virtual environment path, with dependencies installed | Extension modules have no Python source. `.pth` lines that start with `import` execute code, so reading them statically may miss paths they add. Scan size grows by the size of the dependencies |
| Asking a Python interpreter for `sys.path` or importing modules | A matching interpreter and installed dependencies | Importing runs project code, including `__init__.py`. The map excludes executing vulnerable applications, and inferred from that rule, importing scanned modules falls under it |

## Go

### What resolving a name across files requires

Packages and files, observed in the [Go specification](https://go.dev/ref/spec):

- "A set of files sharing the same PackageName form the implementation of a package. An implementation may require that all source files for a package inhabit the same directory." Top-level identifiers are visible across all files of a package with no import.
- An import declaration names an import path and an optional local name. With an explicit period, all exported identifiers of the package are declared in the importing file's block "and must be accessed without a qualifier". A blank name imports a package "solely for its side-effects (initialization)".
- "The interpretation of the ImportPath is implementation-dependent." The specification does not say which directory an import path refers to. The `go` command does.
- The package clause "is not a declaration". Inferred from this and from the import rules: the identifier used in `pkg.Func` is the package name declared in the imported files or the local alias, which need not equal the last element of the import path.

Modules, observed in the [Go modules reference](https://go.dev/ref/mod):

- A module is defined by `go.mod` in its root directory, and the module path "is the prefix for package paths within the module".
- To resolve an import, the `go` command searches the build list for modules whose paths are prefixes of the package path, then checks whether the corresponding directory contains at least one `.go` file. Exactly one module must provide the package.
- A `replace` directive substitutes the contents of a module, and it applies only in the main module's `go.mod`.
- From major version 2 on, the module path carries a suffix such as `/v2`. That suffix appears in import paths and has no directory of its own in many repositories.
- `go mod vendor` copies needed packages into `vendor` and records them in `vendor/modules.txt`. When `vendor` exists and the `go` directive is 1.14 or higher, the `go` command uses it automatically.
- A `go.work` file defines a workspace. Its `use` directives add modules on disk to the set of main modules, and its `replace` directives override those in the member modules. `GOWORK=off` disables it.
- Without vendoring, dependency sources live in the module cache under `GOPATH/pkg/mod`, outside the repository.

Build constraints, observed in `go help buildconstraint` on go1.27.1 and the matching [`cmd/go` page](https://pkg.go.dev/cmd/go#hdr-Build_constraints):

- A `//go:build` line comment before the package clause is a boolean expression over build tags. Satisfied tags include the target `GOOS` and `GOARCH`, `unix`, the compiler, `cgo`, one tag per Go release, and tags passed with `-tags`.
- A file whose name, after stripping the extension and an optional `_test` suffix, ends in `_GOOS`, `_GOARCH`, or `_GOOS_GOARCH` has an implicit constraint.
- Files matching `*_test.go` are compiled only for tests. Test files that declare a package with the `_test` suffix form a separate package (`go help test`).
- Files and directories whose names begin with `_` or `.`, and directories named `testdata` or `vendor`, are excluded from `...` patterns (`go help packages`).
- Versions through Go 1.16 used `// +build` lines.

Inferred: a package commonly contains two or more files that define the same function under mutually exclusive constraints. Parsing every `.go` file in a directory produces duplicate definitions, and choosing one requires a build configuration.

Cgo and generated code:

- A file that imports the pseudo-package `"C"` can refer to `C.size_t` or `C.putchar`. A comment immediately before that import, the preamble, "is used as a header when compiling the C parts of the package". The `go` tool also compiles `.c`, `.cc`, `.cpp`, and similar files in the same directory ([`cmd/cgo`](https://pkg.go.dev/cmd/cgo), go1.27.1). A Go to C call is therefore a cross-language edge.
- Generated source should carry a line matching `^// Code generated .* DO NOT EDIT\.$` before the first non-comment text (`go help generate`). This is a convention for marking files. It does not say whether the generated file is checked in.

Methods, interfaces, and embedding, observed in the specification:

- The method set of a defined type `T` is the methods declared with receiver `T`. The method set of `*T` is the methods declared with receiver `*T` or `T`.
- "A type T implements an interface I if T is not an interface and is an element of the type set of I." No declaration names the interface. Finding the implementations of an interface means comparing method sets across the whole program.
- For a value of interface type, `x.f` "denotes the actual method with name f of the dynamic value of x". The static tree cannot name the callee.
- An embedded field promotes its fields and methods. A selector `x.f` "denotes the field or method at the shallowest depth". Resolving `t.Do()` can require walking embedded types defined in other packages.
- `x.M` as a method value is a function value with the receiver bound. A later call through the variable has no selector at the call site.
- A generic function "must be instantiated before it can be called", and type arguments can be inferred.

### What tree-sitter-go preserves

Observed by probe on this snippet:

```go
//go:build linux && !cgo

package store

// #include <stdlib.h>
import "C"

import (
	alias "example.com/m/v2/util"
	. "example.com/m/dot"
	_ "example.com/m/side"
)

func use(t *T, r Reader) {
	r.Read(nil)
	t.Do("a")
	alias.Clean("a")
	G[string]("x")
	C.free(nil)
}
```

- `import_spec` has a `path` string and an optional `name` that is a `package_identifier`, a `dot`, or a `blank_identifier` (line 148 of the pinned `grammar.js`).
- `//go:build linux && !cgo` and the cgo preamble are plain `comment` nodes (line 927). The grammar has no build-constraint rule and does not parse the constraint expression or the C code in the preamble.
- `r.Read(nil)` on an interface, `t.Do("a")` on a struct pointer, `alias.Clean("a")` on a package, and `C.free(nil)` on the cgo pseudo-package all parse as `call_expression` with a `selector_expression` function whose `operand` is an `identifier`. The tree does not distinguish a package qualifier from a value.
- `G[string]("x")` parses as `type_conversion_expression` with a `generic_type`, and `string(b)`, `MyType(b)`, and `run(b)` all parse as `call_expression`. The grammar marks both choices with dynamic precedence (lines 323 and 770). The specification gives conversions and calls the same `T(x)` surface form, so only type information separates them.
- Receivers, embedded fields (a `field_declaration` with a `type` and no `name`), interface `method_elem` entries, and type parameters are all present as structure.

Not in the tree: the file name, so suffix constraints are invisible to the parser. Also absent are the module path, the directory an import path refers to, the package name of an imported package, method sets, and interface satisfaction.

### Compiler-free versus toolchain-assisted options

| Option | Requires from the user | What it gets wrong or misses |
| --- | --- | --- |
| Plain parsing plus a scanner-owned reader for `go.mod`, `go.work`, `vendor/modules.txt`, file suffixes, and `//go:build` | Nothing installed. A chosen target configuration (`GOOS`, `GOARCH`, tags, cgo on or off) | The scanner reimplements rules the `go` command owns and must track them across Go releases. Dependencies that live only in the module cache are unresolved unless the cache is read. No types, so interface calls, embedded promotion, method values, and the call versus conversion split need a scanner-owned approximation |
| `go list -json` for the file and import facts, tree-sitter for syntax | A Go toolchain on the path that can load the module | The `Package` struct reports `GoFiles`, `CgoFiles`, `IgnoredGoFiles`, `TestGoFiles`, `XTestGoFiles`, `Imports`, `ImportMap`, `Deps`, and `Module` with its `Replace` field (`go help list`). One run reflects one build configuration. No type information |
| `golang.org/x/tools/go/packages` with type information | A Go toolchain, and a Go helper process because the library is Go | The default driver is the `go` command, and `GOPACKAGESDRIVER` can replace it. Load modes add `CompiledGoFiles`, `Imports`, `Types`, `Syntax`, and `TypesInfo` ([package docs](https://pkg.go.dev/golang.org/x/tools/go/packages), v0.51.0). The scanner would consume a second syntax representation next to tree-sitter and would need to map positions between the two |

For cgo, `go list -compiled` sets `CompiledGoFiles` to the files given to the compiler, including "the Go code generated by processing CgoFiles" (`go help list`). Cgo is disabled by default when cross-compiling or when no C compiler is found (`cmd/cgo`), which changes whether the `cgo` build tag is satisfied.

## C and C++

### What resolving a name across files requires

Translation units and preprocessing, observed in N3220:

- A source file plus everything it includes is a preprocessing translation unit, and after preprocessing it is a translation unit. Units "communicate by (for example) calls to functions whose identifiers have external linkage" (5.1.1.1).
- In translation phase 4, "preprocessing directives are executed, macro invocations are expanded", each `#include` is processed recursively, and "all preprocessing directives are then deleted" (5.1.1.2). The C grammar is defined on the result of phase 4, and the source file on disk is the input to it.
- `#include <h>` "searches a sequence of implementation-defined places". The quoted form is "searched for in an implementation-defined manner" and falls back to the angle form. `#include` followed by macro tokens is permitted, and the tokens are expanded first (6.10.3).
- In conditional inclusion, a group whose condition is false "is skipped" and its tokens are ignored (6.10.2). Which group survives depends on macro definitions, including those passed on the command line.

The C++ working draft states the same phase 4 and the same implementation-defined header search ([lex.phases](https://eel.is/c++draft/lex.phases), [cpp.include](https://eel.is/c++draft/cpp.include), [cpp.cond](https://eel.is/c++draft/cpp.cond)).

Include paths in practice, observed in the [GNU preprocessor manual](https://gcc.gnu.org/onlinedocs/cpp/Search-Path.html): the quote form searches the directory of the current file and then the configured directories, the angle form searches only the system directories, `-I` adds directories in command-line order, and the default list "depends on the target system, how GCC is configured, and where it is installed". This is one implementation's behavior. Other compilers define their own.

Linkage and matching declarations to definitions, observed in N3220:

- An identifier with external linkage denotes the same function in every translation unit of the program. An identifier with internal linkage denotes the same function only within one unit (6.2.2).
- A file-scope function declared `static` has internal linkage. A function declared with no storage-class specifier has external linkage (6.2.2).
- If an identifier with external linkage is used in an expression, "somewhere in the entire program there shall be exactly one external definition" (6.9.1).

Inferred: two `static` functions with the same name in different files are different functions, and a name-only index across files would merge them. Matching an `extern` declaration to its one definition is a whole-program lookup by name in C. The set of files that form "the program" is a link-time fact, and a repository that builds several executables can define the same external name once per executable.

Function pointers, observed in N3220: the called expression of a function call has pointer-to-function type (6.5.3.3), and a function pointer may be converted to another function pointer type and back (6.3.2.3). The callee of a call through a pointer or a struct field is a value, and no declaration at the call site names it.

C++ additions, observed in the working draft:

- Overload resolution selects among candidate functions by "the number of arguments" and "how well the arguments match the parameter-type-list", in seven contexts that include constructors, operators, and conversion functions ([over.match.general](https://eel.is/c++draft/over.match.general)). Choosing between two overloads with the same argument count needs argument types.
- For an unqualified call, lookup "also includes the result of argument-dependent lookup in a set of associated namespaces that depends on the types of the arguments" ([basic.lookup.argdep](https://eel.is/c++draft/basic.lookup.argdep)). A call `swap(a, b)` can reach a function in a namespace the file never names.
- A function template specialization is implicitly instantiated when it is referenced in a context that requires a definition ([temp.inst](https://eel.is/c++draft/temp.inst)). The body that runs depends on the template arguments, and explicit specializations can replace it.
- For a virtual call, the "final overrider in the dynamic type of the object expression is called" ([expr.call](https://eel.is/c++draft/expr.call), [class.virtual](https://eel.is/c++draft/class.virtual)). A function overrides a base virtual function without repeating the `virtual` keyword.
- A statement that can be parsed as either a declaration or an expression "is considered a declaration" ([stmt.ambig](https://eel.is/c++draft/stmt.ambig), [dcl.ambig.res](https://eel.is/c++draft/dcl.ambig.res)). The rule depends on whether a name is a type, which is a semantic fact.
- A translation unit can be a module unit with a module declaration ([module.unit](https://eel.is/c++draft/module.unit)), which adds a second cross-file mechanism next to headers.

### What tree-sitter-c and tree-sitter-cpp preserve

The pinned C grammar parses directives as nodes on the unpreprocessed text (lines 124 to 166 and 1382 onward of `grammar.js`). It has rules for `preproc_include`, `preproc_def`, `preproc_function_def`, `preproc_call`, and `preproc_if` and `preproc_ifdef` with `preproc_else` and `preproc_elif` alternatives. A macro body is one `preproc_arg` token matched by a regular expression, so the grammar does not parse it as C. Nothing in the grammar opens an included file or substitutes a macro. The C++ grammar extends the C grammar (`require('tree-sitter-c/grammar')` at line 12).

Observed by probe, file one:

```c
#include "util.h"
#include HEADER_NAME
#define WRAP(x) run_cmd(x)
#define SINK system
#ifdef USE_SAFE
static int run_cmd(const char *c) { return safe(c); }
#else
static int run_cmd(const char *c) { return system(c); }
#endif
static int (*handler)(const char *) = helper;
int main(int argc, char **argv) {
    WRAP(argv[1]);
    SINK(argv[1]);
    handler(argv[1]);
    o.exec(argv[1]);
}
```

- `preproc_include` has a `path` field that is a `string_literal`, a `system_lib_string`, or an `identifier` for the macro form.
- `#define WRAP(x) run_cmd(x)` is a `preproc_function_def` whose `value` is the single token `run_cmd(x)`.
- Both branches of the `#ifdef` are parsed, and the tree contains two `function_definition` nodes named `run_cmd`, one under `preproc_ifdef` and one under `preproc_else`.
- `WRAP(argv[1])`, `SINK(argv[1])`, and `handler(argv[1])` are each a `call_expression` with an `identifier` function. A macro call, a macro alias for `system`, a function pointer call, and a direct call have the same shape. `o.exec(argv[1])` is a `call_expression` with a `field_expression` function.
- The file parsed with no error node.

Observed by probe, file two:

```c
#define API __attribute__((visibility("default")))
#define BEGIN_DECLS
#define DEFINE_HANDLER(name) int name##_handler(const char *arg)
BEGIN_DECLS
API int exported(const char *s);
DEFINE_HANDLER(login) {
    return system(arg);
}
int f(void) {
#if A
    if (x) {
#else
    if (y) {
#endif
        g();
    }
    return 0;
}
```

- `BEGIN_DECLS` and `API` parse together as a `declaration` with type `BEGIN_DECLS`, declarator `API`, and a missing semicolon. The real declaration of `exported` follows as a separate node.
- `DEFINE_HANDLER(login) { ... }` parses as a `function_definition` with `type` `DEFINE_HANDLER` and a parenthesized declarator `login`. That node has no error child. The function the compiler sees is `login_handler` with a parameter `arg`, and neither is in the tree.
- A conditional that splits a brace across branches puts the whole function `f` under an `ERROR` node, with `#else` and `#endif` as `preproc_call` nodes inside it.

Observed by probe, C++:

```cpp
void Impl::run(const std::string& s) { ::system(s.c_str()); }
void drive(app::io::Base* b, std::string s) {
    b->run(s);
    send(s);
    io::pass<std::string>(s);
    swap(s, u);
    Widget w(src);
    auto r = Parser(src);
}
export module app.io;
import std;
```

- Namespaces, `using` declarations, `qualified_identifier` with `scope` and `name`, `template_function`, `base_class_clause`, `virtual_specifier` for `override`, and lambdas are all present as structure.
- In `Impl::run`, the scope `Impl` is a `namespace_identifier` although `Impl` is a struct. The grammar cannot know which it is.
- `b->run(s)` is a `call_expression` on a `field_expression`. The tree does not record that `run` is virtual at the call site, or which overload of `send` applies, or that `swap` may be found by argument-dependent lookup.
- `Widget w(src);` parses as a `declaration` with a `function_declarator`, where `src` is a `parameter_declaration` of type `src`. A constructor call that receives `src` is therefore absent as a call. `auto r = Parser(src);` parses as a `call_expression`.
- `export module app.io;` produces an `ERROR` node. `import std;` parses as a `declaration` with type `import` and no error. The pinned C++ grammar has no module rules.

In the same C probe, `T * x;` parsed as a pointer declaration and `(T)(z)` as a `call_expression`. Both readings depend on whether `T` is a typedef name, which is declared in a header the parser never reads.

One version fact matters for a shared C and C++ adapter. The pinned `tree-sitter-cpp` 0.23.4 declares a dependency on `tree-sitter-c` `^0.23.1` in its `package.json`, while the project pins `tree-sitter-c` 0.24.2 for C. The C rules inside the C++ parser therefore come from an earlier C grammar than the one used for `.c` files. Whether any node kind differs between the two was not checked.

### Compiler-free versus compiler-assisted options

| Option | Requires from the user | What it gets wrong or misses |
| --- | --- | --- |
| Plain parsing of unpreprocessed files, with a name index across files | Nothing | Macro-defined functions and macro-wrapped sinks are misnamed or missing. Both conditional branches are analyzed as if both were compiled. Headers are resolved by guessing paths. Same-named `static` functions and per-executable definitions collide. C++ overloads, argument-dependent lookup, templates, and virtual calls are approximated by name |
| Plain parsing plus a compilation database for include paths and `-D` flags | A `compile_commands.json` | The scanner knows which files are compiled, with which defines and include directories, but still needs its own preprocessor to use them. Each entry is keyed by the "main translation unit source", so headers have no entry of their own. A file can have several entries "if the same source file is compiled with different configurations" ([specification](https://clang.llvm.org/docs/JSONCompilationDatabase.html)) |
| Running a preprocessor, then parsing its output with tree-sitter | A compiler or preprocessor, the compilation flags, and the system and third-party headers | The parsed text matches phase 4, but findings point into expanded text. The GNU preprocessor emits `# linenum filename flags` linemarkers that map lines back to files ([preprocessor output](https://gcc.gnu.org/onlinedocs/cpp/Preprocessor-Output.html)). Structural rules written against macro names no longer match, because the names are gone. One preprocessed unit includes every header, so scan size grows. No types |
| libclang or another compiler front end | LLVM libraries, the compilation flags, and the headers | libclang parses source into an abstract syntax tree and exposes it through a C interface that "will never provide all of the information representation stored in Clang's C++ AST" ([libclang docs](https://clang.llvm.org/docs/LibClang.html)). The scanner would hold a second tree next to tree-sitter. Translation units that fail to compile under the given flags yield partial results |

Obtaining a compilation database, observed:

- CMake writes `compile_commands.json` when `CMAKE_EXPORT_COMPILE_COMMANDS` is enabled. The option "is implemented only by Makefile Generators and Ninja Generators" and "does not work well" with unity builds ([CMake 4.4.4](https://cmake.org/cmake/help/latest/variable/CMAKE_EXPORT_COMPILE_COMMANDS.html)).
- Clang can emit database fragments with `-MJ`. The specification names Bear for intercepting compiler calls on Linux and an extractor for Bazel.
- For simple projects, Clang tools accept a `compile_flags.txt` with one argument per line, applied to every file.
- The specification describes entries as replaying compilations. Inferred: producing a database through CMake requires configuring the project, which can run project-defined build scripts.

A file extension does not settle whether a header is C or C++. Inferred from the include rules: a `.h` file is compiled as part of whichever translation unit includes it, and the same header can be included from both languages.

## Summary of what the tree gives and what the project model must add

| Need | Python | Go | C | C++ |
| --- | --- | --- | --- | --- |
| Import or include edges as syntax | Yes | Yes | Yes, as unexpanded directives | Yes, as unexpanded directives |
| Target file of an import or include | No. Needs source roots and package layout | No. Needs `go.mod`, vendoring, workspace | No. Needs include paths | No. Needs include paths |
| Set of files in the build | All files, but imports are conditional at run time | Needs build constraints and file suffixes | Needs the build system | Needs the build system |
| Callee of a direct named call | Needs import bindings | Needs package scope and import names | Needs macro expansion and linkage | Also needs overloads, namespaces, argument-dependent lookup |
| Callee of a receiver or pointer call | Needs receiver class and method resolution order | Needs static types and method sets | Needs pointer analysis | Needs static types and the class hierarchy |
| Tree is faithful to the compiled program | Yes for syntax | Yes for syntax, except the call versus conversion split | No when macros or conditionals reshape syntax | No, and declaration ambiguities add to it |

## Proposed cross-file benchmark scenarios

These are proposals for later fixtures. None has been written as a file. Each expects one finding unless stated, and each names the limitation it probes. Sources and sinks would use the command-injection and SQL-injection classes already used in the Python evidence.

### Python

1. Aliased helper across three files. `handlers.py` reads a request parameter and calls `run` imported with `from .util import execute as run`. `util.py` forwards its parameter to `db.py`, whose function passes it to a SQL execution sink. Expected: one flow from source through two calls to the sink. Probes relative import resolution, aliases, and stitching a trace across three files.
2. Re-export through `__init__.py` with `__all__`. `pkg/__init__.py` contains `from ._impl import run` and `__all__ = ["run"]`. A caller uses `from pkg import *` and then `run(tainted)`. A second name in `_impl.py` that is not in `__all__` is also called by bare name in a safe counterpart file. Expected: the flow through `run` is found. Probes wildcard expansion and `__all__`.
3. Method through inheritance. `base.py` defines `Base.save`, which reaches a sink. `models.py` defines `class User(Base)` without overriding `save`. A third file constructs `User()` and calls `.save(tainted)`. Expected: one flow, resolved through the base class. Probes receiver class tracking and method resolution order.
4. Dynamic dispatch limit. A file calls `getattr(module, name)(tainted)` where `name` comes from configuration, and the module contains a function that reaches a sink. Expected under any static policy: no resolved callee. Probes whether the scanner reports incomplete analysis for the call or stays silent.

### Go

1. Package call with alias. `cmd/main.go` reads an HTTP query value and calls `u.Run(v)` where `u` is an alias for `example.com/app/internal/util`. `util/run.go` passes its parameter to `exec.Command`. Expected: one flow across two packages. Probes `go.mod` module path resolution and import aliases.
2. Build-constrained twins. `exec_linux.go` and `exec_windows.go` both define `runCmd`. Only the Linux file reaches a sink. A caller in the same package passes tainted data to `runCmd`. Expected: one finding under a Linux configuration and none under Windows. Probes whether the scanner picks a configuration, analyzes both, or reports ambiguity.
3. Interface dispatch. `store.go` declares interface `Store` with `Put(string)`. `sql_store.go` and `mem_store.go` each implement it, and only the SQL one reaches a sink. A handler holds a `Store` and calls `Put(tainted)`. Expected: one flow through `sqlStore.Put`, and a decision on whether the safe implementation suppresses, duplicates, or does not affect the finding. Probes interface satisfaction by method set.
4. Promoted method through embedding. `type Service struct{ *Runner }` in one file, `func (r *Runner) Exec(s string)` reaching a sink in another package, and a call `svc.Exec(tainted)`. Expected: one flow. Probes embedded field promotion across packages.

### C

1. Declaration in a header, definition elsewhere. `util.h` declares `int run_cmd(const char *)`. `util.c` defines it and calls `system`. `main.c` includes the header and passes `argv[1]`. Expected: one flow across two translation units. Probes declaration to definition matching by external linkage.
2. Macro-wrapped sink. `macros.h` defines `#define RUN(x) system(x)`. `main.c` calls `RUN(argv[1])`. Expected: one flow to `system`. Without expansion the call is to an unknown function named `RUN`. Probes macro expansion.
3. Conditional compilation. `exec.c` defines `run_cmd` twice under `#ifdef USE_SAFE` and `#else`, where only the `#else` body reaches a sink. Expected: one finding when `USE_SAFE` is undefined and none when the compilation flags define it. Probes whether defines are taken from a compilation database, assumed, or both branches reported.
4. Static name collision and function pointer. `a.c` and `b.c` each define `static int handle(const char *)`. Only the one in `a.c` reaches a sink. `main.c` registers a function from `a.c` in a struct field and calls it through the field with tainted data. Expected: one flow into `a.c`. Probes internal linkage and indirect calls.

### C++

1. Overloads across files. `io.h` declares `void send(const std::string&)` and `void send(int, const char*)`. `io.cpp` defines both, and only the string overload reaches a sink. A caller passes a tainted `std::string`. Expected: one flow through the string overload. Probes overload selection without types.
2. Virtual dispatch. `base.h` declares `struct Base { virtual void run(const std::string&) = 0; }`. `impl.cpp` overrides it and reaches a sink, and `noop.cpp` overrides it safely. A caller invokes `b->run(tainted)` through a `Base*`. Expected: one flow through `Impl::run`. Probes class hierarchy construction across files and the policy for multiple overriders.
3. Template defined in a header. `pass.h` defines `template <typename T> T pass(T v) { return v; }`. `main.cpp` calls `sink(pass(tainted))`. Expected: one flow through the template body. Probes whether template bodies are analyzed once generically or per instantiation.
4. Constructor call written as a declaration. `Widget w(tainted);` where the `Widget` constructor, defined in another file, stores the argument and a later method passes it to a sink. Expected: one flow. At the pinned grammar the statement parses as a function declaration, so the scenario probes declaration ambiguity and constructor modeling.

## Unverified claims

- Whether `go list` downloads missing modules by default, and which settings prevent network access. The modules reference was read for cache location only.
- Whether `go list -compiled` or `go/packages` with cgo files requires a working C compiler at analysis time. The `cmd/cgo` page says cgo is disabled when no compiler is found, but the effect on listing was not tested.
- The exact rule that maps leading dots to a package through `__package__` or `__spec__.parent`. The fetched text of the import reference described only the dot counting.
- The data model's text on metaclasses, `__getattribute__`, and descriptors. The page was truncated when fetched, so this note makes no claim that depends on them.
- Which exact `tree-sitter-c` version generated the pinned C++ parser, and whether any node kind or field differs from `tree-sitter-c` 0.24.2. Only the declared range `^0.23.1` was read.
- Line-number references into the pinned `grammar.js` files for Python, Go, and C were taken from the crate archives, which the pin manifest ties to the linked commits. The C++ `grammar.js` was read from the linked commit directly.
- How MSVC and Clang search for headers. Only the GNU preprocessor manual was read.
- Whether libclang is practical to link from Rust, and its license terms. No binding was inspected.
- Behavior of the reference scanners on any cross-file case. [The compatibility note](rule-compatibility-contract.md) records that OpenGrep was run without `--taint-intrafile` and that project-wide reference behavior was not tested, and nothing here changes that.

## Decisions this evidence raises

These questions belong to [the project-wide taint ticket](../../.scratch/sast-scanner/issues/06-project-wide-taint.md). Options are listed with trade-offs. None is selected.

1. May the scanner require or invoke external tools?
   - Never. The scanner reads only source and configuration files. Setup stays at zero, and every project model is a scanner-owned approximation.
   - Optionally. The scanner accepts facts when present (a `compile_commands.json`, a virtual environment path, `go list` output) and degrades when they are absent. Results then differ between two runs on the same source, and the report must say which mode produced them.
   - Required for some languages. Accuracy is highest for C and C++, and users without a working build cannot scan.
2. For Python, how are source roots determined?
   - Explicit configuration only. This is predictable and adds a setup step.
   - Heuristics such as the scan root, a `src` directory, and ancestors that lack `__init__.py`. This needs no setup and produces wrong module names in some layouts.
   - Both, with the guess reported. This costs a reporting feature.
3. For Python, are third-party packages in scope?
   - Out of scope, and calls into them are unknown calls under the approved conservative policy. This keeps scans small and misses flows that pass through library code.
   - Read from a user-supplied environment directory. This finds more flows and multiplies scan size.
4. For Python, what happens at a call the scanner cannot resolve, such as `getattr` dispatch, a decorated function, or a receiver of unknown class?
   - Treat as an unknown call and report incomplete analysis, as the prototype policy does within a function.
   - Resolve by method name across all classes. This finds more flows and adds false positives.
   - Drop silently. The map's limitation policy appears to rule this out, and the user should confirm.
5. For Go, which build configuration is analyzed?
   - One configuration, defaulting to the host or to a fixed target such as `linux/amd64` with cgo off. This matches one real build and misses code for other targets.
   - A user-supplied list of configurations, each analyzed separately. Cost scales with the list.
   - Every file regardless of constraints. Nothing is missed, duplicate definitions must be reconciled, and flows that no single build contains can appear.
6. For Go, are `_test.go` files, `vendor`, `testdata`, and generated files scanned by default?
   - Follow the `go` command's defaults, which exclude tests from ordinary builds and exclude `testdata`.
   - Scan everything and label findings by file class.
7. For Go, how are interface calls and method values resolved without a type checker?
   - Scanner-owned approximation that treats every type whose method set contains the method name and arity as a candidate. This over-approximates callees.
   - Type information from `go/packages` through a Go helper process. This is precise and adds a toolchain requirement and a second process.
   - Unknown call with an incomplete-analysis diagnostic.
8. For Go, is the cgo boundary followed into C files in the same package, treated as an unknown call, or reported as unsupported?
9. For C and C++, what is the preprocessing policy?
   - Analyze unpreprocessed source and accept the misparses shown above, with diagnostics where the tree has errors. Clean but wrong trees, such as the macro-defined function, produce no diagnostic.
   - A scanner-owned partial preprocessor that expands object-like and function-like macros and evaluates conditionals from supplied defines. This is a large component with its own conformance burden.
   - Run an external preprocessor and analyze its output. This is accurate for one configuration, needs headers and flags, and makes structural rules that mention macro names stop matching.
   - A hybrid in which structural rules match unpreprocessed source and taint runs on an expanded view. This needs a span mapping between the two views.
10. For C and C++, is a compilation database required, optional, or unused? If it is optional, what are the fallback include paths and defines, and how does the report mark findings produced without it?
11. For C and C++, when both branches of a conditional define the same function, does the scanner analyze both, pick by supplied defines, or report the ambiguity?
12. For C, how are indirect calls through function pointers and struct fields treated?
    - Unknown call.
    - Candidates limited to functions whose address is taken and whose arity matches.
    - A points-to analysis, which is a separate design task.
13. For C++, which resolution level is promised?
    - Name and arity only, so overloads with equal arity are merged.
    - Declared-type matching without implicit conversions or argument-dependent lookup.
    - Compiler-assisted resolution.
    The same question applies to virtual calls (all overriders in the known hierarchy, or unknown) and templates (one generic summary per template, or per instantiation).
14. For C++, are constructor calls in declaration form, such as `Widget w(src);`, modeled as calls? At the pinned grammar they parse as function declarations, so supporting them needs a scanner-owned disambiguation.
15. Are C++20 modules in scope for the release? The pinned grammar does not parse module declarations.
16. How is a header's language chosen when a `.h` file is included from both C and C++ sources?
17. Do unresolved imports, unresolved includes, parse errors inside macro-heavy code, and skipped build configurations each produce a visible partial-analysis diagnostic, and at what granularity (per file, per function, or per call site)?
18. Does the release promise the same cross-file precision for all four languages, or a stated tier per language? The evidence shows that the missing information differs in kind. Python lacks static bindings, Go lacks types and build selection, and C and C++ lack the compiled token stream.
