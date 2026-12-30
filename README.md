# Octoscanner

Octoscanner looks for security flaws in the source code of a project. It reads rules written in
the Semgrep format, matches code patterns, and follows data from a source to a sink across the
functions and files of the project. It reads **Python, Go, C and C++**. `scan` reads a project
once; `watch` stays and reports again when a file changes.

[The benchmark](data/BENCHMARK.md) compares its speed with Opengrep and Semgrep.

## Run it

```sh
sha256sum -c SHA256SUMS && tar xzf octoscanner-0.1.0-x86_64-unknown-linux-gnu.tar.gz
cd octoscanner-0.1.0-x86_64-unknown-linux-gnu
./octoscanner scan --rules /path/to/rules /path/to/project
```

`--format json` or `--format sarif` with `--output FILE` writes the report to a file.
`./octoscanner validate-rules --rules /path/to/rules` checks the rules without a scan, and
`./octoscanner scan --help` lists the other options.

## Rules

Octoscanner comes without rules. Write your own, or use a rule set whose license you have checked
for your use. A small rule file looks like this:

```yaml
rules:
  - id: request-reaches-a-shell
    languages: [python]
    severity: ERROR
    message: request data reaches a shell command
    mode: taint
    pattern-sources:
      - pattern: request.args
    pattern-sinks:
      - pattern: os.system(...)
```

## Library functions

Octoscanner does not see into a library. It takes the result of a function there to carry what the
arguments carry, which is wrong for a function that returns a count. Describe such a function in a
YAML file and pass the folder of your files with `--vocab`, which can be repeated. The sub-folder
says the language: `python/` or `go/`.

```yaml
# vocab/python/customlib.yaml
version: 1
models:
  - package: customlib   # the module in Python, the import path in Go
    function: count
    flows: []            # the result carries no taint
  - package: customlib
    function: join
    flows:               # all that reaches the result
      - {from: arg1.., to: result}
```

```sh
./octoscanner scan --rules /path/to/rules --vocab vocab /path/to/project
```

An entry holds for every rule, however the function is imported: `import customlib as c`,
`from customlib import count as n`, a Go package alias, or a dot import if only one package is
imported that way. Not followed yet: a module of your project that passes the function on. After
`from customlib import count` in `util.py`, the entry does not count for `from util import count`.
In Go, a package whose name is not what its path ends in (leaving out a version, `go-` and `-go`) is
found only under an alias, and a generic call such as `customlib.Count[int](x)` gets no entry.

- A name counts only if one import binds it and nothing else may: not where a later `import *`, or
  an older value of the name, may be what is called. A program that replaces the function while it
  runs (`customlib.count = other`) is not seen.
- Arguments are counted from 0: `arg0` is the first one, `arg1..` the second and all after it.
- `parameters: [data, v]` names the parameters in their order. A place can then be such a name, which
  means its position, and a keyword argument is at the position of its name. A keyword of another
  name counts for `argN..`, and for an `argN` after the named ones.
- Without `parameters`, a keyword argument counts for `arg1..`, and for `arg1` if the call passes no
  second argument by position. That holds for what is read and for what is written.
- With `*xs` or `**kw` every argument counts for any position, and `xs...` of Go counts for the
  positions after it too.
- Not supported yet: calls of arguments, and C and C++.
- A folder `vocab` in the scanned project counts only if you name it. A mistake in a file at
  startup stops the command with exit code 2, before anything is searched.
- `watch` picks up files added, edited, renamed or removed in any named vocab folder. You can
  start with an empty folder or one you haven't created yet. If a save breaks the vocab, `watch`
  reports the error once on stderr and keeps using the last valid set until the files are valid
  again. For a one-off `scan`, each named folder must contain a vocab file.

### Which entry counts

A user entry replaces the entire shipped entry for that function. Two user entries for the same
function in one language are an error. The message names both places and the command exits with
code 2, regardless of the order of the folders.

The scanner uses source in the scan ahead of a user entry and warns when it does so. A scanned
module or Go package of the same name is enough. A copy excluded from the scan, such as one in
`vendor/`, does not count. In Python a file or folder of that name beside the caller also counts.
Scanning the package's own folder (`octoscanner scan customlib/`) does not find it under that name.

To describe calls to a function even when its source is in the scan, add `override: true` to
that entry. Its callers then get what the entry says and nothing from the source, also for what is
written and noted (below). Findings inside the function are still reported.

```yaml
version: 1
models:
  - {package: customlib, function: count, override: true, flows: []}
```

With a user vocab, the report counts unused entries. Pass `--list-unused-vocab` to see which
ones, with the YAML file and line. JSON gives the count in `vocab.unused_count` and the optional
list in `vocab.unused`. Text and SARIF show notes. Unused entries do not change the exit code.

### What a function writes

A flow can go to an argument, which the function writes into:

```yaml
# vocab/go/json.yaml
version: 1
models:
  - package: encoding/json
    function: Unmarshal
    parameters: [data, v]
    flows: [{from: data, to: v}]   # v gets what data holds, the error nothing
```

`to` is `argN`, `argN..`, a parameter name or `result`. An entry says that data arrives in an
argument, not under which name: every part of it gets all that the source holds.

`write` says what is left of what the argument held. `part`, which counts if it is missing, and
`append` keep its taint. `replace` drops it, but only if all of this is sure:

- The argument is the one written and is a variable by itself, or `&x` in Go. A part (`self.out`,
  `b[1:]`), another name of the object and a keyword without `parameters` keep the taint.
- A source of the write is passed. One that is only `vs...` may be none.
- The call runs before what follows it: it is a statement, or what an assignment or `return` gets,
  and no `with` or `match` is around it. `err := json.Unmarshal(data, &v)` replaces.
  `if p.Set(&o, x) != nil`, `ok and repl(o, x)`, a comprehension, `go` and `defer` keep the taint.
  Leave out `replace` for a coroutine or a generator, unless each call is awaited at once: it writes
  when it is run, not when it is called.

What an entry says is written decides what else is assumed:

- **No flow into an argument or into `receiver`, and no `only_reads`:** the entry is about the
  result. What the function writes into its arguments is still guessed, and the call keeps the note
  that it could not be resolved unless at most one value written as an argument is not a literal.
  With two, as in `apply(callback, data)`, `join(base, name)` or `fill([out, data])`,
  `--strict-complete` ends with exit code 3. In Go the note also stays for a call as the only
  argument (`Count(load())`), for `xs...` and for a deferred call. Of a method, the object it is
  called on is such a value too: the note goes only if the call passes no argument.
- **A flow into an argument or into `receiver`, or `only_reads: true`:** the entry is complete. The
  function writes what the flows name and nothing else (nothing with `only_reads: true`), and it
  calls none of its arguments. The call has no note, whatever is passed, as long as what it writes
  is followed (below). `only_reads` beside such a flow is a mistake.

So name everything the function writes: an entry that names one of two written arguments hides what
is in the other. And give a function that calls an argument, such as `apply(callback, data)`, neither
`only_reads` nor a flow into an argument or `receiver`: its note would go, and nothing follows the
call (#283).

For a function that changes nothing:

```yaml
  - package: customlib
    function: join
    flows: [{from: arg0.., to: result}]
    only_reads: true       # changes no argument
```

A write is followed into a variable or a part of one. It is not followed into a value made at the
call (`fill([a, b], x)`, `fill(a or b, x)`, `Decode(&T{Out: &o})`), into what a call returns
(`Fill(any(&o), x)`, `fill(x.get(), y)`, `lib.make_box().put(x)`), into what `*xs`, `**kw` or
`xs...` hold, or from a deferred call. There the call keeps its note, also with a complete entry. So
does a call with a keyword that the `parameters` of its entry leave out. In an entry without
`parameters`, each keyword may be the argument that is written: `fill(value=load(), target=x)` keeps
the note, too.

Two gaps have no note:

- What is written under a second name of an object does not reach the first: after `c = self.cfg` in
  Python, `fill(c, x)` leaves `self.cfg` as it was, and after `c := &s.Conf` in Go, `Fill(c, x)`
  leaves `s.Conf`. An assignment to `c.name` is followed no further, and neither is a write into the
  receiver: after `other = box`, `other.put(x)` leaves `box`. So `replace` through one name leaves
  out what is written later through another: after `b = a`, `repl(a, "x")` and `b.append(src())`,
  `a` is clean, and so is `a` in Go after `a := s`, `Repl(a, "x")` and `s[0] = src()`.
- A function of the project that gets the source as its parameter keeps the names that the source is
  stored under. With `def load_into(o, d): decode(d, o)`, `m["name"] = src()` and `load_into(c, m)`
  reach `c`, but not `c.name`. A value that is tainted as a whole arrives.

A length or size needs no key (there is no `measures`): name in `from` only the arguments whose data
is passed on. A rule can still use a length as its sink.

### Methods and returned types

Use `type` to name the class or Go type that owns a method. The object the method is called on is
its `receiver`. The first argument after it is `arg0`, so leave `self` out of `parameters`.

```yaml
# vocab/python/customlib.yaml
version: 1
models:
  - package: customlib
    function: make_box
    returns: customlib.Box
    flows: []
  - package: customlib
    type: Box
    function: put
    flows: [{from: arg0, to: receiver}]
  - package: customlib
    type: Box
    function: get
    flows: [{from: receiver, to: result}]
```

In `box = customlib.make_box()`, `returns` identifies the type and `flows` describes the data in
the result. Write `Box` for a type in the same package or qualify it as above. A method can also
have a `returns` entry. After `box.put(src())`, the scanner follows the data through `box.get()`.

An entry of a method has all that one of a function has. It can also write into `receiver`, which
makes it complete. Such a write adds to what the receiver holds: `part` (the default) and `append`
keep the previous data, and `replace` is refused. What is added is kept as elements of the
receiver: `box.get()` and `box.get()["name"]` carry it, but `box.get().name` does not yet.

In Python the type can also come from `customlib.Box()` or an imported annotation such as
`def read(box: customlib.Box)`. In Go it can come from a declaration such as `box *lib.Box`,
a literal such as `&lib.Box{}`, or `new(lib.Box)`. Use the Go import path as `package` and the
type name without a star as `type`. For a Go factory returning a value and an error, `returns`
describes the first result only.

A method entry applies only to its package and type. If the type is unknown or control paths
disagree, the scanner keeps its usual behavior. Type inference follows local assignments and
field writes within a function. Give parameters of project functions explicit types. A Python
field initialized only in another method or a Go field declared only in another file may have
no known type at the call.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding, and nothing hit a limit or an error. |
| 1 | Findings. The report says whether the analysis was complete. |
| 2 | The command, a rule, a vocab file or the configuration is wrong, or the report could not be written. |
| 3 | No finding, but something was not analysed. Do not read this as clean. |

[The guide for CI jobs](https://github.com/get-wright/Octoscanner/blob/main/docs/ci-guide.md)
says what a job should do with them, and how much memory to give it.

## Where it starts

The release is for Linux on x86_64 with **glibc 2.34 or newer**, for example Debian 12 and
Ubuntu 22.04. It **does not start on Alpine** (which has no glibc) **or on Debian 11** (glibc
2.31). Build it from source there; the guide for CI jobs has the commands.

To build from source you need Rust 1.90 or newer, a C compiler and `make`:

```sh
cargo build --release --locked -p octo-cli
```

## Known limits

- A rule that uses something Octoscanner does not support stops the scan with exit 2.
- By default a file over 2 MiB is skipped, a file gets 30 seconds, and `testdata` folders and Go
  test files are left out. The report notes what was skipped or cut short.
- Where data goes into code the scanner cannot follow, such as a call into a library it does not
  know, the report says so only with `--report-lost-taint`. A scan without findings does not
  prove that there are no flaws.

## License

Octoscanner is under the Apache License 2.0; see `LICENSE` and `NOTICE`. The release archive holds
the license texts of the code of others that is built into the program.
