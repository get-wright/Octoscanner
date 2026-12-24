# Captured variables: why taint stops at an inner function, and how to follow it

Issue #19. Code: 9707e81. This was written before the change. Afterwards section 7 was added, and sections 4 and 6 were completed; both were revised again after a review.

## 1. The problem

An inner function may use a variable of the function around it:

```go
dir := os.Getenv("WALDIR")
t.Run(name, func(t *testing.T) { allSegments(dir) })
```

Such a variable is *captured*. The scanner analyses the inner function, but it does not know that `dir` inside and `dir` outside are the same variable. The value is clean inside, and the finding is missed. The same happens in Python and C++, and in the other direction when the inner function writes to the variable.

## 2. The cause in each language

The solver analyses one function at a time. It writes down what the function does in a Function summary ("parameter 0 reaches this sink") and applies the summary at each call. Two things are needed for a captured variable: the inner function has to know *which* variable it uses, and something has to connect the variable's value in the two functions.

| Language | Which variable? | Connection |
|---|---|---|
| Go | Lost. The bodies of function literals are lowered after the function around them is finished, when its scopes are already gone. `dir` is looked up, not found, and becomes a constant. | None |
| Python, nested `def` | Known. Both functions use the same symbol. | None. A function with `nonlocal` is also refused as the target of a call. |
| Python, `lambda` | The body is not lowered at all. | None |
| C++ lambda | The body is not lowered at all. | None |

C has no inner functions.

## 3. The options

**A. Captured variables are extra parameters of the inner function.** They come after the declared ones and work like parameters passed by reference. The Function summary then says "captured `dir` reaches this sink" or "this source reaches captured `x`", and where the function may run, the summary is applied to the variables of the function around it.

**B. One storage place for each captured variable,** like a global that belongs to one run of the outer function. Every write goes into it, and every read takes what is there.

**C. The body of the inner function is copied into the outer one** at the place where it is created or called.

| | A. Extra parameters | B. Shared storage | C. Copied body |
|---|---|---|---|
| Finds the flows | Yes, in both directions | Yes | Not with recursion, or when the function is called with arguments, returns a value or is used in several places, unless all of that is built again |
| Precision | Knows the value at each point where the function may run. `x = clean(x)` before the inner function is created stays clean. | One value for the whole run: a variable that is ever tainted is always tainted. `x = clean(x)` is lost. | Good |
| Two calls of the outer function | Kept apart, because the summary is applied for each call | Mixed, unless the storage is part of the summary, which is option A | Kept apart |
| Cost | One summary for each inner function, applied a few times | Outer and inner functions have to be solved again and again until the storage stops changing | The body is analysed again for every copy; it grows quickly when inner functions are nested |
| Size of the change | Small: calls, summaries, recursion, traces, Lost taint and watch mode already work for parameters | Large: a new kind of fact in the solver, in the summaries and in watch mode | Large in each language, and rules would match copied code twice |

What others do, from their own source code:

- CodeQL treats a captured variable as a field of the function value. The value is stored into the field where the function is created or mentioned, and read back afterwards ([VariableCapture.qll](https://github.com/github/codeql/blob/main/shared/dataflow/codeql/dataflow/VariableCapture.qll)). In effect this is option A, with the function value carrying the parameters.
- OpenGrep takes option C for the analysis: it analyses the body where the lambda is mentioned, starting from the state there ([Dataflow_tainting.ml](https://github.com/opengrep/opengrep/blob/main/src/tainting/Dataflow_tainting.ml), `do_lambdas`). Its comments say that arguments and return values are not connected, and that writes are only seen when the lambda is part of a call.

## 4. The choice: A

Each language says which function is created where, which variable each name means, and what a capture by value copies. Linking the functions, solving and Lost taint are shared.

1. **Creating an inner function is a call that may happen.** The lowered code of the outer function gets an instruction "this inner function may run from here on". It is a call without arguments, resolved to the inner function, so the call graph, the order of solving and watch mode need nothing new. The solver and the Lost taint pass share a part that decides when the function is applied again (below). The price is one more call edge for each inner function, see section 7.
2. **The captured variables are passed along.** Inner and outer function use the same symbol, so passing one is: take the value of this symbol in the caller. What the inner function writes to a captured variable is added to the caller's value.
3. **Nesting.** If an inner function creates or calls another one that uses the variable, it captures the variable too, and passes it on.
4. **Capture by value is a copy.** For C++ `[x]`, `[=]` and `[y = x]`, and for Python default arguments, the outer function copies the value into a new variable at that point, and the inner function captures the copy. C++ pointers are different, see below.

### When does an inner function run?

Usually nobody knows. It is passed to a function outside the project, started with `go`, deferred, stored, returned, or never seen to be called. The scanner then assumes that it may run at any moment after it was created. So it is applied at its creation, and again after each later instruction that changes a variable it captured. If two inner functions share a variable, a write by one makes the other run again, until nothing changes. One function is applied at most 16 times after one instruction. When that is not enough, the report has LOCAL_FIXPOINT_BUDGET_EXCEEDED for the function around it.

In one case it is known: if the variable that holds the function is only ever used to call it, or if the function literal is called on the spot, the function runs at those calls and nowhere else. There the value at the call counts. A function that nothing calls is treated as one that may run. So is one that is stored through a pointer or a reference (`*t = g`), and one that is called where a variable it captures no longer exists, because another inner function put it in an outer variable.

An inner function can also leave another one behind:

```go
dir := ""
setup := func() { register(func() { open(dir) }) }
setup()
dir = os.Getenv("DIR")
```

`setup` runs once, but the function it registers can still run after the last line. So the outer function also applies what its inner functions leave behind, after each later change.

### What a function returns

The value of a function carries what the function may return. So the result of `get()` is tainted when `get` is `func() string { return dir }`, also after `get` was returned or passed on.

This is kept apart from the value's own taint, under a name of its own, as if it were a field called `()`. Only a call reads it. In `&Option{Name: "a", Get: func() string { return dir }}` neither the name nor the function is tainted. An unknown function that gets a callback may call it and return what it returned, so its result has that taint.

### Arguments of a function literal

A call of a function literal used to be unknown, and a tainted argument tainted its result. Now the body decides. Nothing that was found before may be lost by that (issue #20), but the body often does its work with library functions that the scanner does not know:

```go
quote := func(s string) string { var b strings.Builder; b.WriteString(s); return b.String() }
```

So if a body gives the argument to an unknown call, the result of the literal stays tainted, as before. It does not matter whether the result of that call is used: in `if err := enc.Encode(s); err != nil { return "" }` it is, and `s` is in the buffer all the same. The body decides only if every use of the argument is known. A value that went through a sanitizer first stays clean.

These count as unknown calls too:

- using the argument as a key, for reading (`return table[s]`) or writing (`m[s] = 1`),
- sending it through a channel, and any statement that is not lowered, such as a Go `select`,
- passing it to a project function or a nested literal that gives it to an unknown call,
- arguments beyond the last parameter (`a ...any`, `*a`, `**k`, C++ parameter packs).

Named functions had no such guess before, and have none now. The exception is a Python function with `nonlocal`, which was not followed before either.

A Python lambda that a module assigns to a name is found from other files as well (`from m import g`, `m.g()`). If the module assigns the name more than once, Lost taint also reports such a call from another file.

### C++ pointers

`[p]` copies a pointer, and the copy points to the same object. `p->v = src()` in the lambda is seen outside, and what is written to the object outside is seen in the lambda. The lambda and the function around it then share the variable, as with `[&p]`. The same holds for `this`, and for a capture of a part of something, as in `[&r = t.v]`. A plain value such as a `std::string` is copied, and so is the object in `[c = *t]` and `[self = *this]`.

The declared type decides whether a name is a pointer:

- With `*`, or as an array parameter, it is one.
- With `auto` the type is not known. The name counts as a pointer if the function uses it with `->` or `*p`.
- Any other type that the scan does not know (`shared_ptr<T>`, `optional<T>`, `using P = char*`) may be either. There is no list of types. It is captured as a copy, because sharing an `optional` gives false findings. Writes to the object after the capture are reported by Lost taint.
- If a lambda that is not `mutable` writes to a part of its copy, or passes it to something that does, the write also reaches the original. C++ only allows that through a pointer or handle. This follows `[p] { fill(p); }`.

Sharing is only wrong when one side lets its pointer point to another object, with `p = other`. If a `mutable` lambda does so, or the function around it does after the lambda and never writes through the pointer, the lambda gets a copy. What is then not followed is reported by Lost taint. A step within the object (`p++`, `p = p->next`) is not such a change.

### Which variable a name means

A Go name is not visible in its own initial value: in `d := wrap(func() { sink(d) })` the inner `d` is an outer one, or nothing. In C++ it is, and `std::function<void()> f = [&] { f(); };` calls itself.

A Python function that a class defines does not see the names of the class. The statements of the class body do, and run where the class is.

### What this means for reports

| Case | Result | Why |
|---|---|---|
| Tainted when captured | Reported | |
| Cleaned before the capture, not tainted again | Not reported | No later moment has a tainted value |
| Clean when captured, tainted later, function may run at any time | Reported | It may run after the change. `go`, `defer` and stored callbacks do. If the function in fact runs at once, this is a false finding; the scanner cannot tell the two apart without a model of the callee. |
| The same, but the function is only called directly | The value at each call counts | |
| Cleaned after the capture, function may run at any time | Reported | It may have run before |
| Captured by value, or as a default argument | The value at creation counts | The language guarantees it |
| Inner variable with the same name | The outer one is not touched | They are two symbols |
| Inner function cleans the captured variable | Outer value keeps its taint | It is not known that it ran. This is as before, also for direct calls. |

### Costs that need care

[Earlier work](taint-blowup-diagnosis.md) showed what makes this solver slow: too many visits, too many facts, too much copying. Here the danger is applying a summary after every instruction. So an inner function is only applied again when an instruction can write one of the captured variables that matter to its summary, and only if the value really gained taint. Captured variables count as parameters, so the limits on facts for each parameter hold for them as well.

## 5. How it fits issue #18

Issue #18 lets a rule author say that a function calls the function passed to it, with which arguments, and where the result goes. That adds a call of the inner function at that place, with arguments. The captured variables are then passed in the same way as for any other direct call, so the two do not conflict. Such a call also says *when* the inner function runs.

## 6. What stays unfollowed

- Module-level variables of Python, and package variables of Go. They are globals, not captured variables. Lost taint still reports them.
- The arguments of an inner function that is passed to an unknown function (issue #18). If the function writes to such an argument, Lost taint reports it.
- Which function a variable holds when it came in as a parameter, or out of a call, a field or a map. What the function captured is followed, but the arguments of such a call are not connected. The call is reported as unresolved.
- A function that came in as a parameter and is passed on to an unknown function: that the result may be what the function returns is not known to the callers. The same holds for `t.get()` when `t` is a parameter or a captured variable. Lost taint reports both. Following them doubled the time of the largest project, and lost findings there to limits.
- A value that goes from a function literal through a goroutine and a channel, or through `once.Do`, into its result. The guess for unknown calls was right about these. Both are reported by Lost taint.
- A value that an inner function puts into a captured variable and replaces before it ends. Another inner function may see it, if it runs at that moment. Lost taint reports the assignment that replaces the value, if there is such another function.
- A function that runs a second time, while an inner function that its first run left behind is still pending:

  ```python
  def f():
      nonlocal c
      if x: c = src()
      if y:
          c = "k"
          def g(): sink(c)
          register(g)
  f()
  f()
  ```

  In one run `g` never sees the taint, as it is only created after `c = "k"`. The second run can taint `c` while the first `g` is pending. The scanner applies `g` again only if `c` gains taint, but after the first call `c` already counts as tainted, from the other path. This is missed, and **not reported**. Before, the inner functions were reported as unfollowed.
- A Python default value when the caller passes a clean argument. The parameter may still have the default, so this can be a false finding.
- What a Python class in a function defines, when it is read as an attribute (`A.x`), and the bodies of classes outside functions. Lost taint does not report this. It was the same before.
- In `s := &S{a: "k", get: func() string { return src() }}` it is not known which field has the function, so a call of any part of `s` returns the taint. Passing `s.get` itself on to an unknown function is not followed.
- A Go pointer to a local variable that is used in a function literal (`p := &x`, then `*p = v` in the literal). Lost taint reports it.
- A C++ function in a member with a default value (`std::function<S()> get = [] { ... };`). It is analysed, but calls through the member do not find it, and are not reported. It was the same before.
- A C++ object of a type that the scan does not know, captured by value and written outside after that: `[p] { sink(p->v); }`, then `p->v = src()` with `std::shared_ptr<T> p`. Lost taint reports the write. An `auto` variable that is in fact an `optional` is shared, which can be a false finding.
- A pointer in a member of a struct that is captured by value (`[h] { sink(h.p->v); }`, then `h.p->v = src()`), and a second name for the same data (`string_view w = s`, `T* k = t`, Go `u := t`). Neither is reported.
- C++ calls where the types do not match as text: a variable declared `auto` from an unknown call, or made by `make_shared<T>()`, passed to a parameter `shared_ptr<T>`. It is the same without a lambda.
- An argument of a literal that only decides a condition (`"a" if s in t else "b"`, `len(s) > 2`). The body decides, so the result is clean. The old guess tainted it.
- `return table[s]` in a named function that a literal calls.
- A pointer that is the variable of a C++ range-for and is passed to a function that writes to the object. Lost taint reports it.
- A function literal in a Go package variable that is called from another file. This is not reported, as before.

## 7. Results

Measured on 8b87d3a against 9707e81.

### Generated programs

A script writes one random program in three languages: up to three levels of inner functions that read, write, copy, hide and return shared variables, and are called, stored or passed on. The Python and C++ versions are run 150 times each with random branches and random callbacks, which gives the lines that taint can reach. The Go answers come from the Python run. These are 640 programs with 3,589 sinks.

| | Lines reached | Before: missed / false | Now: missed / false | OpenGrep, one function: missed / false | OpenGrep, one file: missed / false |
|---|---|---|---|---|---|
| Python | 1,363 | 427 / 3 | 1 / 18 | 253 / 10 | 190 / 43 |
| C++ | 1,326 | 968 / 1 | 3 / 64 | 268 / 6 | 219 / 34 |
| Go | 1,363 | 444 / 2 | 11 / 28 | 363 / 6 | 245 / 45 |

- The one in Python, the three in C++ and one of those in Go need a callback that runs between two neighbouring statements (section 6). The other ten in Go pass an argument to a function that came out of a call.
- Those of the false ones that were read need an order that cannot happen: a variable is tainted in one branch and the function is created in the other, or a loop runs zero times where it always runs twice. C++ has more of them because the test ends a callback with its block; the same lines are true in Python, where a callback can live longer. Some in Go use a copy that keeps its value between calls, which the Python version does not.

The final version, merged with develop, was checked with two new seeds. These are 320 programs with 1,786 sinks:

| | Lines reached | Missed / false |
|---|---|---|
| Python | 673 | 2 / 8 |
| C++ | 659 | 2 / 22 |
| Go | 673 | 9 / 8 |

The misses are the same two lines in Python and C++, and two of the nine in Go. One needs a callback that runs in the middle of a statement. The other is the second run of a function whose first run left a callback behind (section 6). In the two Go programs with other misses that were read, a function that came out of a call gets the argument.

### Projects

These numbers are from the first version, against 9707e81. The merged version is compared with develop below.

| | Time | Memory | Places |
|---|---|---|---|
| Prometheus, taint | 2.7 s → 4.7 s | 601 → 740 MiB | 7 → 11 |
| Django, taint | 0.8 s → 0.8 s | 337 → 361 MiB | 0 → 0 |
| Redis, taint | 15 s → 17 s | about 1,120 MiB | 39 → 39 |
| Caddy 2.8.4, broad rules | 6.1 s → 6.3 s | 538 → 938 MiB | 1,073 → 1,317, one lost |
| restic 0.17.3, one broad rule | 4.4 s → 11.8 s | 789 → 1,582 MiB | 165 → 190, none lost |
| restic 0.17.3, taint | 0.6 s → 1.5 s | 165 → 239 MiB | 4 → 7 |
| Caddy 2.8.4, taint | 1.1 s → 1.5 s | 115 → 263 MiB | 2 → 2 |
| Celery 5.4.0, broad rules | 0.3 s → 0.3 s | 120 → 128 MiB | 21 → 21 |
| Drogon 1.9.7, broad rules | 0.4 s → 0.4 s | 136 → 150 MiB | 0 → 0 |

"Taint" are the rules that Octoscanner is measured with. The broad rules were written for this test, with many common calls as sources and sinks. The search rules give the same output as before on Prometheus, Django and Redis.

Merged with develop, against develop 5e1acc2. This is the fastest of three runs, with other work on the machine, and the highest memory:

| | Time | Memory | Places |
|---|---|---|---|
| Prometheus, taint | 2.6 s → 3.8 s | 588 → 735 MiB | 7 → 11 |
| Django, taint | 0.8 s → 0.8 s | 342 → 344 MiB | 0 → 0 |
| Redis, taint | 17 s → 14 s | 1,090 → 1,124 MiB | 39 → 39 |
| Caddy, broad rules | 6.4 s → 8.1 s | 543 → 883 MiB | 1,073 → 1,317, one lost |
| restic, one broad rule | 4.8 s → 11.8 s | 791 → 1,596 MiB | 165 → 190, none lost |
| Celery, broad rules | 0.3 s → 0.3 s | 119 → 127 MiB | 21 → 21 |
| Drogon, broad rules | 0.4 s → 0.4 s | 143 → 153 MiB | 0 → 0 |

The numbers of new and lost places are those of the first version, and the places are the same as in the version before the merge. The search rules again give the same places.

The four new places in Prometheus:

- `tsdb/wlog/reader_test.go:302` is the flow of the issue. `tsdb/wlog/wlog.go:460` and `tsdb/fileutil/dir_unix.go:22` come from the same directory name. All three are true.
- `opentsdb/client.go:107` is false. The tainted value is an authentication token, and the sink uses the address from another field of the same struct literal. The scanner taints such a literal as a whole. That was so before, but the flow ended at a function literal.

The lost place in Caddy was false: it went from the text of an error to a storage object to the names in it.

Many of the 245 new places in Caddy are false as well. Of ten that were read, four are true: they come from the text of an imported configuration file. The other six start at an error text: `a, err := f()` gives the taint of the error to `a` too, and `a` is an object that is then tainted as a whole. The same kinds of false findings were there before. There are more now because more flows go on past a function literal. The traces do not always show that step: they end after 32 steps, and it is visible in 62 of the 245.

### What it costs, and why

The solver only looks at functions that lie between a source and a sink. An inner function is now connected to the one around it, so more functions do. In restic, with 4,076 functions of which 1,072 are inner, 2,590 have to be solved instead of 1,698. The time is spread over all of them. The slowest one takes 7%. There are also more flows to keep, with 2,932 findings instead of 1,531.

Prometheus takes 8.3 s on one core before, and 14.5 s now. Of the 6.2 s, 2.7 s come from connecting the inner functions, 1.6 s mostly from keeping what a function returns apart from its value, and 1.7 s mostly from Go's `x += y`, `copy` and writes through `*p` (issue #22).

Two ways to save were measured and dropped. Leaving out the creation of functions that neither capture nor return anything removes 3% of the functions to solve, and no time. Leaving out every connection that cannot carry taint in the direction that is asked for would remove 9%. The inner functions of real code do use the variables around them.

The worst case found is test code with nested `Describe` and `It` blocks that share variables: every block may run at any time, and may see what any other wrote. With 200 blocks and 20 variables this takes 0.5 s. With 600 blocks and 40 variables it takes 0.6 s if all are in one context, 6 s with 5 contexts, and 25 s and 467 MiB with 20 contexts, each of which writes all variables before its tests. A review of the first version measured 33 s for this. A function with 800 inner functions over 10 shared variables takes 0.08 s. A random Go program can be as bad with much less code: a function of 305 lines, with 24 function literals, many of them nested, that share up to 13 variables and functions, takes 20 s.
