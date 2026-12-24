# Captured variables: why taint stops at an inner function, and how to follow it

Issue #19. Code: 9707e81. This was written before the change; section 7 was completed after it.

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

Each language only says two things: which function is created where, and which variable each name means. Everything else is shared.

1. **Creating an inner function is a call that may happen.** The lowered code of the outer function gets an instruction "this inner function may run from here on". It is a call without arguments, resolved to the inner function, so the call graph, the order of solving, the choice of relevant functions, Lost taint and watch mode need nothing new.
2. **The captured variables are passed along.** Inner and outer function use the same symbol, so passing one is: take the value of this symbol in the caller. What the inner function writes to a captured variable is added to the caller's value.
3. **Nesting.** If a function inside the inner function uses the variable, the inner function captures it too, and passes it on.
4. **Capture by value is a copy.** For C++ `[x]`, `[=]` and `[y = x]`, and for Python default arguments, the outer function copies the value into a new variable at that point, and the inner function captures the copy. No second mechanism is needed.

### When does an inner function run?

Usually nobody knows. It is passed to a function outside the project, started with `go`, deferred, stored, returned, or never seen to be called. The scanner then assumes that it may run at any moment after it was created. So it is applied at its creation, and again after each later instruction that changes a variable it captured. If two inner functions share a variable, a write by one makes the other run again, until nothing changes.

In one case it is known: if the variable that holds the function is only ever used to call it, or if the function literal is called on the spot, the function runs at those calls and nowhere else. There the value at the call counts.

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
- The arguments of an inner function that is passed to an unknown function (issue #18).
- Which function a variable holds when it was given several, or came in as a parameter. The captured variables are followed, but the arguments of such a call are not connected.
- A value that an inner function puts into a captured variable and replaces before it ends. Only another thread could see it.
